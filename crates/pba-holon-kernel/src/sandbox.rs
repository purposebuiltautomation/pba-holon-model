// SPDX-License-Identifier: Apache-2.0
//! Wasmtime Sandbox Runtime with Strict CPU Fuel Metering, Hard Host-Heap Bounds (B1),
//! Memory Limits (`.memories(1)`), and Zero Ambient Authority (only `pba_ports`).

use crate::crypto::sha256_hex;
use crate::types::{GuestObsEvent, GuestWorkerInvocation, GuestWorkerResult};
use std::path::Path;
use wasmtime::{
    Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
};

pub const MAX_SANDBOX_MEMORY_BYTES: usize = 16 * 1024 * 1024; // 16 MiB linear memory ceiling
pub const MAX_MEDIA_TYPE_BYTES: usize = 128;
pub const MAX_ARTIFACTS_PER_INVOCATION: usize = 4;
pub const MAX_TOTAL_ARTIFACT_BYTES: usize = 512 * 1024;
pub const MAX_OBS_EVENTS_PER_INVOCATION: usize = 16;
pub const MAX_OBS_EVENT_BYTES: usize = 8 * 1024;
pub const MAX_INPUT_BYTES: usize = 128 * 1024;
pub const MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct StagedArtifact {
    pub sha256: String,
    pub media_type: String,
    pub content: Vec<u8>,
}

struct HostState {
    limits: StoreLimits,
    artifacts: Vec<StagedArtifact>,
    total_artifact_bytes: usize,
    obs_events: Vec<GuestObsEvent>,
    host_fuel_exhausted: bool,
}

#[derive(Debug)]
pub enum SandboxOutcome {
    Completed {
        result: GuestWorkerResult,
        fuel_consumed: u64,
        artifacts: Vec<StagedArtifact>,
        guest_obs: Vec<GuestObsEvent>,
    },
    FuelExhausted {
        fuel_budget: u64,
        fuel_consumed: u64,
    },
}

pub struct WasmSandbox {
    engine: Engine,
    module: Module,
    wasm_sha256: String,
    declared_imports: Vec<String>,
}

impl WasmSandbox {
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|e| format!("failed to read wasm module at {}: {e}", path.display()))?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(wasm_bytes: &[u8]) -> Result<Self, String> {
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).map_err(|e| format!("wasmtime engine init error: {e}"))?;
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| format!("wasm module compile error: {e}"))?;

        // Fail-closed capability audit: verify ZERO ambient WASI/FS/Net/Env imports!
        let mut declared_imports = Vec::new();
        for imp in module.imports() {
            let full = format!("{}::{}", imp.module(), imp.name());
            if imp.module() != "pba_ports"
                || !matches!(imp.name(), "pba_artifact_put" | "pba_obs_emit")
            {
                return Err(format!(
                    "sandbox capability violation: unauthorized wasm import '{full}'"
                ));
            }
            declared_imports.push(full);
        }

        let wasm_sha256 = sha256_hex(wasm_bytes);
        Ok(Self {
            engine,
            module,
            wasm_sha256,
            declared_imports,
        })
    }

    pub fn wasm_sha256(&self) -> &str {
        &self.wasm_sha256
    }

    pub fn declared_imports(&self) -> &[String] {
        &self.declared_imports
    }

    pub fn execute(
        &self,
        invocation: &GuestWorkerInvocation,
        fuel_budget: u64,
    ) -> Result<SandboxOutcome, String> {
        let input_bytes = serde_json::to_vec(invocation)
            .map_err(|_| "failed to serialize worker invocation".to_string())?;
        if input_bytes.len() > MAX_INPUT_BYTES {
            return Err("worker invocation exceeds MAX_INPUT_BYTES".to_string());
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_SANDBOX_MEMORY_BYTES)
            .memories(1)
            .table_elements(10_000)
            .instances(4)
            .build();

        let state = HostState {
            limits,
            artifacts: Vec::new(),
            total_artifact_bytes: 0,
            obs_events: Vec::new(),
            host_fuel_exhausted: false,
        };

        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(fuel_budget)
            .map_err(|_| "failed to configure sandbox fuel budget".to_string())?;

        let mut linker: Linker<HostState> = Linker::new(&self.engine);

        linker
            .func_wrap(
                "pba_ports",
                "pba_artifact_put",
                |mut caller: Caller<'_, HostState>,
                 media_ptr: i32,
                 media_len: i32,
                 data_ptr: i32,
                 data_len: i32,
                 out_hash_ptr: i32,
                 out_hash_cap: i32|
                 -> i32 {
                    if media_ptr < 0
                        || media_len <= 0
                        || data_ptr < 0
                        || data_len < 0
                        || out_hash_ptr < 0
                        || out_hash_cap < 64
                    {
                        return -1;
                    }
                    let m_len = media_len as usize;
                    let d_len = data_len as usize;
                    if m_len > MAX_MEDIA_TYPE_BYTES || d_len > MAX_TOTAL_ARTIFACT_BYTES {
                        return -1;
                    }
                    {
                        let st = caller.data();
                        if st.artifacts.len() >= MAX_ARTIFACTS_PER_INVOCATION {
                            return -8;
                        }
                        let Some(next_total) = st.total_artifact_bytes.checked_add(d_len) else {
                            return -8;
                        };
                        if next_total > MAX_TOTAL_ARTIFACT_BYTES {
                            return -8;
                        }
                    }

                    // Deduct proportional host fuel for SHA-256 + staging copy
                    let fuel_cost = 1_000u64.saturating_add((d_len as u64) / 2);
                    let rem = caller.get_fuel().unwrap_or(0);
                    if rem < fuel_cost {
                        let _ = caller.set_fuel(0);
                        caller.data_mut().host_fuel_exhausted = true;
                        return -9;
                    }
                    if caller.set_fuel(rem - fuel_cost).is_err() {
                        return -9;
                    }

                    let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory())
                    else {
                        return -2;
                    };
                    let (media_type, payload) = {
                        let mem_data = mem.data(&caller);
                        let m_start = media_ptr as usize;
                        let Some(m_end) = m_start.checked_add(m_len) else {
                            return -3;
                        };
                        let d_start = data_ptr as usize;
                        let Some(d_end) = d_start.checked_add(d_len) else {
                            return -3;
                        };
                        if m_end > mem_data.len() || d_end > mem_data.len() {
                            return -3;
                        }
                        let Ok(media) = std::str::from_utf8(&mem_data[m_start..m_end]) else {
                            return -4;
                        };
                        (media.to_string(), mem_data[d_start..d_end].to_vec())
                    };
                    let digest = sha256_hex(&payload);
                    if digest.len() != 64 {
                        return -5;
                    }
                    {
                        let mem_mut = mem.data_mut(&mut caller);
                        let h_start = out_hash_ptr as usize;
                        let Some(h_end) = h_start.checked_add(64) else {
                            return -6;
                        };
                        if h_end > mem_mut.len() {
                            return -6;
                        }
                        mem_mut[h_start..h_end].copy_from_slice(digest.as_bytes());
                    }
                    let st = caller.data_mut();
                    st.total_artifact_bytes = st.total_artifact_bytes.saturating_add(d_len);
                    st.artifacts.push(StagedArtifact {
                        sha256: digest,
                        media_type,
                        content: payload,
                    });
                    64
                },
            )
            .map_err(|_| "linker pba_artifact_put registration error".to_string())?;

        linker
            .func_wrap(
                "pba_ports",
                "pba_obs_emit",
                |mut caller: Caller<'_, HostState>, json_ptr: i32, json_len: i32| -> i32 {
                    if json_ptr < 0 || json_len <= 0 || (json_len as usize) > MAX_OBS_EVENT_BYTES {
                        return -1;
                    }
                    if caller.data().obs_events.len() >= MAX_OBS_EVENTS_PER_INVOCATION {
                        return -8;
                    }

                    // Deduct proportional host fuel for obs_emit parsing
                    let j_len = json_len as usize;
                    let fuel_cost = 500u64.saturating_add((j_len as u64) / 2);
                    let rem = caller.get_fuel().unwrap_or(0);
                    if rem < fuel_cost {
                        let _ = caller.set_fuel(0);
                        caller.data_mut().host_fuel_exhausted = true;
                        return -9;
                    }
                    if caller.set_fuel(rem - fuel_cost).is_err() {
                        return -9;
                    }

                    let Some(mem) = caller.get_export("memory").and_then(|e| e.into_memory())
                    else {
                        return -2;
                    };
                    let bytes = {
                        let mem_data = mem.data(&caller);
                        let start = json_ptr as usize;
                        let Some(end) = start.checked_add(j_len) else {
                            return -3;
                        };
                        if end > mem_data.len() {
                            return -3;
                        }
                        mem_data[start..end].to_vec()
                    };
                    let Ok(evt) = serde_json::from_slice::<GuestObsEvent>(&bytes) else {
                        return -4;
                    };
                    if !evt.zero_pii_echo {
                        return -5;
                    }
                    caller.data_mut().obs_events.push(evt);
                    0
                },
            )
            .map_err(|_| "linker pba_obs_emit registration error".to_string())?;

        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|_| "sandbox instantiation error".to_string())?;

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| "wasm guest missing exported memory".to_string())?;

        let alloc_fn = instance
            .get_typed_func::<i32, i32>(&mut store, "pba_alloc")
            .map_err(|_| "wasm guest missing pba_alloc".to_string())?;

        let exec_fn = instance
            .get_typed_func::<(i32, i32), i64>(&mut store, "pba_execute")
            .map_err(|_| "wasm guest missing pba_execute".to_string())?;

        let in_len = input_bytes.len() as i32;
        let in_ptr = match alloc_fn.call(&mut store, in_len) {
            Ok(ptr) if ptr > 0 => ptr,
            Ok(_) => return Err("wasm guest pba_alloc returned null".to_string()),
            Err(err) => {
                if is_out_of_fuel(&err) || store.data().host_fuel_exhausted {
                    return Ok(SandboxOutcome::FuelExhausted {
                        fuel_budget,
                        fuel_consumed: fuel_budget,
                    });
                }
                return Err("sandbox pba_alloc execution trap".to_string());
            }
        };

        {
            let mem_data = memory.data_mut(&mut store);
            let start = in_ptr as usize;
            let Some(end) = start.checked_add(input_bytes.len()) else {
                return Err("wasm guest input bounds overflow".to_string());
            };
            if end > mem_data.len() {
                return Err("wasm guest linear memory bounds exceeded".to_string());
            }
            mem_data[start..end].copy_from_slice(&input_bytes);
        }

        let packed = match exec_fn.call(&mut store, (in_ptr, in_len)) {
            Ok(val) => val as u64,
            Err(err) => {
                if is_out_of_fuel(&err) || store.data().host_fuel_exhausted {
                    return Ok(SandboxOutcome::FuelExhausted {
                        fuel_budget,
                        fuel_consumed: fuel_budget,
                    });
                }
                return Err("sandbox pba_execute execution trap".to_string());
            }
        };

        if store.data().host_fuel_exhausted {
            return Ok(SandboxOutcome::FuelExhausted {
                fuel_budget,
                fuel_consumed: fuel_budget,
            });
        }

        let remaining_fuel = store.get_fuel().unwrap_or(0);
        let fuel_consumed = fuel_budget.saturating_sub(remaining_fuel);

        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xffff_ffff) as usize;
        if out_ptr == 0 || out_len == 0 || out_len > MAX_OUTPUT_BYTES {
            return Err("wasm guest returned out-of-bounds result slice".to_string());
        }
        let out_bytes = {
            let mem_data = memory.data(&store);
            let Some(end) = out_ptr.checked_add(out_len) else {
                return Err("wasm guest output bounds overflow".to_string());
            };
            if end > mem_data.len() {
                return Err("wasm guest returned invalid result slice".to_string());
            }
            mem_data[out_ptr..end].to_vec()
        };

        // B3: Never echo raw guest output bytes into error messages
        let result: GuestWorkerResult = serde_json::from_slice(&out_bytes)
            .map_err(|_| "sandbox guest returned malformed WorkerResult".to_string())?;

        let host_state = store.into_data();
        Ok(SandboxOutcome::Completed {
            result,
            fuel_consumed,
            artifacts: host_state.artifacts,
            guest_obs: host_state.obs_events,
        })
    }
}

fn is_out_of_fuel(err: &wasmtime::Error) -> bool {
    if let Some(trap) = err.downcast_ref::<Trap>() {
        return *trap == Trap::OutOfFuel;
    }
    err.to_string().to_ascii_lowercase().contains("fuel")
}
