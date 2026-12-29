// SPDX-License-Identifier: Apache-2.0
//! JSON-RPC 2.0 MCP Server (`POST /mcp`) enforcing strict HITL boundaries,
//! `#[serde(deny_unknown_fields)]` tool arguments (W7), fail-closed tenant checks (B2),
//! and opaque error responses (B3).

use crate::kernel::{HolonKernel, InvokeOutcome};
use crate::types::{is_valid_tenant_id, InvokeRequest};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
}

/// W7: Dedicated closed-schema MCP argument struct disallowing `fuel_budget` and `bypass_hitl`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpInvokeTriageArgs {
    #[serde(default)]
    tenant_id: String,
    #[serde(default)]
    actor_tenant_id: String,
    #[serde(default = "default_scope")]
    scope: String,
    #[serde(default = "default_action")]
    action: String,
    #[serde(default = "default_commit_mode")]
    requested_commit_mode: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    body: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpListArgs {
    #[serde(default)]
    tenant_id: String,
    #[serde(default = "default_list_limit")]
    limit: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpEmptyArgs {}

fn default_scope() -> String {
    "triage.draft".to_string()
}

fn default_action() -> String {
    "triage.classify_and_draft".to_string()
}

fn default_commit_mode() -> String {
    "draft_only".to_string()
}

fn default_list_limit() -> u64 {
    20
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

pub async fn handle_mcp(
    kernel: &HolonKernel,
    header_tenant: Option<&str>,
    req: JsonRpcRequest,
) -> JsonRpcResponse {
    let id = req.id.clone().unwrap_or(Value::Null);
    if req.jsonrpc != "2.0" {
        return JsonRpcResponse::err(id, -32600, "Invalid Request: jsonrpc must be '2.0'");
    }

    match req.method.as_str() {
        "initialize" => JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": "pba-holon-kernel",
                    "version": "0.1.0-alpha"
                }
            }),
        ),
        "notifications/initialized" | "ping" => JsonRpcResponse::ok(id, json!({})),
        "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": mcp_tools_spec() })),
        "tools/call" => {
            handle_tool_call(kernel, header_tenant, id, req.params.unwrap_or(Value::Null)).await
        }
        other => JsonRpcResponse::err(id, -32601, format!("Method not found: {other}")),
    }
}

fn mcp_tools_spec() -> Value {
    json!([
        {
            "name": "holon.status",
            "description": "Read-only Holon Kernel status including StateStorePort backend, Postgres FORCE RLS posture, Wasmtime SHA-256 digest, zero-ambient capability audit, OPA policy SHA-256, and Ed25519 receipt verification pubkey.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "holon.invoke_triage",
            "description": "Submit a governed WorkerInvocation through OPA Policy Gate -> Wasmtime Sandbox -> HITL Draft queue. Always stops at draft_pending_human (T3 direct commit, bypass_hitl, and custom fuel_budget are disallowed over MCP).",
            "inputSchema": {
                "type": "object",
                "required": ["tenant_id", "actor_tenant_id"],
                "properties": {
                    "tenant_id": { "type": "string" },
                    "actor_tenant_id": { "type": "string" },
                    "scope": { "type": "string", "default": "triage.draft" },
                    "action": { "type": "string", "default": "triage.classify_and_draft" },
                    "subject": { "type": "string" },
                    "body": { "type": "string" },
                    "requested_commit_mode": { "type": "string", "default": "draft_only" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "holon.list_drafts",
            "description": "Read-only projection of pending and committed HITL drafts for a tenant (metadata and artifact SHA-256 only; zero PII echo).",
            "inputSchema": {
                "type": "object",
                "required": ["tenant_id"],
                "properties": {
                    "tenant_id": { "type": "string" },
                    "limit": { "type": "integer", "default": 20, "minimum": 1, "maximum": 100 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "holon.list_ledger",
            "description": "Read-only projection of the tamper-evident System 3* ObservabilityEvent ledger (SHA-256 hash chain, Ed25519 signatures, fuel telemetry, zero PII echo).",
            "inputSchema": {
                "type": "object",
                "required": ["tenant_id"],
                "properties": {
                    "tenant_id": { "type": "string" },
                    "limit": { "type": "integer", "default": 25, "minimum": 1, "maximum": 100 }
                },
                "additionalProperties": false
            }
        }
    ])
}

fn enforce_mcp_tenant(
    header_tenant: Option<&str>,
    require_header: bool,
    tenant_id: &str,
    actor_tenant_id: Option<&str>,
) -> Result<(), String> {
    if require_header && header_tenant.is_none() {
        return Err("DENY_TENANT_HEADER_REQUIRED".to_string());
    }
    if let Some(hdr) = header_tenant {
        if !is_valid_tenant_id(hdr) {
            return Err("DENY_INVALID_TENANT_HEADER".to_string());
        }
        if hdr != tenant_id {
            return Err("DENY_TENANT_MISMATCH".to_string());
        }
        if let Some(actor) = actor_tenant_id {
            if hdr != actor {
                return Err("DENY_TENANT_MISMATCH".to_string());
            }
        }
    }
    Ok(())
}

async fn handle_tool_call(
    kernel: &HolonKernel,
    header_tenant: Option<&str>,
    id: Value,
    params: Value,
) -> JsonRpcResponse {
    let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
        return JsonRpcResponse::err(id, -32602, "Invalid params: missing tool 'name'");
    };
    let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));

    match name {
        "holon.status" => {
            if serde_json::from_value::<McpEmptyArgs>(args).is_err() {
                return JsonRpcResponse::err(id, -32602, "Invalid arguments for holon.status");
            }
            let status = kernel.health();
            let text = serde_json::to_string_pretty(&status).unwrap_or_default();
            JsonRpcResponse::ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": text }],
                    "isError": false
                }),
            )
        }
        "holon.invoke_triage" => {
            let parsed: McpInvokeTriageArgs = match serde_json::from_value(args) {
                Ok(r) => r,
                Err(_) => {
                    return JsonRpcResponse::err(
                        id,
                        -32602,
                        "Invalid arguments for holon.invoke_triage (closed schema)",
                    );
                }
            };
            if let Err(code) = enforce_mcp_tenant(
                header_tenant,
                kernel.require_tenant_header,
                &parsed.tenant_id,
                Some(&parsed.actor_tenant_id),
            ) {
                return JsonRpcResponse::err(id, -32003, code);
            }
            let req = InvokeRequest {
                tenant_id: parsed.tenant_id,
                actor_tenant_id: parsed.actor_tenant_id,
                scope: parsed.scope,
                action: parsed.action,
                requested_commit_mode: parsed.requested_commit_mode,
                bypass_hitl: false,
                subject: parsed.subject,
                body: parsed.body,
                traceparent: None,
                fuel_budget: None,
            };
            match kernel.invoke(req).await {
                InvokeOutcome::AllowedDraft(resp) => {
                    let text = serde_json::to_string_pretty(&resp).unwrap_or_default();
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }),
                    )
                }
                InvokeOutcome::PolicyDenied(resp) | InvokeOutcome::FuelExhausted(resp) => {
                    let text = serde_json::to_string_pretty(&resp).unwrap_or_default();
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": true
                        }),
                    )
                }
                InvokeOutcome::BadRequest(msg) => JsonRpcResponse::err(id, -32602, msg),
                InvokeOutcome::Saturated => {
                    JsonRpcResponse::err(id, -32004, "SANDBOX_BUSY")
                }
                InvokeOutcome::InternalError(_) => {
                    JsonRpcResponse::err(id, -32603, "INTERNAL_KERNEL_ERROR")
                }
            }
        }
        "holon.list_drafts" => {
            let parsed: McpListArgs = match serde_json::from_value(args) {
                Ok(r) => r,
                Err(_) => {
                    return JsonRpcResponse::err(id, -32602, "Invalid arguments for holon.list_drafts");
                }
            };
            if !is_valid_tenant_id(&parsed.tenant_id) {
                return JsonRpcResponse::err(id, -32602, "DENY_EMPTY_OR_INVALID_TENANT");
            }
            if let Err(code) = enforce_mcp_tenant(
                header_tenant,
                kernel.require_tenant_header,
                &parsed.tenant_id,
                None,
            ) {
                return JsonRpcResponse::err(id, -32003, code);
            }
            let limit = parsed.limit.clamp(1, 100) as usize;
            match kernel.store.list_drafts(&parsed.tenant_id, limit).await {
                Ok(drafts) => {
                    let text = serde_json::to_string_pretty(&drafts).unwrap_or_default();
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }),
                    )
                }
                Err(e) => {
                    eprintln!("mcp list_drafts error: {e}");
                    JsonRpcResponse::err(id, -32603, "INTERNAL_KERNEL_ERROR")
                }
            }
        }
        "holon.list_ledger" => {
            let parsed: McpListArgs = match serde_json::from_value(args) {
                Ok(r) => r,
                Err(_) => {
                    return JsonRpcResponse::err(id, -32602, "Invalid arguments for holon.list_ledger");
                }
            };
            if !is_valid_tenant_id(&parsed.tenant_id) {
                return JsonRpcResponse::err(id, -32602, "DENY_EMPTY_OR_INVALID_TENANT");
            }
            if let Err(code) = enforce_mcp_tenant(
                header_tenant,
                kernel.require_tenant_header,
                &parsed.tenant_id,
                None,
            ) {
                return JsonRpcResponse::err(id, -32003, code);
            }
            let limit = parsed.limit.clamp(1, 100) as usize;
            match kernel.store.list_obs_events(&parsed.tenant_id, limit).await {
                Ok(events) => {
                    let text = serde_json::to_string_pretty(&events).unwrap_or_default();
                    JsonRpcResponse::ok(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }),
                    )
                }
                Err(e) => {
                    eprintln!("mcp list_ledger error: {e}");
                    JsonRpcResponse::err(id, -32603, "INTERNAL_KERNEL_ERROR")
                }
            }
        }
        other => JsonRpcResponse::err(id, -32602, format!("Unknown MCP tool: '{other}'")),
    }
}
