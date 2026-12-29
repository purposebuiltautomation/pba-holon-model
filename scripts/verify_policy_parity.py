#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify 100% Rego-vs-Rust parity against shared policy/parity_vectors.json using real `opa eval`."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGO_PATH = ROOT / "policy" / "core.rego"
VECTORS_PATH = ROOT / "policy" / "parity_vectors.json"


def eval_opa(vec_input: dict) -> dict:
    proc = subprocess.run(
        [
            "opa",
            "eval",
            "--format",
            "json",
            "-d",
            str(REGO_PATH),
            "-I",
            "data.pba.holon.policy.decision",
        ],
        input=json.dumps(vec_input).encode("utf-8"),
        capture_output=True,
        check=True,
    )
    parsed = json.loads(proc.stdout.decode("utf-8"))
    return parsed["result"][0]["expressions"][0]["value"]


def main() -> int:
    data = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    vectors = data["vectors"]
    failures = []
    for vec in vectors:
        name = vec["name"]
        actual = eval_opa(vec["input"])
        expected = vec["expected"]
        if actual != expected:
            failures.append({"vector": name, "expected": expected, "actual": actual})

    report = {
        "vectors_checked": len(vectors),
        "failure_count": len(failures),
        "passed": len(failures) == 0,
        "failures": failures,
    }
    print(json.dumps(report, indent=2))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
