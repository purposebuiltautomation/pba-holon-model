#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Clean-room boundary verifier and allowlist exporter for holon-reference/ (W4 + W6 hardened).

Enforces:
  1. Fail-closed on ANY unexpected non-allowlisted file under holon-reference/.
  2. Zero secrets, JWTs, Bearer tokens, API keys, or private key PEM markers.
  3. Zero forbidden internal hostnames or personal domain tokens (verified via SHA-256).
  4. Strict public/RFC 2606 domain allowlist across extended TLDs.
  5. Zero Unicode em-dashes (U+2014).
  6. 100% SPDX-License-Identifier: Apache-2.0 headers on all source/config/doc/policy/script files.
  7. Destructive-path guard before --export-dir cleanup.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {"target", ".git", "__pycache__", ".mypy_cache", ".pytest_cache"}

ALLOWED_FILENAMES = {
    "LICENSE",
    "Cargo.lock",
    "Containerfile",
    ".dockerignore",
    "compose.yaml",
    "copier.yml",
    "Cargo.toml",
    "README.md",
    "SUPPORT.md",
}
ALLOWED_EXTENSIONS = {
    ".rs",
    ".toml",
    ".wit",
    ".rego",
    ".sql",
    ".py",
    ".md",
    ".yaml",
    ".yml",
    ".jinja",
    ".json",
}

# Files exempted from the first-5-lines SPDX comment rule (each has its own license validation).
SPDX_EXEMPT_FILENAMES = {"LICENSE", "Cargo.lock"}

# SHA-256 digests of forbidden internal hostname and personal brand tokens
# (stored hashed so this public Apache-2.0 verifier never contains private strings).
BLOCKED_TOKEN_SHA256 = {
    "9776c6b12201eb1885c2f0806f425288b5441aad233331c2cc801dba6c2f614c",
    "1445d9b5414e2ebc91a719a45c675fc429f8efcf89b5666e8b99847dcff6111c",
    "3ca3442bcb611980ed9d9c764e9f72da8661309d2be2552f06d2850b86179fec",
    "1f3c15ec7022cdf0009d346239ee41b0f238f1e46be406ad5820029b5f12306c",
}

# SHA-256 digests of forbidden live deployment UUIDs (e.g. production analytics website IDs)
BLOCKED_UUID_SHA256 = {
    "3f5d71087d52605a93fe6f05de3eac27887e8da2b347774da9b880d01ef31331",
}

# Forbid RFC 1918 private LAN/host CIDRs in clean-room public sources (use RFC 5737 TEST-NET instead).
PRIVATE_IPV4_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b"
)

UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)

ALLOWED_PUBLIC_DOMAINS = {
    "apache.org",
    "www.apache.org",
    "spdx.org",
    "w3.org",
    "docker.io",
    "gcr.io",
    "crates.io",
    "github.com",
    "rust-lang.org",
    "purposebuiltautomation.com",
    "example.com",
    "example.org",
    "example.net",
}

SECRET_PATTERNS = [
    ("github_pat", re.compile(r"\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("stripe_key", re.compile(r"\b(sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b")),
    ("anthropic_or_openai_key", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{12,}|sk-proj-[A-Za-z0-9_-]{12,})\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "private_key_pem",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |ED25519 |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    ("vault_token", re.compile(r"\bhvs\.[A-Za-z0-9_-]{12,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")),
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{8,}\b")),
]

DOMAIN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.(?:com|net|org|io|dev|ai|co|app|cloud|me|xyz|tech|site|online|live|space|sh|gg|local|lan|internal|home|arpa))\b",
    re.IGNORECASE,
)

WORD_RE = re.compile(r"[a-z0-9]+", re.IGNORECASE)


def classify_files(root: Path) -> tuple[list[Path], list[Path]]:
    allowed: list[Path] = []
    unexpected: list[Path] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if not path.is_file():
            continue
        if path.name in ALLOWED_FILENAMES or path.suffix in ALLOWED_EXTENSIONS:
            allowed.append(path)
        else:
            unexpected.append(path)
    return allowed, unexpected


def is_allowed_domain(domain: str) -> bool:
    d = domain.lower()
    if d in ALLOWED_PUBLIC_DOMAINS:
        return True
    for base in ALLOWED_PUBLIC_DOMAINS:
        if d.endswith("." + base):
            return True
    return False


def verify_tree(root: Path) -> tuple[bool, dict]:
    files, unexpected = classify_files(root)
    violations: list[dict] = []
    spdx_checked = 0

    for extra in unexpected:
        violations.append(
            {
                "file": str(extra.relative_to(root)),
                "rule": "unexpected_non_allowlisted_file",
                "detail": "file is not on clean-room allowlist",
            }
        )

    for path in files:
        rel = str(path.relative_to(root))
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            violations.append({"file": rel, "rule": "utf8_required", "detail": "binary or non-utf8 file"})
            continue

        # 1. Zero Unicode em-dash (U+2014)
        if "\u2014" in text:
            violations.append({"file": rel, "rule": "zero_em_dash", "detail": "contains U+2014"})

        # 2. SPDX-License-Identifier: Apache-2.0 header
        if path.name == "LICENSE":
            if "Apache License" not in text or "Version 2.0" not in text:
                violations.append({"file": rel, "rule": "apache_license", "detail": "invalid LICENSE"})
        elif path.name in SPDX_EXEMPT_FILENAMES:
            pass
        else:
            spdx_checked += 1
            head_lines = "\n".join(text.splitlines()[:5])
            if "SPDX-License-Identifier: Apache-2.0" not in head_lines:
                violations.append(
                    {
                        "file": rel,
                        "rule": "spdx_header",
                        "detail": "missing SPDX-License-Identifier: Apache-2.0",
                    }
                )

        # 3. Zero secret patterns
        for kind, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                violations.append({"file": rel, "rule": "zero_secrets", "detail": f"matched {kind}"})

        # 4. Zero blocked internal/personal tokens (checked by SHA-256)
        for match in WORD_RE.finditer(text):
            token_lower = match.group(0).lower()
            digest = hashlib.sha256(token_lower.encode("utf-8")).hexdigest()
            if digest in BLOCKED_TOKEN_SHA256:
                violations.append(
                    {"file": rel, "rule": "blocked_internal_token", "detail": f"digest={digest[:12]}"}
                )

        # 4b. Zero blocked production UUIDs (checked by SHA-256) and zero RFC 1918 private IPs (B4)
        for match in UUID_RE.finditer(text):
            uid_lower = match.group(0).lower()
            digest = hashlib.sha256(uid_lower.encode("utf-8")).hexdigest()
            if digest in BLOCKED_UUID_SHA256:
                violations.append(
                    {"file": rel, "rule": "blocked_production_uuid", "detail": f"digest={digest[:12]}"}
                )
        for match in PRIVATE_IPV4_RE.finditer(text):
            violations.append(
                {
                    "file": rel,
                    "rule": "private_rfc1918_ip",
                    "detail": f"ip={match.group(0)} (use RFC 5737 TEST-NET)",
                }
            )

        # 5. Strict public/RFC 2606 domain hygiene
        for match in DOMAIN_RE.finditer(text):
            dom = match.group(1).lower()
            if not is_allowed_domain(dom):
                violations.append(
                    {"file": rel, "rule": "non_allowlisted_domain", "detail": f"domain={dom}"}
                )

    report = {
        "root": str(root),
        "files_checked": len(files),
        "unexpected_files": len(unexpected),
        "spdx_files_verified": spdx_checked,
        "violation_count": len(violations),
        "passed": len(violations) == 0,
        "violations": violations,
    }
    return len(violations) == 0, report


def export_bundle(root: Path, dest: Path) -> int:
    root_resolved = root.resolve()
    dest_resolved = dest.resolve()
    home_resolved = Path(os.path.expanduser("~")).resolve()
    if (
        dest_resolved == Path("/")
        or dest_resolved == home_resolved
        or dest_resolved == root_resolved
        or root_resolved.is_relative_to(dest_resolved)
    ):
        raise ValueError(f"refusing unsafe --export-dir target: {dest_resolved}")

    files, unexpected = classify_files(root)
    if unexpected:
        raise ValueError("refusing export while unexpected files exist")
    if dest_resolved.exists():
        shutil.rmtree(dest_resolved)
    dest_resolved.mkdir(parents=True, exist_ok=True)
    for src in files:
        rel = src.relative_to(root)
        target = dest_resolved / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    return len(files)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Verify clean-room compliance")
    parser.add_argument("--export-dir", type=Path, default=None, help="Export verified allowlisted files")
    parser.add_argument("--root", type=Path, default=ROOT, help="Path to holon-reference root")
    args = parser.parse_args()

    ok, report = verify_tree(args.root)
    if ok and args.export_dir is not None:
        exported = export_bundle(args.root, args.export_dir)
        report["exported_files"] = exported
        report["export_dir"] = str(args.export_dir)

    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
