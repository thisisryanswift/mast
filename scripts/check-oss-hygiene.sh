#!/usr/bin/env bash
# Repo-level OSS hygiene check (safe to run in public CI — contains zero personal identifiers).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 - <<'PY'
import re
import struct
import subprocess
import sys
from pathlib import Path

files = subprocess.check_output(["git", "ls-files", "-z"]).decode("utf-8").split("\0")
files = [f for f in files if f]

errors: list[str] = []

# 1. Forbidden tracked paths (local tracker, DBs, private keys, recovery kits).
forbidden_path_re = re.compile(
    r"(^\.tickets/|\.(db|db-wal|db-shm|sqlite|sqlite3|mastkit|key)$|(^|/)\.env(\.|$))"
)
for rel in files:
    if forbidden_path_re.search(rel):
        errors.append(f"{rel}: forbidden tracked local/private artifact")

# 2. Check PNG files for non-image text metadata chunks (tEXt, zTXt, iTXt).
for rel in files:
    if not rel.lower().endswith(".png"):
        continue
    data = Path(rel).read_bytes()
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        errors.append(f"{rel}: invalid PNG header")
        continue
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        if ctype in (b"tEXt", b"zTXt", b"iTXt"):
            errors.append(f"{rel}: contains PNG metadata chunk {ctype.decode('ascii')}")
        pos += 12 + length
        if ctype == b"IEND":
            break

# 3. Scan tracked UTF-8 text files for local user paths, tailnet IPs, and non-doc private CIDRs.
home_path_re = re.compile(r"(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/)")
tailnet_re = re.compile(r"(?:\.ts\.net\b|\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+)")
private_ip_re = re.compile(
    r"(?:\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
    r"|\b192\.168\.\d{1,3}\.\d{1,3}\b"
    r"|\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"
    r"|\bfd[0-9a-f]{2}:[0-9a-f:]*)"
)

# SSRF / egress tests and validators legitimately reference RFC 1918 / CGNAT / ULA ranges.
ssrf_exempt_prefixes = (
    "crates/mast-egress/",
    "crates/mast-mcp/src/oauth/",
    "crates/mast-server/tests/",
    "crates/mast-jit/tests/",
    "crates/mast-broker/tests/",
    "scripts/check-oss-hygiene.sh",
)

# Canonical RFC block examples used in generic CLI help/UI hints (never specific LAN/tailnet hosts).
canonical_rfc_examples = {"10.0.0.0/8", "100.64.0.0/10", "100.64.0.1/32", "100.64.0.1", "10.0.0.1"}

def strip_canonical_examples(s: str) -> str:
    for ex in canonical_rfc_examples:
        s = s.replace(ex, "")
    return s

for rel in files:
    path = Path(rel)
    if not path.is_file():
        continue
    raw = path.read_bytes()
    if b"\x00" in raw:
        continue
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        continue

    ssrf_exempt = rel.startswith(ssrf_exempt_prefixes)
    for lineno, line in enumerate(text.splitlines(), 1):
        if "oss-hygiene:allow" in line:
            continue
        if rel != "scripts/check-oss-hygiene.sh" and home_path_re.search(line):
            errors.append(f"{rel}:{lineno}: hardcoded local home path")
        if not ssrf_exempt:
            cleaned = strip_canonical_examples(line)
            if tailnet_re.search(cleaned):
                errors.append(f"{rel}:{lineno}: tailnet/CGNAT address outside SSRF tests")
            if private_ip_re.search(cleaned):
                errors.append(
                    f"{rel}:{lineno}: RFC 1918/ULA address outside SSRF tests "
                    "(use RFC 5737 192.0.2.0/24 or RFC 3849 2001:db8::/32)"
                )

if errors:
    sys.stderr.write(f"check-oss-hygiene: found {len(errors)} issue(s):\n")
    for err in errors[:40]:
        sys.stderr.write(f"  - {err}\n")
    if len(errors) > 40:
        sys.stderr.write(f"  ... and {len(errors) - 40} more\n")
    sys.exit(1)

print("check-oss-hygiene: OK")
PY
