#!/usr/bin/env bash
# Mechanical docs, manifest metadata, glossary, and CLI-command drift checks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MAST_BIN="${MAST_BIN:-}"
if [[ -z "$MAST_BIN" ]]; then
  target_dir="${CARGO_TARGET_DIR:-$ROOT/target}"
  if [[ -x "$target_dir/debug/mast" ]]; then
    MAST_BIN="$target_dir/debug/mast"
  elif [[ -x "$target_dir/release/mast" ]]; then
    MAST_BIN="$target_dir/release/mast"
  fi
fi

python3 - "$MAST_BIN" <<'PY'
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

mast_bin = sys.argv[1]
errors: list[str] = []

# 1. Verify Cargo.toml workspace package metadata and web package.json license fields.
cargo = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))
pkg = cargo.get("workspace", {}).get("package", {})
for key in ("version", "edition", "rust-version", "license", "repository", "description"):
    if not pkg.get(key):
        errors.append(f"Cargo.toml: [workspace.package] missing required field '{key}'")

for pkg_json in sorted(Path("web").glob("**/package.json")):
    if "node_modules" in pkg_json.parts:
        continue
    data = json.loads(pkg_json.read_text(encoding="utf-8"))
    if not data.get("license"):
        errors.append(f"{pkg_json}: missing 'license' field")

# 2. Mechanical doc drift & formatting checks.
public_docs = [Path("README.md"), Path("SECURITY.md"), Path("CHANGELOG.md")]
all_docs = public_docs + sorted(Path("docs").glob("*.md"))

old_acronym_re = re.compile(r"MCP,\s*Access\s*&\s*Secrets\s*Trust", re.IGNORECASE)
slice_label_re = re.compile(r"\b(?:Slice\s+[1-4]|v0\.[1-4])\b")
bold_comma_re = re.compile(r"\*\*[^*\n]+,\*\*")
# GLOSSARY.md avoids standalone "Admin" as a noun (compound "Admin User"/"Admin role" is fine).
standalone_admin_re = re.compile(r"\bAdmin\b(?!\s+(?:User|Users|role|roles|bootstrap|account|console|setup|only))")

for doc in all_docs:
    if not doc.is_file():
        continue
    text = doc.read_text(encoding="utf-8")
    in_fence = False
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if old_acronym_re.search(line):
            errors.append(f"{doc}:{lineno}: stale acronym 'MCP, Access & Secrets Trust'")
        if doc in (Path("README.md"), Path("SECURITY.md"), Path("docs/architecture.md"), Path("docs/api-contract.md")):
            if slice_label_re.search(line):
                errors.append(f"{doc}:{lineno}: stale internal milestone label (Slice/v0.x)")
        if not in_fence and doc in (Path("README.md"), Path("SECURITY.md")):
            if bold_comma_re.search(line):
                errors.append(f"{doc}:{lineno}: bold-comma formatting tic (**...,**)")
            if standalone_admin_re.search(line):
                errors.append(f"{doc}:{lineno}: standalone 'Admin' violates GLOSSARY.md (use 'Admin User' or 'User')")

# 3. Validate `mast <subcommand>` invocations in docs against real `mast --help` when binary exists.
if mast_bin:
    cmd_re = re.compile(r"`mast\s+([a-z][a-z0-9-]*(?:\s+[a-z][a-z0-9-]*)?)")
    checked: set[tuple[str, ...]] = set()
    help_cache: dict[tuple[str, ...], bool] = {}

    def subcommand_exists(parts: tuple[str, ...]) -> bool:
        if parts in help_cache:
            return help_cache[parts]
        proc = subprocess.run(
            [mast_bin, *parts, "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        ok = proc.returncode == 0
        help_cache[parts] = ok
        return ok

    # First check top-level commands that don't take a positional subcommand name.
    top_help = subprocess.check_output([mast_bin, "--help"], text=True)
    # Extract known top-level subcommands from clap help output.
    top_cmds: set[str] = set()
    in_cmds = False
    for line in top_help.splitlines():
        if line.strip() == "Commands:":
            in_cmds = True
            continue
        if in_cmds:
            if not line.strip():
                in_cmds = False
                continue
            m = re.match(r"^\s{2}([a-z][a-z0-9-]*)\b", line)
            if m:
                top_cmds.add(m.group(1))

    for doc in all_docs:
        if not doc.is_file():
            continue
        text = doc.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            for m in cmd_re.finditer(line):
                tokens = tuple(m.group(1).split())
                if not tokens or tokens[0] in ("help",):
                    continue
                if tokens[0] not in top_cmds:
                    errors.append(f"{doc}:{lineno}: unknown CLI command 'mast {tokens[0]}'")
                    continue
                if len(tokens) == 2 and not tokens[1].startswith("-"):
                    # Only treat token[1] as a subcommand if parent help lists a Commands: section.
                    parent_help = subprocess.check_output(
                        [mast_bin, tokens[0], "--help"], text=True
                    )
                    if "\nCommands:\n" in parent_help and tokens not in checked:
                        checked.add(tokens)
                        if not subcommand_exists(tokens):
                            errors.append(
                                f"{doc}:{lineno}: unknown CLI subcommand 'mast {' '.join(tokens)}'"
                            )

if errors:
    sys.stderr.write(f"check-docs: found {len(errors)} issue(s):\n")
    for err in errors:
        sys.stderr.write(f"  - {err}\n")
    sys.exit(1)

mode = f"with CLI binary ({mast_bin})" if mast_bin else "static only (no mast binary)"
print(f"check-docs: OK ({mode})")
PY
