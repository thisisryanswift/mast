#!/usr/bin/env bash
# Enforce MAST AGENTS.md Rule 4: all SQL stays inside crates/mast-store/src
# (no test exception), and `test-support` never leaks into non-dev builds.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

fail=0

# 1. sqlx may only be declared in root workspace Cargo.toml and crates/mast-store/Cargo.toml.
bad_manifests=$(rg -l '\bsqlx\b' crates --glob 'crates/*/Cargo.toml' --glob '!crates/mast-store/Cargo.toml' || true)
if [[ -n "$bad_manifests" ]]; then
  printf 'ERROR: sqlx dependency found outside crates/mast-store/Cargo.toml:\n%s\n' "$bad_manifests" >&2
  fail=1
fi

# 2. Raw sqlx:: calls may not appear outside crates/mast-store/.
bad_sql=$(rg -n '\bsqlx::' crates --glob '!crates/mast-store/**' || true)
if [[ -n "$bad_sql" ]]; then
  printf 'ERROR: raw sqlx:: usage found outside crates/mast-store/:\n%s\n' "$bad_sql" >&2
  fail=1
fi

# 3. test-support feature must never be active in non-dev workspace builds.
if command -v cargo >/dev/null 2>&1; then
  cargo_tree=$(cargo tree --workspace --locked -e features,no-dev)
  if grep -q 'mast-store feature "test-support"' <<<"$cargo_tree"; then
    printf 'ERROR: mast-store test-support feature leaked into non-dev dependency graph\n' >&2
    fail=1
  fi
fi

if [[ "$fail" -ne 0 ]]; then
  exit 1
fi
printf 'check-sql-boundary: OK\n'
