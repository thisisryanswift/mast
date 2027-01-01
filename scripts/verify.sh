#!/usr/bin/env bash
# Unified local verification entrypoint for MAST (web + Rust + static gates).
# Usage:
#   ./scripts/verify.sh          # full matrix (web + rust + static + demo smoke)
#   ./scripts/verify.sh --fast   # skip demo smoke test
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FAST=0
for arg in "$@"; do
  case "$arg" in
    --fast) FAST=1 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) printf 'unknown option: %s\n' "$arg" >&2; exit 2 ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }

step "Static hygiene, SQL boundary, and docs checks"
./scripts/check-sql-boundary.sh
./scripts/check-test-redaction.sh
./scripts/check-oss-hygiene.sh
./scripts/check-docs.sh
if command -v actionlint >/dev/null 2>&1; then actionlint .github/workflows/*.yml; fi
if command -v hadolint >/dev/null 2>&1; then hadolint Containerfile; fi
if command -v shellcheck >/dev/null 2>&1; then shellcheck scripts/*.sh; fi
if command -v cargo-deny >/dev/null 2>&1; then cargo deny check; fi

step "Web — lint, typecheck, test, build"
pnpm --dir web lint
pnpm --dir web typecheck
pnpm --dir web test
pnpm --dir web build

step "Rust — fmt, clippy, tests"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
if cargo nextest --version >/dev/null 2>&1; then
  cargo nextest run --workspace --locked --profile ci
  cargo test --workspace --locked --doc
else
  cargo test --workspace --locked
fi

if [[ "$FAST" -eq 0 ]]; then
  step "CLI docs verification & demo smoke test"
  cargo build --locked -p mast
  TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  MAST_BIN="$TARGET_DIR/debug/mast" ./scripts/check-docs.sh
  MAST_BIN="$TARGET_DIR/debug/mast" ./scripts/demo.sh --smoke
fi

printf '\nverify: ALL CHECKS PASSED\n'
