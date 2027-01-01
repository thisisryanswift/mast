#!/usr/bin/env bash
# Turnkey MAST live demo.
#
#   ./scripts/demo.sh            build, start everything in a fresh temp dir, print URLs, wait
#   ./scripts/demo.sh --smoke    ... then run the full end-to-end flow automatically and exit
#
# Options:
#   --smoke        run the automated end-to-end smoke test, then shut down
#   --keep         with --smoke: keep the servers running after the smoke test
#   --release      build mast with the release profile
#   --rebuild-web  force `pnpm --dir web build` even if web/apps/ui/dist exists
#
# Environment overrides: MAST_DEMO_PORT (8443), MAST_DEMO_UPSTREAM_PORT (18444),
# MAST_DEMO_NTFY_PORT (18445), MAST_DEMO_PROXY_PORT (18446), MAST_DEMO_DIR (temp dir),
# MAST_DEMO_JIT_HOLD_SECS (20).
#
# Requires: cargo, pnpm (only if the web UI is not built yet), curl, jq.
set -euo pipefail
umask 077

SMOKE=0
KEEP=0
PROFILE=debug
REBUILD_WEB=0
for arg in "$@"; do
  case "$arg" in
    --smoke) SMOKE=1 ;;
    --keep) KEEP=1 ;;
    --release) PROFILE=release ;;
    --rebuild-web) REBUILD_WEB=1 ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${MAST_DEMO_PORT:-8443}"
UPSTREAM_PORT="${MAST_DEMO_UPSTREAM_PORT:-18444}"
NTFY_PORT="${MAST_DEMO_NTFY_PORT:-18445}"
PROXY_PORT="${MAST_DEMO_PROXY_PORT:-18446}"
JIT_HOLD="${MAST_DEMO_JIT_HOLD_SECS:-20}"
MAST_URL="http://127.0.0.1:${PORT}"
UPSTREAM_URL="http://127.0.0.1:${UPSTREAM_PORT}"
NTFY_URL="http://127.0.0.1:${NTFY_PORT}"
WORK="${MAST_DEMO_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/mast-demo.XXXXXX")}"
mkdir -p "$WORK"
chmod 700 "$WORK"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '  \033[36m•\033[0m %s\n' "$*"; }
pass() { printf '  \033[32m✔\033[0m %s\n' "$*"; PASSED=$((PASSED + 1)); }
fail() { printf '  \033[31m✘ %s\033[0m\n' "$*" >&2; exit 1; }
PASSED=0

for tool in cargo curl jq; do
  command -v "$tool" >/dev/null || fail "missing required tool: $tool"
done

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# --- Build -----------------------------------------------------------------
bold "Building"
if [ "$REBUILD_WEB" = 1 ] || [ ! -d "$ROOT/web/apps/ui/dist/assets" ]; then
  command -v pnpm >/dev/null || fail "pnpm is required to build the web UI"
  info "building web UI (pnpm --dir web build)"
  pnpm --dir "$ROOT/web" install --frozen-lockfile >/dev/null
  pnpm --dir "$ROOT/web" build >/dev/null
else
  info "web UI already built (web/apps/ui/dist)"
fi
if [ -n "${MAST_BIN:-}" ] && [ -x "$MAST_BIN" ]; then
  MAST="$MAST_BIN"
else
  TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  if [ "$PROFILE" = release ]; then
    cargo build --release --locked -p mast --manifest-path "$ROOT/Cargo.toml"
    MAST="$TARGET_DIR/release/mast"
  else
    cargo build --locked -p mast --manifest-path "$ROOT/Cargo.toml"
    MAST="$TARGET_DIR/debug/mast"
  fi
fi
info "binary: $MAST"
if ! "$MAST" demo-upstream --help >/dev/null 2>&1; then
  fail "binary $MAST was built without demo-upstream support (rebuild with default Cargo features)"
fi

# --- Start servers ------------------------------------------------------------
bold "Starting servers in $WORK"
"$MAST" demo-upstream --bind "127.0.0.1:${UPSTREAM_PORT}" --ntfy-bind "127.0.0.1:${NTFY_PORT}" \
  >"$WORK/demo-upstream.log" 2>&1 &
PIDS+=("$!")
RUST_LOG="${RUST_LOG:-info,sqlx=warn}" "$MAST" serve \
  --bind "127.0.0.1:${PORT}" --db "$WORK/mast.db" --host-key "$WORK/mast-host.key" \
  --public-url "$MAST_URL" --jit-hold-secs "$JIT_HOLD" --proxy-bind "127.0.0.1:${PROXY_PORT}" \
  >"$WORK/mast.log" 2>&1 &
PIDS+=("$!")

wait_for() {
  for _ in $(seq 1 100); do
    curl -fsS "$1" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  fail "timed out waiting for $1 (see logs in $WORK)"
}
wait_for "$MAST_URL/api/v1/health"
wait_for "$UPSTREAM_URL/"
wait_for "$NTFY_URL/_demo/alerts"

cat <<EOF

$(bold "MAST live demo is running")
  MAST Web UI ............... $MAST_URL
  (Passkeys need a DNS name: use http://localhost:${PORT} for WebAuthn)
  Mock OAuth 2.1 MCP server . $UPSTREAM_URL/mcp   (legacy SSE: $UPSTREAM_URL/sse)
  Upstream demo state ....... $UPSTREAM_URL/_demo/state
  Mock ntfy alerts feed ..... $NTFY_URL/_demo/alerts   (HTML: $NTFY_URL/)
  Demo HTTP API (Bearer) .... $UPSTREAM_URL/api/v1/widgets   (token: demo-http-token)
  MITM CONNECT proxy ........ http://127.0.0.1:${PROXY_PORT}   (Root CA: $MAST_URL/api/v1/ca/cert)
  ntfy channel settings ..... server URL $NTFY_URL, any topic (e.g. mast-demo)
  Data directory ............ $WORK
  Logs ...................... $WORK/mast.log, $WORK/demo-upstream.log

EOF

if [ "$SMOKE" = 0 ]; then
  echo "Press Ctrl-C to stop."
  wait
  exit 0
fi

# --- Smoke test -----------------------------------------------------------------
bold "Running end-to-end smoke test"
JAR="$WORK/cookies.txt"
ADMIN_PASSWORD="demo-admin-password"
VAULT_PASSWORD="demo-vault-master-password"
RESP="$WORK/resp.json"

# api METHOD PATH [JSON] -> sets STATUS, body in $RESP (call without $(...) so STATUS survives)
api() {
  local method="$1" path="$2" body="${3:-}"
  local args=(-sS -o "$RESP" -w '%{http_code}' -X "$method" -b "$JAR" -c "$JAR"
    -H 'Accept: application/json' "$MAST_URL/api/v1$path")
  if [ "$method" != GET ]; then
    args+=(-H 'X-MAST-CSRF: 1' -H 'Content-Type: application/json' --data "${body:-{\}}")
  fi
  STATUS="$(curl "${args[@]}")"
}

expect() { # expect STATUS DESCRIPTION
  if [ "$STATUS" != "$1" ]; then
    local err_code err_msg
    err_code="$(jq -r '.error.code // empty' "$RESP" 2>/dev/null || true)"
    err_msg="$(jq -r '.error.message // empty' "$RESP" 2>/dev/null || true)"
    fail "$2 (expected HTTP $1, got $STATUS${err_code:+ [$err_code: $err_msg]})"
  fi
}

# mcp PATH TOKEN JSON [SESSION] -> sets MCP_STATUS; body in ${MCP_OUT:-$WORK/mcp.json}, headers in $WORK/mcp-headers
mcp() {
  local path="$1" token="$2" body="$3" session="${4:-}"
  local args=(-sS -o "${MCP_OUT:-$WORK/mcp.json}" -D "$WORK/mcp-headers" -w '%{http_code}' -X POST
    -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json' --data "$body")
  [ -n "$token" ] && args+=(-H "Authorization: Bearer $token")
  [ -n "$session" ] && args+=(-H "mcp-session-id: $session")
  MCP_STATUS="$(curl "${args[@]}" "$MAST_URL$path")"
}

rpc() { jq -cn --argjson id "$1" --arg m "$2" --argjson p "${3:-{\}}" '{jsonrpc:"2.0",id:$id,method:$m,params:$p}'; }
call() { jq -cn --argjson id "$1" --arg n "$2" --argjson a "$3" '{jsonrpc:"2.0",id:$id,method:"tools/call",params:{name:$n,arguments:$a}}'; }

api GET /health; health="$(cat "$RESP")"; expect 200 "health"
[ "$(jq -r .pq_tls_enabled <<<"$health")" = true ] || fail "pq_tls_enabled should be true"
pass "health ok, PQ TLS (X25519MLKEM768) provider enabled"

STATUS="$(curl -sS -o "$RESP" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
  --data '{"username":"admin","display_name":"Admin","password":"x"}' "$MAST_URL/api/v1/auth/setup")"
expect 403 "CSRF enforcement"
pass "state-mutating request without X-MAST-CSRF rejected (403)"

api POST /auth/setup "{\"username\":\"admin\",\"display_name\":\"Demo Admin\",\"password\":\"$ADMIN_PASSWORD\"}"; setup="$(cat "$RESP")"
expect 201 "setup"
PERSONAL_ID="$(jq -r .default_vault.id <<<"$setup")"
pass "setup created admin + default 'personal' auto_unlock vault (host-sealed)"

api POST /vaults '{"slug":"work","display_name":"Work","lock_policy":"auto_unlock"}' >/dev/null; expect 201 "auto_unlock vault"
api POST /vaults "{\"slug\":\"secure\",\"display_name\":\"Secure\",\"lock_policy\":\"ram_locked\",\"master_password\":\"$VAULT_PASSWORD\"}"; secure="$(cat "$RESP")"
expect 201 "ram_locked vault"
SECURE_ID="$(jq -r .vault.id <<<"$secure")"
pass "created auto_unlock vault 'work' and ram_locked vault 'secure' (Argon2id wrapper)"

# Services + OAuth 2.1 (DCR + PKCE): server callback for personal/dns.
api POST "/vaults/$PERSONAL_ID/services" "{\"slug\":\"dns\",\"display_name\":\"Demo DNS\",\"service_kind\":\"mcp_remote\",\"upstream_url\":\"$UPSTREAM_URL/mcp\",\"mcp_transport\":\"streamable_http\",\"auth_mode\":\"oauth21\",\"audit_redaction_mode\":\"truncated_scrubbed\"}"; dns="$(cat "$RESP")"
expect 201 "create dns service"
DNS_ID="$(jq -r .service.id <<<"$dns")"
api POST "/services/$DNS_ID/oauth/start" '{"callback_mode":"server_callback"}'; start="$(cat "$RESP")"; expect 200 "oauth start"
redirect="$(curl -sS -o /dev/null -w '%{redirect_url}' "$(jq -r .authorize_url <<<"$start")&auto_approve=1")"
[[ "$redirect" == "$MAST_URL/oauth/callback?"* ]] || fail "unexpected authorize redirect: $redirect"
landing="$(curl -sS -o /dev/null -w '%{redirect_url}' "$redirect")"
[[ "$landing" == *"/vaults/personal/services?oauth=connected&service=dns" ]] || fail "unexpected callback landing: $landing"
api GET "/services/$DNS_ID"; svc="$(cat "$RESP")"
[ "$(jq '.service.discovered_tools | length' <<<"$svc")" = 4 ] || fail "expected 4 discovered tools"
pass "OAuth 2.1 DCR + PKCE via /oauth/callback connected personal/dns (4 tools auto-synced)"

# Paste-redirect enrollment for the RAM-locked vault.
api POST "/vaults/$SECURE_ID/services" "{\"slug\":\"dns-prod\",\"display_name\":\"Prod DNS\",\"service_kind\":\"mcp_remote\",\"upstream_url\":\"$UPSTREAM_URL/mcp\",\"mcp_transport\":\"streamable_http\",\"auth_mode\":\"oauth21\"}"; prod="$(cat "$RESP")"
expect 201 "create dns-prod service"
PROD_ID="$(jq -r .service.id <<<"$prod")"
api POST "/services/$PROD_ID/oauth/start" '{"callback_mode":"paste_redirect","custom_redirect_uri":"http://127.0.0.1:4545/callback"}'; start="$(cat "$RESP")"
expect 200 "paste oauth start"
redirect="$(curl -sS -o /dev/null -w '%{redirect_url}' "$(jq -r .authorize_url <<<"$start")&auto_approve=1")"
api POST "/services/$PROD_ID/oauth/paste-redirect" "$(jq -cn --arg s "$(jq -r .state <<<"$start")" --arg u "$redirect" '{state:$s,pasted_redirect_url:$u}')"; pasted="$(cat "$RESP")"
expect 200 "paste redirect"
[ "$(jq .tools_discovered <<<"$pasted")" = 4 ] || fail "paste-redirect should discover 4 tools"
pass "OAuth 2.1 paste-redirect connected secure/dns-prod (tools_discovered=4)"

api POST "/services/$DNS_ID/tools/sync"; sync="$(cat "$RESP")"; expect 200 "tools sync"
[ "$(jq '.tools | length' <<<"$sync")" = 4 ] || fail "tools sync should return 4 tools"
grep -q demo_at_ <<<"$sync" && fail "raw upstream token leaked"
pass "tools/sync returned 4 tools; no upstream token in responses"

# Hybrid PQ Recovery Kit + offline restore verification.
api POST "/vaults/$SECURE_ID/recovery-kit"; kit="$(cat "$RESP")"; expect 200 "recovery kit"
[ "$(jq -r .suite_id <<<"$kit")" = "mlkem768-x25519-xchacha20poly1305-v1" ] || fail "wrong recovery suite"
jq -r .armored_kit <<<"$kit" >"$WORK/secure.kit"
MAST_RECOVERY_SECRET="$(jq -r .recovery_secret_key <<<"$kit")" MAST_NEW_VAULT_PASSWORD="$VAULT_PASSWORD" \
  "$MAST" recovery restore --kit "$WORK/secure.kit" --secret-env MAST_RECOVERY_SECRET \
  --new-master-password-env MAST_NEW_VAULT_PASSWORD --db "$WORK/mast.db" --host-key "$WORK/mast-host.key" \
  >"$WORK/restore.log" 2>&1 || { cat "$WORK/restore.log" >&2; fail "offline recovery restore failed"; }
grep -q "1 credential(s) verified" "$WORK/restore.log" || { cat "$WORK/restore.log" >&2; fail "restore did not verify credentials"; }
pass "hybrid ML-KEM-768 + X25519 Recovery Kit exported and unsealed offline (credential decrypt verified)"

# Agent, token, Grants with 3-state Policy Rules.
api POST /agents '{"slug":"laptop","display_name":"Laptop harness"}'; agent="$(cat "$RESP")"; expect 201 "agent"
AGENT_ID="$(jq -r .agent.id <<<"$agent")"
api POST "/agents/$AGENT_ID/tokens" '{"label":"demo"}'; minted="$(cat "$RESP")"; expect 201 "token"
TOKEN="$(jq -r .plaintext_token <<<"$minted")"
RULES='[{"capability":"list_zones","effect":"allow"},{"capability":"get_dns_records","effect":"allow"},{"capability":"create_dns_record","effect":"ask"},{"capability":"delete_zone","effect":"deny"}]'
for svc_id in "$DNS_ID" "$PROD_ID"; do
  api POST /grants "{\"agent_id\":\"$AGENT_ID\",\"service_id\":\"$svc_id\",\"unknown_tool_action\":\"deny\",\"rules\":$RULES}" >/dev/null
  expect 201 "grant"
done
pass "agent 'laptop' + opaque Bearer token + grants (allow/ask/deny rules)"

api POST /notifications/channels "{\"kind\":\"ntfy\",\"display_name\":\"Phone\",\"config\":{\"server_url\":\"$NTFY_URL\",\"topic\":\"mast-demo\",\"allow_loopback\":true}}"; channel="$(cat "$RESP")"
expect 201 "ntfy channel"
api POST "/notifications/channels/$(jq -r .channel.id <<<"$channel")/test"; test_result="$(cat "$RESP")"
[ "$(jq .delivered <<<"$test_result")" = true ] || fail "ntfy test delivery failed"
pass "ntfy channel created (UI field names) and test alert delivered"

alerts() { curl -sS "$NTFY_URL/_demo/alerts" | jq .count; }
wait_alerts() {
  for _ in $(seq 1 100); do [ "$(alerts)" -ge "$1" ] && return 0; sleep 0.1; done
  fail "expected $1 ntfy alerts"
}

# MCP gateway.
INIT="$(rpc 1 initialize '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"demo","version":"1"}}')"
mcp /mcp/personal/dns "" "$INIT" >/dev/null
[ "$MCP_STATUS" = 401 ] || fail "missing token should be 401 (got $MCP_STATUS)"
mcp /mcp/personal/dns "mast_ag_AAAAAAAAAAAA_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "$INIT" >/dev/null
[ "$MCP_STATUS" = 401 ] || fail "invalid token should be 401"
pass "missing/invalid Agent Bearer token rejected (401 + auth.denied audit)"

mcp /mcp/personal/dns "$TOKEN" "$INIT" >/dev/null
[ "$MCP_STATUS" = 200 ] || fail "initialize failed ($MCP_STATUS)"
SESSION="$(grep -i '^mcp-session-id:' "$WORK/mcp-headers" | cut -d' ' -f2 | tr -d '\r')"
mcp /mcp/personal/dns "$TOKEN" '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$SESSION" >/dev/null
mcp /mcp/personal/dns "$TOKEN" "$(rpc 2 tools/list)" "$SESSION"; list="$(cat "$WORK/mcp.json")"
[ "$(jq -c '[.result.tools[].name]' <<<"$list")" = '["list_zones","get_dns_records","create_dns_record"]' ] \
  || fail "unexpected filtered tools/list: $list"
pass "tools/list filtered for the Agent (delete_zone stripped, create_dns_record annotated)"

mcp /mcp/personal/dns "$TOKEN" "$(call 3 list_zones '{}')" "$SESSION"; allowed="$(cat "$WORK/mcp.json")"
[ "$(jq .result.isError <<<"$allowed")" = false ] || fail "allow call failed: $allowed"
grep -q demo_at_ <<<"$allowed" && fail "upstream token leaked to agent"
pass "allow: list_zones brokered upstream with the vault credential (never exposed)"

mcp /mcp/personal/dns "$TOKEN" "$(call 4 delete_zone '{"zone":"example.com"}')" "$SESSION"; denied="$(cat "$WORK/mcp.json")"
[ "$(jq -r .result.structuredContent.mast_error <<<"$denied")" = policy_denied ] || fail "deny call not refused: $denied"
curl -sS "$UPSTREAM_URL/_demo/state" | jq -e '[.executed_tools[].tool] | index("delete_zone") | not' >/dev/null \
  || fail "delete_zone reached the upstream"
pass "deny: delete_zone refused with structured MCP error, never reached upstream"

pending_approval() { # pending_approval SERVICE_SLUG
  for _ in $(seq 1 100); do
    local id
    api GET '/approvals?status=pending'
    id="$(jq -r --arg s "$1" '[.approvals[] | select(.service_slug == $s)][0].id // empty' "$RESP")"
    [ -n "$id" ] && { echo "$id"; return 0; }
    sleep 0.1
  done
  fail "no pending approval for $1"
}

before="$(alerts)"
MCP_OUT="$WORK/ask.json" mcp /mcp/personal/dns "$TOKEN" "$(call 5 create_dns_record '{"zone":"example.com","type":"TXT","name":"_demo.example.com","content":"hello"}')" "$SESSION" &
ASK_PID=$!
APPROVAL_ID="$(pending_approval dns)"
wait_alerts $((before + 1))
api POST /auth/step-up/password "{\"password\":\"$ADMIN_PASSWORD\"}" >/dev/null; expect 200 "step-up"
api POST "/approvals/$APPROVAL_ID/decide" '{"decision":"approve_once"}' >/dev/null; expect 200 "approve"
wait "$ASK_PID"
[ "$(jq .result.isError "$WORK/ask.json")" = false ] || fail "ask call did not execute after approval: $(cat "$WORK/ask.json")"
pass "ask: create_dns_record held inline → ntfy alert → step-up approve_once → real result in one turn"

api POST "/vaults/$SECURE_ID/lock" >/dev/null; expect 200 "lock secure"
before="$(alerts)"
MCP_OUT="$WORK/locked.json" mcp /mcp/secure/dns-prod "$TOKEN" "$(call 6 create_dns_record '{"zone":"demo.test","type":"A","name":"www.demo.test","content":"203.0.113.5"}')" &
LOCKED_PID=$!
APPROVAL_ID="$(pending_approval dns-prod)"
wait_alerts $((before + 1))
curl -sS "$NTFY_URL/_demo/alerts" | jq -e '.alerts[-1].message | contains("[Vault Locked]")' >/dev/null || fail "alert should flag the locked vault"
api POST /auth/step-up/password "{\"password\":\"$ADMIN_PASSWORD\"}" >/dev/null
api POST "/approvals/$APPROVAL_ID/decide" '{"decision":"approve_once"}' >/dev/null; expect 423 "approve without unlock"
api POST "/approvals/$APPROVAL_ID/decide" "{\"decision\":\"approve_once\",\"vault_master_password\":\"$VAULT_PASSWORD\"}"; decided="$(cat "$RESP")"
expect 200 "unlock + approve"
[ "$(jq .vault_unlocked <<<"$decided")" = true ] || fail "vault should be unlocked by Unlock+Approve"
wait "$LOCKED_PID"
[ "$(jq .result.isError "$WORK/locked.json")" = false ] || fail "locked-vault call failed: $(cat "$WORK/locked.json")"
pass "ram_locked: locked vault → [Vault Locked] alert → 423 → Unlock + Approve → call executed"

api POST /vaults/panic-lock >/dev/null; expect 200 "panic lock"
# Verify Panic Lock actually blocks subsequent execution on the RAM-locked vault.
MCP_OUT="$WORK/after-panic.json" mcp /mcp/secure/dns-prod "$TOKEN" "$(call 7 list_zones '{}')"
[ "$(jq .result.isError "$WORK/after-panic.json")" = true ] || fail "panic lock did not block subsequent call on RAM-locked vault"
pass "panic lock zeroized RAM-locked vault keys and blocked subsequent broker calls"

# Verify Agent isolation: a second Agent with no Grant on secure/dns-prod is refused fail-closed.
api POST /agents '{"slug":"isolated-bot","display_name":"Isolated Bot"}'; expect 201 "create second agent"
ISO_AGENT_ID="$(jq -r .agent.id "$RESP")"
api POST "/agents/$ISO_AGENT_ID/tokens" '{"label":"isolated-key"}'; expect 201 "mint isolated token"
ISO_TOKEN="$(jq -r .plaintext_token "$RESP")"
MCP_OUT="$WORK/iso.json" mcp /mcp/secure/dns-prod "$ISO_TOKEN" "$(call 8 list_zones '{}')"
[ "$(jq -r '.result.isError // "denied"' "$WORK/iso.json")" != "false" ] || fail "ungranted agent was allowed to reach secure/dns-prod"
pass "multi-agent isolation: ungranted Agent refused fail-closed on secure/dns-prod"

# --- Slice 3: outbound HTTP reverse proxy + CONNECT MITM proxy -------------------
# agent_req METHOD PATH TOKEN [JSON] -> sets AGENT_STATUS; body in $WORK/agent.json (Bearer only, no CSRF/cookies)
agent_req() {
  local method="$1" path="$2" token="$3" body="${4:-}"
  local args=(-sS -o "$WORK/agent.json" -w '%{http_code}' -X "$method" -H "Authorization: Bearer $token")
  [ -n "$body" ] && args+=(-H 'Content-Type: application/json' --data "$body")
  AGENT_STATUS="$(curl "${args[@]}" "$MAST_URL$path")"
}

api POST /auth/step-up/password "{\"password\":\"$ADMIN_PASSWORD\"}" >/dev/null; expect 200 "step-up"
api POST "/vaults/$PERSONAL_ID/services" "{\"slug\":\"widgets\",\"display_name\":\"Widgets API\",\"service_kind\":\"http_upstream\",\"upstream_url\":\"$UPSTREAM_URL\",\"auth_mode\":\"static_bearer\",\"audit_redaction_mode\":\"truncated_scrubbed\",\"static_secret\":{\"value\":\"demo-http-token\"},\"proxy_config\":{\"allowed_hosts\":[\"api.widgets.test\"]}}"; widgets="$(cat "$RESP")"
expect 201 "create http_upstream service"
grep -q demo-http-token <<<"$widgets" && fail "static secret echoed by the API"
WIDGETS_ID="$(jq -r .service.id <<<"$widgets")"
api POST /grants "{\"agent_id\":\"$AGENT_ID\",\"service_id\":\"$WIDGETS_ID\",\"rules\":[{\"capability\":\"GET /api/v1/*\",\"effect\":\"allow\"},{\"capability\":\"DELETE /api/v1/*\",\"effect\":\"deny\"}]}" >/dev/null
expect 201 "widgets grant"
agent_req GET /proxy/personal/widgets/api/v1/widgets "$TOKEN"
[ "$AGENT_STATUS" = 200 ] || fail "proxy GET failed ($AGENT_STATUS): $(cat "$WORK/agent.json")"
[ "$(jq '.widgets | length' "$WORK/agent.json")" = 2 ] || fail "unexpected widgets: $(cat "$WORK/agent.json")"
grep -q demo-http-token "$WORK/agent.json" && fail "upstream credential leaked to agent"
agent_req DELETE /proxy/personal/widgets/api/v1/widgets "$TOKEN"
[ "$AGENT_STATUS" = 403 ] || fail "proxy DELETE should be denied (got $AGENT_STATUS)"
curl -sS "$UPSTREAM_URL/_demo/state" | jq -e '[.http_calls[] | select(startswith("DELETE"))] | length == 0' >/dev/null \
  || fail "denied DELETE reached the upstream"
traversal="$(curl -sS -o /dev/null -w '%{http_code}' --path-as-is -H "Authorization: Bearer $TOKEN" \
  "$MAST_URL/proxy/personal/widgets/api/v1/%2e%2e/%2e%2e/admin")"
[ "$traversal" = 422 ] || fail "encoded path traversal should be rejected (got $traversal)"
pass "HTTP reverse proxy: GET /api/v1/widgets allowed (credential injected), DELETE denied, %2e%2e traversal rejected"

curl -fsS "$MAST_URL/api/v1/ca/cert" -o "$WORK/mast-proxy-ca.pem" || fail "MITM Root CA not served"
grep -q "BEGIN CERTIFICATE" "$WORK/mast-proxy-ca.pem" || fail "invalid MITM Root CA PEM"
mitm="$(curl -sS -o "$WORK/mitm.json" -w '%{http_code}' --cacert "$WORK/mast-proxy-ca.pem" \
  --proxy "http://127.0.0.1:${PROXY_PORT}" --proxy-user "$TOKEN:personal" https://api.widgets.test/api/v1/widgets)" \
  || fail "CONNECT through the MITM proxy failed"
[ "$mitm" = 200 ] && [ "$(jq -r .token_id "$WORK/mitm.json")" = primary ] || fail "MITM proxy call failed ($mitm): $(cat "$WORK/mitm.json")"
pass "HTTPS CONNECT MITM proxy: Root CA at /api/v1/ca/cert, tunnelled call authenticated + credential injected"

# --- Slice 3: OpenSSH CA ------------------------------------------------------------
AGENT_SSH_PUBKEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFnVQvqpFyyoQOmbsFI4Oym0wkeuL70/J2ECo90BRdVL agent@example.test"
api POST "/vaults/$PERSONAL_ID/services" '{"slug":"bastion","display_name":"Bastion","service_kind":"ssh_target","auth_mode":"ssh_ca","upstream_url":"ssh://bastion.example.test:22","audit_redaction_mode":"truncated_scrubbed","generate_ssh_ca":true}'; bastion="$(cat "$RESP")"
expect 201 "create ssh_target service"
CA_KEY="$(jq -r .ssh_ca_public_key <<<"$bastion")"
[[ "$CA_KEY" == ssh-ed25519\ * ]] || fail "missing SSH CA public key"
BASTION_ID="$(jq -r .service.id <<<"$bastion")"
api POST /grants "{\"agent_id\":\"$AGENT_ID\",\"service_id\":\"$BASTION_ID\",\"rules\":[{\"capability\":\"ssh:sign\",\"effect\":\"allow\",\"constraints\":{\"arg_equals\":{\"principals\":[\"deploy\"]}}}]}" >/dev/null
expect 201 "ssh grant"
agent_req POST "/api/v1/services/$BASTION_ID/ssh/sign" "$TOKEN" "$(jq -cn --arg k "$AGENT_SSH_PUBKEY" '{public_key:$k,principals:["deploy"],ttl_seconds:600}')"
[ "$AGENT_STATUS" = 200 ] || fail "ssh sign failed ($AGENT_STATUS): $(cat "$WORK/agent.json")"
[[ "$(jq -r .certificate "$WORK/agent.json")" == ssh-ed25519-cert-v01@openssh.com\ * ]] || fail "not an OpenSSH certificate"
[ "$(jq -r .ca_public_key "$WORK/agent.json")" = "$CA_KEY" ] || fail "certificate signed by an unexpected CA"
if command -v ssh-keygen >/dev/null; then
  jq -r .certificate "$WORK/agent.json" >"$WORK/agent-cert.pub"
  grep -q "deploy" < <(ssh-keygen -L -f "$WORK/agent-cert.pub") || fail "ssh-keygen could not parse the certificate"
fi
agent_req POST "/api/v1/services/$BASTION_ID/ssh/sign" "$TOKEN" "$(jq -cn --arg k "$AGENT_SSH_PUBKEY" '{public_key:$k,principals:["root"]}')"
[ "$AGENT_STATUS" = 403 ] || fail "ssh sign for principal root should be denied (got $AGENT_STATUS)"
pass "OpenSSH CA: Ed25519 CA generated, short-lived cert signed for 'deploy', 'root' denied by policy"

# --- Slice 4: invites, opt-in cross-user Grants, curated Bundles ---------------------
BOB_JAR="$WORK/bob-cookies.txt"
api POST /users/invites '{"email":"bob@example.test","role":"member"}'; invite="$(cat "$RESP")"; expect 201 "invite"
INVITE_TOKEN="$(jq -r .invite_token <<<"$invite")"
JAR="$BOB_JAR" api POST /auth/register "$(jq -cn --arg t "$INVITE_TOKEN" '{invite_token:$t,username:"bob",display_name:"Bob",email:"bob@example.test",password:"demo-bob-password"}')"
expect 201 "bob registration"
JAR="$BOB_JAR" api POST /agents '{"slug":"bob-bot","display_name":"Bob bot"}'; expect 201 "bob agent"
BOB_AGENT_ID="$(jq -r .agent.id "$RESP")"
JAR="$BOB_JAR" api POST "/agents/$BOB_AGENT_ID/tokens" '{"label":"bob"}'; expect 201 "bob token"
BOB_TOKEN="$(jq -r .plaintext_token "$RESP")"
mcp /mcp/u/admin/personal/dns "$BOB_TOKEN" "$INIT" >/dev/null
[ "$MCP_STATUS" = 404 ] || fail "ungranted cross-user Agent should get a silent 404 (got $MCP_STATUS)"
pass "invite → Bob registered (own personal vault); Bob's Agent gets silent 404 on admin's Service"

api GET /users/directory; [ "$(jq -r --arg id "$BOB_AGENT_ID" '[.agents[] | select(.id == $id)][0].owner_username' "$RESP")" = bob ] || fail "directory lacks bob-bot"
api POST /auth/step-up/password "{\"password\":\"$ADMIN_PASSWORD\"}" >/dev/null; expect 200 "step-up"
api POST /grants "{\"agent_id\":\"$BOB_AGENT_ID\",\"service_id\":\"$DNS_ID\",\"unknown_tool_action\":\"deny\",\"rules\":[{\"capability\":\"list_zones\",\"effect\":\"allow\"}]}" >/dev/null
expect 201 "cross-user grant"
api POST /bundles "{\"slug\":\"ops\",\"display_name\":\"Ops\",\"services\":[{\"service_id\":\"$DNS_ID\",\"tool_prefix\":\"dns\"}]}"; expect 201 "bundle"
mcp /mcp/bundles/ops "$BOB_TOKEN" "$(rpc 20 tools/list)"; bundle_tools="$(cat "$WORK/mcp.json")"
[ "$MCP_STATUS" = 200 ] || fail "bundle tools/list failed ($MCP_STATUS): $bundle_tools"
[ "$(jq -c '[.result.tools[].name]' <<<"$bundle_tools")" = '["dns__list_zones"]' ] || fail "unexpected bundle tools: $bundle_tools"
mcp /mcp/bundles/ops "$BOB_TOKEN" "$(call 21 dns__list_zones '{}')"
[ "$(jq .result.isError "$WORK/mcp.json")" = false ] || fail "bundle tools/call failed: $(cat "$WORK/mcp.json")"
pass "opt-in cross-user Grant + curated Bundle: /mcp/bundles/ops lists dns__list_zones and brokers the call"

# --- v0.1: Shared / Team Vaults, live SSE, inbound Grants, per-user Bundles ----------
api POST /auth/step-up/password "{\"password\":\"$ADMIN_PASSWORD\"}" >/dev/null; expect 200 "step-up"
api POST /vaults '{"slug":"team","display_name":"Team","lock_policy":"ram_locked","unmatched_host_policy":"deny"}'; team="$(cat "$RESP")"
expect 201 "ram_locked team vault without a master password"
TEAM_ID="$(jq -r .vault.id <<<"$team")"
[ "$(jq -r .vault.my_role <<<"$team")" = owner ] || fail "creator should own the team vault: $team"
BOB_ID="$(JAR="$BOB_JAR" api GET /auth/me >/dev/null; jq -r .user.id "$RESP")"
api POST "/vaults/$TEAM_ID/members" "{\"user_id\":\"$BOB_ID\",\"role\":\"editor\"}"; member="$(cat "$RESP")"
expect 201 "add bob to team vault"
[ "$(jq .member.has_pq_wrapper <<<"$member")" = true ] || fail "bob should get a per-member PQ wrapper: $member"
api POST "/vaults/$TEAM_ID/lock" >/dev/null; expect 200 "lock team vault"
JAR="$BOB_JAR" api POST "/vaults/$TEAM_ID/unlock" '{"master_password":"demo-bob-password"}'; expect 200 "bob unlocks with his own account password"
[ "$(jq .vault.unlocked "$RESP")" = true ] || fail "team vault should be unlocked"
pass "Team Vault: ram_locked + PQ-wrapped per member; Bob (editor) unlocked it with HIS OWN password (ML-KEM-768 + X25519)"

api POST "/vaults/$TEAM_ID/services" "{\"slug\":\"team-dns\",\"display_name\":\"Team DNS\",\"service_kind\":\"mcp_remote\",\"upstream_url\":\"$UPSTREAM_URL/mcp\",\"mcp_transport\":\"streamable_http\",\"auth_mode\":\"oauth21\"}"; expect 201 "team service"
TEAM_DNS_ID="$(jq -r .service.id "$RESP")"
JAR="$BOB_JAR" api GET /grants; bob_grants="$(cat "$RESP")"
inbound="$(jq -c --arg s "$DNS_ID" '[.grants[] | select(.service_id == $s)][0]' <<<"$bob_grants")"
[ "$(jq -r .direction <<<"$inbound")" = inbound ] && [ "$(jq -r .mcp_endpoint_path <<<"$inbound")" = /mcp/u/admin/personal/dns ] \
  || fail "bob should see the inbound grant: $bob_grants"
JAR="$BOB_JAR" api POST /bundles "{\"slug\":\"ops\",\"display_name\":\"Bob Ops\",\"services\":[{\"service_id\":\"$TEAM_DNS_ID\",\"tool_prefix\":\"team\"}]}"
expect 201 "bob's own 'ops' bundle (slugs are per user)"
pass "inbound Grant visible to Bob (direction=inbound, /mcp/u/admin/personal/dns); Bob and admin both own an 'ops' Bundle"

sse="$(curl -sS --max-time 2 -b "$JAR" -H 'Accept: text/event-stream' "$MAST_URL/api/v1/approvals/stream" 2>/dev/null || true)"
grep -q '^event: pending_changed' <<<"$sse" || fail "approvals SSE stream did not emit pending_changed: $sse"
pass "GET /api/v1/approvals/stream emits live pending_changed events"

api POST "/vaults/$TEAM_ID/rotate-key"; rotated="$(cat "$RESP")"; expect 200 "rotate team vault key"
[ "$(jq .kek_version <<<"$rotated")" = 2 ] || fail "kek_version should increment: $rotated"
pass "team Vault Key rotated atomically (kek_version 1 → 2, members re-wrapped)"

api POST /auth/passkeys/register/start '{"label":"YubiKey","authenticator_type":"security_key"}'; expect 200 "passkey register start"
[ "$(jq -r .publicKey.authenticatorSelection.authenticatorAttachment "$RESP")" = cross-platform ] \
  && [ "$(jq -c .publicKey.hints "$RESP")" = '["security-key"]' ] || fail "security_key picker hints missing: $(cat "$RESP")"
pass "Passkey key-type picker: security_key → cross-platform + hints [security-key]"

[ -f "$WORK/ca/mast-proxy-ca.crt" ] && [ -f "$WORK/ca/mast-proxy-ca.key" ] || fail "MITM Root CA was not persisted under $WORK/ca"
cmp -s "$WORK/ca/mast-proxy-ca.crt" "$WORK/mast-proxy-ca.pem" || fail "served Root CA differs from the persisted one"
[ "$(stat -c %a "$WORK/ca/mast-proxy-ca.key" 2>/dev/null || stat -f %Lp "$WORK/ca/mast-proxy-ca.key")" = 600 ] || fail "CA key should be 0600"
pass "MITM Root CA persisted in --ca-dir (default <db dir>/ca, key 0600) and served unchanged"

api POST /audit/verify; verify="$(cat "$RESP")"
[ "$(jq .valid <<<"$verify")" = true ] || fail "API audit verify failed: $verify"
"$MAST" audit verify --db "$WORK/mast.db" >"$WORK/audit.json" 2>"$WORK/audit.log" || { cat "$WORK/audit.log" >&2; fail "mast audit verify failed"; }
pass "audit chain valid via API and \`mast audit verify\` (exit 0, $(jq .checked_count "$WORK/audit.json") events)"

echo
bold "Smoke test passed: $PASSED checks"
if [ "$KEEP" = 1 ]; then
  echo "Servers still running (--keep). Press Ctrl-C to stop."
  wait
fi
