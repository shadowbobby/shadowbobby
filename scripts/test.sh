#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# test.sh — End-to-end integration test for mtls-sni-proxy
#
# Topology:
#
#   curl (mTLS client)
#     │  SNI=backend.internal  port 18443
#     ▼
#   mtls-sni-proxy  (static route: backend.internal → 127.0.0.1:19443)
#     │  mTLS to backend
#     ▼
#   echo-backend (mTLS server)  port 19443
#
# Prerequisites:  cargo build, openssl
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CERTS="$ROOT/certs"
PROXY_PORT=18443
BACKEND_PORT=19443
PROXY_PID=""
BACKEND_PID=""

cleanup() {
    echo ""
    echo "==> Cleaning up..."
    [[ -n "$BACKEND_PID" ]] && kill "$BACKEND_PID" 2>/dev/null || true
    [[ -n "$PROXY_PID"   ]] && kill "$PROXY_PID"   2>/dev/null || true
    rm -f /tmp/proxy-test-config.toml
}
trap cleanup EXIT

# ── 1. Build ──────────────────────────────────────────────────────────────────
echo "==> Building binaries..."
cargo build --manifest-path "$ROOT/Cargo.toml" \
    --bin mtls-sni-proxy --bin echo-backend 2>&1 | tail -3

PROXY_BIN="$ROOT/target/debug/mtls-sni-proxy"
BACKEND_BIN="$ROOT/target/debug/echo-backend"

# ── 2. Generate certificates ──────────────────────────────────────────────────
if [[ ! -f "$CERTS/ca.crt" ]]; then
    echo "==> Generating test certificates..."
    bash "$ROOT/scripts/gen-certs.sh" "$CERTS"
else
    echo "==> Certificates already exist in $CERTS"
fi

# ── 3. Write proxy config ─────────────────────────────────────────────────────
cat > /tmp/proxy-test-config.toml <<TOML
[listener]
addr           = "127.0.0.1:${PROXY_PORT}"
reuse_port     = false
backlog        = 128
tcp_keepalive_secs = 0
tcp_nodelay    = true

[tls]
cert_file      = "${CERTS}/proxy.crt"
key_file       = "${CERTS}/proxy.key"
client_ca_file = "${CERTS}/ca.crt"
require_client_auth = true
min_tls_version = "1.2"

[dns]
backend_port   = ${BACKEND_PORT}
min_ttl_secs   = 5
cache_capacity = 256

[proxy]
connect_timeout_ms = 3000
idle_timeout_secs  = 30
buffer_size        = 65536

[static_routes]
"backend.internal" = "127.0.0.1:${BACKEND_PORT}"
TOML

echo "==> Config written to /tmp/proxy-test-config.toml"

# ── 4. Start the backend ──────────────────────────────────────────────────────
echo "==> Starting echo-backend on port ${BACKEND_PORT}..."
"$BACKEND_BIN" \
    --addr "127.0.0.1:${BACKEND_PORT}" \
    --cert "$CERTS/backend.crt" \
    --key  "$CERTS/backend.key" \
    --ca   "$CERTS/ca.crt" &
BACKEND_PID=$!
sleep 0.4   # let it bind

# ── 5. Start the proxy ────────────────────────────────────────────────────────
echo "==> Starting mtls-sni-proxy on port ${PROXY_PORT}..."
"$PROXY_BIN" \
    --config /tmp/proxy-test-config.toml \
    --log-level debug &
PROXY_PID=$!
sleep 0.6   # let it bind

# ── 6. Verify both processes are alive ────────────────────────────────────────
if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo "FAIL: echo-backend exited early"
    exit 1
fi
if ! kill -0 "$PROXY_PID" 2>/dev/null; then
    echo "FAIL: mtls-sni-proxy exited early"
    exit 1
fi
echo "==> Both processes running (backend PID=$BACKEND_PID, proxy PID=$PROXY_PID)"

# ── 7. Run curl test ──────────────────────────────────────────────────────────
# NOTE: use `|| true` to prevent `set -e` from exiting on curl failure so we
# can print a useful diagnostic before deciding pass/fail.
echo ""
echo "==> Test 1: mTLS request through proxy to backend (SNI=backend.internal)"
CURL_OUT=$(env -u https_proxy -u http_proxy -u HTTPS_PROXY -u HTTP_PROXY \
    curl --verbose --noproxy '*' \
    --cacert   "$CERTS/ca.crt"      \
    --cert     "$CERTS/client.crt"  \
    --key      "$CERTS/client.key"  \
    --resolve  "backend.internal:${PROXY_PORT}:127.0.0.1" \
    "https://backend.internal:${PROXY_PORT}/hello" 2>&1) || true

echo "--- curl output ---"
echo "$CURL_OUT"
echo "---"

if echo "$CURL_OUT" | grep -q '"backend":"echo-backend"'; then
    echo ""
    echo "PASS: received valid JSON response from backend through proxy"
else
    echo ""
    echo "FAIL: did not find expected JSON in curl output"
    exit 1
fi

# ── 8. Test without client cert (should be rejected) ─────────────────────────
echo ""
echo "==> Test 2: request without client cert must be rejected"
NO_AUTH_OUT=$(env -u https_proxy -u http_proxy -u HTTPS_PROXY -u HTTP_PROXY \
    curl --silent --show-error --noproxy '*' \
    --cacert "$CERTS/ca.crt" \
    --resolve "backend.internal:${PROXY_PORT}:127.0.0.1" \
    "https://backend.internal:${PROXY_PORT}/no-auth" 2>&1) || true

if echo "$NO_AUTH_OUT" | grep -qiE "alert|certificate|ssl|tls|error|refused"; then
    echo "PASS: connection correctly rejected — $(echo "$NO_AUTH_OUT" | head -1)"
else
    echo "FAIL: unauthenticated request was not rejected. Output: $NO_AUTH_OUT"
    exit 1
fi

# ── 9. Test unknown SNI (no static route, DNS will fail → proxy closes conn) ──
echo ""
echo "==> Test 3: unknown SNI should fail at proxy (no route)"
UNK_OUT=$(env -u https_proxy -u http_proxy -u HTTPS_PROXY -u HTTP_PROXY \
    curl --silent --show-error --noproxy '*' \
    --cacert  "$CERTS/ca.crt" \
    --cert    "$CERTS/client.crt" \
    --key     "$CERTS/client.key" \
    --resolve "unknown.nowhere:${PROXY_PORT}:127.0.0.1" \
    "https://unknown.nowhere:${PROXY_PORT}/" 2>&1) || true

if echo "$UNK_OUT" | grep -qiE "error|failed|refused|reset|ssl"; then
    echo "PASS: unknown SNI correctly rejected — $(echo "$UNK_OUT" | head -1)"
else
    echo "FAIL: unknown SNI was accepted (expected rejection)"
    exit 1
fi

echo ""
echo "══════════════════════════════════════════"
echo "  All tests passed."
echo "══════════════════════════════════════════"
