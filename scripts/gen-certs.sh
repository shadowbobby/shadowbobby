#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# gen-certs.sh — Generate a self-signed PKI for local testing.
#
# Produces:
#   certs/
#     ca.crt          Root CA
#     ca.key
#     proxy.crt       Proxy certificate (server + client EKU)
#     proxy.key
#     client.crt      Sample client certificate
#     client.key
#     backend.crt     Sample backend certificate
#     backend.key
#
# Requires: openssl ≥ 3.0
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

CERTS_DIR="${1:-certs}"
DAYS=3650  # 10 years — for testing only

mkdir -p "$CERTS_DIR"
cd "$CERTS_DIR"

echo "==> Generating CA..."
openssl genpkey -algorithm ED25519 -out ca.key 2>/dev/null
openssl req -new -x509 -days "$DAYS" \
    -key ca.key -out ca.crt \
    -subj "/CN=Test CA/O=mtls-sni-proxy"

echo "==> Generating proxy certificate..."
openssl genpkey -algorithm ED25519 -out proxy.key 2>/dev/null
openssl req -new -key proxy.key -out proxy.csr \
    -subj "/CN=proxy/O=mtls-sni-proxy"

# Proxy cert needs both server auth (for incoming) and client auth (for outgoing).
# The wildcard *.internal lets the proxy serve any backend SNI under .internal
# without needing per-vhost certificates in test environments.
cat > proxy-ext.cnf <<'EOF'
[ext]
subjectAltName = DNS:proxy,DNS:localhost,DNS:*.internal,DNS:backend.internal,IP:127.0.0.1
extendedKeyUsage = serverAuth, clientAuth
keyUsage = digitalSignature
EOF
openssl x509 -req -days "$DAYS" \
    -in proxy.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -extfile proxy-ext.cnf -extensions ext \
    -out proxy.crt 2>/dev/null
rm proxy.csr proxy-ext.cnf

echo "==> Generating client certificate..."
openssl genpkey -algorithm ED25519 -out client.key 2>/dev/null
openssl req -new -key client.key -out client.csr \
    -subj "/CN=test-client/O=mtls-sni-proxy"

cat > client-ext.cnf <<'EOF'
[ext]
extendedKeyUsage = clientAuth
keyUsage = digitalSignature
EOF
openssl x509 -req -days "$DAYS" \
    -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -extfile client-ext.cnf -extensions ext \
    -out client.crt 2>/dev/null
rm client.csr client-ext.cnf

echo "==> Generating backend certificate..."
openssl genpkey -algorithm ED25519 -out backend.key 2>/dev/null
openssl req -new -key backend.key -out backend.csr \
    -subj "/CN=backend.internal/O=mtls-sni-proxy"

cat > backend-ext.cnf <<'EOF'
[ext]
subjectAltName = DNS:backend.internal,DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth, clientAuth
keyUsage = digitalSignature
EOF
openssl x509 -req -days "$DAYS" \
    -in backend.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -extfile backend-ext.cnf -extensions ext \
    -out backend.crt 2>/dev/null
rm backend.csr backend-ext.cnf

echo ""
echo "Certificates written to: $(pwd)"
echo ""
echo "Quick-start config snippet:"
echo "  [tls]"
echo "  cert_file      = \"$(pwd)/proxy.crt\""
echo "  key_file       = \"$(pwd)/proxy.key\""
echo "  client_ca_file = \"$(pwd)/ca.crt\""
echo ""
echo "Test with curl (requires 'backend.internal' in /etc/hosts → 127.0.0.1):"
echo "  curl --cacert $(pwd)/ca.crt \\"
echo "       --cert $(pwd)/client.crt --key $(pwd)/client.key \\"
echo "       https://backend.internal:8443/"
