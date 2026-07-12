#!/bin/bash
# Create private key and CSR for the shared Clarion gateway certificate.
# Run on the nginx host (e.g. 192.168.30.2).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/clarion-san.cnf"
OUTPUT_DIR="${1:-${SCRIPT_DIR}}"

KEY_FILE="${OUTPUT_DIR}/clarion.key"
CSR_FILE="${OUTPUT_DIR}/clarion.csr"

if [ ! -f "$CONFIG_FILE" ]; then
    echo "Error: OpenSSL config not found at $CONFIG_FILE" >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"
chmod 700 "$OUTPUT_DIR" 2>/dev/null || true

echo "Creating private key and CSR for shared Clarion gateway cert..."
echo "  Key: $KEY_FILE"
echo "  CSR: $CSR_FILE"

openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$KEY_FILE" \
    -out "$CSR_FILE" \
    -config "$CONFIG_FILE" \
    -extensions v3_req

chmod 600 "$KEY_FILE"
chmod 644 "$CSR_FILE"

echo "Done."
