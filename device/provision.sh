#!/bin/sh
set -eu
umask 077
ID=${DEVICE_ID:?}
D=${DATA_DIR:-/data}
[ -s "$D/tls.key" ] && [ -s "$D/csr.b64" ] && exit 0
openssl ecparam -name prime256v1 -genkey -noout -out "$D/tls.key"
openssl req -new -key "$D/tls.key" -subj "/CN=$ID" \
  -addext "subjectAltName=DNS:$ID" -outform DER | base64 > "$D/csr.b64"
echo "provisioned $ID (offline)"
