#!/bin/sh
set -eu
ID=${DEVICE_ID:?}
EST=${EST_URL:-https://est-server:8443/.well-known/est}
D=${DATA_DIR:-/data}
T=${TRUST_DIR:-/trust}

if [ ! -s "$D/tls.crt" ]; then
  curl -fsS --retry 15 --retry-delay 2 --retry-connrefused --cacert "$T/root.crt" \
    -u "$ID:$(cat ${BOOTSTRAP_DIR:-/bootstrap}/$ID.pw)" \
    -H "Content-Type: application/pkcs10" -H "Content-Transfer-Encoding: base64" \
    --data-binary @"$D/csr.b64" "$EST/simpleenroll" -o "$D/resp.b64"
  base64 -d "$D/resp.b64" | openssl pkcs7 -inform DER -print_certs -out "$D/leaf.crt"
  cat "$D/leaf.crt" "$T/intermediate.crt" > "$D/tls.crt"
  echo "enrolled $ID"
fi
[ "${ENROLL_ONLY:-0}" = 1 ] && exit 0

while true; do
  mosquitto_pub -h mosquitto -p 8883 --cafile "$T/chain.crt" --cert "$D/tls.crt" --key "$D/tls.key" \
    -t "devices/$ID/telemetry" -m "{\"temp\": $((20 + $(date +%s) % 5))}"
  sleep 5
done
