#!/bin/sh
set -eu
export STEPPATH=/home/step
[ -f /ra/.initialized ] && exit 0

rand() { head -c 24 /dev/urandom | base64 | tr -d '/+='; }
rand > /tmp/ca.pw
rand > /ra/provisioner.pw

step ca init --deployment-type standalone --name "IoT Mini PKI" \
  --dns step-ca --address :9000 --provisioner est-ra \
  --password-file /tmp/ca.pw --provisioner-password-file /ra/provisioner.pw
cp /tmp/ca.pw $STEPPATH/secrets/password
mv $STEPPATH/secrets/root_ca_key /root-secret/

cp $STEPPATH/certs/root_ca.crt /trust/root.crt
cp $STEPPATH/certs/intermediate_ca.crt /trust/intermediate.crt
cat /trust/intermediate.crt /trust/root.crt > /trust/chain.crt

leaf() { # name, target dir (30 days)
  step certificate create "$1" "$2/tls.crt" "$2/tls.key" --profile leaf --bundle \
    --ca $STEPPATH/certs/intermediate_ca.crt --ca-key $STEPPATH/secrets/intermediate_ca_key \
    --ca-password-file /tmp/ca.pw --san "$1" --not-after 720h --no-password --insecure
  cp /trust/chain.crt "$2/ca.crt"
}
leaf mosquitto /broker
leaf backend /backend

# one-time password for sensor-001, valid for 1 hour; the server stores only the hash
PW=$(rand)
printf '%s' "$PW" > /bootstrap/sensor-001.pw
HASH=$(printf '%s' "$PW" | sha256sum | cut -d' ' -f1)
printf '{"sensor-001":{"hash":"%s","expires":%s,"used":false}}\n' "$HASH" $(($(date +%s)+3600)) > /ra/devices.json

chown -R 1000:1000 $STEPPATH
chown -R 1883:1883 /broker
touch /ra/.initialized
