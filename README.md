# IoT Mini PKI

A small public key infrastructure for IoT devices: a device obtains a certificate via
EST (RFC 7030) and uses it to send telemetry over MQTT with mTLS. 

## Quick start

| Action | Command |
|---|---|
| Start | `docker compose up --build` |
| Check that it works | `docker compose logs -f backend` shows `devices/sensor-001/telemetry {...}` |
| Reset | `docker compose down -v` (deletes all keys and certificates) |

## Architecture

![Architecture: the device obtains a certificate from step-ca through est-server and sends telemetry to the backend through mosquitto](docs/architecture.svg)

The arrows show the direction in which data flows. The letters A to F give the order
during operation and are explained under [How it works](#how-it-works).

Only `est-server` is connected to both networks. Devices therefore never reach the CA
directly, only through the checks in the EST server.

| Service | Purpose |
|---|---|
| `pki-init` | Creates the CA, certificates and one-time password, then exits |
| `step-ca` | Certificate authority (CA), signs the certificates |
| `est-server` | Registration authority (RA), checks the device and CSR before signing |
| `provision` | Creates the device key and CSR, then exits |
| `device` | Simulated device, obtains its certificate and sends telemetry |
| `mosquitto` | MQTT broker, only accepts clients with a valid certificate |
| `backend` | Receives the telemetry of all devices and prints it |

### Certificates

The root CA signs the intermediate CA, which in turn signs all other certificates:

| Certificate | Signed by | Validity | Renewal |
|---|---|---|---|
| `est-server` | Intermediate CA | 24 hours | every 8 hours |
| `sensor-001` | Intermediate CA | 24 hours | none |
| `mosquitto` | Intermediate CA | 30 days | none |
| `backend` | Intermediate CA | 30 days | none |

All participants trust the root CA. During operation, only the intermediate CA is used
for signing, so `step-ca` does not need the root key.

## How it works

Steps 1 to 3 prepare everything. Step 4 corresponds to arrows A to D in the image, and
step 5 to arrows E and F.

### 1. Set up the PKI (`pki-init`)

[`init/init.sh`](init/init.sh) runs before `step-ca`, `est-server` and `mosquitto`. If
`/ra/.initialized` already exists, it exits immediately. Otherwise:

1. It generates random passwords for the CA keys and for the `est-ra` provisioner. The
   EST server uses this provisioner to authenticate to `step-ca`.
2. It creates the root CA and intermediate CA, and moves the root key to the
   `root-secret` volume, which no other service mounts.
3. It places the public CA certificates in the `trust` volume.
4. It issues the certificates for `mosquitto` and `backend`.
5. It generates the one-time password for `sensor-001`, valid for 1 hour. The device
   receives the password, the EST server only its SHA-256 hash (`devices.json`).

### 2. Prepare the device (`provision`)

[`device/provision.sh`](device/provision.sh) simulates the manufacturing of the device
and runs without any network access:

1. It generates the private key (P-256) as `tls.key`.
2. It uses the key to create a certificate signing request (CSR) with the device name
   as CN and SAN, and stores it as `csr.b64`.

The CSR contains only the public key. The private key never leaves the device. If both
files already exist, they are left unchanged.

### 3. Start the EST server (`est-server`)

[`est-server/main.go`](est-server/main.go) first obtains its own TLS certificate from
`step-ca`. If the CA is not ready yet, it tries up to 30 times, 2 seconds apart. It then
offers two endpoints:

| Endpoint | Purpose | Authentication |
|---|---|---|
| `GET /.well-known/est/cacerts` | Retrieve the CA certificates | none |
| `POST /.well-known/est/simpleenroll` | Submit a CSR, receive a certificate | name and one-time password |

### 4. Obtain a certificate (`device` → `est-server` → `step-ca`)

If the device has no certificate yet, [`device/enroll.sh`](device/enroll.sh) sends the
CSR to `simpleenroll`. It verifies the server against the root CA. The EST server then
proceeds as follows:

1. **Check the login:** the password must be correct, unused and not expired. Otherwise
   it responds with `401`.
2. **Check the CSR:** the signature must be valid, and the CSR may contain only the
   device's own name. Otherwise it responds with `400`. This prevents `sensor-001` from
   obtaining a certificate for `backend`.
3. **Request the signature:** `step-ca` issues the certificate. If this fails, the EST
   server responds with `502`, and the password remains valid.
4. **Invalidate the password:** it is marked as used only after success.

The device unpacks the response, appends the intermediate certificate and stores the
result as `tls.crt`. This step is skipped after a restart.

### 5. Send telemetry (`device` → `mosquitto` → `backend`)

Every 5 seconds, the device sends a simulated temperature (20 to 24) to
`devices/sensor-001/telemetry`. With mTLS, both sides authenticate: the device verifies
the broker's certificate, and the broker verifies the device's.

The broker uses the certificate's CN as the username. The rules in
[`mosquitto/acl`](mosquitto/acl) define who may do what:

| User | Permission |
|---|---|
| Device | Write, only to `devices/<own name>/telemetry` |
| `backend` | Read from `devices/+/telemetry` (all devices) |

`backend` subscribes to the telemetry of all devices and prints it to its log.

## Volumes

| Volume | Content | Used by |
|---|---|---|
| `root-secret` | Private key of the root CA | `pki-init` |
| `ca-data` | CA configuration and intermediate key | `pki-init`, `step-ca` |
| `trust` | Public CA certificates | `pki-init`, `est-server`, `device` |
| `ra-data` | Provisioner password, `devices.json`, server certificate | `pki-init`, `est-server` |
| `bootstrap` | One-time password in plain text | `pki-init`, `device` |
| `device-data` | Device key, CSR, device certificate | `provision`, `device` |
| `broker-certs` | Certificate and key of the broker | `pki-init`, `mosquitto` |
| `backend-certs` | Certificate and key of the backend | `pki-init`, `backend` |

## Tests

The EST server tests run without a local Go installation:

```sh
docker run --rm -v "$PWD/est-server:/src:ro" -w /src golang:1.26-alpine go test ./...
```

## Limitations

- The EST server supports only `cacerts` and `simpleenroll`.
- The device certificate is valid for 24 hours and is not renewed. Reset after that.
- The broker and backend certificates are valid for 30 days and are not renewed.
- The one-time password is valid for 1 hour. After that, enrollment is no longer
  possible without a reset.
- The root key is stored only in the `root-secret` volume, not offline or in an HSM.
