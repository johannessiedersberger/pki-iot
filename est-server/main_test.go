// Tests for the EST server. They need neither network nor step-ca.
//
// How testing works in Go: "go test" finds files ending in _test.go and runs every
// function named Test... in them. These files are not part of the built program.
// The parameter t controls the test: t.Fatal marks it as failed and stops it.
// There are no built-in assertions; tests use ordinary if statements.
//
// To run the tests without installing Go, from the root of the repository:
//
//	docker run --rm -v "$PWD/est-server:/src:ro" -w /src golang:1.26-alpine go test ./...
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// id is the device name used in the tests.
const id = "sensor-001"

// ---- helpers ----

// newKey generates a private key of the same type that the devices use (P-256).
func newKey(t *testing.T) *ecdsa.PrivateKey {
	// Helper makes failures point to the line that called this function.
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// csrB64 creates a CSR with the given content, signs it with a new key and returns
// it as base64, just as a device would send it.
func csrB64(t *testing.T, tmpl x509.CertificateRequest) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &tmpl, newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return string(wrapBase64(der))
}

// validCSR returns a CSR that the server must accept.
func validCSR(t *testing.T) string {
	return csrB64(t, x509.CertificateRequest{Subject: pkix.Name{CommonName: id}, DNSNames: []string{id}})
}

// ---- tests ----

// TestParseCSR checks that only a CSR for exactly the device's own name is
// accepted. All other cases are attempts to obtain something else.
func TestParseCSR(t *testing.T) {
	// SAN with the right DNS name plus an otherName, which crypto/x509 ignores.
	// Tag 2 is a DNS name and tag 0 an otherName. The bytes are a minimal
	// otherName: an identifier (06 01 2a) and an empty value (a0 02 05 00).
	hidden, err := asn1.Marshal([]asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(id)},
		{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{0x06, 0x01, 0x2a, 0xa0, 0x02, 0x05, 0x00}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cn := pkix.Name{CommonName: id}
	// Take a valid CSR and flip one bit in the last byte. The signature is at the
	// end, so the CSR is still readable but its signature is wrong.
	tampered, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(validCSR(t), "\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	tampered[len(tampered)-1] ^= 1

	// A "table-driven test", which is common in Go: the cases are data, and a
	// single loop checks them all. The key is the name of the case, body is the
	// input, and ok says whether it should be accepted.
	tests := map[string]struct {
		body string
		ok   bool
	}{
		"valid":         {validCSR(t), true},
		"not base64":    {"%%%", false},
		"empty":         {"", false},
		"bad signature": {base64.StdEncoding.EncodeToString(tampered), false},
		"wrong CN":      {csrB64(t, x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}, DNSNames: []string{id}}), false},
		"extra subject": {csrB64(t, x509.CertificateRequest{Subject: pkix.Name{CommonName: id, Organization: []string{"x"}}, DNSNames: []string{id}}), false},
		"no SAN":        {csrB64(t, x509.CertificateRequest{Subject: cn}), false},
		"wrong SAN":     {csrB64(t, x509.CertificateRequest{Subject: cn, DNSNames: []string{"backend"}}), false},
		"extra SAN":     {csrB64(t, x509.CertificateRequest{Subject: cn, DNSNames: []string{id, "backend"}}), false},
		"hidden SAN": {csrB64(t, x509.CertificateRequest{Subject: cn,
			ExtraExtensions: []pkix.Extension{{Id: oidSAN, Value: hidden}}}), false},
	}
	for name, tc := range tests {
		// Run executes each case as a separate subtest with its own name, so a
		// failure shows which case is affected and the others still run.
		t.Run(name, func(t *testing.T) {
			// (err == nil) is true if the CSR was accepted.
			if _, err := parseCSR([]byte(tc.body), id); (err == nil) != tc.ok {
				t.Fatalf("ok = %v, err = %v", tc.ok, err)
			}
		})
	}
}

// TestSimpleEnroll sends requests to the simpleenroll endpoint and checks the
// status codes, in particular that a password works exactly once.
func TestSimpleEnroll(t *testing.T) {
	// Create a certificate for the fake CA to return. Passing tmpl twice makes it
	// self-signed: it is both the certificate and its own issuer.
	key := newKey(t)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: id}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}

	// The fake sign function replaces step-ca. It reads signErr on every call, so
	// the test can simulate a CA failure by setting that variable.
	var signErr error
	s := &server{
		// TempDir is deleted automatically at the end of the test.
		devicesPath: filepath.Join(t.TempDir(), "devices.json"),
		sign: func(*x509.CertificateRequest, string) (*x509.Certificate, error) {
			return cert, signErr
		},
	}
	// Two devices with the password "pw": one valid, one expired since 1970.
	sum := sha256.Sum256([]byte("pw"))
	hash := hex.EncodeToString(sum[:])
	future := time.Now().Add(time.Hour).Unix()
	if err := saveDevices(s.devicesPath, map[string]*device{
		id:        {Hash: hash, Expires: future},
		"expired": {Hash: hash, Expires: 1},
	}); err != nil {
		t.Fatal(err)
	}
	// post sends one request and checks the status code. The recorder stores the
	// response in memory, so no real network connection is needed. An empty user
	// means: send no login.
	post := func(user, pw, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, prefix+"simpleenroll", strings.NewReader(body))
		if user != "" {
			r.SetBasicAuth(user, pw)
		}
		w := httptest.NewRecorder()
		s.handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("status = %d, want %d", w.Code, want)
		}
	}

	// The order matters from here on: all requests share the same devices.json.
	csr := validCSR(t)
	// Login missing, wrong password, unknown device, expired password.
	post("", "", csr, 401)
	post(id, "wrong", csr, 401)
	post("unknown", "pw", csr, 401)
	post("expired", "pw", csr, 401)
	// Failed attempts must not consume the one-time password.
	post(id, "pw", "garbage", 400)
	post(id, "pw", strings.Repeat("A", maxCSRSize+1), 400)
	signErr = errors.New("CA down")
	post(id, "pw", csr, 502)
	signErr = nil
	// The first success consumes the password; using it again is rejected.
	post(id, "pw", csr, 200)
	post(id, "pw", csr, 401)
}
