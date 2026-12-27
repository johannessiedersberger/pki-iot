// Minimal EST server (RFC 7030: cacerts, simpleenroll) as an RA in front of step-ca.
//
// # What this program does
//
// EST ("Enrollment over Secure Transport") is an HTTPS protocol that devices use
// to obtain certificates. This server is a registration authority (RA): it checks
// who is asking and what they are asking for, but does not sign anything itself.
// Signing is done by the certificate authority (CA), step-ca.
//
//	device --HTTPS--> this server --step CLI--> step-ca
//
// It offers two endpoints:
//
//	GET  /.well-known/est/cacerts       returns the CA certificates
//	POST /.well-known/est/simpleenroll  exchanges a CSR for a certificate
//
// A CSR (certificate signing request) contains the device's public key and the
// name it wants, signed with the device's private key. The private key itself
// never leaves the device.
//
// # Go in two minutes
//
// These patterns appear throughout the file:
//
//   - Error handling: Go has no exceptions for ordinary failures. A function that
//     can fail returns an error as its last result, and nil means "no error".
//     Hence the frequent "if err != nil { return ..., err }", which passes the
//     error on to the caller.
//   - ":=" declares a new variable and infers its type; "=" assigns to an
//     existing one. "_" discards a value that is not needed.
//   - "if x, err := f(); err != nil" runs f first and then tests the condition.
//     x and err exist only inside that if statement.
//   - "defer f()" runs f when the surrounding function returns, no matter which
//     return statement is reached. It is used for cleanup, similar to "finally".
//   - "func (s *server) name()" is a method; s plays the role of "this" or "self".
//   - "*T" is a pointer to a T, and "&x" is the address of x. A pointer can be
//     nil (null). Pointers avoid copies and allow changing the original value.
//   - "[]T" is a slice (a growable list), "map[K]V" is a dictionary.
package main

// Everything here is from the Go standard library; there are no third-party
// dependencies. The last part of the path is the name used in the code, so
// "encoding/json" is used as json.Marshal.
import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// prefix is the base path that RFC 7030 prescribes for all EST endpoints.
	prefix = "/.well-known/est/"
	// maxCSRSize limits the request body in bytes. A real CSR is far smaller; the
	// limit keeps clients from filling the server's memory.
	maxCSRSize = 16384
)

// Object identifiers (OIDs) are globally registered numbers that name things in
// certificates and related formats. For example, 2.5.4.3 means "common name".
var (
	// oidCommonName: the CN field of a certificate subject.
	oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}
	// oidSAN: the "subject alternative name" extension, which lists the names a
	// certificate is valid for.
	oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}
	// oidData and oidSignedData: PKCS#7 content types, see certsOnly.
	oidData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

// env returns the environment variable key, or fallback if it is unset or empty.
func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// ---- step-ca client (via the step CLI) ----

// stepCA holds the settings needed to talk to step-ca. Instead of implementing
// the step-ca API, this program runs the official "step" command-line tool.
type stepCA struct {
	// bin:          name or path of the step program
	// url:          address of step-ca
	// root:         file with the root certificate used to verify step-ca
	// passwordFile: file with the password of the "est-ra" provisioner, the
	//               identity that authorizes this server to request certificates
	bin, url, root, passwordFile string
}

// run executes "step" with the given arguments and returns its standard output.
// "args ...string" means that any number of strings can be passed.
//
// No shell is involved: each argument reaches the program exactly as given, so
// special characters in a device name cannot inject other commands.
func (s *stepCA) run(args ...string) (string, error) {
	// The context kills the process if it runs for more than 30 seconds.
	// Calling cancel releases the context's timer once we are done.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Collect normal output and error messages in separate memory buffers.
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, s.bin, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// Run waits for the process and reports an error if its exit code is not 0.
	if err := cmd.Run(); err != nil {
		// %w wraps the original error, so that callers can still inspect it.
		// Including stderr shows why step failed, not just that it did.
		return "", fmt.Errorf("step: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// token creates a short-lived, signed token that permits requesting one
// certificate for exactly this name. step-ca refuses requests without a token.
func (s *stepCA) token(name string) (string, error) {
	return s.run("ca", "token", name, "--san", name, "--provisioner", "est-ra",
		"--password-file", s.passwordFile, "--ca-url", s.url, "--root", s.root)
}

// sign has step-ca issue a certificate for the CSR and returns the leaf, which is
// the device's own certificate (as opposed to the CA certificates above it).
func (s *stepCA) sign(csr *x509.CertificateRequest, name string) (*x509.Certificate, error) {
	// step reads and writes files, so work in a new temporary directory. Every
	// call gets its own directory, which is deleted when the function returns.
	dir, err := os.MkdirTemp("", "est-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	csrPath, crtPath := filepath.Join(dir, "csr.pem"), filepath.Join(dir, "crt.pem")
	// The CSR is held in DER, a binary format. step expects PEM, which is the
	// same data as base64 text between "-----BEGIN ...-----" and "-----END ...-----".
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw})
	// 0o600 is an octal file mode: only the owner may read and write the file.
	if err := os.WriteFile(csrPath, csrPEM, 0o600); err != nil {
		return nil, err
	}
	token, err := s.token(name)
	if err != nil {
		return nil, err
	}
	if _, err := s.run("ca", "sign", csrPath, crtPath, "--token", token,
		"--ca-url", s.url, "--root", s.root); err != nil {
		return nil, err
	}
	// step writes the new certificate first, followed by the intermediate CA.
	// readCerts guarantees at least one entry, so certs[0] always exists.
	certs, err := readCerts(crtPath)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// serverCert obtains a fresh TLS certificate for the EST server itself. Devices
// use it to verify that they are talking to the genuine server. The certificate
// and its private key are written to the files crt and key.
func (s *stepCA) serverCert(crt, key string) (*tls.Certificate, error) {
	token, err := s.token("est-server")
	if err != nil {
		return nil, err
	}
	// Unlike "ca sign", "ca certificate" also generates the private key.
	// --force overwrites the files left over from the previous run or renewal.
	if _, err := s.run("ca", "certificate", "est-server", crt, key, "--token", token,
		"--ca-url", s.url, "--root", s.root, "--force"); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		return nil, err
	}
	// Returning the address of a local variable is safe in Go: the value stays
	// alive for as long as something refers to it.
	return &cert, nil
}

// ---- certificates and CSRs ----

// readCerts reads all certificates from a PEM file; it returns at least one.
func readCerts(path string) ([]*x509.Certificate, error) {
	rest, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	// A PEM file can contain several blocks. pem.Decode returns the first block
	// and the remaining data; "for" without a condition loops until "break".
	for {
		var block *pem.Block
		// A nil block means that there are no further PEM blocks.
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		// Skip other content, such as private keys.
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no certificates found", path)
	}
	return certs, nil
}

// certsOnly encodes certificates as a degenerate PKCS#7 SignedData (RFC 5652,
// no content and no signers), the response format required by EST.
//
// PKCS#7 is normally a container for signed messages. EST uses it only as an
// envelope for a list of certificates, so the message and signature parts stay
// empty. The Go standard library has no PKCS#7 support, but it can encode ASN.1,
// the data description language that PKCS#7 is defined in.
//
// The types below mirror the ASN.1 definitions in the RFC. The encoder writes the
// fields in the order they are declared, so their order must not be changed. The
// text in backquotes is a "struct tag", an instruction to the encoder:
//
//   - set: encode the list as an ASN.1 SET instead of a SEQUENCE
//   - explicit,tag:0: wrap the field in an additional element marked [0]
func certsOnly(certs []*x509.Certificate) ([]byte, error) {
	// contentInfo describes the message being signed. There is none, so only its
	// type is given.
	type contentInfo struct {
		ContentType asn1.ObjectIdentifier
	}
	type signedData struct {
		Version          int
		DigestAlgorithms []asn1.RawValue `asn1:"set"`
		ContentInfo      contentInfo
		Certificates     asn1.RawValue
		SignerInfos      []asn1.RawValue `asn1:"set"`
	}
	// outer is the envelope that states "this is SignedData".
	type outer struct {
		ContentType asn1.ObjectIdentifier
		Content     signedData `asn1:"explicit,tag:0"`
	}
	// Certificates are already ASN.1-encoded (c.Raw), so joining their bytes is
	// enough. "range" yields index and value; the index is not needed here.
	// "c.Raw..." appends the individual bytes of c.Raw.
	var raw []byte
	for _, c := range certs {
		raw = append(raw, c.Raw...)
	}
	return asn1.Marshal(outer{oidSignedData, signedData{
		Version: 1,
		// Empty lists: no signature, hence no algorithms and no signers.
		DigestAlgorithms: []asn1.RawValue{},
		ContentInfo:      contentInfo{oidData},
		// RawValue sets the ASN.1 header by hand. The RFC marks the certificate
		// list with the context-specific tag [0]; IsCompound says that it
		// contains further elements.
		Certificates: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: raw},
		SignerInfos:  []asn1.RawValue{},
	}})
}

// parseCSR decodes a base64 DER CSR and checks that it is self-signed correctly
// and requests exactly CN=name and SAN DNS:name, nothing else.
//
// This is the central security check. The CSR comes from the device and could ask
// for any name. Without the check, sensor-001 could obtain a certificate for
// "backend" and read the telemetry of all devices.
func parseCSR(body []byte, name string) (*x509.CertificateRequest, error) {
	// Clients usually break base64 into lines. Fields splits the text at all
	// whitespace and Join puts it back together without any.
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	// The CSR is signed with the private key that belongs to the public key inside
	// it. A valid signature proves that the sender owns that private key.
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	// The subject must consist of the common name only, with the expected value.
	// The length is checked first: "||" stops at the first true condition, so
	// subject[0] is never accessed on an empty list.
	subject := csr.Subject.Names
	if len(subject) != 1 || !subject[0].Type.Equal(oidCommonName) || subject[0].Value != name {
		return nil, errors.New("subject mismatch")
	}
	// Compare the raw extension: crypto/x509 silently skips SAN types it does not
	// know (e.g. otherName), so checking csr.DNSNames alone would let them through.
	//
	// "want" is the encoding of a SAN list with a single entry of type DNS name,
	// which has tag number 2.
	want, err := asn1.Marshal([]asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)},
	})
	if err != nil {
		return nil, err
	}
	// Every SAN extension must match. Counting them rejects CSRs that have none
	// as well as CSRs that have more than one.
	sans := 0
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(oidSAN) {
			continue
		}
		sans++
		if !bytes.Equal(ext.Value, want) {
			return nil, errors.New("SAN mismatch")
		}
	}
	if sans != 1 {
		return nil, errors.New("exactly one SAN extension required")
	}
	return csr, nil
}

// ---- device store ----

// device is one entry in devices.json, which maps device names to entries:
//
//	{"sensor-001": {"hash": "ab12...", "expires": 1767225600, "used": false}}
//
// The struct tags in backquotes give the field names in the JSON file. The fields
// start with a capital letter because Go only lets other packages, such as
// encoding/json, access capitalized ("exported") names.
type device struct {
	// Hash is the SHA-256 hash of the one-time password as hexadecimal text. The
	// password itself is not stored.
	Hash string `json:"hash"`
	// Expires is the end of validity as a Unix timestamp (seconds since 1970).
	Expires int64 `json:"expires"`
	// Used is set after a successful enrollment and blocks any further one.
	Used bool `json:"used"`
}

// accepts reports whether the password is correct, unused and not expired.
func (d *device) accepts(password string) bool {
	// Sum256 returns a fixed-size array; sum[:] turns it into a slice.
	sum := sha256.Sum256([]byte(password))
	// An ordinary comparison stops at the first difference, so its duration could
	// reveal how much of the value was right. ConstantTimeCompare always takes
	// the same time for inputs of equal length. It returns 1 if they are equal.
	match := subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(d.Hash)) == 1
	return match && !d.Used && time.Now().Unix() <= d.Expires
}

// loadDevices reads devices.json. The map holds pointers (*device), so changing
// an entry changes the map's content directly.
func loadDevices(path string) (map[string]*device, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Unmarshal parses the JSON and fills the variable whose address it is given.
	var devices map[string]*device
	return devices, json.Unmarshal(data, &devices)
}

// saveDevices replaces the file atomically: it writes a temporary file and then
// renames it over the old one. If the program crashes in between, the old file is
// still intact; a half-written devices.json cannot occur.
func saveDevices(path string, devices map[string]*device) error {
	data, err := json.Marshal(devices)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---- HTTP ----

// server contains everything the HTTP handlers need.
type server struct {
	// Go handles requests concurrently. The mutex is a lock that only one request
	// can hold at a time. Without it, two simultaneous requests could both see the
	// password as unused, and both would receive a certificate.
	mu          sync.Mutex // serializes enrollment so a password is used only once
	devicesPath string
	chainPath   string
	// sign is a function stored in a field. In production it is stepCA.sign; the
	// tests replace it with a fake, so they need no running CA.
	sign func(*x509.CertificateRequest, string) (*x509.Certificate, error)
}

// handler maps methods and paths to the functions that handle them. The router
// ("mux") answers other paths with 404 and wrong methods with 405 by itself.
func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+prefix+"cacerts", s.cacerts)
	mux.HandleFunc("POST "+prefix+"simpleenroll", s.simpleenroll)
	return mux
}

// cacerts returns the CA certificates (intermediate and root). They are public,
// so no login is required.
//
// Every handler has this signature: the response is written to w, and the request
// is read from r (here "_", because this handler does not need it).
func (s *server) cacerts(w http.ResponseWriter, _ *http.Request) {
	certs, err := readCerts(s.chainPath)
	if err != nil {
		internalError(w, err)
		return
	}
	replyCerts(w, certs)
}

// simpleenroll issues a certificate to a device. The device logs in with HTTP
// Basic authentication (device name and one-time password) and sends its CSR as
// base64 in the request body.
//
// Possible responses:
//
//	200  the new certificate
//	400  invalid CSR
//	401  login missing, wrong, expired or already used
//	500  internal error, e.g. devices.json is not readable
//	502  step-ca did not issue the certificate
func (s *server) simpleenroll(w http.ResponseWriter, r *http.Request) {
	name, password, ok := r.BasicAuth()
	if !ok {
		unauthorized(w)
		return
	}
	// Read before taking the lock so a slow client cannot block others.
	// MaxBytesReader aborts with an error once the size limit is exceeded. The
	// error is kept for later, so that a wrong password is reported first.
	body, bodyErr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCSRSize))

	cert, ok := s.enroll(w, name, password, body, bodyErr)
	if !ok {
		return
	}
	log.Println("enrolled", name)
	// The response format is a list, here with a single certificate.
	replyCerts(w, []*x509.Certificate{cert})
}

// enroll authenticates the device and issues its certificate. If it returns
// false, the error response has already been written.
//
// It is separate from simpleenroll so that the lock is held only for this part
// and is already released while the response is sent.
func (s *server) enroll(w http.ResponseWriter, name, password string, body []byte, bodyErr error) (*x509.Certificate, bool) {
	// Wait until no other enrollment is running. "defer" makes sure that the lock
	// is released at every one of the return statements below.
	s.mu.Lock()
	defer s.mu.Unlock()

	// Step 1: check the login. The file is read anew for each request, so changes
	// to it take effect without a restart.
	devices, err := loadDevices(s.devicesPath)
	if err != nil {
		internalError(w, err)
		return nil, false
	}
	// Looking up an unknown name yields nil rather than an error. The response is
	// the same in all cases and does not reveal which device names exist.
	dev := devices[name]
	if dev == nil || !dev.accepts(password) {
		unauthorized(w)
		return nil, false
	}
	// Step 2: check the CSR, provided that the body could be read. Either error
	// ends up in err and is handled once below.
	var csr *x509.CertificateRequest
	if err = bodyErr; err == nil {
		csr, err = parseCSR(body, name)
	}
	if err != nil {
		// Details go to the log only; the client gets a general message.
		log.Printf("invalid CSR from %s: %v", name, err)
		http.Error(w, "invalid CSR", http.StatusBadRequest)
		return nil, false
	}
	// Step 3: have step-ca issue the certificate.
	cert, err := s.sign(csr, name)
	if err != nil {
		log.Println("step-ca error:", err)
		http.Error(w, "CA error", http.StatusBadGateway)
		return nil, false
	}
	// Step 4: invalidate the password. This happens only after success, so a
	// device can try again after an error. If saving fails, the certificate is
	// withheld, because the password would still be valid.
	dev.Used = true
	if err := saveDevices(s.devicesPath, devices); err != nil {
		internalError(w, err)
		return nil, false
	}
	return cert, true
}

// replyCerts sends certificates in the format defined by EST: PKCS#7 as base64.
// Without an explicit status code, Go responds with 200 OK.
func replyCerts(w http.ResponseWriter, certs []*x509.Certificate) {
	der, err := certsOnly(certs)
	if err != nil {
		internalError(w, err)
		return
	}
	// Headers must be set before the first Write, which sends them.
	w.Header().Set("Content-Type", "application/pkcs7-mime; smime-type=certs-only")
	w.Header().Set("Content-Transfer-Encoding", "base64")
	w.Write(wrapBase64(der))
}

// wrapBase64 encodes data as base64 with MIME line lengths (76 characters).
// Base64 turns 3 bytes into 4 characters, so 57 bytes fill exactly one line.
func wrapBase64(data []byte) []byte {
	var out bytes.Buffer
	// Each pass encodes the first n bytes and then cuts them off.
	for len(data) > 0 {
		n := min(57, len(data))
		out.WriteString(base64.StdEncoding.EncodeToString(data[:n]))
		out.WriteByte('\n')
		data = data[n:]
	}
	return out.Bytes()
}

// unauthorized responds with 401. The WWW-Authenticate header is mandatory for
// this status and tells the client to log in with HTTP Basic authentication.
func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="est"`)
	w.WriteHeader(http.StatusUnauthorized)
}

// internalError logs the cause and responds with a general 500 error, so that no
// internal details (such as file paths) reach the client.
func internalError(w http.ResponseWriter, err error) {
	log.Println("internal error:", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

// main is where the program starts. It reads the configuration, obtains the
// server's own certificate, starts the renewal and then serves requests.
func main() {
	// Configuration comes from environment variables. The defaults match the
	// volumes and host names in docker-compose.yml.
	ra, trust := env("RA_DIR", "/ra"), env("TRUST_DIR", "/trust")
	ca := &stepCA{
		bin:          env("STEP_BIN", "step"),
		url:          env("CA_URL", "https://step-ca:9000"),
		root:         filepath.Join(trust, "root.crt"),
		passwordFile: filepath.Join(ra, "provisioner.pw"),
	}

	// current holds the TLS certificate in use. The renewal replaces it while
	// requests are reading it at the same time; the atomic pointer makes that
	// safe without a lock.
	var current atomic.Pointer[tls.Certificate]
	// refresh is a function stored in a variable. It can use the variables around
	// it (ca, ra, current). If it fails, the previous certificate stays in use.
	refresh := func() error {
		cert, err := ca.serverCert(filepath.Join(ra, "server.crt"), filepath.Join(ra, "server.key"))
		if err == nil {
			current.Store(cert)
		}
		return err
	}
	// When the containers start together, step-ca may not be ready yet. Try up to
	// 30 times, 2 seconds apart. The loop has no end condition between the
	// semicolons; it ends with "break" or with log.Fatal.
	for attempt := 1; ; attempt++ {
		err := refresh()
		if err == nil {
			break
		}
		if attempt == 30 {
			// log.Fatal logs the message and exits the program with code 1.
			// Docker then restarts it ("restart: on-failure").
			log.Fatal("step-ca not reachable: ", err)
		}
		log.Println("waiting for step-ca:", err)
		time.Sleep(2 * time.Second)
	}
	// "go" starts the function in the background, as a goroutine (a lightweight
	// thread). time.Tick sends a signal every 8 hours, and the loop body runs once
	// for each. Certificates are valid for 24 hours by default, so one failed
	// renewal does no harm: the next attempt comes in time.
	go func() {
		for range time.Tick(8 * time.Hour) {
			if err := refresh(); err != nil {
				log.Println("renewal failed:", err)
			}
		}
	}()

	est := &server{
		devicesPath: filepath.Join(ra, "devices.json"),
		chainPath:   filepath.Join(trust, "chain.crt"),
		// No parentheses: this passes the method itself instead of calling it.
		sign: ca.sign,
	}
	srv := &http.Server{
		// No host before the colon: listen on all network interfaces.
		Addr:    ":" + env("PORT", "8443"),
		Handler: est.handler(),
		// The timeouts keep slow or idle clients from holding connections open.
		ReadTimeout: 20 * time.Second,
		IdleTimeout: 60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Called for each new connection, so a renewed certificate is used
			// immediately, without a restart.
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return current.Load(), nil
			},
		},
	}
	log.Println("listening on", srv.Addr)
	// ListenAndServeTLS blocks and returns only if there is an error. The two
	// empty strings would be certificate files; GetCertificate replaces them.
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
