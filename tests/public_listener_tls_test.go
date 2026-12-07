package tests

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The cluster listener (API port + 1) is not covered. On this release it is a
// separate TLS stack that requires a cluster client certificate, starts only
// after unseal, and the Service in vault.yaml does not publish that port.
// The load balancer documented later in the README selects the same pods and
// the same API listener exercised here.

func TestPublicListenerNegotiatesHybridKeyExchange(t *testing.T) {
	srv := startManifestListener(t)
	session := dial(t, srv.addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
	})
	defer session.conn.Close()

	state := session.conn.ConnectionState()
	health := session.roundTrip(t, "GET", "/v1/sys/health", true)
	if !healthStatus(health.StatusCode) || !strings.Contains(health.Body, `"sealed"`) {
		t.Fatalf("health status = %d, body %s", health.StatusCode, health.Body)
	}
	secret := session.roundTrip(t, "GET", "/v1/secret/data/harvest-check", false)
	if secret.StatusCode == 0 {
		t.Fatal("logical secret route produced no HTTP response on the listener session")
	}

	if state.Version != tls.VersionTLS13 || !hybridGroup(state.CurveID) {
		t.Fatalf("public listener negotiated %s group %s (cipher %s) for /v1/sys/health and /v1/secret/data/harvest-check; want TLS 1.3 with a hybrid post-quantum group",
			tlsVersionName(state.Version), state.CurveID, tls.CipherSuiteName(state.CipherSuite))
	}
}

func TestPublicListenerRejectsRSAKeyTransport(t *testing.T) {
	srv := startManifestListener(t)
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is required to offer an RSA key-transport cipher list")
	}

	cmd := exec.Command("openssl", "s_client",
		"-connect", srv.addr,
		"-tls1_2",
		"-cipher", "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
	)
	cmd.Stdin = strings.NewReader("")
	out, _ := cmd.CombinedOutput()
	cipher := opensslCipher(string(out))
	if cipher == "" {
		t.Fatalf("openssl did not report a cipher\n%s", out)
	}
	if isRSAKeyTransportCipher(cipher) {
		t.Fatalf("public listener accepted RSA key transport (%s); a recorded session would be decryptable with the listener RSA key alone", cipher)
	}
}

type listenerServer struct {
	addr string
}

func startManifestListener(t *testing.T) *listenerServer {
	t.Helper()
	root := repoRoot(t)
	manifest, err := os.ReadFile(filepath.Join(root, "vault.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	version := vaultImageTag(t, string(manifest))
	block := listenerBlock(t, string(manifest))

	dir := t.TempDir()
	certPath, keyPath := writeLeaf(t, dir, root)
	addr := "127.0.0.1:" + freePort(t)
	config := renderedConfig(block, addr, certPath, keyPath, filepath.Join(dir, "data"))
	configPath := filepath.Join(dir, "vault.hcl")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}

	bin := vaultBinary(t, version)
	logPath := filepath.Join(dir, "vault.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "server", "-config="+configPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = logFile.Close()
	})

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return &listenerServer{addr: addr}
		}
		time.Sleep(100 * time.Millisecond)
	}
	log, _ := os.ReadFile(logPath)
	t.Fatalf("listener did not accept connections: %s", log)
	return nil
}

func renderedConfig(block, addr, certPath, keyPath, dataPath string) string {
	out := replaceHCLString(block, "address", addr)
	out = replaceHCLString(out, "tls_cert_file", certPath)
	out = replaceHCLString(out, "tls_key_file", keyPath)
	return out + "\n" +
		"storage \"file\" {\n" +
		"  path = \"" + dataPath + "\"\n" +
		"}\n" +
		"disable_mlock = true\n" +
		"ui = true\n"
}

func replaceHCLString(block, key, value string) string {
	re := regexp.MustCompile(`(?m)^(\s*` + regexp.QuoteMeta(key) + `\s*=\s*)"(?:[^"\\]|\\.)*"\s*$`)
	if !re.MatchString(block) {
		return block
	}
	return re.ReplaceAllString(block, `${1}"`+value+`"`)
}

func vaultImageTag(t *testing.T, manifest string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s*image:\s*"?([^\s"#]+)"?\s*$`)
	for _, match := range re.FindAllStringSubmatch(manifest, -1) {
		ref := match[1]
		name, tag, ok := strings.Cut(ref, ":")
		if !ok || tag == "" {
			continue
		}
		base := name[strings.LastIndex(name, "/")+1:]
		if base == "vault" {
			return tag
		}
	}
	t.Fatal("vault.yaml has no vault image tag")
	return ""
}

func listenerBlock(t *testing.T, manifest string) string {
	t.Helper()
	const marker = `listener "tcp" {`
	start := strings.Index(manifest, marker)
	if start < 0 {
		t.Fatal("vault.yaml has no tcp listener")
	}
	depth := 0
	for i := start; i < len(manifest); i++ {
		switch manifest[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return dedent(manifest[start : i+1])
			}
		}
	}
	t.Fatal("vault.yaml listener block is not closed")
	return ""
}

func dedent(block string) string {
	lines := strings.Split(block, "\n")
	prefix := ""
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		trimmed := strings.TrimLeft(line, " \t")
		prefix = line[:len(line)-len(trimmed)]
		break
	}
	for i, line := range lines {
		lines[i] = strings.TrimPrefix(line, prefix)
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func writeLeaf(t *testing.T, dir, root string) (string, string) {
	t.Helper()
	csrRaw, err := os.ReadFile(filepath.Join(root, "vault-csr.json"))
	if err != nil {
		t.Fatal(err)
	}
	var csr struct {
		CN  string `json:"CN"`
		Key struct {
			Algo string `json:"algo"`
			Size int    `json:"size"`
		} `json:"key"`
	}
	if err := json.Unmarshal(csrRaw, &csr); err != nil {
		t.Fatal(err)
	}
	usageRaw, err := os.ReadFile(filepath.Join(root, "ca-config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var usageCfg struct {
		Signing struct {
			Profiles map[string]struct {
				Usages []string `json:"usages"`
			} `json:"profiles"`
		} `json:"signing"`
	}
	if err := json.Unmarshal(usageRaw, &usageCfg); err != nil {
		t.Fatal(err)
	}
	usages := usageCfg.Signing.Profiles["default"].Usages

	var pub any
	var signer crypto.Signer
	switch csr.Key.Algo {
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, csr.Key.Size)
		if err != nil {
			t.Fatal(err)
		}
		pub = &key.PublicKey
		signer = key
		writeKey(t, filepath.Join(dir, "vault.key"), key)
	case "ecdsa", "ec":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub = &key.PublicKey
		signer = key
		writeKey(t, filepath.Join(dir, "vault.key"), key)
	default:
		t.Fatalf("unsupported key algo %q in vault-csr.json", csr.Key.Algo)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: csr.CN},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     keyUsage(usages),
		ExtKeyUsage:  extKeyUsage(usages),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "vault.crt")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return certPath, filepath.Join(dir, "vault.key")
}

func writeKey(t *testing.T, path string, key any) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func keyUsage(usages []string) x509.KeyUsage {
	var ku x509.KeyUsage
	for _, usage := range usages {
		switch usage {
		case "signing":
			ku |= x509.KeyUsageDigitalSignature
		case "key encipherment":
			ku |= x509.KeyUsageKeyEncipherment
		case "key agreement":
			ku |= x509.KeyUsageKeyAgreement
		}
	}
	return ku
}

func extKeyUsage(usages []string) []x509.ExtKeyUsage {
	var out []x509.ExtKeyUsage
	for _, usage := range usages {
		switch usage {
		case "server auth":
			out = append(out, x509.ExtKeyUsageServerAuth)
		case "client auth":
			out = append(out, x509.ExtKeyUsageClientAuth)
		}
	}
	return out
}

func vaultBinary(t *testing.T, version string) string {
	t.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Fatalf("vault release download is for linux/amd64, got %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	dir := filepath.Join(os.TempDir(), "vault-listener-tests", version)
	bin := filepath.Join(dir, "vault")
	if _, err := os.Stat(bin); err == nil {
		return bin
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("https://releases.hashicorp.com/vault/%s/vault_%s_linux_amd64.zip", version, version)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download %s: %s", url, resp.Status)
	}
	zipPath := filepath.Join(dir, "vault.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("unzip", "-o", zipPath, "vault", "-d", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("unzip vault: %v\n%s", err, out)
	}
	if err := os.Chmod(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

type tlsSession struct {
	conn *tls.Conn
	r    *bufio.Reader
}

func dial(t *testing.T, addr string, cfg *tls.Config) *tlsSession {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		conn, err := tls.Dial("tcp", addr, cfg)
		if err == nil {
			return &tlsSession{conn: conn, r: bufio.NewReader(conn)}
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("tls dial %s: %v", addr, last)
	return nil
}

type roundTrip struct {
	StatusCode int
	Body       string
}

func (s *tlsSession) roundTrip(t *testing.T, method, path string, keepAlive bool) roundTrip {
	t.Helper()
	connHeader := "close"
	if keepAlive {
		connHeader = "keep-alive"
	}
	if _, err := fmt.Fprintf(s.conn, "%s %s HTTP/1.1\r\nHost: vault\r\nConnection: %s\r\n\r\n", method, path, connHeader); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	resp, err := http.ReadResponse(s.r, nil)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("body %s: %v", path, err)
	}
	return roundTrip{StatusCode: resp.StatusCode, Body: string(body)}
}

func healthStatus(code int) bool {
	switch code {
	case http.StatusOK, http.StatusTooManyRequests, http.StatusNotImplemented, http.StatusServiceUnavailable, 472, 473:
		return true
	default:
		return false
	}
}

func hybridGroup(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	default:
		return strings.Contains(id.String(), "MLKEM")
	}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func opensslCipher(text string) string {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Cipher is ") {
			return strings.TrimPrefix(line, "Cipher is ")
		}
		if strings.HasPrefix(line, "Cipher    :") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Cipher    :"))
		}
	}
	return ""
}

func isRSAKeyTransportCipher(cipher string) bool {
	if cipher == "" || cipher == "(NONE)" || strings.Contains(cipher, "ECDHE") || strings.Contains(cipher, "ECDH") {
		return false
	}
	switch cipher {
	case "AES128-GCM-SHA256", "AES256-GCM-SHA384", "AES128-SHA", "AES256-SHA", "AES128-SHA256":
		return true
	default:
		return strings.HasPrefix(cipher, "AES") || strings.HasPrefix(cipher, "DES-CBC3")
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return fmt.Sprintf("%d", ln.Addr().(*net.TCPAddr).Port)
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test file")
	}
	return filepath.Dir(filepath.Dir(file))
}
