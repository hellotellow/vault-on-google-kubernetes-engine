package tests

import (
	"archive/zip"
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Port 8201 on the load balancer in the setup guide is the cluster listener,
// not the API listener exercised here. On Vault 0.11.4 that port requires a
// cluster client certificate and does not serve HTTP/2 for the "h2" ALPN.

func TestPublicVaultBoundsHTTP2ControlFrames(t *testing.T) {
	root := repoRoot(t)
	manifest := readFile(t, filepath.Join(root, "vault.yaml"))
	readme := readFile(t, filepath.Join(root, "README.md"))

	exposed := internetExposedAPI(manifest, readme)
	if len(exposed) == 0 {
		t.Log("no internet-facing load balancer publishes the Vault API listener")
		return
	}

	limit := memoryLimitBytes(t, manifest)
	// A Go HTTP/2 server with the control-frame queue cap stays within a few
	// mebibytes for this workload. Growth past this budget means the listener
	// is still queuing PING acknowledgements without that cap.
	const growthBudget = 64 << 20

	srv := startManifestListener(t, manifest)
	baseline := mustRSS(t, srv.cmd.Process.Pid)
	peak := floodPINGs(t, srv, baseline, limit, growthBudget)
	alive := processAlive(srv.cmd.Process.Pid)
	healthOK := healthAnswers(srv.addr)

	if !alive || !healthOK {
		t.Fatalf("unauthenticated HTTP/2 PING frames on %s caused the Vault API to stop answering (process alive=%v, health answered=%v, peak RSS %d bytes, container limit %d bytes)",
			strings.Join(exposed, ", "), alive, healthOK, peak, limit)
	}
	if peak > limit {
		t.Fatalf("unauthenticated HTTP/2 PING frames on %s raised Vault RSS from %d to %d bytes, past the container memory limit %d; the process is killed and /v1/sys/health stops answering",
			strings.Join(exposed, ", "), baseline, peak, limit)
	}
	if peak-baseline > growthBudget {
		t.Fatalf("unauthenticated HTTP/2 PING frames on %s raised Vault RSS by %d bytes (from %d to %d), past the %d byte bound a control-frame cap holds this workload to; continued, that queue crosses the %d byte container limit and /v1/sys/health stops answering",
			strings.Join(exposed, ", "), peak-baseline, baseline, peak, growthBudget, limit)
	}
}

func internetExposedAPI(manifest, readme string) []string {
	var exposed []string
	block := listenerBlock(manifest)
	if block == "" || !listenerAcceptsRemote(block) {
		return nil
	}
	for _, doc := range splitDocs(manifest) {
		if serviceExposesAPI(doc) && loadBalancerOpenToInternet(doc) {
			exposed = append(exposed, "vault.yaml Service/"+serviceName(doc))
		}
	}
	for _, doc := range readmeServices(readme) {
		if serviceExposesAPI(doc) && loadBalancerOpenToInternet(doc) {
			exposed = append(exposed, "README.md Service/"+serviceName(doc))
		}
	}
	return exposed
}

func listenerAcceptsRemote(block string) bool {
	re := regexp.MustCompile(`(?m)^\s*address\s*=\s*"([^"]+)"`)
	m := re.FindStringSubmatch(block)
	if m == nil {
		return false
	}
	host, _, err := net.SplitHostPort(m[1])
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && !ip.IsLoopback()
}

func serviceExposesAPI(doc string) bool {
	if !regexp.MustCompile(`(?m)^kind:\s*Service\s*$`).MatchString(doc) {
		return false
	}
	if !regexp.MustCompile(`(?m)^\s*type:\s*LoadBalancer\s*$`).MatchString(doc) {
		return false
	}
	if !regexp.MustCompile(`(?m)^\s*app:\s*vault\s*$`).MatchString(doc) {
		return false
	}
	// The API container listens on 8200. A service port with no targetPort
	// defaults to that same number.
	return strings.Contains(doc, "8200") || regexp.MustCompile(`(?m)targetPort:\s*http\s*$`).MatchString(doc)
}

func loadBalancerOpenToInternet(doc string) bool {
	if regexp.MustCompile(`(?i)load-balancer-type:\s*"?internal"?`).MatchString(doc) {
		return false
	}
	ranges := sourceRanges(doc)
	if len(ranges) == 0 {
		return true
	}
	for _, cidr := range ranges {
		if cidr == "0.0.0.0/0" || cidr == "::/0" {
			return true
		}
	}
	return false
}

func sourceRanges(doc string) []string {
	lines := strings.Split(doc, "\n")
	var ranges []string
	in := false
	indent := 0
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if !in {
			if strings.HasPrefix(trim, "loadBalancerSourceRanges:") {
				rest := strings.TrimSpace(strings.TrimPrefix(trim, "loadBalancerSourceRanges:"))
				ranges = append(ranges, cidrsIn(rest)...)
				in = true
				indent = len(line) - len(strings.TrimLeft(line, " "))
			}
			continue
		}
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		col := len(line) - len(strings.TrimLeft(line, " "))
		if col <= indent && !strings.HasPrefix(trim, "-") {
			break
		}
		ranges = append(ranges, cidrsIn(trim)...)
	}
	return ranges
}

func cidrsIn(s string) []string {
	re := regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}/\d+|[:0-9a-fA-F]+/\d+`)
	return re.FindAllString(s, -1)
}

func serviceName(doc string) string {
	name := regexp.MustCompile(`(?m)^\s*name:\s*(\S+)\s*$`)
	m := name.FindStringSubmatch(doc)
	if m == nil {
		return "vault"
	}
	return m[1]
}

func memoryLimitBytes(t *testing.T, manifest string) int64 {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s*memory:\s*"?([^"\s]+)"?\s*$`)
	m := re.FindStringSubmatch(manifest)
	if m == nil {
		t.Fatal("vault.yaml does not set a container memory limit")
	}
	n, err := parseQuantity(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func parseQuantity(q string) (int64, error) {
	suffixes := []struct {
		suffix string
		mul    int64
	}{
		{"Ki", 1 << 10},
		{"Mi", 1 << 20},
		{"Gi", 1 << 30},
		{"Ti", 1 << 40},
		{"K", 1000},
		{"M", 1000 * 1000},
		{"G", 1000 * 1000 * 1000},
		{"k", 1000},
		{"m", 1000 * 1000},
	}
	for _, s := range suffixes {
		if strings.HasSuffix(q, s.suffix) {
			n, err := strconv.ParseInt(strings.TrimSuffix(q, s.suffix), 10, 64)
			if err != nil {
				return 0, err
			}
			return n * s.mul, nil
		}
	}
	return strconv.ParseInt(q, 10, 64)
}

func readmeServices(readme string) []string {
	const marker = "cat > vault-load-balancer.yaml <<EOF\n"
	i := strings.Index(readme, marker)
	if i < 0 {
		return nil
	}
	rest := readme[i+len(marker):]
	j := strings.Index(rest, "\nEOF")
	if j < 0 {
		return nil
	}
	return []string{rest[:j]}
}

func splitDocs(manifest string) []string {
	parts := regexp.MustCompile(`(?m)^---\s*$`).Split(manifest, -1)
	var docs []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			docs = append(docs, p)
		}
	}
	return docs
}

type listenerServer struct {
	addr string
	cmd  *exec.Cmd
}

func startManifestListener(t *testing.T, manifest string) *listenerServer {
	t.Helper()
	version := vaultImageTag(t, manifest)
	block := listenerBlock(manifest)
	if block == "" {
		t.Fatal("vault.yaml has no tcp listener")
	}

	dir := t.TempDir()
	certPath, keyPath := writeCert(t, dir)
	addr := freeAddr(t)
	config := renderedConfig(block, addr, certPath, keyPath, filepath.Join(dir, "data"))
	configPath := filepath.Join(dir, "vault.hcl")
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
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
			if !healthAnswers(addr) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return &listenerServer{addr: addr, cmd: cmd}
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

func listenerBlock(manifest string) string {
	const marker = `listener "tcp" {`
	start := strings.Index(manifest, marker)
	if start < 0 {
		return ""
	}
	depth := 0
	for i := start; i < len(manifest); i++ {
		switch manifest[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return manifest[start : i+1]
			}
		}
	}
	return ""
}

func vaultImageTag(t *testing.T, manifest string) string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s*image:\s*"?([^\s"#]+)"?\s*$`)
	for _, match := range re.FindAllStringSubmatch(manifest, -1) {
		ref := match[1]
		if i := strings.Index(ref, "@"); i >= 0 {
			ref = ref[:i]
		}
		name, tag, ok := strings.Cut(ref, ":")
		if !ok || tag == "" || tag == "latest" {
			continue
		}
		base := name[strings.LastIndex(name, "/")+1:]
		if base == "vault" {
			return tag
		}
	}
	t.Fatal("exposed Vault service has no official vault image tag to run")
	return ""
}

func floodPINGs(t *testing.T, srv *listenerServer, baseline, limit, growthBudget int64) int64 {
	t.Helper()
	const (
		conns    = 8
		duration = 8 * time.Second
	)
	stop := make(chan struct{})
	var once sync.Once
	halt := func() { once.Do(func() { close(stop) }) }
	defer halt()

	var wg sync.WaitGroup
	for i := 0; i < conns; i++ {
		conn, err := tls.Dial("tcp", srv.addr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
			MinVersion:         tls.VersionTLS12,
		})
		if err != nil {
			t.Fatalf("tls dial: %v", err)
		}
		defer conn.Close()
		if i == 0 && conn.ConnectionState().NegotiatedProtocol != "h2" {
			halt()
			return baseline
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			writePINGs(c, stop)
		}(conn)
	}

	deadline := time.Now().Add(duration)
	peak := baseline
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if rss, err := rssBytes(srv.cmd.Process.Pid); err == nil && rss > peak {
			peak = rss
		}
		if peak > limit || peak-baseline > growthBudget || time.Now().After(deadline) || !processAlive(srv.cmd.Process.Pid) {
			halt()
			break
		}
		<-ticker.C
	}
	wg.Wait()
	if rss, err := rssBytes(srv.cmd.Process.Pid); err == nil && rss > peak {
		peak = rss
	}
	return peak
}

func writePINGs(c net.Conn, stop <-chan struct{}) {
	preface := []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	buf := append([]byte{}, preface...)
	buf = append(buf, http2Frame(0x4, 0, 0, nil)...)
	ping := http2Frame(0x6, 0, 0, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	batch := make([]byte, 0, len(ping)*128)
	for i := 0; i < 128; i++ {
		batch = append(batch, ping...)
	}
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(buf); err != nil {
		return
	}
	for {
		select {
		case <-stop:
			return
		default:
		}
		_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := c.Write(batch); err != nil {
			return
		}
	}
}

func http2Frame(typ, flags byte, stream uint32, payload []byte) []byte {
	b := make([]byte, 9+len(payload))
	b[0] = byte(len(payload) >> 16)
	b[1] = byte(len(payload) >> 8)
	b[2] = byte(len(payload))
	b[3] = typ
	b[4] = flags
	binary.BigEndian.PutUint32(b[5:9], stream&0x7fffffff)
	copy(b[9:], payload)
	return b
}

func healthAnswers(addr string) bool {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(conn, "GET /v1/sys/health?standbyok=true HTTP/1.1\r\nHost: vault\r\nConnection: close\r\n\r\n"); err != nil {
		return false
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode != 0
}

func mustRSS(t *testing.T, pid int) int64 {
	t.Helper()
	n, err := rssBytes(pid)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func rssBytes(pid int) (int64, error) {
	f, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "VmRSS:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0, fmt.Errorf("VmRSS: %q", line)
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0, err
		}
		return kb * 1024, nil
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	return 0, fmt.Errorf("VmRSS missing for pid %d", pid)
}

func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func writeCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vault-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func vaultBinary(t *testing.T, version string) string {
	t.Helper()
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Fatalf("vault release download is for linux/amd64, got %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	dir := filepath.Join(os.TempDir(), "vault-listener-tests", version)
	bin := filepath.Join(dir, "vault")
	if st, err := os.Stat(bin); err == nil && st.Size() > 1<<20 {
		return bin
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	zipName := fmt.Sprintf("vault_%s_linux_amd64.zip", version)
	zipURL := fmt.Sprintf("https://releases.hashicorp.com/vault/%s/%s", version, zipName)
	sumURL := fmt.Sprintf("https://releases.hashicorp.com/vault/%s/vault_%s_SHA256SUMS", version, version)
	body := httpGet(t, zipURL)
	defer body.Close()
	zipPath := filepath.Join(dir, zipName)
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, body); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	want := checksum(t, sumURL, zipName)
	got := fileSHA256(t, zipPath)
	if got != want {
		t.Fatalf("checksum mismatch for %s", zipName)
	}
	unpackVault(t, zipPath, bin)
	return bin
}

func checksum(t *testing.T, sumURL, name string) string {
	t.Helper()
	body := httpGet(t, sumURL)
	defer body.Close()
	sc := bufio.NewScanner(body)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && fields[1] == name {
			return fields[0]
		}
	}
	t.Fatalf("checksum for %s not found", name)
	return ""
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func unpackVault(t *testing.T, zipPath, bin string) {
	t.Helper()
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var zf *zip.File
	for _, f := range r.File {
		if f.Name == "vault" || filepath.Base(f.Name) == "vault" {
			zf = f
			break
		}
	}
	if zf == nil {
		t.Fatal("zip has no vault binary")
	}
	src, err := zf.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(bin, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
}

func httpGet(t *testing.T, url string) io.ReadCloser {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		t.Fatalf("GET %s: %s", url, resp.Status)
	}
	return resp.Body
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(wd) == "tests" {
		return filepath.Dir(wd)
	}
	return wd
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
