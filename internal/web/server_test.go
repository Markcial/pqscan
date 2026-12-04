package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/markcial/pqscan/internal/check"
)

func TestPageIgnoresWorkingDirectory(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Error(err)
		}
	})
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	New(Config{}).Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.Bytes()
	if rec.Code != 200 || !bytes.Contains(body, []byte("<style>")) || !bytes.Contains(body, []byte("<script>")) {
		t.Fatalf("embedded page %d %s", rec.Code, body)
	}
}

func TestPageAndRefusals(t *testing.T) {
	s := New(Config{Rate: 10, Window: time.Minute, Timeout: 2 * time.Second})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	res, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !bytes.Contains(body, []byte("Is this post-quantum?")) {
		t.Fatalf("page %d %s", res.StatusCode, body)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self'") {
		t.Fatalf("page CSP blocks the check request: %s", csp)
	}

	status, rep := post(t, ts.URL, "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret-material\n-----END OPENSSH PRIVATE KEY-----")
	if status != 400 || rep.Kind != "private" || strings.Contains(string(mustJSON(rep)), "secret-material") {
		t.Fatalf("private %d %+v", status, rep)
	}

	status, rep = post(t, ts.URL, "127.0.0.1")
	if status != 400 || !strings.Contains(rep.Error, "not a public address") {
		t.Fatalf("loopback %d %+v", status, rep)
	}
	status, rep = post(t, ts.URL, "cloudflare.com:8443")
	if status != 400 || !strings.Contains(rep.Error, "port 8443") {
		t.Fatalf("port %d %+v", status, rep)
	}
}

func TestRateAndSlots(t *testing.T) {
	s := New(Config{Rate: 2, Window: time.Minute})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	pub := ed25519Line(t)
	if status, _ := post(t, ts.URL, pub); status != 200 {
		t.Fatal(status)
	}
	if status, _ := post(t, ts.URL, pub); status != 200 {
		t.Fatal(status)
	}
	if status, rep := post(t, ts.URL, pub); status != http.StatusTooManyRequests {
		t.Fatalf("rate %d %+v", status, rep)
	}

	g := newGate(1, 100, time.Minute)
	if err := g.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if err := g.acquire(ctx); err == nil {
		t.Fatal("second slot was free")
	}
	g.release()
}

func TestAPIAgainstLocalServers(t *testing.T) {
	hybridTLS := startExample(t, "hybrid")
	classicalTLS := startExample(t, "classical")
	hybridSSH := startSSH(t, []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519})
	classicalSSH := startSSH(t, []string{ssh.KeyExchangeCurve25519})

	s := New(Config{AllowPrivate: true, Timeout: 5 * time.Second, Rate: 20, Window: time.Minute})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)

	status, rep := post(t, ts.URL, "https://"+hybridTLS)
	if status != 200 || rep.Verdict != "partial" || rep.Kind != "tls" {
		t.Fatalf("hybrid tls %d %+v", status, rep)
	}
	status, rep = post(t, ts.URL, "https://"+classicalTLS)
	if status != 200 || rep.Verdict != "no" {
		t.Fatalf("classical tls %d %+v", status, rep)
	}
	status, rep = post(t, ts.URL, "ssh://"+hybridSSH)
	if status != 200 || rep.Verdict != "partial" || rep.Kind != "ssh" {
		t.Fatalf("hybrid ssh %d %+v", status, rep)
	}
	status, rep = post(t, ts.URL, "ssh://"+classicalSSH)
	if status != 200 || rep.Verdict != "no" {
		t.Fatalf("classical ssh %d %+v", status, rep)
	}
}

func post(t *testing.T, base, input string) (int, check.Report) {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(map[string]string{"input": input}); err != nil {
		t.Fatal(err)
	}
	res, err := http.Post(base+"/api/check", "application/json", &buf)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var rep check.Report
	if err := json.NewDecoder(res.Body).Decode(&rep); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, rep
}

func mustJSON(rep check.Report) []byte {
	b, _ := json.Marshal(rep)
	return b
}

func ed25519Line(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return marshalEd25519(pub)
}

func startExample(t *testing.T, mode string) string {
	t.Helper()
	bin := buildExample(t)
	cmd := exec.Command(bin, "-mode", mode, "-addr", "127.0.0.1:0")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	sc := bufio.NewScanner(stderr)
	var addr string
	done := make(chan struct{})
	go func() {
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "listening on ") && addr == "" {
				addr = strings.TrimPrefix(line, "listening on ")
				close(done)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("example server did not listen")
	}
	return addr
}

func buildExample(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "example-server")
	cmd := exec.Command("go", "build", "-o", bin, "./examples/server")
	cmd.Dir = moduleRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build example: %v\n%s", err, out)
	}
	return bin
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func startSSH(t *testing.T, kex []string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errors.New("no")
		},
	}
	cfg.AddHostKey(signer)
	cfg.KeyExchanges = kex
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _, _, _ = ssh.NewServerConn(c, cfg)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func marshalEd25519(pub ed25519.PublicKey) string {
	body := putSSHString(putSSHString(nil, []byte("ssh-ed25519")), pub)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(body) + " web@test"
}

func putSSHString(dst, s []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	dst = append(dst, n[:]...)
	return append(dst, s...)
}
