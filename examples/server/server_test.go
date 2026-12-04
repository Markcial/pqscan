package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/markcial/pqscan/internal/scan"
)

func TestCLIDetectsBothModes(t *testing.T) {
	cert, err := generateCert()
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := configFor("hybrid", cert)
	if err != nil {
		t.Fatal(err)
	}
	classical, err := configFor("classical", cert)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := configFor("nope", cert); err == nil {
		t.Fatal("unknown mode was accepted")
	}

	hybridAddr := listen(t, hybrid)
	classicalAddr := listen(t, classical)
	pool := x509.NewCertPool()
	pool.AddCert(cert.Leaf)

	// Library path, with the certificate actually verified.
	opt := scan.Options{Timeout: 5 * time.Second, RootCAs: pool, ServerName: "localhost"}
	h := scan.Scan(context.Background(), hybridAddr, opt)
	c := scan.Scan(context.Background(), classicalAddr, opt)
	if h.Error != "" || c.Error != "" {
		t.Fatalf("hybrid err %q, classical err %q", h.Error, c.Error)
	}
	if !h.HybridSupported || h.Negotiated != "X25519MLKEM768" || h.ClassicalGroup != "X25519" {
		t.Fatalf("hybrid server result: negotiated %q classical %q supported %v", h.Negotiated, h.ClassicalGroup, h.HybridSupported)
	}
	if c.HybridSupported || c.Negotiated != "X25519" {
		t.Fatalf("classical server result: negotiated %q supported %v", c.Negotiated, c.HybridSupported)
	}
	if h.Leaf == nil || h.Leaf.PostQuantum || c.Leaf == nil || c.Leaf.PostQuantum {
		t.Fatalf("leaves %+v %+v", h.Leaf, c.Leaf)
	}

	bin := buildCLI(t)
	var stdout, stderr bytes.Buffer
	cmd := exec.Command(bin, "-json", "-insecure", hybridAddr, classicalAddr)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("pqscan: %v\n%s", err, stderr.String())
	}
	var report scan.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("json: %v\n%s", err, stdout.String())
	}
	if len(report.Results) != 2 {
		t.Fatalf("results: %+v", report.Results)
	}
	byAddr := map[string]scan.Result{}
	for _, r := range report.Results {
		byAddr[r.Address] = r
	}
	gotH, ok := byAddr[hybridAddr]
	if !ok || !gotH.HybridSupported || gotH.Negotiated != "X25519MLKEM768" {
		t.Fatalf("cli hybrid: %+v", gotH)
	}
	gotC, ok := byAddr[classicalAddr]
	if !ok || gotC.HybridSupported || gotC.Negotiated != "X25519" {
		t.Fatalf("cli classical: %+v", gotC)
	}
	if gotH.Leaf == nil || gotH.Leaf.PublicKeyAlgorithm != "ECDSA" || gotH.Leaf.PostQuantum {
		t.Fatalf("cli leaf %+v", gotH.Leaf)
	}

	stdout.Reset()
	stderr.Reset()
	cmd = exec.Command(bin, "-insecure", "-require-hybrid", hybridAddr, classicalAddr)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if err == nil {
		t.Fatal("require-hybrid exited 0 with a classical server in the list")
	}
	if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		t.Fatalf("exit: %v", err)
	}
	text := stdout.String()
	if !strings.Contains(text, "X25519MLKEM768") || !strings.Contains(text, hybridAddr) || !strings.Contains(text, classicalAddr) {
		t.Fatalf("table:\n%s", text)
	}
	classicalLine := lineContaining(text, classicalAddr)
	if !strings.Contains(classicalLine, "no") || strings.Contains(classicalLine, "X25519MLKEM768") {
		t.Fatalf("classical row %q\n%s", classicalLine, text)
	}
}

func TestCLIHostsFileAndStdin(t *testing.T) {
	cert, err := generateCert()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := configFor("hybrid", cert)
	if err != nil {
		t.Fatal(err)
	}
	addr := listen(t, cfg)
	bin := buildCLI(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "hosts.txt")
	body := "# local demo\n\n" + addr + "\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-json", "-insecure", "-f", path).Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"hybrid_supported": true`) {
		t.Fatalf("file scan: %s", out)
	}

	cmd := exec.Command(bin, "-json", "-insecure", "-f", "-")
	cmd.Stdin = strings.NewReader(addr + "\n")
	out, err = cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), addr) || !strings.Contains(string(out), `"hybrid_supported": true`) {
		t.Fatalf("stdin scan: %s", out)
	}

	cmd = exec.Command(bin, "-json")
	cmd.Stdin = strings.NewReader("")
	if err := cmd.Run(); err == nil {
		t.Fatal("no hosts should fail")
	}
}

func listen(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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
				buf := make([]byte, 1)
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func buildCLI(t *testing.T) string {
	t.Helper()
	root := moduleRoot(t)
	bin := filepath.Join(t.TempDir(), "pqscan")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", bin, "./cmd/pqscan")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build cli: %v\n%s", err, out)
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

func lineContaining(text, needle string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, needle) {
			return line
		}
	}
	return ""
}
