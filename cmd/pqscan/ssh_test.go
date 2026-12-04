package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/markcial/pqscan/internal/scan"
)

func TestCLISSHDetectsBothModes(t *testing.T) {
	hybrid := startSSH(t, []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519})
	classical := startSSH(t, []string{ssh.KeyExchangeCurve25519})
	bin := buildCLI(t)

	out, err := exec.Command(bin, "ssh", "-json", hybrid, classical).Output()
	if err != nil {
		t.Fatalf("pqscan ssh: %v\n%s", err, out)
	}
	var report scan.Report
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if len(report.Results) != 2 {
		t.Fatalf("results: %+v", report.Results)
	}
	by := map[string]scan.Result{}
	for _, r := range report.Results {
		by[r.Address] = r
	}
	gotH := by[hybrid]
	if !gotH.HybridSupported || gotH.Negotiated != "mlkem768x25519-sha256" || gotH.Protocol != "ssh" {
		t.Fatalf("cli hybrid: %+v", gotH)
	}
	if gotH.HostKeyAlgorithm != "ssh-ed25519" || gotH.HostKeyKind != "classical" {
		t.Fatalf("cli host key %+v", gotH)
	}
	gotC := by[classical]
	if gotC.HybridSupported || gotC.Negotiated != "curve25519-sha256" {
		t.Fatalf("cli classical: %+v", gotC)
	}

	cmd := exec.Command(bin, "ssh", "-require-pq-hostkey", hybrid)
	if err := cmd.Run(); err == nil {
		t.Fatal("require-pq-hostkey exited 0 for an ed25519-only host key")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		t.Fatalf("pq host key exit: %v", err)
	}
	cmd = exec.Command(bin, "ssh", "-require-hybrid", hybrid, classical)
	if err := cmd.Run(); err == nil {
		t.Fatal("require-hybrid exited 0")
	} else if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
		t.Fatalf("exit: %v", err)
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-h"}, &out, &errb, strings.NewReader("")); code != 0 || !strings.Contains(errb.String(), "pqscan ssh") {
		t.Fatalf("tls help code %d\n%s", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"ssh"}, &out, &errb, strings.NewReader("")); code != 2 {
		t.Fatalf("ssh without hosts: %d\n%s", code, errb.String())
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

func buildCLI(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := dir
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatal("go.mod not found")
		}
		root = parent
	}
	bin := filepath.Join(t.TempDir(), "pqscan")
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-o", bin, "./cmd/pqscan")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}
