package scan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestSSHHybridAndClassical(t *testing.T) {
	hybrid := sshServer(t, []string{
		ssh.KeyExchangeMLKEM768X25519,
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
	})
	classical := sshServer(t, []string{
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
	})
	opt := Options{Timeout: 5 * time.Second}

	h := ScanSSH(context.Background(), hybrid, opt)
	if h.Error != "" {
		t.Fatal(h.Error)
	}
	if !h.HybridSupported || h.Negotiated != ssh.KeyExchangeMLKEM768X25519 || h.NegotiatedKind != "hybrid" {
		t.Fatalf("hybrid server: negotiated %q kind %q supported %v", h.Negotiated, h.NegotiatedKind, h.HybridSupported)
	}
	if h.ClassicalGroup != ssh.KeyExchangeCurve25519 {
		t.Fatalf("classical probe = %q", h.ClassicalGroup)
	}
	if h.HostKeyAlgorithm != ssh.KeyAlgoED25519 || h.HostKeyKind != "classical" {
		t.Fatalf("host key %q (%s)", h.HostKeyAlgorithm, h.HostKeyKind)
	}
	if h.Advertised == nil || h.Advertised.Source != kexInitSource || h.Advertised.Sntrup {
		t.Fatalf("advertisement %+v", h.Advertised)
	}
	if !contains(h.Advertised.Kex, ssh.KeyExchangeMLKEM768X25519) {
		t.Fatalf("advertised kex %q", h.Advertised.Kex)
	}
	for _, p := range h.Probes {
		if p.Source != "negotiated" {
			t.Fatalf("probe source %q", p.Source)
		}
	}

	c := ScanSSH(context.Background(), classical, opt)
	if c.Error != "" {
		t.Fatal(c.Error)
	}
	if c.HybridSupported || c.Negotiated != ssh.KeyExchangeCurve25519 || c.NegotiatedKind != "classical" {
		t.Fatalf("classical server: negotiated %q supported %v", c.Negotiated, c.HybridSupported)
	}
	hp, ok := findProbe(c.Probes, ProbeHybrid)
	if !ok || hp.OK || !GroupRejected(hp.Error) {
		t.Fatalf("hybrid probe against classical server: %+v", hp)
	}
	if c.HostKeyKind != "classical" {
		t.Fatal(c.HostKeyKind)
	}

	var text bytes.Buffer
	FormatText(&text, []Result{h, c}, false)
	out := text.String()
	for _, want := range []string{"HYBRID", "SNTRUP", "advertised", "mlkem768x25519-sha256", "curve25519-sha256", "ssh-ed25519", "negotiated mlkem768x25519-sha256"} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q\n%s", want, out)
		}
	}
	// The classical server must not be described as having negotiated sntrup.
	if strings.Contains(lineContaining(out, classical), "advertised") {
		t.Fatalf("classical row claims sntrup:\n%s", out)
	}
}

func TestSSHSntrupIsAdvertisedNotNegotiated(t *testing.T) {
	addr := bannerServer(t, []string{
		kexSntrup,
		kexSntrupLibSSH,
		kexMLKEM,
		"curve25519-sha256",
	}, []string{"ssh-ed25519"})
	res := ScanSSH(context.Background(), addr, Options{Timeout: time.Second})
	if res.Advertised == nil || !res.Advertised.Sntrup {
		t.Fatalf("sntrup not recorded: %+v err %q", res.Advertised, res.Error)
	}
	if res.Advertised.Source != "ssh_msg_kexinit" {
		t.Fatal(res.Advertised.Source)
	}
	if res.Negotiated != "" || res.HybridSupported {
		t.Fatalf("banner-only server was treated as negotiated: %+v", res)
	}
	var text bytes.Buffer
	FormatText(&text, []Result{res}, true)
	out := text.String()
	if !strings.Contains(out, "advertised") || !strings.Contains(out, "ssh_msg_kexinit") {
		t.Fatalf("output did not label the advertisement:\n%s", out)
	}
}

func TestSSHPQHostKeyAdvertised(t *testing.T) {
	withKey := bannerServer(t, []string{"curve25519-sha256"}, []string{
		"ssh-ed25519",
		hostKeyMLDSA,
	})
	res := ScanSSH(context.Background(), withKey, Options{Timeout: time.Second})
	if res.Advertised == nil || !res.Advertised.MLDSA44Ed25519 || res.Advertised.MLDSA44Ed25519Experimental {
		t.Fatalf("advertisement %+v", res.Advertised)
	}
	if PQHostKeyCell(res) != "advertised" {
		t.Fatalf("cell %q", PQHostKeyCell(res))
	}
	if res.HostKeyAlgorithm == hostKeyMLDSA {
		t.Fatal("banner-only server negotiated a host key")
	}

	expOnly := bannerServer(t, []string{"curve25519-sha256"}, []string{hostKeyMLDSAExp, "ssh-ed25519"})
	exp := ScanSSH(context.Background(), expOnly, Options{Timeout: time.Second})
	if exp.Advertised == nil || exp.Advertised.MLDSA44Ed25519 || !exp.Advertised.MLDSA44Ed25519Experimental {
		t.Fatalf("experimental advertisement %+v", exp.Advertised)
	}
	if PQHostKeyCell(exp) != "no" {
		t.Fatalf("experimental name counted as the stable algorithm: %q", PQHostKeyCell(exp))
	}

	var text bytes.Buffer
	FormatText(&text, []Result{res}, false)
	if !strings.Contains(text.String(), "PQ HOST KEY") || !strings.Contains(lineContaining(text.String(), withKey), "advertised") {
		t.Fatalf("table:\n%s", text.String())
	}
}

func TestParseKexInit(t *testing.T) {
	payload := clientKexInit()
	// clientKexInit offers mlkem and curve25519, not sntrup.
	kex, host, err := parseKexInit(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(kex, kexMLKEM) || containsSntrup(kex) || !contains(host, "ssh-ed25519") {
		t.Fatalf("kex %q host %q", kex, host)
	}
	if hostKeyKind("ssh-ed25519") != "classical" || hostKeyKind("ssh-mldsa-65") != "post-quantum" {
		t.Fatal(hostKeyKind("ssh-ed25519"), hostKeyKind("ssh-mldsa-65"))
	}
	if hostKeyKind("mldsa44-ed25519") != "hybrid" {
		t.Fatal(hostKeyKind("mldsa44-ed25519"))
	}
	if kexKind(kexMLKEM) != "hybrid" || kexKind("curve25519-sha256") != "classical" || kexKind(kexSntrup) != "hybrid" {
		t.Fatal("kex kinds")
	}
}

func sshServer(t *testing.T, kex []string) string {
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
			return nil, errors.New("password authentication is not used")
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

func bannerServer(t *testing.T, kex, hostKeys []string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	payload := []byte{sshMsgKexInit}
	cookie := make([]byte, 16)
	payload = append(payload, cookie...)
	payload = appendNameList(payload, kex)
	payload = appendNameList(payload, hostKeys)
	for i := 0; i < 8; i++ {
		payload = appendNameList(payload, []string{"none"})
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				br := make([]byte, 256)
				_, _ = c.Read(br) // client version, possibly more
				_, _ = c.Write([]byte("SSH-2.0-pqscan-banner\r\n"))
				_ = writeSSHPacket(c, payload)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func lineContaining(text, needle string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, needle) {
			return line
		}
	}
	return ""
}
