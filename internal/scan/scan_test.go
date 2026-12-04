package scan

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSplitHost(t *testing.T) {
	cases := []struct {
		in, addr, name string
	}{
		{"cloudflare.com", "cloudflare.com:443", "cloudflare.com"},
		{"cloudflare.com:8443", "cloudflare.com:8443", "cloudflare.com"},
		{"  google.com  ", "google.com:443", "google.com"},
		{"127.0.0.1", "127.0.0.1:443", ""},
		{"127.0.0.1:8443", "127.0.0.1:8443", ""},
		{"[::1]", "[::1]:443", ""},
		{"[::1]:8443", "[::1]:8443", ""},
		{"::1", "[::1]:443", ""},
	}
	for _, tc := range cases {
		addr, name, err := SplitHost(tc.in, "443")
		if err != nil {
			t.Fatalf("SplitHost(%q): %v", tc.in, err)
		}
		if addr != tc.addr || name != tc.name {
			t.Fatalf("SplitHost(%q) = %q, %q; want %q, %q", tc.in, addr, name, tc.addr, tc.name)
		}
	}
	if _, _, err := SplitHost("https://cloudflare.com", "443"); err == nil {
		t.Fatal("URL was accepted")
	}
	if _, _, err := SplitHost("", "443"); err == nil {
		t.Fatal("empty host was accepted")
	}
	addr, name, err := SplitHost("github.com", "22")
	if err != nil || addr != "github.com:22" || name != "github.com" {
		t.Fatalf("ssh split = %q %q %v", addr, name, err)
	}
}

func TestParseHosts(t *testing.T) {
	in := "# comment\n\n cloudflare.com \n\n# another\ngoogle.com:443\n"
	got, err := ParseHosts(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"cloudflare.com", "google.com:443"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %q", got)
	}
}

func TestScanHybridAndClassical(t *testing.T) {
	cert, pool := testCert(t)
	hybrid := serve(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		},
	})
	classical := serve(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	})
	opt := Options{Timeout: 5 * time.Second, RootCAs: pool}

	h := Scan(context.Background(), hybrid, opt)
	if h.Error != "" {
		t.Fatal(h.Error)
	}
	if !h.HybridSupported || h.Negotiated != "X25519MLKEM768" || h.NegotiatedKind != "hybrid" {
		t.Fatalf("hybrid server: negotiated %q kind %q supported %v", h.Negotiated, h.NegotiatedKind, h.HybridSupported)
	}
	if h.ClassicalGroup != "X25519" {
		t.Fatalf("hybrid server classical probe = %q, want X25519", h.ClassicalGroup)
	}
	if h.TLSVersion != "TLS 1.3" {
		t.Fatalf("tls %q", h.TLSVersion)
	}
	if h.Leaf == nil || h.Leaf.PostQuantum || h.Leaf.PublicKeyAlgorithm != "ECDSA" || h.Leaf.SignatureAlgorithm != "ECDSA-SHA256" {
		t.Fatalf("leaf %+v", h.Leaf)
	}

	c := Scan(context.Background(), classical, opt)
	if c.Error != "" {
		t.Fatal(c.Error)
	}
	if c.HybridSupported {
		t.Fatal("classical server reported hybrid support")
	}
	if c.Negotiated != "X25519" || c.NegotiatedKind != "classical" {
		t.Fatalf("classical server negotiated %q (%s)", c.Negotiated, c.NegotiatedKind)
	}
	hp, ok := findProbe(c.Probes, ProbeHybrid)
	if !ok || hp.OK || !GroupRejected(hp.Error) {
		t.Fatalf("hybrid probe against classical server: %+v", hp)
	}
}

func TestScanVerifiesCertificate(t *testing.T) {
	cert, pool := testCert(t)
	addr := serve(t, &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	bad := Scan(context.Background(), addr, Options{Timeout: 5 * time.Second})
	if bad.Error == "" || !strings.Contains(bad.Error, "certificate") {
		t.Fatalf("expected a certificate error, got %q", bad.Error)
	}
	good := Scan(context.Background(), addr, Options{Timeout: 5 * time.Second, RootCAs: pool})
	if good.Error != "" || !good.HybridSupported {
		t.Fatalf("trusted scan: err=%q hybrid=%v", good.Error, good.HybridSupported)
	}
}

func TestScanTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		ln.Close()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
				}
			}()
		}
	}()

	start := time.Now()
	res := Scan(context.Background(), ln.Addr().String(), Options{Timeout: 200 * time.Millisecond})
	elapsed := time.Since(start)
	if res.Error == "" {
		t.Fatal("expected a timeout")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("scan took %s, want it bounded by the per-probe timeout", elapsed)
	}
	if res.HybridSupported {
		t.Fatal("timed-out scan reported hybrid support")
	}
}

func TestFormat(t *testing.T) {
	results := []Result{
		{
			Host:            "example.test",
			Address:         "example.test:443",
			HybridSupported: true,
			Negotiated:      "X25519MLKEM768",
			NegotiatedKind:  "hybrid",
			ClassicalGroup:  "X25519",
			TLSVersion:      "TLS 1.3",
			CipherSuite:     "TLS_AES_128_GCM_SHA256",
			Leaf: &Leaf{
				SignatureAlgorithm: "ECDSA-SHA256",
				PublicKeyAlgorithm: "ECDSA",
			},
			Probes: []Probe{
				{Name: ProbeDefault, DefaultGroups: true, OK: true, Negotiated: "X25519MLKEM768", GroupID: uint16(tls.X25519MLKEM768), Kind: "hybrid"},
				{Name: ProbeHybrid, Groups: []string{"X25519MLKEM768"}, OK: true, Negotiated: "X25519MLKEM768", GroupID: uint16(tls.X25519MLKEM768), Kind: "hybrid"},
				{Name: ProbeClassical, Groups: []string{"X25519"}, OK: true, Negotiated: "X25519", GroupID: uint16(tls.X25519), Kind: "classical"},
			},
		},
		{
			Host:    "down.test",
			Address: "down.test:443",
			Error:   "dial tcp: connection refused",
			Probes: []Probe{
				{Name: ProbeDefault, DefaultGroups: true, Error: "dial tcp: connection refused"},
				{Name: ProbeHybrid, Error: "dial tcp: connection refused"},
				{Name: ProbeClassical, Error: "dial tcp: connection refused"},
			},
		},
	}
	var text bytes.Buffer
	FormatText(&text, results, true)
	out := text.String()
	for _, want := range []string{
		"HOST", "NEGOTIATED", "HYBRID", "CLASSICAL", "LEAF SIG",
		"example.test:443", "X25519MLKEM768", "X25519", "ECDSA-SHA256",
		"down.test:443", "connection refused",
		"2 hosts, 1 reached, 1 supports X25519MLKEM768.",
		"offered: go default",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text missing %q\n%s", want, out)
		}
	}

	var js bytes.Buffer
	if err := FormatJSON(&js, results); err != nil {
		t.Fatal(err)
	}
	var report Report
	if err := json.Unmarshal(js.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Client == "" || len(report.Results) != 2 {
		t.Fatalf("report %+v", report)
	}
	if !report.Results[0].HybridSupported || report.Results[1].HybridSupported {
		t.Fatalf("hybrid flags: %+v %+v", report.Results[0].HybridSupported, report.Results[1].HybridSupported)
	}
	if report.Results[0].Leaf.PostQuantum {
		t.Fatal("ECDSA leaf marked post-quantum")
	}
}

func TestGroupKind(t *testing.T) {
	if groupKind(tls.X25519MLKEM768) != "hybrid" {
		t.Fatal(groupKind(tls.X25519MLKEM768))
	}
	if groupKind(tls.X25519) != "classical" || groupKind(tls.CurveP256) != "classical" {
		t.Fatal("classical kind")
	}
	if groupKind(tls.CurveID(groupSecP256r1MLKEM768)) != "hybrid" {
		t.Fatal("secp hybrid")
	}
	if groupKind(tls.CurveID(groupMLKEM1024)) != "post-quantum" {
		t.Fatal("pure ml-kem")
	}
	if !postQuantumAlgo("ML-DSA-65", "ML-DSA") || postQuantumAlgo("ECDSA-SHA256", "ECDSA") {
		t.Fatal("post-quantum detector")
	}
}

func serve(t *testing.T, cfg *tls.Config) string {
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

func testCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pqscan test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}
