// A minimal TLS 1.3 server with two key-exchange modes.
//
//	go run ./examples/server -mode hybrid -addr 127.0.0.1:8443
//	go run ./examples/server -mode classical -addr 127.0.0.1:8444
//
// hybrid keeps X25519MLKEM768 in CurvePreferences. classical does not.
// Since Go 1.24 an empty CurvePreferences list already prefers the hybrid,
// which is the same idea as -mode hybrid. The list is written out here so
// the difference between the two modes is visible.
//
// Go does not honor the order of CurvePreferences. It re-sorts the list and
// ranks every hybrid group above the classical ones. Putting X25519 first
// and X25519MLKEM768 second still negotiates the hybrid. To stay classical,
// leave the hybrid group out of the list.
//
// The certificate is a self-signed ECDSA P-256 certificate. The signature
// stays classical on purpose: turning on a hybrid key exchange does not
// change how the certificate is signed.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	mode := flag.String("mode", "hybrid", "hybrid or classical")
	flag.Parse()

	cert, err := generateCert()
	if err != nil {
		log.Fatalf("certificate: %v", err)
	}
	cfg, err := configFor(*mode, cert)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := tls.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "listening on %s\n", ln.Addr())
	fmt.Fprintf(os.Stderr, "mode: %s\n", *mode)
	fmt.Fprintf(os.Stderr, "certificate: self-signed ECDSA P-256 (classical signature)\n")
	fmt.Fprintf(os.Stderr, "try: pqscan -insecure %s\n", ln.Addr())

	err = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "pqscan example\nmode=%s\n", *mode)
	}))
	if err != nil {
		log.Fatal(err)
	}
}

// configFor is the whole difference between the two modes.
func configFor(mode string, cert tls.Certificate) (*tls.Config, error) {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}
	switch mode {
	case "hybrid":
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
			tls.CurveP256,
		}
	case "classical":
		cfg.CurvePreferences = []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		}
	default:
		return nil, fmt.Errorf("unknown mode %q (want hybrid or classical)", mode)
	}
	return cfg, nil
}

func generateCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pqscan example"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}, nil
}
