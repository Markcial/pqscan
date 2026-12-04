package check

import (
	"testing"

	"github.com/markcial/pqscan/internal/scan"
)

func TestSSHVerdict(t *testing.T) {
	hybrid := scan.Result{
		HybridSupported:  true,
		Negotiated:       "mlkem768x25519-sha256",
		HostKeyAlgorithm: "ecdsa-sha2-nistp256",
		HostKeyKind:      "classical",
		Advertised:       &scan.SSHAdvertisement{MLDSA44Ed25519: false, Sntrup: true, Kex: []string{"mlkem768x25519-sha256"}},
	}
	if v, _ := verdictFromSSH(hybrid); v != "partial" {
		t.Fatal(v)
	}
	classical := scan.Result{Negotiated: "curve25519-sha256", HostKeyKind: "classical", HostKeyAlgorithm: "ssh-ed25519"}
	if v, _ := verdictFromSSH(classical); v != "no" {
		t.Fatal(v)
	}
	both := hybrid
	both.HostKeyAlgorithm = TypeMLDSA
	both.HostKeyKind = "hybrid"
	if v, _ := verdictFromSSH(both); v != "yes" {
		t.Fatal(v)
	}
}

func resultTLS(hybrid, leafPQ bool) scan.Result {
	r := scan.Result{
		HybridSupported: hybrid,
		Negotiated:      "X25519",
		NegotiatedKind:  "classical",
		ClassicalGroup:  "X25519",
		Leaf:            &scan.Leaf{SignatureAlgorithm: "ECDSA-SHA256", PublicKeyAlgorithm: "ECDSA"},
	}
	if hybrid {
		r.Negotiated = "X25519MLKEM768"
		r.NegotiatedKind = "hybrid"
	}
	if leafPQ {
		r.Leaf.PostQuantum = true
		r.Leaf.SignatureAlgorithm = "ML-DSA-65"
	}
	return r
}
