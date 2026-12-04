package check

import (
	"fmt"
	"strings"

	"github.com/markcial/pqscan/internal/scan"
)

func verdictFromTLS(r scan.Result) (verdict, summary string) {
	if r.Error != "" {
		return "", r.Error
	}
	leafPQ := r.Leaf != nil && r.Leaf.PostQuantum
	leaf := "no leaf certificate"
	if r.Leaf != nil {
		leaf = r.Leaf.SignatureAlgorithm
		if leaf == "" {
			leaf = r.Leaf.PublicKeyAlgorithm
		}
	}
	switch {
	case r.HybridSupported && leafPQ:
		return "yes", "The handshake negotiated a hybrid key exchange, and the leaf certificate uses a post-quantum signature."
	case r.HybridSupported:
		return "partial", fmt.Sprintf("The handshake negotiated a hybrid key exchange. The leaf certificate is still classical (%s).", leaf)
	default:
		neg := r.Negotiated
		if neg == "" {
			neg = "a classical group"
		}
		return "no", fmt.Sprintf("The server did not complete a handshake with X25519MLKEM768. The key exchange is %s.", neg)
	}
}

func verdictFromSSH(r scan.Result) (verdict, summary string) {
	if r.Error != "" {
		return "", r.Error
	}
	pqKey := r.HostKeyKind == "post-quantum" || r.HostKeyKind == "hybrid"
	adv := ""
	if r.Advertised != nil && r.Advertised.MLDSA44Ed25519 && r.HostKeyAlgorithm != TypeMLDSA {
		adv = " The server advertises ssh-mldsa44-ed25519, and this client did not select it."
	}
	switch {
	case r.HybridSupported && pqKey:
		return "yes", "The server negotiated mlkem768x25519-sha256 and a post-quantum host key."
	case r.HybridSupported:
		hk := r.HostKeyAlgorithm
		if hk == "" {
			hk = "a classical algorithm"
		}
		return "partial", fmt.Sprintf("The server negotiated mlkem768x25519-sha256. The host key it selected is classical (%s).%s", hk, adv)
	case r.Advertised != nil && r.Advertised.MLDSA44Ed25519:
		return "partial", "The key exchange is classical. The server advertises ssh-mldsa44-ed25519, and this client did not select it."
	default:
		neg := r.Negotiated
		if neg == "" {
			neg = "a classical algorithm"
		}
		return "no", fmt.Sprintf("The server did not negotiate mlkem768x25519-sha256. The key exchange is %s.", neg)
	}
}

func verdictFromKey(k PublicKey) (verdict, summary, warning string) {
	switch {
	case k.Obsolete:
		return "partial",
			"This is the experimental OpenSSH name ssh-mldsa44-ed25519@openssh.com. It is a post-quantum hybrid, and OpenSSH 10.6 says these keys must be regenerated.",
			"Obsolete. Generate a new key with ssh-keygen -t mldsa44-ed25519. The stable name is ssh-mldsa44-ed25519, with no @openssh.com suffix."
	case k.Verdict == "yes":
		return "yes", "This is a stable post-quantum hybrid public key: ML-DSA-44 combined with Ed25519.", ""
	default:
		return "no", fmt.Sprintf("This is a classical public key (%s).", k.Type), ""
	}
}

func tlsFields(r scan.Result) []Field {
	var f []Field
	add := func(label, value string) {
		if value != "" {
			f = append(f, Field{Label: label, Value: value})
		}
	}
	add("Negotiated group", r.Negotiated)
	add("Kind", r.NegotiatedKind)
	if r.Error == "" {
		add("Hybrid supported", yesNo(r.HybridSupported))
	}
	add("Classical fallback", r.ClassicalGroup)
	add("TLS", r.TLSVersion)
	add("Cipher", r.CipherSuite)
	if r.Leaf != nil {
		add("Leaf signature", r.Leaf.SignatureAlgorithm)
		add("Leaf public key", r.Leaf.PublicKeyAlgorithm)
		add("Leaf subject", r.Leaf.Subject)
	}
	return f
}

func sshFields(r scan.Result) []Field {
	var f []Field
	add := func(label, value string) {
		if value != "" {
			f = append(f, Field{Label: label, Value: value})
		}
	}
	add("Server", strings.TrimSpace(r.ServerVersion))
	add("Negotiated KEX", r.Negotiated)
	add("Kind", r.NegotiatedKind)
	if r.Error == "" {
		add("Hybrid supported", yesNo(r.HybridSupported))
	}
	add("Classical fallback", r.ClassicalGroup)
	add("Host key", r.HostKeyAlgorithm)
	add("Host key kind", r.HostKeyKind)
	add("sntrup761", sntrupCell(r))
	if r.Error == "" || r.Advertised != nil {
		add("PQ host key", scan.PQHostKeyCell(r))
	}
	return f
}

func keyFields(k PublicKey) []Field {
	f := []Field{
		{Label: "Key type", Value: k.Type},
		{Label: "Class", Value: k.Class},
		{Label: "Size", Value: k.Size},
		{Label: "Fingerprint", Value: k.Fingerprint},
	}
	if k.Comment != "" {
		f = append(f, Field{Label: "Comment", Value: k.Comment})
	}
	if k.Options != "" {
		f = append(f, Field{Label: "Options", Value: k.Options})
	}
	return f
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func sntrupCell(r scan.Result) string {
	if r.Advertised == nil {
		return ""
	}
	if r.Advertised.Sntrup {
		return "advertised"
	}
	if len(r.Advertised.Kex) == 0 && r.Advertised.Error != "" {
		return "error"
	}
	if len(r.Advertised.Kex) == 0 {
		return ""
	}
	return "no"
}
