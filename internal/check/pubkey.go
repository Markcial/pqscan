// Package check turns one pasted input into a post-quantum verdict.
// A public key is parsed in memory. Nothing in this package writes it down.
package check

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// TypeMLDSA is the stable OpenSSH 10.6 composite public-key name.
	TypeMLDSA = "ssh-mldsa44-ed25519"
	// TypeMLDSAExp is the experimental name from OpenSSH 10.4.
	// OpenSSH 10.6 says keys with this name must be regenerated.
	TypeMLDSAExp = "ssh-mldsa44-ed25519@openssh.com"

	compositePublicLen = 1344 // ML-DSA-44 (1312) + Ed25519 (32)
	maxKeyLine         = 16 << 10
)

// ErrPrivateKey means the input looks like a private key. Callers must
// not store it and must not treat it as a public key.
var ErrPrivateKey = errors.New("private key")

// PublicKey is the part of an authorized_keys line that is safe to show.
type PublicKey struct {
	Type        string
	Comment     string
	Options     string
	Fingerprint string
	Bits        int
	Size        string
	Class       string
	Verdict     string
	Obsolete    bool
}

// LooksPrivate reports whether s contains a private-key marker.
// It is intentionally broad: a public-key comment that says "private key"
// is refused rather than parsed.
func LooksPrivate(s string) bool {
	l := strings.ToLower(s)
	for _, n := range []string{
		"private key",
		"openssh-key-v1",
		"putty-user-key-file",
		"proc-type: 4,encrypted",
	} {
		if strings.Contains(l, n) {
			return true
		}
	}
	return false
}

// ParsePublicKey parses one authorized_keys line.
// Options and a trailing comment are accepted. A private key returns ErrPrivateKey.
func ParsePublicKey(line string) (PublicKey, error) {
	line = strings.TrimSpace(strings.TrimRight(line, "\r"))
	if line == "" || strings.HasPrefix(line, "#") {
		return PublicKey{}, errors.New("empty public key line")
	}
	if len(line) > maxKeyLine {
		return PublicKey{}, errors.New("public key line is too long")
	}
	if LooksPrivate(line) {
		return PublicKey{}, ErrPrivateKey
	}
	opts, typ, blob64, comment, err := splitKeyLine(line)
	if err != nil {
		return PublicKey{}, err
	}
	raw, err := decodeBlob(blob64)
	if err != nil {
		return PublicKey{}, err
	}
	if bytesHasPrivateMagic(raw) {
		return PublicKey{}, ErrPrivateKey
	}
	wireType, rest, err := sshBytes(raw)
	if err != nil {
		return PublicKey{}, fmt.Errorf("public key blob: %w", err)
	}
	if string(wireType) != typ {
		return PublicKey{}, errors.New("key type does not match the blob")
	}
	bits, size, err := describeKey(typ, rest)
	if err != nil {
		return PublicKey{}, err
	}
	sum := sha256.Sum256(raw)
	verdict, class, obsolete := classifyKeyType(typ)
	return PublicKey{
		Type:        typ,
		Comment:     comment,
		Options:     opts,
		Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
		Bits:        bits,
		Size:        size,
		Class:       class,
		Verdict:     verdict,
		Obsolete:    obsolete,
	}, nil
}

func classifyKeyType(typ string) (verdict, class string, obsolete bool) {
	switch {
	case typ == TypeMLDSAExp || strings.HasPrefix(typ, TypeMLDSAExp):
		return "partial", "obsolete experimental", true
	case typ == TypeMLDSA || strings.HasPrefix(typ, "ssh-mldsa44-ed25519-cert"):
		return "yes", "post-quantum hybrid", false
	case strings.Contains(typ, "mldsa") || strings.Contains(typ, "slh-dsa") || strings.Contains(typ, "slhdsa"):
		return "yes", "post-quantum", false
	default:
		return "no", "classical", false
	}
}

func splitKeyLine(line string) (opts, typ, blob, comment string, err error) {
	field, rest, err := readField(line)
	if err != nil {
		return "", "", "", "", errors.New("not a public key line")
	}
	if !isKeyType(field) {
		opts = field
		field, rest, err = readField(rest)
		if err != nil || !isKeyType(field) {
			return "", "", "", "", errors.New("not a public key line")
		}
	}
	typ = field
	blob, rest, err = readField(rest)
	if err != nil || blob == "" {
		return "", "", "", "", errors.New("public key line is missing the key data")
	}
	if strings.Contains(blob, "=") && strings.ContainsAny(blob, " \t") {
		return "", "", "", "", errors.New("not a public key line")
	}
	return opts, typ, blob, strings.TrimSpace(rest), nil
}

func readField(s string) (string, string, error) {
	s = strings.TrimLeftFunc(s, unicode.IsSpace)
	if s == "" {
		return "", "", errors.New("missing field")
	}
	var b strings.Builder
	quote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' {
			quote = !quote
			b.WriteByte(c)
			continue
		}
		if !quote && (c == ' ' || c == '\t') {
			return b.String(), s[i:], nil
		}
		b.WriteByte(c)
	}
	if quote {
		return "", "", errors.New("unbalanced quote in key options")
	}
	return b.String(), "", nil
}

func isKeyType(s string) bool {
	switch s {
	case "ssh-ed25519", "ssh-rsa", "ssh-dss",
		"ssh-ed25519-cert-v01@openssh.com",
		"ssh-rsa-cert-v01@openssh.com",
		"ssh-dss-cert-v01@openssh.com",
		TypeMLDSA, TypeMLDSAExp,
		"ssh-mldsa44-ed25519-cert-v01@openssh.com":
		return true
	}
	if strings.HasPrefix(s, "ecdsa-sha2-") {
		return true
	}
	if strings.HasPrefix(s, "sk-ssh-") || strings.HasPrefix(s, "sk-ecdsa-") || strings.HasPrefix(s, "webauthn-sk-") {
		return true
	}
	if strings.Contains(s, "-cert-v01@openssh.com") {
		return true
	}
	return false
}

func decodeBlob(s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, errors.New("key data is not valid text")
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) > 0 {
			return raw, nil
		}
	}
	return nil, errors.New("key data is not base64")
}

func bytesHasPrivateMagic(b []byte) bool {
	return strings.Contains(strings.ToLower(string(b)), "openssh-key-v1") ||
		strings.Contains(string(b), "PRIVATE KEY")
}

func sshBytes(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated")
	}
	n := binary.BigEndian.Uint32(b[:4])
	if n > 1<<20 || int(n) > len(b)-4 {
		return nil, nil, errors.New("truncated")
	}
	return b[4 : 4+n], b[4+n:], nil
}

func describeKey(typ string, rest []byte) (int, string, error) {
	switch {
	case typ == TypeMLDSA || typ == TypeMLDSAExp || strings.HasPrefix(typ, "ssh-mldsa44-ed25519"):
		body, left, err := sshBytes(rest)
		if err != nil {
			return 0, "", fmt.Errorf("public key blob: %w", err)
		}
		if len(left) != 0 && !strings.Contains(typ, "-cert-") {
			return 0, "", errors.New("public key blob has trailing data")
		}
		if len(body) != compositePublicLen {
			return 0, "", fmt.Errorf("ssh-mldsa44-ed25519 public key is %d bytes, want %d", len(body), compositePublicLen)
		}
		return 0, "1344-byte composite (ML-DSA-44 1312 + Ed25519 32)", nil
	case typ == "ssh-ed25519" || typ == "ssh-ed25519-cert-v01@openssh.com" || typ == "sk-ssh-ed25519@openssh.com" || typ == "sk-ssh-ed25519-cert-v01@openssh.com":
		body, _, err := sshBytes(rest)
		if err != nil {
			return 0, "", fmt.Errorf("public key blob: %w", err)
		}
		if len(body) != 32 {
			return 0, "", fmt.Errorf("Ed25519 public key is %d bytes, want 32", len(body))
		}
		if strings.Contains(typ, "sk-") {
			return 256, "256-bit Ed25519 security key", nil
		}
		return 256, "256-bit Ed25519", nil
	case strings.HasPrefix(typ, "ecdsa-sha2-") || strings.HasPrefix(typ, "sk-ecdsa-") || strings.HasPrefix(typ, "webauthn-sk-ecdsa-"):
		curve, left, err := sshBytes(rest)
		if err != nil {
			return 0, "", fmt.Errorf("public key blob: %w", err)
		}
		if _, _, err := sshBytes(left); err != nil {
			return 0, "", fmt.Errorf("public key blob: %w", err)
		}
		bits := curveBits(string(curve))
		if bits == 0 {
			return 0, string(curve), nil
		}
		label := "ECDSA"
		if strings.Contains(typ, "sk-") || strings.Contains(typ, "webauthn-") {
			label = "ECDSA security key"
		}
		return bits, fmt.Sprintf("%d-bit %s (%s)", bits, label, curve), nil
	case typ == "ssh-rsa" || typ == "ssh-rsa-cert-v01@openssh.com":
		_, left, err := sshBytes(rest)
		if err != nil {
			return 0, "", fmt.Errorf("public key blob: %w", err)
		}
		mod, _, err := sshBytes(left)
		if err != nil {
			return 0, "", fmt.Errorf("public key blob: %w", err)
		}
		bits := new(big.Int).SetBytes(mod).BitLen()
		if bits < 512 {
			return 0, "", errors.New("RSA modulus is too small to be a public key")
		}
		return bits, fmt.Sprintf("%d-bit RSA", bits), nil
	case typ == "ssh-dss" || typ == "ssh-dss-cert-v01@openssh.com":
		p, _, err := sshBytes(rest)
		if err != nil {
			return 0, "", fmt.Errorf("public key blob: %w", err)
		}
		bits := new(big.Int).SetBytes(p).BitLen()
		return bits, fmt.Sprintf("%d-bit DSA", bits), nil
	default:
		return 0, fmt.Sprintf("%d-byte blob", len(rest)), nil
	}
}

func curveBits(name string) int {
	switch name {
	case "nistp256":
		return 256
	case "nistp384":
		return 384
	case "nistp521":
		return 521
	default:
		return 0
	}
}
