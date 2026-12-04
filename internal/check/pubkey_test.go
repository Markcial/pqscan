package check

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseEd25519(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := "ssh-ed25519 " + b64(appendString(appendString(nil, []byte("ssh-ed25519")), pub)) + " ci@example"
	got, err := ParsePublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != "no" || got.Class != "classical" || got.Bits != 256 || got.Comment != "ci@example" {
		t.Fatalf("%+v", got)
	}
	if !strings.HasPrefix(got.Fingerprint, "SHA256:") {
		t.Fatal(got.Fingerprint)
	}
}

func TestParseAuthorizedKeysOptions(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := `command="echo hi",no-pty ssh-ed25519 ` + b64(appendString(appendString(nil, []byte("ssh-ed25519")), pub)) + ` user@host`
	got, err := ParsePublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != "ssh-ed25519" || got.Options == "" || got.Comment != "user@host" {
		t.Fatalf("%+v", got)
	}
}

func TestParseMLDSAAndExperimental(t *testing.T) {
	body := bytesRepeat(compositePublicLen)
	stable := TypeMLDSA + " " + b64(appendString(appendString(nil, []byte(TypeMLDSA)), body)) + " new"
	got, err := ParsePublicKey(stable)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != "yes" || got.Obsolete || !strings.Contains(got.Size, "1344") {
		t.Fatalf("%+v", got)
	}
	exp := TypeMLDSAExp + " " + b64(appendString(appendString(nil, []byte(TypeMLDSAExp)), body))
	got, err = ParsePublicKey(exp)
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != "partial" || !got.Obsolete {
		t.Fatalf("%+v", got)
	}
}

func TestParseRSAAndECDSAAndSK(t *testing.T) {
	mod := bytes.Repeat([]byte{0xff}, 64)
	e := []byte{1, 0, 1}
	blob := appendString(nil, []byte("ssh-rsa"))
	blob = append(blob, mpint(e)...)
	blob = append(blob, mpint(mod)...)
	got, err := ParsePublicKey("ssh-rsa " + b64(blob))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != "no" || got.Bits != 512 {
		t.Fatalf("rsa %+v", got)
	}

	blob = appendString(nil, []byte("ecdsa-sha2-nistp256"))
	blob = appendString(blob, []byte("nistp256"))
	blob = appendString(blob, []byte{0x04, 1, 2})
	got, err = ParsePublicKey("ecdsa-sha2-nistp256 " + b64(blob) + " ecdsa")
	if err != nil {
		t.Fatal(err)
	}
	if got.Bits != 256 || got.Verdict != "no" {
		t.Fatalf("ecdsa %+v", got)
	}

	blob = appendString(nil, []byte("sk-ssh-ed25519@openssh.com"))
	blob = appendString(blob, bytesRepeat(32))
	blob = appendString(blob, []byte("ssh:"))
	got, err = ParsePublicKey("sk-ssh-ed25519@openssh.com " + b64(blob))
	if err != nil {
		t.Fatal(err)
	}
	if got.Verdict != "no" || !strings.Contains(got.Size, "security key") {
		t.Fatalf("sk %+v", got)
	}
}

func TestRejectPrivateKeys(t *testing.T) {
	samples := []string{
		"-----BEGIN OPENSSH PRIVATE KEY-----\nAAA\n-----END OPENSSH PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\nAAA\n-----END RSA PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----\nAAA\n-----END EC PRIVATE KEY-----",
		"openssh-key-v1\x00more",
		"PuTTY-User-Key-File-2: ssh-ed25519",
	}
	for _, s := range samples {
		if _, err := ParsePublicKey(s); err != ErrPrivateKey {
			// ParsePublicKey on a PEM may fail classify inside split before LooksPrivate
			// if the line is not a key. LooksPrivate is checked first.
			if err != ErrPrivateKey {
				t.Fatalf("input %q: %v", s, err)
			}
		}
		rep := Run(t.Context(), s, Options{})
		if rep.Kind != string(KindPrivate) || !rep.Rejected || strings.Contains(rep.Warning, "BEGIN") {
			t.Fatalf("report for private: %+v", rep)
		}
		if strings.Contains(rep.Warning+rep.Error+rep.Summary+rep.Target, "AAA") {
			t.Fatal("private key material leaked into the report")
		}
	}
}

func TestFingerprintMatchesOpenSSH(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	line := "ssh-ed25519 " + b64(appendString(appendString(nil, []byte("ssh-ed25519")), pub)) + " fp@test"
	dir := t.TempDir()
	path := filepath.Join(dir, "id.pub")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "-l", "-f", path).Output()
	if err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	got, err := ParsePublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), got.Fingerprint) {
		t.Fatalf("ssh-keygen %s\nparsed %s", out, got.Fingerprint)
	}
}

func appendString(dst, s []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	dst = append(dst, n[:]...)
	return append(dst, s...)
}

func mpint(b []byte) []byte {
	if len(b) == 0 {
		b = []byte{0}
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return appendString(nil, b)
}

func b64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func bytesRepeat(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 0x11
	}
	return b
}
