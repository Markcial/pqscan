package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func TestPubkeyCommand(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := putStr(putStr(nil, []byte("ssh-ed25519")), pub)
	line := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(body) + " cli@test"
	var out, errb bytes.Buffer
	if code := run([]string{"pubkey", line}, &out, &errb, strings.NewReader("")); code != 0 {
		t.Fatalf("code %d\n%s\n%s", code, errb.String(), out.String())
	}
	if !strings.Contains(out.String(), "post-quantum: no") || !strings.Contains(out.String(), "SHA256:") {
		t.Fatal(out.String())
	}
	out.Reset()
	errb.Reset()
	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n"
	if code := run([]string{"pubkey"}, &out, &errb, strings.NewReader(pem)); code != 1 {
		t.Fatalf("private code %d\n%s", code, errb.String())
	}
	if strings.Contains(errb.String()+out.String(), "not-a-real-key") {
		t.Fatal("private key was printed")
	}
}

func putStr(dst, s []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	dst = append(dst, n[:]...)
	return append(dst, s...)
}
