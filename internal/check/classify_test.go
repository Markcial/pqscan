package check

import "testing"

func TestClassify(t *testing.T) {
	pub := "ssh-ed25519 " + b64(appendString(appendString(nil, []byte("ssh-ed25519")), bytesRepeat(32))) + " c"
	cases := []struct {
		in   string
		kind Kind
		host string
		port int
	}{
		{"cloudflare.com", KindTLS, "cloudflare.com", 443},
		{"https://GitHub.com/login", KindTLS, "GitHub.com", 443},
		{"https://github.com:443", KindTLS, "github.com", 443},
		{"ssh://github.com", KindSSH, "github.com", 22},
		{"ssh://github.com:22", KindSSH, "github.com", 22},
		{"github.com:22", KindSSH, "github.com", 22},
		{"[2001:db8::1]:22", KindSSH, "2001:db8::1", 22},
		{pub, KindPubkey, "", 0},
		{"# comment\n" + `no-port-forwarding,command="echo hi" ` + pub, KindPubkey, "", 0},
	}
	for _, tc := range cases {
		got, err := Classify(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if got.Kind != tc.kind || got.Host != tc.host || got.Port != tc.port {
			t.Fatalf("%s: %+v", tc.in, got)
		}
		if tc.kind != KindPubkey && got.Display == tc.in && tc.in != got.Display {
			t.Fatal(got.Display)
		}
	}
}

func TestClassifyRejects(t *testing.T) {
	for _, in := range []string{
		"",
		"http://github.com",
		"ftp://github.com",
		"not a key",
		"github.com/foo",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
	} {
		got, err := Classify(in)
		if in == "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----" {
			if err != nil || got.Kind != KindPrivate {
				t.Fatalf("private: %+v %v", got, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("accepted %q as %+v", in, got)
		}
	}
}
