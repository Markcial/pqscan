package check

import (
	"strings"
	"testing"
)

func TestScreenBlocksPrivateAndOddPorts(t *testing.T) {
	ctx := t.Context()
	blocked := []struct {
		host string
		port int
		kind Kind
	}{
		{"127.0.0.1", 443, KindTLS},
		{"10.1.2.3", 443, KindTLS},
		{"172.16.0.1", 443, KindTLS},
		{"192.168.1.1", 443, KindTLS},
		{"169.254.169.254", 443, KindTLS},
		{"0.0.0.0", 443, KindTLS},
		{"255.255.255.255", 443, KindTLS},
		{"::1", 443, KindTLS},
		{"fe80::1", 443, KindTLS},
		{"fc00::1", 443, KindTLS},
		{"8.8.8.8", 8443, KindTLS},
		{"8.8.8.8", 22, KindTLS},
		{"1.1.1.1", 443, KindSSH},
		{"1.1.1.1", 2222, KindSSH},
	}
	for _, tc := range blocked {
		if _, err := Screen(ctx, tc.host, tc.port, tc.kind, false); err == nil {
			t.Fatalf("allowed %s %d %s", tc.host, tc.port, tc.kind)
		}
	}
	ip, err := Screen(ctx, "1.1.1.1", 443, KindTLS, false)
	if err != nil || ip.String() != "1.1.1.1" {
		t.Fatalf("public: %v %v", ip, err)
	}
	ip, err = Screen(ctx, "8.8.8.8", 22, KindSSH, false)
	if err != nil || ip.String() != "8.8.8.8" {
		t.Fatalf("ssh public: %v %v", ip, err)
	}
	if _, err := Screen(ctx, "127.0.0.1", 8443, KindTLS, true); err != nil {
		t.Fatal(err)
	}
	if _, err := Screen(ctx, "localhost", 443, KindTLS, false); err == nil {
		t.Fatal("localhost was allowed")
	} else if !strings.Contains(err.Error(), "not a public address") && !strings.Contains(err.Error(), "resolve") {
		t.Fatal(err)
	}
}

func TestVerdictMapping(t *testing.T) {
	tlsHybrid := verdictOnly(verdictFromTLS(resultTLS(true, false)))
	if tlsHybrid != "partial" {
		t.Fatal(tlsHybrid)
	}
	tlsPQ := verdictOnly(verdictFromTLS(resultTLS(true, true)))
	if tlsPQ != "yes" {
		t.Fatal(tlsPQ)
	}
	tlsNo := verdictOnly(verdictFromTLS(resultTLS(false, false)))
	if tlsNo != "no" {
		t.Fatal(tlsNo)
	}
}

func verdictOnly(v, _ string) string { return v }
