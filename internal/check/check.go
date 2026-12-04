package check

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/markcial/pqscan/internal/scan"
)

// Field is one labeled fact on the result page.
type Field struct {
	Label string `json:"label"`
	Value string `json:"value"`
}

// Report is the JSON body of a completed check.
// A private key is not copied into any field.
type Report struct {
	OK       bool    `json:"ok"`
	Kind     string  `json:"kind,omitempty"`
	Verdict  string  `json:"verdict,omitempty"`
	Summary  string  `json:"summary,omitempty"`
	Warning  string  `json:"warning,omitempty"`
	Error    string  `json:"error,omitempty"`
	Target   string  `json:"target,omitempty"`
	Details  []Field `json:"details,omitempty"`
	Rejected bool    `json:"-"`
}

// Options controls one check. AllowPrivate is the local-testing switch:
// it permits loopback and non-standard ports, and it skips TLS verification
// so the self-signed example server can be scanned.
type Options struct {
	AllowPrivate bool
	Timeout      time.Duration
}

const privateWarning = "This looks like a private key. Only a public key is accepted, and this one was not stored. Paste the single line from the .pub file instead."

// Run classifies input and either parses a public key or dials a server.
func Run(ctx context.Context, input string, opt Options) Report {
	if opt.Timeout <= 0 {
		opt.Timeout = 8 * time.Second
	}
	parsed, err := Classify(input)
	if err != nil {
		return Report{Error: err.Error(), Rejected: true}
	}
	if parsed.Kind == KindPrivate {
		return Report{
			Kind:     string(KindPrivate),
			Warning:  privateWarning,
			Target:   "private key",
			Rejected: true,
		}
	}
	if parsed.Kind == KindPubkey {
		return runKey(parsed)
	}
	return runDial(ctx, parsed, opt)
}

func runKey(parsed Parsed) Report {
	key, err := ParsePublicKey(parsed.KeyLine)
	if errors.Is(err, ErrPrivateKey) {
		return Report{Kind: string(KindPrivate), Warning: privateWarning, Target: "private key", Rejected: true}
	}
	if err != nil {
		return Report{Kind: string(KindPubkey), Error: err.Error(), Target: "public key", Rejected: true}
	}
	verdict, summary, warning := verdictFromKey(key)
	return Report{
		OK:      true,
		Kind:    string(KindPubkey),
		Verdict: verdict,
		Summary: summary,
		Warning: warning,
		Target:  key.Type,
		Details: keyFields(key),
	}
}

func runDial(ctx context.Context, parsed Parsed, opt Options) Report {
	ip, err := Screen(ctx, parsed.Host, parsed.Port, parsed.Kind, opt.AllowPrivate)
	if err != nil {
		return Report{Kind: string(parsed.Kind), Error: err.Error(), Target: parsed.Display, Rejected: true}
	}
	scanOpt := scan.Options{
		Timeout:  opt.Timeout,
		Insecure: opt.AllowPrivate,
	}
	if ip != nil {
		pin := append(net.IP(nil), ip...)
		scanOpt.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(pin.String(), port))
		}
	}
	addr := net.JoinHostPort(parsed.Host, fmt.Sprintf("%d", parsed.Port))
	// Three TLS probes, or four SSH connections, each bounded by Timeout.
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout*4+2*time.Second)
	defer cancel()
	var result scan.Result
	if parsed.Kind == KindSSH {
		result = scan.ScanSSH(ctx, addr, scanOpt)
	} else {
		result = scan.Scan(ctx, addr, scanOpt)
	}
	rep := Report{Kind: string(parsed.Kind), Target: parsed.Display}
	if result.Error != "" {
		rep.Error = result.Error
		if parsed.Kind == KindSSH {
			rep.Details = sshFields(result)
		} else {
			rep.Details = tlsFields(result)
		}
		return rep
	}
	var verdict, summary string
	if parsed.Kind == KindSSH {
		verdict, summary = verdictFromSSH(result)
		rep.Details = sshFields(result)
	} else {
		verdict, summary = verdictFromTLS(result)
		rep.Details = tlsFields(result)
	}
	rep.OK = true
	rep.Verdict = verdict
	rep.Summary = summary
	return rep
}
