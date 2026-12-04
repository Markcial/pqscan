package check

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Kind is what a single pasted input was recognized as.
type Kind string

const (
	KindTLS     Kind = "tls"
	KindSSH     Kind = "ssh"
	KindPubkey  Kind = "pubkey"
	KindPrivate Kind = "private"
)

// Parsed is a classified input with any URL userinfo removed.
type Parsed struct {
	Kind    Kind
	Host    string
	Port    int
	Display string
	KeyLine string
}

// Classify decides whether input is a TLS target, an SSH target, or one public key.
// A private key is classified as KindPrivate and must be rejected by the caller.
func Classify(input string) (Parsed, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return Parsed{}, fmt.Errorf("paste a hostname, an ssh:// URL, or one public key")
	}
	if len(raw) > maxKeyLine {
		return Parsed{}, fmt.Errorf("input is too long")
	}
	if LooksPrivate(raw) {
		return Parsed{Kind: KindPrivate, Display: "private key"}, nil
	}
	lines := keyLines(raw)
	if len(lines) == 0 {
		return Parsed{}, fmt.Errorf("paste a hostname, an ssh:// URL, or one public key")
	}
	if lineLooksLikeKey(lines[0]) {
		n := 0
		var key string
		for _, ln := range lines {
			if lineLooksLikeKey(ln) {
				n++
				if key == "" {
					key = ln
				}
			}
		}
		if n != 1 {
			return Parsed{}, fmt.Errorf("paste a single public key")
		}
		return Parsed{Kind: KindPubkey, Display: "public key", KeyLine: key}, nil
	}
	if len(lines) != 1 {
		return Parsed{}, fmt.Errorf("paste a single hostname, ssh:// URL, or public key")
	}
	return classifyTarget(lines[0])
}

func keyLines(raw string) []string {
	var out []string
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		out = append(out, ln)
	}
	return out
}

func lineLooksLikeKey(line string) bool {
	_, typ, blob, _, err := splitKeyLine(line)
	if err != nil || !isKeyType(typ) {
		return false
	}
	raw, err := decodeBlob(blob)
	return err == nil && len(raw) >= 8
}

func classifyTarget(one string) (Parsed, error) {
	if strings.ContainsAny(one, " \t") {
		return Parsed{}, fmt.Errorf("not a hostname, ssh:// URL, or public key")
	}
	if strings.Contains(one, "://") {
		return classifyURL(one)
	}
	if strings.Contains(one, "/") {
		return Parsed{}, fmt.Errorf("a hostname has no path; use https:// for a URL")
	}
	host, port, explicit, err := splitMaybePort(one, 0)
	if err != nil {
		return Parsed{}, err
	}
	if explicit && port == 22 {
		return target(KindSSH, host, 22)
	}
	if !explicit {
		port = 443
	}
	return target(KindTLS, host, port)
}

func classifyURL(one string) (Parsed, error) {
	u, err := url.Parse(one)
	if err != nil {
		return Parsed{}, fmt.Errorf("could not parse that URL")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https", "ssh":
	case "http":
		return Parsed{}, fmt.Errorf("http is not a TLS scan; use https://")
	default:
		return Parsed{}, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" {
		return Parsed{}, fmt.Errorf("URL has no hostname")
	}
	port := 443
	kind := KindTLS
	if scheme == "ssh" {
		port = 22
		kind = KindSSH
	}
	if p := u.Port(); p != "" {
		n, err := parsePort(p)
		if err != nil {
			return Parsed{}, err
		}
		port = n
	}
	return target(kind, host, port)
}

func splitMaybePort(one string, defaultPort int) (host string, port int, explicit bool, err error) {
	if h, p, err := net.SplitHostPort(one); err == nil {
		n, err := parsePort(p)
		if err != nil {
			return "", 0, false, err
		}
		h = strings.TrimSuffix(h, ".")
		if err := checkHost(h); err != nil {
			return "", 0, false, err
		}
		return h, n, true, nil
	}
	// A bare IPv6 address has colons and no brackets.
	if ip := net.ParseIP(one); ip != nil && ip.To4() == nil {
		return one, defaultPort, false, nil
	}
	if strings.Count(one, ":") == 1 {
		return "", 0, false, fmt.Errorf("could not parse host:port")
	}
	host = strings.TrimSuffix(one, ".")
	if err := checkHost(host); err != nil {
		return "", 0, false, err
	}
	return host, defaultPort, false, nil
}

func parsePort(p string) (int, error) {
	n, err := net.LookupPort("tcp", p)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", p)
	}
	// LookupPort accepts service names. Only digits are allowed here.
	for _, c := range p {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("invalid port %q", p)
		}
	}
	return n, nil
}

func checkHost(host string) error {
	if host == "" {
		return fmt.Errorf("missing hostname")
	}
	if strings.Contains(host, "%") {
		return fmt.Errorf("a scoped address is not a public scan target")
	}
	if strings.ContainsAny(host, " /?#@") {
		return fmt.Errorf("not a hostname")
	}
	return nil
}

func target(kind Kind, host string, port int) (Parsed, error) {
	host = strings.TrimSuffix(host, ".")
	if err := checkHost(host); err != nil {
		return Parsed{}, err
	}
	scheme := "https"
	if kind == KindSSH {
		scheme = "ssh"
	}
	return Parsed{
		Kind:    kind,
		Host:    host,
		Port:    port,
		Display: fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, fmt.Sprintf("%d", port))),
	}, nil
}
