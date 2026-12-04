// Package scan dials TLS 1.3 servers and reports the key-exchange group.
//
// Each host is contacted three times. The first handshake uses Go's default
// groups. The second offers only X25519MLKEM768, so a server that supports
// the hybrid still shows it when a client would otherwise stay classical.
// The third offers only X25519, P-256, P-384 and P-521.
//
// Go ignores the order of Config.CurvePreferences and applies its own
// preference, which ranks hybrid groups above classical ones. A classical
// probe therefore has to omit the hybrid group. Listing it last does not
// turn it off.
package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	ProbeDefault   = "default"
	ProbeHybrid    = "hybrid"
	ProbeClassical = "classical"
)

// IANA named groups that this module does not refer to by a Go constant, so
// the code still builds on Go 1.25. SecP256r1MLKEM768 and SecP384r1MLKEM1024
// were added to crypto/tls in Go 1.26. MLKEM1024 was added in Go 1.27.
const (
	groupSecP256r1MLKEM768  uint16 = 4587
	groupSecP384r1MLKEM1024 uint16 = 4589
	groupMLKEM1024          uint16 = 514
)

// Options controls one scan. Timeout is applied to each handshake. Zero means
// the caller context is the only deadline. ServerName overrides SNI and
// certificate name checks for every host.
type Options struct {
	Timeout    time.Duration
	Insecure   bool
	ServerName string
	RootCAs    *x509.CertPool
	// DialContext, when set, replaces the default TCP dial. The web demo
	// uses it to connect only to an address that already passed the SSRF check.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Probe is one completed or failed handshake.
type Probe struct {
	Name string `json:"name"`
	// DefaultGroups is true when CurvePreferences was left empty, so the
	// groups actually offered are whatever this Go version enables.
	DefaultGroups bool `json:"default_groups"`
	// Groups is the explicit CurvePreferences list. Empty when DefaultGroups
	// is true. Order here is the list we passed in. Go may reorder it.
	Groups      []string `json:"groups,omitempty"`
	OK          bool     `json:"ok"`
	Negotiated  string   `json:"negotiated,omitempty"`
	GroupID     uint16   `json:"group_id,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	TLSVersion  string   `json:"tls_version,omitempty"`
	CipherSuite string   `json:"cipher_suite,omitempty"`
	// Source is "negotiated" for an SSH key exchange this process completed.
	// TLS probes leave it empty. sntrup761 is never negotiated here.
	Source string `json:"source,omitempty"`
	Error  string `json:"error,omitempty"`
}

// Leaf is the server certificate that authenticated the handshake.
// PostQuantum is true only when Go reports an ML-DSA or SLH-DSA algorithm.
// RSA, ECDSA and Ed25519 stay false: those signatures are still classical.
type Leaf struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	PostQuantum        bool   `json:"post_quantum"`
}

// Result is the three probes for one host, plus the fields the table shows.
// Protocol is "ssh" for an SSH scan and empty for TLS, which keeps the TLS
// JSON document shaped as it was before SSH support.
type Result struct {
	Host             string            `json:"host"`
	Address          string            `json:"address,omitempty"`
	ServerName       string            `json:"server_name,omitempty"`
	Protocol         string            `json:"protocol,omitempty"`
	HybridSupported  bool              `json:"hybrid_supported"`
	Negotiated       string            `json:"negotiated,omitempty"`
	NegotiatedKind   string            `json:"negotiated_kind,omitempty"`
	ClassicalGroup   string            `json:"classical_group,omitempty"`
	TLSVersion       string            `json:"tls_version,omitempty"`
	CipherSuite      string            `json:"cipher_suite,omitempty"`
	Leaf             *Leaf             `json:"leaf,omitempty"`
	ServerVersion    string            `json:"server_version,omitempty"`
	HostKeyAlgorithm string            `json:"host_key_algorithm,omitempty"`
	HostKeyKind      string            `json:"host_key_kind,omitempty"`
	Advertised       *SSHAdvertisement `json:"advertised,omitempty"`
	Probes           []Probe           `json:"probes,omitempty"`
	Error            string            `json:"error,omitempty"`
}

// SSHAdvertisement is the server's SSH_MSG_KEXINIT name lists.
// It is not a completed key exchange. golang.org/x/crypto/ssh does not
// implement sntrup761x25519-sha512, so that algorithm can only show up here.
type SSHAdvertisement struct {
	Source   string   `json:"source"`
	Kex      []string `json:"kex,omitempty"`
	HostKeys []string `json:"host_keys,omitempty"`
	Sntrup   bool     `json:"sntrup761x25519"`
	// MLDSA44Ed25519 is true when the server's KEXINIT lists the stable
	// OpenSSH 10.6 name ssh-mldsa44-ed25519. golang.org/x/crypto/ssh does
	// not negotiate that composite, so the table says "advertised".
	MLDSA44Ed25519 bool `json:"ssh_mldsa44_ed25519"`
	// MLDSA44Ed25519Experimental is the pre-10.6 "@openssh.com" name.
	// Those keys are not the stable algorithm and do not satisfy
	// -require-pq-hostkey.
	MLDSA44Ed25519Experimental bool   `json:"ssh_mldsa44_ed25519_experimental,omitempty"`
	Error                      string `json:"error,omitempty"`
}

// SplitHost turns "host" or "host:port" into an address with a port and the
// name to use for SNI. IP addresses get an empty server name so certificate
// verification uses the IP. defaultPort is used when host has none, "443"
// for TLS and "22" for SSH.
func SplitHost(host, defaultPort string) (addr, serverName string, err error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", "", errors.New("empty host")
	}
	if strings.Contains(host, "://") {
		return "", "", fmt.Errorf("%s: pass a host or host:port, not a URL", host)
	}

	if strings.HasPrefix(host, "[") && !strings.Contains(host, "]:") {
		if !strings.HasSuffix(host, "]") {
			return "", "", fmt.Errorf("%s: invalid IPv6 address", host)
		}
		inner := host[1 : len(host)-1]
		if net.ParseIP(inner) == nil {
			return "", "", fmt.Errorf("%s: invalid IPv6 address", host)
		}
		return net.JoinHostPort(inner, defaultPort), "", nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return net.JoinHostPort(host, defaultPort), "", nil
	}

	h, port, splitErr := net.SplitHostPort(host)
	if splitErr != nil {
		if !strings.Contains(splitErr.Error(), "missing port") {
			return "", "", fmt.Errorf("%s: %w", host, splitErr)
		}
		if ip := net.ParseIP(host); ip != nil {
			return net.JoinHostPort(host, defaultPort), "", nil
		}
		return net.JoinHostPort(host, defaultPort), host, nil
	}
	if port == "" {
		port = defaultPort
	}
	if net.ParseIP(h) != nil {
		return net.JoinHostPort(h, port), "", nil
	}
	return net.JoinHostPort(h, port), h, nil
}

// Scan runs the three handshakes. A server that refuses the hybrid group is
// a result, not a failure. Result.Error is set when the address is unusable
// or every handshake fails.
func Scan(ctx context.Context, host string, opt Options) Result {
	res := Result{Host: host}
	addr, sni, err := SplitHost(host, "443")
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Address = addr
	if opt.ServerName != "" {
		sni = opt.ServerName
	}
	res.ServerName = sni

	type spec struct {
		name   string
		curves []tls.CurveID
		groups []string
	}
	specs := []spec{
		{name: ProbeDefault},
		{
			name:   ProbeHybrid,
			curves: []tls.CurveID{tls.X25519MLKEM768},
			groups: []string{tls.X25519MLKEM768.String()},
		},
		{
			name: ProbeClassical,
			curves: []tls.CurveID{
				tls.X25519,
				tls.CurveP256,
				tls.CurveP384,
				tls.CurveP521,
			},
			groups: []string{
				tls.X25519.String(),
				tls.CurveP256.String(),
				tls.CurveP384.String(),
				tls.CurveP521.String(),
			},
		},
	}

	var leaves []*Leaf
	for _, sp := range specs {
		probe, leaf := dialProbe(ctx, addr, sni, sp.name, sp.curves, sp.groups, opt)
		res.Probes = append(res.Probes, probe)
		leaves = append(leaves, leaf)
	}

	chosen := -1
	for i, p := range res.Probes {
		if p.Name == ProbeDefault && p.OK {
			chosen = i
			break
		}
	}
	if chosen < 0 {
		for i, p := range res.Probes {
			if p.OK {
				chosen = i
				break
			}
		}
	}
	if chosen >= 0 {
		src := res.Probes[chosen]
		res.TLSVersion = src.TLSVersion
		res.CipherSuite = src.CipherSuite
		res.Leaf = leaves[chosen]
	}
	for _, p := range res.Probes {
		if p.Name == ProbeDefault && p.OK {
			res.Negotiated = p.Negotiated
			res.NegotiatedKind = p.Kind
		}
		if p.Name == ProbeHybrid && p.OK && p.GroupID == uint16(tls.X25519MLKEM768) {
			res.HybridSupported = true
		}
		if p.Name == ProbeClassical && p.OK {
			res.ClassicalGroup = p.Negotiated
		}
	}
	if chosen < 0 {
		res.Error = joinProbeErrors(res.Probes)
	}
	return res
}

func dialProbe(ctx context.Context, addr, serverName, name string, curves []tls.CurveID, groups []string, opt Options) (Probe, *Leaf) {
	probe := Probe{
		Name:          name,
		DefaultGroups: curves == nil,
		Groups:        groups,
	}
	if opt.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opt.Timeout)
		defer cancel()
	}

	cfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: opt.Insecure,
		RootCAs:            opt.RootCAs,
		CurvePreferences:   curves,
	}
	// crypto/tls.Dial fills an empty ServerName from the dial address, including
	// an IP. Certificate checks against 127.0.0.1 depend on that.
	if cfg.ServerName == "" {
		// Match crypto/tls.Dial: take the address up to the last colon,
		// brackets included, so an IP scan verifies the certificate the
		// same way it did before a custom dialer was added.
		host := addr
		if i := strings.LastIndex(addr, ":"); i != -1 {
			host = addr[:i]
		}
		clone := cfg.Clone()
		clone.ServerName = host
		cfg = clone
	}
	raw, err := dialContext(ctx, addr, opt)
	if err != nil {
		probe.Error = oneLine(err)
		return probe, nil
	}
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		probe.Error = oneLine(err)
		return probe, nil
	}
	defer tlsConn.Close()
	st := tlsConn.ConnectionState()
	if !st.HandshakeComplete {
		probe.Error = "handshake did not complete"
		return probe, nil
	}
	if st.Version != tls.VersionTLS13 {
		probe.Error = "negotiated " + tls.VersionName(st.Version) + ", want TLS 1.3"
		return probe, nil
	}

	probe.OK = true
	probe.GroupID = uint16(st.CurveID)
	probe.Negotiated = groupName(st.CurveID)
	probe.Kind = groupKind(st.CurveID)
	probe.TLSVersion = tls.VersionName(st.Version)
	probe.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
	if len(st.PeerCertificates) == 0 {
		return probe, nil
	}
	return probe, leafFrom(st.PeerCertificates[0])
}

func leafFrom(cert *x509.Certificate) *Leaf {
	sig := cert.SignatureAlgorithm.String()
	pub := cert.PublicKeyAlgorithm.String()
	return &Leaf{
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		SignatureAlgorithm: sig,
		PublicKeyAlgorithm: pub,
		PostQuantum:        postQuantumAlgo(sig, pub),
	}
}

func groupName(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	return id.String()
}

func groupKind(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "hybrid"
	}
	switch uint16(id) {
	case groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024:
		return "hybrid"
	case groupMLKEM1024:
		return "post-quantum"
	default:
		if id == 0 {
			return ""
		}
		return "classical"
	}
}

func postQuantumAlgo(sig, pub string) bool {
	s := strings.ToUpper(sig + " " + pub)
	return strings.Contains(s, "ML-DSA") ||
		strings.Contains(s, "MLDSA") ||
		strings.Contains(s, "SLH-DSA") ||
		strings.Contains(s, "SLHDSA")
}

func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

func joinProbeErrors(probes []Probe) string {
	if len(probes) == 0 {
		return "no handshakes attempted"
	}
	first := probes[0].Error
	same := first != ""
	for _, p := range probes[1:] {
		if p.Error != first {
			same = false
			break
		}
	}
	if same {
		return first
	}
	parts := make([]string, 0, len(probes))
	for _, p := range probes {
		if p.Error == "" {
			continue
		}
		parts = append(parts, p.Name+": "+p.Error)
	}
	if len(parts) == 0 {
		return "handshake failed"
	}
	return strings.Join(parts, "; ")
}

// GroupRejected reports whether err is a peer refusing the offered groups
// or TLS version, as opposed to a timeout, a DNS failure, or a bad certificate.
func GroupRejected(err string) bool {
	m := strings.ToLower(err)
	switch {
	case strings.Contains(m, "handshake failure"):
		return true
	case strings.Contains(m, "insufficient security"):
		return true
	case strings.Contains(m, "illegal parameter"):
		return true
	case strings.Contains(m, "protocol version"):
		return true
	case strings.Contains(m, "no supported versions"):
		return true
	case strings.Contains(m, "no common algorithm"):
		return true
	default:
		return false
	}
}
