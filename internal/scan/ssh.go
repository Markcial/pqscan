package scan

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// errStopAfterKEX aborts user authentication once the key exchange and the
// host-key signature check have finished. The client has already sent the
// SSH "none" method, which carries no credentials. It does not try a
// password, a key, or keyboard-interactive.
var errStopAfterKEX = errors.New("pqscan: stopped after key exchange")

// ScanSSH reports the SSH key-exchange algorithm negotiated with host and
// whether the server will complete mlkem768x25519-sha256 when that is the
// only algorithm offered.
//
// golang.org/x/crypto/ssh implements mlkem768x25519-sha256, curve25519-sha256
// and the ecdh-sha2-nistp* exchanges, so those results are negotiated.
// It does not implement sntrup761x25519-sha512. That name is reported only
// when it appears in the server's SSH_MSG_KEXINIT list, and the table says
// "advertised" so it is not mistaken for a completed exchange.
func ScanSSH(ctx context.Context, host string, opt Options) Result {
	res := Result{Host: host, Protocol: "ssh"}
	addr, name, err := SplitHost(host, "22")
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Address = addr
	res.ServerName = name

	adv, version, advErr := advertise(ctx, addr, opt)
	res.Advertised = adv
	if version != "" {
		res.ServerVersion = version
	}
	if advErr != nil && adv != nil {
		adv.Error = oneLine(advErr)
	}

	specs := []struct {
		name   string
		groups []string
	}{
		{ProbeDefault, defaultSSHKex()},
		{ProbeHybrid, []string{ssh.KeyExchangeMLKEM768X25519}},
		{ProbeClassical, classicalSSHKex()},
	}
	var versions []string
	var hostKeys []struct {
		algo string
		ok   bool
	}
	for _, sp := range specs {
		probe, ver, hostKey := negotiate(ctx, addr, sp.name, sp.groups, opt)
		res.Probes = append(res.Probes, probe)
		versions = append(versions, ver)
		hostKeys = append(hostKeys, struct {
			algo string
			ok   bool
		}{hostKey, probe.OK})
	}
	if res.ServerVersion == "" {
		for _, v := range versions {
			if v != "" {
				res.ServerVersion = v
				break
			}
		}
	}

	anyOK := false
	for i, p := range res.Probes {
		if !p.OK {
			continue
		}
		anyOK = true
		if p.Name == ProbeDefault {
			res.Negotiated = p.Negotiated
			res.NegotiatedKind = p.Kind
			if hostKeys[i].algo != "" {
				res.HostKeyAlgorithm = hostKeys[i].algo
				res.HostKeyKind = hostKeyKind(hostKeys[i].algo)
			}
		}
		if p.Name == ProbeHybrid && p.Negotiated == ssh.KeyExchangeMLKEM768X25519 {
			res.HybridSupported = true
		}
		if p.Name == ProbeClassical {
			res.ClassicalGroup = p.Negotiated
		}
	}
	if res.HostKeyAlgorithm == "" {
		for i, p := range res.Probes {
			if p.OK && hostKeys[i].algo != "" {
				res.HostKeyAlgorithm = hostKeys[i].algo
				res.HostKeyKind = hostKeyKind(hostKeys[i].algo)
				break
			}
		}
	}
	if !anyOK {
		res.Error = joinProbeErrors(res.Probes)
	}
	return res
}

func defaultSSHKex() []string {
	return []string{
		ssh.KeyExchangeMLKEM768X25519,
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
		ssh.KeyExchangeECDHP384,
		ssh.KeyExchangeECDHP521,
		ssh.KeyExchangeDH14SHA256,
		ssh.KeyExchangeDH16SHA512,
		ssh.KeyExchangeDHGEXSHA256,
	}
}

func classicalSSHKex() []string {
	return []string{
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
		ssh.KeyExchangeECDHP384,
		ssh.KeyExchangeECDHP521,
	}
}

func advertise(ctx context.Context, addr string, opt Options) (*SSHAdvertisement, string, error) {
	conn, err := dialTimeout(ctx, addr, opt)
	if err != nil {
		return &SSHAdvertisement{Source: kexInitSource}, "", err
	}
	defer conn.Close()
	return readAdvertisement(conn)
}

func negotiate(ctx context.Context, addr, name string, kex []string, opt Options) (Probe, string, string) {
	probe := Probe{
		Name:   name,
		Groups: append([]string(nil), kex...),
		Source: "negotiated",
	}
	conn, err := dialTimeout(ctx, addr, opt)
	if err != nil {
		probe.Error = oneLine(err)
		return probe, "", ""
	}
	defer conn.Close()

	var got ssh.NegotiatedAlgorithms
	var version string
	stopped := false
	cfg := &ssh.ClientConfig{
		User:            "pqscan",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		AuthCallback: func(actx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			got = actx.Algorithms
			version = strings.TrimSpace(string(actx.Metadata.ServerVersion()))
			stopped = true
			return nil, errStopAfterKEX
		},
	}
	// KeyExchanges is promoted from the embedded Config. Assigning it keeps
	// the composite literal valid for the Go 1.26 language version.
	cfg.KeyExchanges = kex
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err == nil {
		if meta, ok := sshConn.(ssh.AlgorithmsConnMetadata); ok {
			got = meta.Algorithms()
		}
		version = strings.TrimSpace(string(sshConn.ServerVersion()))
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				_ = ch.Reject(ssh.Prohibited, "pqscan stops after key exchange")
			}
		}()
		sshConn.Close()
	} else if !stopped || got.KeyExchange == "" {
		probe.Error = oneLine(err)
		return probe, version, ""
	}

	probe.OK = true
	probe.Negotiated = got.KeyExchange
	probe.Kind = kexKind(got.KeyExchange)
	return probe, version, got.HostKey
}

func kexKind(name string) string {
	switch {
	case name == "":
		return ""
	case name == kexMLKEM || isSntrup(name) || strings.Contains(name, "mlkem"):
		return "hybrid"
	default:
		return "classical"
	}
}

func hostKeyKind(algo string) string {
	a := strings.ToLower(algo)
	pq := strings.Contains(a, "mldsa") || strings.Contains(a, "ml-dsa") || strings.Contains(a, "slh-dsa") || strings.Contains(a, "slhdsa")
	classical := strings.Contains(a, "ed25519") || strings.Contains(a, "ecdsa") || strings.Contains(a, "rsa") || strings.Contains(a, "dss")
	switch {
	case algo == "":
		return ""
	case pq && classical:
		return "hybrid"
	case pq:
		return "post-quantum"
	default:
		return "classical"
	}
}
