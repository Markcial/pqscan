package scan

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"unicode/utf8"
)

// Report is the JSON document printed with -json.
type Report struct {
	Client  string   `json:"client"`
	Results []Result `json:"results"`
}

// NewReport stamps the Go version that produced the handshakes. Default
// groups change between Go releases, so the version belongs with the data.
func NewReport(results []Result) Report {
	return Report{Client: runtime.Version(), Results: results}
}

// FormatJSON writes an indented document. The trailing newline is included.
func FormatJSON(w io.Writer, results []Result) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(NewReport(results))
}

// FormatText writes a legend, an aligned table, probe failures that are not
// a simple "group not supported", and a one-line count. verbose adds one
// block per host with the groups each probe offered.
func FormatText(w io.Writer, results []Result, verbose bool) {
	fmt.Fprintf(w, "client: %s\n", runtime.Version())
	if sshReport(results) {
		formatSSH(w, results, verbose)
		return
	}
	fmt.Fprintln(w, "NEGOTIATED uses this client's default groups (X25519MLKEM768 is preferred since Go 1.24, unless GODEBUG=tlsmlkem=0).")
	fmt.Fprintln(w, "HYBRID is a second handshake that offers only X25519MLKEM768. CLASSICAL offers only X25519, P-256, P-384 and P-521.")
	fmt.Fprintln(w, "LEAF SIG / LEAF KEY are the server certificate. Classical signatures are still the common case.")
	fmt.Fprintln(w)

	header := []string{"HOST", "TLS", "NEGOTIATED", "KIND", "HYBRID", "CLASSICAL", "CIPHER", "LEAF SIG", "LEAF KEY"}
	rows := make([][]string, 1, len(results)+1)
	rows[0] = header
	for _, r := range results {
		rows = append(rows, cells(r))
	}
	widths := make([]int, len(header))
	for _, row := range rows {
		for i, c := range row {
			if n := utf8.RuneCountInString(c); n > widths[i] {
				widths[i] = n
			}
		}
	}
	for _, row := range rows {
		for i, c := range row {
			if i == len(row)-1 {
				fmt.Fprint(w, c)
				continue
			}
			pad := widths[i] - utf8.RuneCountInString(c)
			fmt.Fprint(w, c, strings.Repeat(" ", pad), "  ")
		}
		fmt.Fprintln(w)
	}

	for _, r := range results {
		name := r.Address
		if name == "" {
			name = r.Host
		}
		if r.Error != "" {
			fmt.Fprintf(w, "\n%s: %s\n", name, r.Error)
			continue
		}
		for _, p := range r.Probes {
			if p.Error == "" || GroupRejected(p.Error) {
				continue
			}
			fmt.Fprintf(w, "\n%s: %s probe: %s\n", name, p.Name, p.Error)
		}
	}

	if verbose {
		fmt.Fprintln(w)
		for _, r := range results {
			name := r.Address
			if name == "" {
				name = r.Host
			}
			fmt.Fprintln(w, name)
			for _, p := range r.Probes {
				offered := "go default"
				if !p.DefaultGroups {
					offered = strings.Join(p.Groups, ",")
					if offered == "" {
						offered = "-"
					}
				}
				neg := p.Negotiated
				if neg == "" {
					neg = "-"
				}
				fmt.Fprintf(w, "  %-10s %-16s  offered: %s\n", p.Name, neg, offered)
				if p.Error != "" {
					fmt.Fprintf(w, "             %s\n", p.Error)
				}
			}
			if r.Leaf != nil {
				pq := "classical signature"
				if r.Leaf.PostQuantum {
					pq = "post-quantum signature"
				}
				fmt.Fprintf(w, "  leaf       %s  %s  (%s)\n  subject    %s\n",
					r.Leaf.SignatureAlgorithm, r.Leaf.PublicKeyAlgorithm, pq, r.Leaf.Subject)
			}
		}
	}

	writeSummary(w, results)
}

func writeSummary(w io.Writer, results []Result) {
	reached, hybrid := 0, 0
	for _, r := range results {
		if r.Error == "" && len(r.Probes) > 0 {
			reached++
		}
		if r.HybridSupported {
			hybrid++
		}
	}
	hostWord := "hosts"
	if len(results) == 1 {
		hostWord = "host"
	}
	supportVerb := "support"
	if hybrid == 1 {
		supportVerb = "supports"
	}
	what := "X25519MLKEM768"
	verb := supportVerb
	if sshReport(results) {
		what = kexMLKEM
		verb = "negotiated"
	}
	fmt.Fprintf(w, "\n%d %s, %d reached, %d %s %s.\n", len(results), hostWord, reached, hybrid, verb, what)
}

func sshReport(results []Result) bool {
	for _, r := range results {
		if r.Protocol == "ssh" {
			return true
		}
	}
	return false
}

func formatSSH(w io.Writer, results []Result, verbose bool) {
	fmt.Fprintln(w, "NEGOTIATED is a completed key exchange. This client offers mlkem768x25519-sha256 first, then curve25519-sha256, ecdh-sha2-nistp256/384/521, and non-SHA1 Diffie-Hellman groups.")
	fmt.Fprintln(w, "HYBRID is a second key exchange that offers only mlkem768x25519-sha256. yes means that algorithm was negotiated.")
	fmt.Fprintln(w, "CLASSICAL offers only curve25519-sha256 and ecdh-sha2-nistp256/384/521, and is negotiated.")
	fmt.Fprintln(w, "HOST KEY is the host-key algorithm negotiated with this client. It is a signature.")
	fmt.Fprintln(w, "SNTRUP is read from SSH_MSG_KEXINIT. advertised means the server listed sntrup761x25519-sha512. golang.org/x/crypto/ssh does not implement it, so it is not negotiated.")
	fmt.Fprintln(w, "PQ HOST KEY is ssh-mldsa44-ed25519. advertised means the server listed it. This client cannot select it, so a classical host key can still be the one negotiated.")
	fmt.Fprintln(w)

	header := []string{"HOST", "SERVER", "NEGOTIATED", "KIND", "HYBRID", "CLASSICAL", "HOST KEY", "SNTRUP", "PQ HOST KEY"}
	rows := make([][]string, 1, len(results)+1)
	rows[0] = header
	for _, r := range results {
		rows = append(rows, sshCells(r))
	}
	widths := make([]int, len(header))
	for _, row := range rows {
		for i, c := range row {
			if n := utf8.RuneCountInString(c); n > widths[i] {
				widths[i] = n
			}
		}
	}
	for _, row := range rows {
		for i, c := range row {
			if i == len(row)-1 {
				fmt.Fprint(w, c)
				continue
			}
			pad := widths[i] - utf8.RuneCountInString(c)
			fmt.Fprint(w, c, strings.Repeat(" ", pad), "  ")
		}
		fmt.Fprintln(w)
	}

	for _, r := range results {
		name := r.Address
		if name == "" {
			name = r.Host
		}
		if r.Error != "" {
			fmt.Fprintf(w, "\n%s: %s\n", name, r.Error)
		}
		if r.Advertised != nil && r.Advertised.Error != "" && r.Error == "" {
			fmt.Fprintf(w, "\n%s: kexinit: %s\n", name, r.Advertised.Error)
		}
		if r.Error != "" {
			continue
		}
		for _, p := range r.Probes {
			if p.Error == "" || GroupRejected(p.Error) {
				continue
			}
			fmt.Fprintf(w, "\n%s: %s probe: %s\n", name, p.Name, p.Error)
		}
	}

	if verbose {
		fmt.Fprintln(w)
		for _, r := range results {
			name := r.Address
			if name == "" {
				name = r.Host
			}
			fmt.Fprintln(w, name)
			for _, p := range r.Probes {
				neg := p.Negotiated
				if neg == "" {
					neg = "-"
				}
				fmt.Fprintf(w, "  %-10s %-24s  negotiated, offered: %s\n", p.Name, neg, strings.Join(p.Groups, ","))
				if p.Error != "" {
					fmt.Fprintf(w, "             %s\n", p.Error)
				}
			}
			if r.Advertised != nil && len(r.Advertised.Kex) > 0 {
				fmt.Fprintf(w, "  advertised kex (%s): %s\n", r.Advertised.Source, strings.Join(r.Advertised.Kex, ","))
			}
			if r.HostKeyAlgorithm != "" {
				fmt.Fprintf(w, "  host key   %s (%s)\n", r.HostKeyAlgorithm, r.HostKeyKind)
			}
		}
	}

	writeSummary(w, results)
}

func sshCells(r Result) []string {
	host := r.Address
	if host == "" {
		host = r.Host
	}
	server, neg, kind, hostKey := "-", "-", "-", "-"
	if r.ServerVersion != "" {
		server = r.ServerVersion
	}
	if r.Negotiated != "" {
		neg = r.Negotiated
	}
	if r.NegotiatedKind != "" {
		kind = r.NegotiatedKind
	}
	if r.HostKeyAlgorithm != "" {
		hostKey = r.HostKeyAlgorithm
	}
	hybrid, classical := "-", "-"
	if p, ok := findProbe(r.Probes, ProbeHybrid); ok {
		hybrid = supportCell(p)
	}
	if p, ok := findProbe(r.Probes, ProbeClassical); ok {
		switch {
		case p.OK && p.Negotiated != "":
			classical = p.Negotiated
		case p.OK:
			classical = "yes"
		case GroupRejected(p.Error):
			classical = "no"
		case p.Error != "":
			classical = "error"
		}
	}
	return []string{host, server, neg, kind, hybrid, classical, hostKey, sntrupCell(r), pqHostKeyCell(r)}
}

// PQHostKeyCell reports whether ssh-mldsa44-ed25519 was negotiated or only
// advertised. The experimental @openssh.com name does not count.
func PQHostKeyCell(r Result) string {
	return pqHostKeyCell(r)
}

func pqHostKeyCell(r Result) string {
	if r.HostKeyAlgorithm == hostKeyMLDSA {
		return pqHostKeyNegotiated
	}
	if r.Advertised == nil {
		return "-"
	}
	if r.Advertised.MLDSA44Ed25519 {
		return pqHostKeyAdvertised
	}
	if len(r.Advertised.HostKeys) == 0 && r.Advertised.Error != "" {
		return "error"
	}
	return "no"
}

func sntrupCell(r Result) string {
	if r.Advertised == nil {
		return "-"
	}
	if r.Advertised.Sntrup {
		return advertisedSntrup
	}
	if len(r.Advertised.Kex) == 0 && r.Advertised.Error != "" {
		return "error"
	}
	return "no"
}

func cells(r Result) []string {
	host := r.Address
	if host == "" {
		host = r.Host
	}
	tlsVersion, neg, kind, cipher, sig, key := "-", "-", "-", "-", "-", "-"
	if r.TLSVersion != "" {
		tlsVersion = r.TLSVersion
	}
	if r.Negotiated != "" {
		neg = r.Negotiated
	}
	if r.NegotiatedKind != "" {
		kind = r.NegotiatedKind
	}
	if r.CipherSuite != "" {
		cipher = r.CipherSuite
	}
	if r.Leaf != nil {
		if r.Leaf.SignatureAlgorithm != "" {
			sig = r.Leaf.SignatureAlgorithm
		}
		if r.Leaf.PublicKeyAlgorithm != "" {
			key = r.Leaf.PublicKeyAlgorithm
		}
	}
	hybrid, classical := "-", "-"
	if p, ok := findProbe(r.Probes, ProbeHybrid); ok {
		hybrid = supportCell(p)
	}
	if p, ok := findProbe(r.Probes, ProbeClassical); ok {
		switch {
		case p.OK && p.Negotiated != "":
			classical = p.Negotiated
		case p.OK:
			classical = "yes"
		case GroupRejected(p.Error):
			classical = "no"
		case p.Error != "":
			classical = "error"
		}
	}
	return []string{host, tlsVersion, neg, kind, hybrid, classical, cipher, sig, key}
}

func supportCell(p Probe) string {
	switch {
	case p.OK && (p.GroupID == uint16(tls.X25519MLKEM768) || p.Negotiated == kexMLKEM):
		return "yes"
	case p.OK:
		return p.Negotiated
	case GroupRejected(p.Error):
		return "no"
	case p.Error != "":
		return "error"
	default:
		return "-"
	}
}

func findProbe(probes []Probe, name string) (Probe, bool) {
	for _, p := range probes {
		if p.Name == name {
			return p, true
		}
	}
	return Probe{}, false
}
