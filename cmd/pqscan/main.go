// Command pqscan reports whether a TLS or SSH server negotiated a
// post-quantum hybrid key exchange.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/markcial/pqscan/internal/scan"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Stdin))
}

func run(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "ssh":
			return runSSH(args[1:], stdout, stderr, stdin)
		case "tls":
			return runTLS(args[1:], stdout, stderr, stdin)
		case "pubkey":
			return runPubkey(args[1:], stdout, stderr, stdin)
		case "help":
			fmt.Fprint(stderr, rootUsage)
			return 0
		}
	}
	return runTLS(args, stdout, stderr, stdin)
}

const rootUsage = `usage: pqscan [tls] [flags] [host[:port] ...]
       pqscan ssh [flags] [host[:port] ...]
       pqscan pubkey [flags] [public-key line]

tls (the default) dials TLS 1.3 and reports the key-exchange group.
ssh dials an SSH server, completes key exchange and the host-key check,
then disconnects without authenticating.
pubkey parses one OpenSSH public key offline. A private key is refused.

A missing port means 443 for tls and 22 for ssh.
The local page is a separate command: go run ./cmd/pqscan-web
`

func runTLS(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	fs := flag.NewFlagSet("pqscan tls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "write a JSON document instead of the table")
	timeout := fs.Duration("timeout", 5*time.Second, "timeout for each handshake")
	insecure := fs.Bool("insecure", false, "do not verify the server certificate (local demos only)")
	serverName := fs.String("servername", "", "override the TLS server name used for SNI and verification")
	file := fs.String("f", "", "read hosts from this file, or - for stdin")
	requireHybrid := fs.Bool("require-hybrid", false, "exit 1 if any reached host does not negotiate X25519MLKEM768")
	verbose := fs.Bool("v", false, "after the table, print the groups offered in each handshake")
	fs.Usage = func() {
		fmt.Fprint(stderr, rootUsage)
		fmt.Fprintf(stderr, "\nTLS makes three handshakes per host:\n")
		fmt.Fprintf(stderr, "  default     Go's default groups (hybrid preferred since Go 1.24)\n")
		fmt.Fprintf(stderr, "  hybrid      X25519MLKEM768 only, to test support on its own\n")
		fmt.Fprintf(stderr, "  classical   X25519, P-256, P-384 and P-521 only\n\n")
		fmt.Fprintf(stderr, "Hosts come from arguments, from -f, or from stdin when it is not a terminal.\n")
		fmt.Fprintf(stderr, "In a host file, blank lines and lines starting with # are ignored.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	return scanHosts(fs, *file, *jsonOut, *verbose, *requireHybrid, false, *timeout, stdout, stderr, stdin, func(ctx context.Context, host string) scan.Result {
		return scan.Scan(ctx, host, scan.Options{
			Timeout:    *timeout,
			Insecure:   *insecure,
			ServerName: *serverName,
		})
	})
}

func runSSH(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	fs := flag.NewFlagSet("pqscan ssh", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "write a JSON document instead of the table")
	timeout := fs.Duration("timeout", 5*time.Second, "timeout for each connection")
	file := fs.String("f", "", "read hosts from this file, or - for stdin")
	requireHybrid := fs.Bool("require-hybrid", false, "exit 1 unless every reached host negotiated mlkem768x25519-sha256 (an advertised sntrup761 exchange does not count)")
	requirePQHostKey := fs.Bool("require-pq-hostkey", false, "exit 1 unless every host lists or negotiates ssh-mldsa44-ed25519 (the experimental @openssh.com name does not count)")
	verbose := fs.Bool("v", false, "after the table, print each probe and the server's advertised list")
	fs.Usage = func() {
		fmt.Fprint(stderr, rootUsage)
		fmt.Fprintf(stderr, "\nSSH makes one KEXINIT read plus three key exchanges per host:\n")
		fmt.Fprintf(stderr, "  default     mlkem768x25519-sha256, then classical groups (negotiated)\n")
		fmt.Fprintf(stderr, "  hybrid      mlkem768x25519-sha256 only (negotiated)\n")
		fmt.Fprintf(stderr, "  classical   curve25519-sha256 and ecdh-sha2-nistp* only (negotiated)\n")
		fmt.Fprintf(stderr, "  kexinit     the server's advertised name list, including sntrup761 if present\n\n")
		fmt.Fprintf(stderr, "sntrup761x25519-sha512 is advertised, not negotiated: golang.org/x/crypto/ssh\n")
		fmt.Fprintf(stderr, "does not implement it. No user authentication is attempted.\n\n")
		fmt.Fprintf(stderr, "Hosts come from arguments, from -f, or from stdin when it is not a terminal.\n")
		fmt.Fprintf(stderr, "In a host file, blank lines and lines starting with # are ignored.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	return scanHosts(fs, *file, *jsonOut, *verbose, *requireHybrid, *requirePQHostKey, *timeout, stdout, stderr, stdin, func(ctx context.Context, host string) scan.Result {
		return scan.ScanSSH(ctx, host, scan.Options{Timeout: *timeout})
	})
}

func scanHosts(fs *flag.FlagSet, file string, jsonOut, verbose, requireHybrid, requirePQHostKey bool, timeout time.Duration, stdout, stderr io.Writer, stdin io.Reader, one func(context.Context, string) scan.Result) int {
	if timeout < 0 {
		fmt.Fprintf(stderr, "pqscan: timeout must not be negative\n")
		return 2
	}
	hosts, err := collectHosts(fs.Args(), file, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "pqscan: %s\n", err)
		return 2
	}
	if len(hosts) == 0 {
		fmt.Fprintf(stderr, "pqscan: no hosts given\n\n")
		fs.Usage()
		return 2
	}
	results := make([]scan.Result, 0, len(hosts))
	for _, host := range hosts {
		results = append(results, one(context.Background(), host))
	}
	if jsonOut {
		if err := scan.FormatJSON(stdout, results); err != nil {
			fmt.Fprintf(stderr, "pqscan: %s\n", err)
			return 1
		}
	} else {
		scan.FormatText(stdout, results, verbose)
	}
	code := 0
	for _, r := range results {
		if r.Error != "" {
			code = 1
			continue
		}
		if requireHybrid && !r.HybridSupported {
			code = 1
		}
		if requirePQHostKey {
			cell := scan.PQHostKeyCell(r)
			if cell != "advertised" && cell != "negotiated" {
				code = 1
			}
		}
	}
	return code
}

func collectHosts(args []string, file string, stdin io.Reader) ([]string, error) {
	var hosts []string
	readStdin := false
	for _, arg := range args {
		if arg == "-" {
			readStdin = true
			continue
		}
		hosts = append(hosts, arg)
	}
	switch {
	case file == "-":
		readStdin = true
	case file != "":
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		more, err := scan.ParseHosts(f)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, more...)
	}
	if readStdin || (len(hosts) == 0 && stdinPiped(stdin)) {
		more, err := scan.ParseHosts(stdin)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, more...)
	}
	return hosts, nil
}

func stdinPiped(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice == 0
}
