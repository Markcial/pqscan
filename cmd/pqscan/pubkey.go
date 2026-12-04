package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/markcial/pqscan/internal/check"
)

func runPubkey(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	fs := flag.NewFlagSet("pqscan pubkey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "write the verdict as JSON")
	file := fs.String("f", "", "read one public key from this file, or - for stdin")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: pqscan pubkey [flags] [public-key line]\n\n")
		fmt.Fprintf(stderr, "Parses one OpenSSH public key or authorized_keys line offline.\n")
		fmt.Fprintf(stderr, "ssh-mldsa44-ed25519 is a post-quantum hybrid. The experimental\n")
		fmt.Fprintf(stderr, "@openssh.com name is obsolete and has to be regenerated.\n")
		fmt.Fprintf(stderr, "Every other type is classical. A private key is refused and not stored.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	line, err := readKeyInput(fs.Args(), *file, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "pqscan: %s\n", err)
		return 2
	}
	rep := check.Run(context.Background(), line, check.Options{})
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "pqscan: %s\n", err)
			return 1
		}
	} else if !rep.OK && rep.Verdict == "" {
		msg := rep.Error
		if msg == "" {
			msg = rep.Warning
		}
		fmt.Fprintf(stderr, "pqscan: %s\n", msg)
	} else {
		fmt.Fprintf(stdout, "post-quantum: %s\n", rep.Verdict)
		if rep.Target != "" {
			fmt.Fprintf(stdout, "target: %s\n", rep.Target)
		}
		if rep.Summary != "" {
			fmt.Fprintf(stdout, "\n%s\n", rep.Summary)
		}
		if rep.Warning != "" {
			fmt.Fprintf(stdout, "\n%s\n", rep.Warning)
		}
		if len(rep.Details) > 0 {
			fmt.Fprintln(stdout)
		}
		for _, f := range rep.Details {
			fmt.Fprintf(stdout, "%s: %s\n", f.Label, f.Value)
		}
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func readKeyInput(args []string, file string, stdin io.Reader) (string, error) {
	switch {
	case file == "-":
		return readLimited(stdin)
	case file != "":
		f, err := os.Open(file)
		if err != nil {
			return "", err
		}
		defer f.Close()
		return readLimited(f)
	case len(args) > 0:
		return strings.Join(args, " "), nil
	default:
		return readLimited(stdin)
	}
}

func readLimited(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 16<<10+1))
	if err != nil {
		return "", err
	}
	if len(b) > 16<<10 {
		return "", fmt.Errorf("input is too long")
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return "", fmt.Errorf("no public key given")
	}
	return string(b), nil
}
