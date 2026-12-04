// Command pqscan-web is the local demo. It serves one page on localhost:8080
// and prints that URL. The page is embedded, so this works without a clone:
//
//	go run github.com/markcial/pqscan/cmd/pqscan-web@latest
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/markcial/pqscan/internal/web"
)

func main() {
	addr := flag.String("addr", "localhost:8080", "listen address")
	allowPrivate := flag.Bool("allow-private", false, "allow loopback, private, and link-local addresses and non-standard ports; skip TLS verification (local testing)")
	timeout := flag.Duration("timeout", 8*time.Second, "timeout for each handshake")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "pqscan-web: no arguments expected\n")
		os.Exit(2)
	}
	s := web.New(web.Config{
		AllowPrivate: *allowPrivate,
		Timeout:      *timeout,
	})
	if *allowPrivate {
		log.Printf("private addresses and non-standard ports are allowed; TLS certificates are not verified")
	} else {
		log.Printf("dialing only port 443 and port 22; private, loopback, and link-local addresses are blocked")
	}
	if err := serve(*addr, s.Handler()); err != nil {
		log.Fatal(err)
	}
}

// serve listens on localhost as both 127.0.0.1 and ::1 when the address is
// localhost:8080, so http://localhost:8080 works whichever one the browser picks.
func serve(addr string, h http.Handler) error {
	if addr != "localhost:8080" {
		log.Printf("open http://%s", addr)
		return http.ListenAndServe(addr, h)
	}
	var lc net.ListenConfig
	ln4, err4 := lc.Listen(context.Background(), "tcp4", "127.0.0.1:8080")
	ln6, err6 := lc.Listen(context.Background(), "tcp6", "[::1]:8080")
	if err4 != nil && err6 != nil {
		return errors.Join(err4, err6)
	}
	log.Printf("open http://localhost:8080")
	errc := make(chan error, 2)
	if err4 == nil {
		go func() { errc <- http.Serve(ln4, h) }()
	}
	if err6 == nil {
		go func() { errc <- http.Serve(ln6, h) }()
	}
	return <-errc
}
