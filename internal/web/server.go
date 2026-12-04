// Package web serves the local pqscan demo: one page and POST /api/check.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/markcial/pqscan/internal/check"
)

// static is the whole demo page. CSS and the script are inline in
// index.html, and the directory is embedded so a `go run` of this module
// never reads HTML, CSS, JS, or templates from the working directory.
//
//go:embed static
var staticFiles embed.FS

// Config is the demo server. AllowPrivate is the local-testing switch.
type Config struct {
	AllowPrivate bool
	Timeout      time.Duration
	Slots        int
	Rate         int
	Window       time.Duration
}

// Server is the page plus the check API.
type Server struct {
	cfg  Config
	gate *gate
}

// New builds a server. Zero slots, rate, or window pick the defaults:
// four checks at a time, thirty per minute per client address.
func New(cfg Config) *Server {
	if cfg.Slots < 1 {
		cfg.Slots = 4
	}
	if cfg.Rate < 1 {
		cfg.Rate = 30
	}
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 8 * time.Second
	}
	return &Server{cfg: cfg, gate: newGate(cfg.Slots, cfg.Rate, cfg.Window)}
}

// Handler is the whole demo.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("POST /api/check", s.check)
	return mux
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	page, err := staticFiles.ReadFile("static/index.html")
	if err != nil {
		http.Error(w, "page is missing", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(page)
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Input string `json:"input"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var max *http.MaxBytesError
		if errors.As(err, &max) {
			writeJSON(w, http.StatusRequestEntityTooLarge, check.Report{Error: "input is too long", Rejected: true})
			return
		}
		writeJSON(w, http.StatusBadRequest, check.Report{Error: "send JSON {\"input\": \"...\"}", Rejected: true})
		return
	}
	ip := remoteIP(r)
	if err := s.gate.allow(ip, time.Now()); err != nil {
		writeJSON(w, http.StatusTooManyRequests, check.Report{Error: "too many checks from this address; wait a minute", Rejected: true})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	err := s.gate.acquire(ctx)
	cancel()
	if err != nil {
		writeJSON(w, http.StatusTooManyRequests, check.Report{Error: "too many checks are already running", Rejected: true})
		return
	}
	defer s.gate.release()

	rep := check.Run(r.Context(), req.Input, check.Options{
		AllowPrivate: s.cfg.AllowPrivate,
		Timeout:      s.cfg.Timeout,
	})
	log.Printf("check kind=%s target=%s verdict=%s ok=%t", rep.Kind, rep.Target, rep.Verdict, rep.OK)
	status := http.StatusOK
	if rep.Rejected {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, rep)
}

func writeJSON(w http.ResponseWriter, status int, rep check.Report) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(rep)
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// gate bounds how many checks run at once and how often one address may ask.
type gate struct {
	slots  chan struct{}
	mu     sync.Mutex
	hits   map[string][]time.Time
	limit  int
	window time.Duration
}

func newGate(slots, limit int, window time.Duration) *gate {
	return &gate{
		slots:  make(chan struct{}, slots),
		hits:   map[string][]time.Time{},
		limit:  limit,
		window: window,
	}
}

func (g *gate) allow(ip string, now time.Time) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	cut := now.Add(-g.window)
	prev := g.hits[ip]
	kept := make([]time.Time, 0, len(prev)+1)
	for _, t := range prev {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= g.limit {
		g.hits[ip] = kept
		return errors.New("rate")
	}
	g.hits[ip] = append(kept, now)
	return nil
}

func (g *gate) acquire(ctx context.Context) error {
	select {
	case g.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *gate) release() {
	select {
	case <-g.slots:
	default:
	}
}
