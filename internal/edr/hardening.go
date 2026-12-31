// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"crypto/sha256"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// rateLimiter is a per-key token bucket.
type rateLimiter struct {
	mu    sync.Mutex
	rate  float64
	burst float64
	m     map[string]*bucket
}

func newRateLimiter(rate, burst float64) *rateLimiter {
	return &rateLimiter{rate: rate, burst: burst, m: map[string]*bucket{}}
}

func (l *rateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil {
		if len(l.m) > 10000 { // bound memory
			l.m = map[string]*bucket{}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Harden adds security headers and rate limits login and write requests.
// KAVACH_RATE_LIMIT=0 disables limiting; otherwise it is the write requests/sec per client IP (default 100).
func Harden(next http.Handler) http.Handler {
	writeRate := 100.0
	if v := os.Getenv("KAVACH_RATE_LIMIT"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			writeRate = f
		}
	}
	writes := newRateLimiter(writeRate, writeRate*2)
	logins := newRateLimiter(0.5, 10)
	// authFails throttles repeated credential failures per client IP on every
	// route (token guessing against Bearer-protected endpoints, not just /v1/session).
	authFails := newRateLimiter(0.2, 20)
	// accepted holds the credentials that have authenticated from an address. They stay usable while it is
	// throttled, so that one bad client behind a shared address does not lock the others out. A credential that
	// never authenticated is not in it, so throttling still stops guessing.
	accepted := &acceptedCredentials{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		if strings.HasPrefix(r.URL.Path, "/v1/") || r.URL.Path == "/metrics" {
			h.Set("Cache-Control", "no-store")
		}
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		now := time.Now()
		limited := false
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/session":
			// Login throttling is never disabled, even with KAVACH_RATE_LIMIT=0.
			limited = !logins.allow(ip, now)
		case writeRate > 0 && (r.Method == http.MethodPost || r.Method == http.MethodDelete || r.Method == http.MethodPut || r.Method == http.MethodPatch):
			limited = !writes.allow(ip, now)
		}
		if limited {
			h.Set("Retry-After", "2")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		cred, hasCred := credentialKey(ip, r)
		known := hasCred && accepted.has(cred)
		// Login has its own limiter; health probes carry no credential to guess.
		if r.URL.Path != "/v1/session" && !healthProbe(r) && !known && authFails.blocked(ip, now) {
			h.Set("Retry-After", "5")
			http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
			return
		}
		sw := &statusWriter{ResponseWriter: w, code: 200}
		authenticated := false
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), authenticatedKey{}, &authenticated)))
		authenticated = authenticated && hasCred
		if authenticated {
			accepted.add(cred)
		}
		// A recognised credential refused on a route that wants another kind is not a guess.
		if sw.code == http.StatusUnauthorized && !known && !authenticated {
			authFails.allow(ip, now)
		}
	})
}

type authenticatedKey struct{}

// markAuthenticated records that the request's credential was verified. Harden reads it after the handler returns.
func markAuthenticated(r *http.Request) {
	if p, ok := r.Context().Value(authenticatedKey{}).(*bool); ok {
		*p = true
	}
}

// credentialKey names the credentials a request presents together with the address they come from.
func credentialKey(ip string, r *http.Request) ([sha256.Size]byte, bool) {
	auth, session := r.Header.Get("Authorization"), ""
	if c, err := r.Cookie("zyvor_session"); err == nil {
		session = c.Value
	}
	// Two credentials at once are never remembered: a good one must not cover guesses at the other.
	if (auth == "") == (session == "") {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256([]byte(ip + "\x00" + auth + "\x00" + session)), true
}

func healthProbe(r *http.Request) bool {
	switch r.URL.Path {
	case "/healthz", "/livez", "/readyz":
		return r.Method == http.MethodGet || r.Method == http.MethodHead
	}
	return false
}

type acceptedCredentials struct {
	mu sync.Mutex
	m  map[[sha256.Size]byte]struct{}
}

func (a *acceptedCredentials) has(k [sha256.Size]byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, ok := a.m[k]
	return ok
}

func (a *acceptedCredentials) add(k [sha256.Size]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.m == nil || len(a.m) > 10000 { // bound memory
		a.m = map[[sha256.Size]byte]struct{}{}
	}
	a.m[k] = struct{}{}
}

// blocked reports whether key has exhausted its bucket, without consuming a token.
func (l *rateLimiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil {
		return false
	}
	return b.tokens+now.Sub(b.last).Seconds()*l.rate < 1
}

// statusWriter records the response status; it forwards Flush so SSE keeps working.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) { s.code = c; s.ResponseWriter.WriteHeader(c) }
func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
