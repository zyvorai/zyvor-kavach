// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package mcpserver

import (
	"bytes"
	"context"
	"crypto/subtle"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
)

// Handle runs one JSON-RPC message through the server and returns the response bytes, or nil for a notification
// (which has none). It is the same dispatch as the stdio transport.
func (s *Server) Handle(ctx context.Context, msg []byte) []byte {
	var buf bytes.Buffer
	var mu sync.Mutex
	s.handleLine(ctx, bytes.TrimSpace(msg), &buf, &mu)
	return bytes.TrimSpace(buf.Bytes())
}

// HTTPOptions configures HTTPHandler.
type HTTPOptions struct {
	// Token is the bearer token callers must present. Required: the handler refuses to be built without one.
	Token string
	// Origins lists browser origins allowed to call (a request with an Origin header that is not listed is
	// refused; requests with no Origin header, which is what non-browser clients send, are fine).
	Origins []string
	// Hosts lists the Host header values accepted; empty accepts any. Set for a loopback listener so that a
	// DNS-rebinding page cannot reach it under another name.
	Hosts []string
}

const httpBodyMax = 4 << 20

// HTTPHandler serves the MCP "streamable HTTP" transport in its simplest form: POST one JSON-RPC message, get one
// JSON response (202 with no body for a notification). There is no server-to-client stream (GET answers 405) and
// no JSON-RPC batch, and no session id.
func (s *Server) HTTPHandler(o HTTPOptions) (http.Handler, error) {
	if len(o.Token) < 16 {
		return nil, errShortToken
	}
	want := []byte(o.Token)
	origins := map[string]bool{}
	for _, x := range o.Origins {
		origins[strings.TrimRight(x, "/")] = true
	}
	hosts := map[string]bool{}
	for _, x := range o.Hosts {
		hosts[strings.ToLower(x)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(hosts) > 0 && !hosts[strings.ToLower(r.Host)] {
			http.Error(w, "host not allowed", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !origins[strings.TrimRight(origin, "/")] {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.Header.Get("Authorization") == got || subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "POST a JSON-RPC message; there is no event stream", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, httpBodyMax))
		if err != nil {
			http.Error(w, "body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		if t := bytes.TrimSpace(body); len(t) == 0 || t[0] == '[' {
			http.Error(w, "send one JSON-RPC object; batches are not supported", http.StatusBadRequest)
			return
		}
		out := s.Handle(r.Context(), body)
		if len(out) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}), nil
}

var errShortToken = &httpConfigError{"an HTTP token of at least 16 characters is required"}

type httpConfigError struct{ msg string }

func (e *httpConfigError) Error() string { return e.msg }

// IsLoopbackAddr says whether a listen address binds only to the loopback interface.
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
