// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/zyvorai/zyvor-kavach/internal/mcpserver"
)

// httpConfig is read from the environment. HTTP is off unless KAVACH_MCP_HTTP_ADDR is set.
type httpConfig struct {
	Addr, Token, Cert, Key string
	Origins                []string
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// loadHTTPConfig returns (nil, nil) when HTTP is not asked for. Whoever reaches the listener acts with this
// process's Kavach token, so it needs its own token, stays on loopback unless TLS is configured, and nothing
// is guessed: a missing or short token, or a non-loopback address without a certificate, is an error.
func loadHTTPConfig(get func(string) string) (*httpConfig, error) {
	addr := strings.TrimSpace(get("KAVACH_MCP_HTTP_ADDR"))
	if addr == "" {
		return nil, nil
	}
	c := &httpConfig{Addr: addr, Token: get("KAVACH_MCP_HTTP_TOKEN"), Cert: get("KAVACH_MCP_HTTP_CERT"), Key: get("KAVACH_MCP_HTTP_KEY"),
		Origins: splitList(get("KAVACH_MCP_HTTP_ORIGINS"))}
	if len(c.Token) < 16 {
		return nil, fmt.Errorf("KAVACH_MCP_HTTP_TOKEN must be set to at least 16 characters (it is what callers present; it is not the Kavach token)")
	}
	if (c.Cert == "") != (c.Key == "") {
		return nil, fmt.Errorf("KAVACH_MCP_HTTP_CERT and KAVACH_MCP_HTTP_KEY go together")
	}
	if !mcpserver.IsLoopbackAddr(addr) && c.Cert == "" {
		return nil, fmt.Errorf("%s is not a loopback address: set KAVACH_MCP_HTTP_CERT and KAVACH_MCP_HTTP_KEY, or listen on 127.0.0.1", addr)
	}
	return c, nil
}

// loopbackHosts are the Host header values accepted on a loopback listener.
func loopbackHosts(addr string) []string {
	_, port, _ := net.SplitHostPort(addr)
	var out []string
	for _, h := range []string{"localhost", "127.0.0.1", "[::1]"} {
		out = append(out, h+":"+port)
	}
	return out
}

func serveHTTP(srv *mcpserver.Server, c *httpConfig) error {
	opts := mcpserver.HTTPOptions{Token: c.Token, Origins: c.Origins}
	if mcpserver.IsLoopbackAddr(c.Addr) {
		opts.Hosts = loopbackHosts(c.Addr)
	}
	h, err := srv.HTTPHandler(opts)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", h)
	hs := &http.Server{Addr: c.Addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 2 * time.Minute, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sc)
	}()
	fmt.Fprintf(os.Stderr, "kavach-mcp: streamable HTTP on %s/mcp (tls=%v)\n", c.Addr, c.Cert != "")
	if c.Cert != "" {
		err = hs.ListenAndServeTLS(c.Cert, c.Key)
	} else {
		err = hs.ListenAndServe()
	}
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}
