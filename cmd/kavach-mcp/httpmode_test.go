// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyvorai/zyvor-kavach/internal/mcpserver"
)

const testHTTPToken = "0123456789abcdef-test-token"

func httpTestServer(t *testing.T, opts mcpserver.HTTPOptions) *httptest.Server {
	t.Helper()
	srv, err := buildServer(&client{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Token == "" {
		opts.Token = testHTTPToken
	}
	h, err := srv.HTTPHandler(opts)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

func post(t *testing.T, url, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		sb.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp, sb.String()
}

func TestHTTPTransport(t *testing.T) {
	ts := httpTestServer(t, mcpserver.HTTPOptions{})
	auth := map[string]string{"Authorization": "Bearer " + testHTTPToken}

	// No token, a wrong token and a token without the Bearer word are all refused.
	for name, h := range map[string]map[string]string{
		"none":    nil,
		"wrong":   {"Authorization": "Bearer nope-nope-nope-nope"},
		"no word": {"Authorization": testHTTPToken},
	} {
		if resp, _ := post(t, ts.URL, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, h); resp.StatusCode != 401 {
			t.Errorf("%s: %d, want 401", name, resp.StatusCode)
		}
	}

	resp, body := post(t, ts.URL, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, auth)
	var out struct {
		Result struct {
			Tools []any `json:"tools"`
		} `json:"result"`
	}
	if resp.StatusCode != 200 || json.Unmarshal([]byte(body), &out) != nil || len(out.Result.Tools) < 100 {
		t.Fatalf("tools/list: %d %.200s", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("content type %q", resp.Header.Get("Content-Type"))
	}
	// The same listing over stdio and over HTTP.
	srv, _ := buildServer(&client{}, false)
	if got := len(listedNames(t, srv)); got != len(out.Result.Tools) {
		t.Errorf("http lists %d tools, stdio %d", len(out.Result.Tools), got)
	}

	if resp, body := post(t, ts.URL, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, auth); resp.StatusCode != 202 || body != "" {
		t.Errorf("notification: %d %q", resp.StatusCode, body)
	}
	if resp, _ := post(t, ts.URL, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`, auth); resp.StatusCode != 400 {
		t.Errorf("batch: %d", resp.StatusCode)
	}
	if resp, _ := post(t, ts.URL, ``, auth); resp.StatusCode != 400 {
		t.Errorf("empty: %d", resp.StatusCode)
	}
	if resp, body := post(t, ts.URL, `{not json`, auth); resp.StatusCode != 200 || !strings.Contains(body, "parse error") {
		t.Errorf("bad json: %d %q", resp.StatusCode, body)
	}
	req, _ := http.NewRequest("GET", ts.URL, nil)
	req.Header.Set("Authorization", "Bearer "+testHTTPToken)
	if r, _ := http.DefaultClient.Do(req); r.StatusCode != 405 {
		t.Errorf("GET: %d", r.StatusCode)
	}
}

func TestHTTPOriginAndHostChecks(t *testing.T) {
	ts := httpTestServer(t, mcpserver.HTTPOptions{Origins: []string{"https://app.example"}})
	auth := map[string]string{"Authorization": "Bearer " + testHTTPToken}
	ping := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	if resp, _ := post(t, ts.URL, ping, map[string]string{"Authorization": auth["Authorization"], "Origin": "https://evil.example"}); resp.StatusCode != 403 {
		t.Errorf("foreign origin: %d", resp.StatusCode)
	}
	if resp, _ := post(t, ts.URL, ping, map[string]string{"Authorization": auth["Authorization"], "Origin": "https://app.example/"}); resp.StatusCode != 200 {
		t.Errorf("listed origin: %d", resp.StatusCode)
	}
	hs := httpTestServer(t, mcpserver.HTTPOptions{Hosts: []string{"localhost:8765"}})
	if resp, _ := post(t, hs.URL, ping, auth); resp.StatusCode != 403 { // Host is 127.0.0.1:<port>, not listed
		t.Errorf("unlisted host: %d", resp.StatusCode)
	}
}

func TestHTTPNeedsAToken(t *testing.T) {
	srv, _ := buildServer(&client{}, false)
	if _, err := srv.HTTPHandler(mcpserver.HTTPOptions{Token: "short"}); err == nil {
		t.Fatal("a short token was accepted")
	}
}

func TestLoadHTTPConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if c, err := loadHTTPConfig(env(nil)); c != nil || err != nil {
		t.Fatalf("off by default: %v %v", c, err)
	}
	good := map[string]string{"KAVACH_MCP_HTTP_ADDR": "127.0.0.1:8765", "KAVACH_MCP_HTTP_TOKEN": testHTTPToken}
	if c, err := loadHTTPConfig(env(good)); err != nil || c == nil {
		t.Fatalf("loopback with a token: %v", err)
	}
	for name, m := range map[string]map[string]string{
		"no token":      {"KAVACH_MCP_HTTP_ADDR": "127.0.0.1:8765"},
		"short token":   {"KAVACH_MCP_HTTP_ADDR": "127.0.0.1:8765", "KAVACH_MCP_HTTP_TOKEN": "abc"},
		"all ifaces":    {"KAVACH_MCP_HTTP_ADDR": ":8765", "KAVACH_MCP_HTTP_TOKEN": testHTTPToken},
		"public no tls": {"KAVACH_MCP_HTTP_ADDR": "0.0.0.0:8765", "KAVACH_MCP_HTTP_TOKEN": testHTTPToken},
		"cert only":     {"KAVACH_MCP_HTTP_ADDR": "127.0.0.1:8765", "KAVACH_MCP_HTTP_TOKEN": testHTTPToken, "KAVACH_MCP_HTTP_CERT": "c.pem"},
	} {
		if _, err := loadHTTPConfig(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	m := map[string]string{"KAVACH_MCP_HTTP_ADDR": "0.0.0.0:8765", "KAVACH_MCP_HTTP_TOKEN": testHTTPToken, "KAVACH_MCP_HTTP_CERT": "c.pem", "KAVACH_MCP_HTTP_KEY": "k.pem"}
	if _, err := loadHTTPConfig(env(m)); err != nil {
		t.Errorf("public with tls refused: %v", err)
	}
}
