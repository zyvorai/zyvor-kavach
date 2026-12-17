// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func postRule(t *testing.T, srvURL, tok string, rule map[string]any) (int, string) {
	t.Helper()
	b, _ := json.Marshal(rule)
	r, body := send(t, "POST", srvURL+"/v1/alerts/rules", tok, string(b))
	return r.StatusCode, body
}

func TestTeamsRuleDeliversAnAdaptiveCard(t *testing.T) {
	srv, store, d, tok := alertSetup(t)
	var mu sync.Mutex
	var got []byte
	var ctype string
	rcv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got, ctype = b, r.Header.Get("Content-Type")
		mu.Unlock()
	}))
	defer rcv.Close()
	if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "teams", "url": rcv.URL, "min_severity": "high"}); c != 201 {
		t.Fatalf("create: %d %s", c, b)
	}
	_ = store.Append(Finding{ID: "t1", Time: time.Now(), Host: "web-1", Rule: "curl pipe to shell", Severity: "critical", Description: "desc"})
	waitDeliveries(d)
	dl := d.Deliveries()
	if len(dl) != 1 || dl[0].Status != "delivered" || dl[0].Type != "teams" {
		t.Fatalf("deliveries: %+v", dl)
	}
	mu.Lock()
	defer mu.Unlock()
	var m struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string         `json:"contentType"`
			Content     map[string]any `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(got, &m); err != nil || m.Type != "message" || len(m.Attachments) != 1 {
		t.Fatalf("payload: %v %s", err, got)
	}
	if m.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" || m.Attachments[0].Content["type"] != "AdaptiveCard" {
		t.Fatalf("not an adaptive card: %s", got)
	}
	if !strings.Contains(string(got), "curl pipe to shell") || !strings.Contains(string(got), "CRITICAL") || ctype != "application/json" {
		t.Fatalf("card lacks the finding: %s (%s)", got, ctype)
	}
}

func TestPagerDutyRuleNeedsAKeyAndSendsAnEvent(t *testing.T) {
	srv, store, d, tok := alertSetup(t)
	var mu sync.Mutex
	var got map[string]any
	rcv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(b, &got)
		mu.Unlock()
		w.WriteHeader(202)
	}))
	defer rcv.Close()
	t.Setenv("KAVACH_PAGERDUTY_ROUTING_KEY", "")
	if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "pagerduty", "url": rcv.URL}); c != 400 || !strings.Contains(b, "KAVACH_PAGERDUTY_ROUTING_KEY") {
		t.Fatalf("a rule without a routing key: %d %s", c, b)
	}
	t.Setenv("KAVACH_PAGERDUTY_ROUTING_KEY", "rk-secret-123")
	c, b := postRule(t, srv.URL, tok, map[string]any{"type": "pagerduty", "url": rcv.URL, "min_severity": "high"})
	if c != 201 {
		t.Fatalf("create: %d %s", c, b)
	}
	if strings.Contains(b, "rk-secret-123") {
		t.Fatal("the routing key is in the API response")
	}
	if _, list := send(t, "GET", srv.URL+"/v1/alerts/rules", tok, ""); strings.Contains(list, "rk-secret-123") {
		t.Fatal("the routing key is in the rule list")
	}
	_ = store.Append(Finding{ID: "p1", Time: time.Now(), Host: "db-1", Rule: "r", Severity: "high", Description: "d"})
	waitDeliveries(d)
	if dl := d.Deliveries(); len(dl) != 1 || dl[0].Status != "delivered" || dl[0].Code != 202 {
		t.Fatalf("deliveries: %+v", dl)
	}
	mu.Lock()
	defer mu.Unlock()
	pl, _ := got["payload"].(map[string]any)
	if got["routing_key"] != "rk-secret-123" || got["event_action"] != "trigger" || got["dedup_key"] != "kavach-p1" || pl["severity"] != "error" || pl["source"] != "db-1" {
		t.Fatalf("event: %v", got)
	}
}

func TestPagerDutySeverityMapping(t *testing.T) {
	for in, want := range map[string]string{"critical": "critical", "high": "error", "medium": "warning", "low": "info", "": "info"} {
		if got := pagerDutySeverity(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestPagerDutyUrlMustBeThePagerDutyApi(t *testing.T) {
	srv, _, _, tok := alertSetup(t)
	t.Setenv("KAVACH_PAGERDUTY_ROUTING_KEY", "k")
	for _, u := range []string{"https://evil.example.com/v2/enqueue", "https://events.pagerduty.com.evil.example/v2/enqueue"} {
		if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "pagerduty", "url": u}); c != 400 {
			t.Errorf("accepted %s: %d %s", u, c, b)
		}
	}
	for _, u := range []string{"", "https://events.pagerduty.com/v2/enqueue", "https://events.eu.pagerduty.com/v2/enqueue"} {
		if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "pagerduty", "url": u}); c != 201 {
			t.Errorf("refused %q: %d %s", u, c, b)
		}
	}
	if c, _ := postRule(t, srv.URL, tok, map[string]any{"type": "pagerduty", "secret_env": "not a name; rm"}); c != 400 {
		t.Error("accepted a bad secret_env")
	}
	t.Setenv("MY_PD_KEY", "")
	if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "pagerduty", "secret_env": "MY_PD_KEY"}); c != 400 || !strings.Contains(b, "MY_PD_KEY") {
		t.Errorf("a named but empty variable: %d %s", c, b)
	}
}

// fakeSMTP is a tiny mail server on loopback that keeps what it was sent.
type fakeSMTP struct {
	ln   net.Listener
	mu   sync.Mutex
	from string
	rcpt []string
	data string
}

func startFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	say := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 fake")
		case strings.HasPrefix(cmd, "MAIL FROM:"):
			f.mu.Lock()
			f.from = strings.TrimSpace(line[len("MAIL FROM:"):])
			f.mu.Unlock()
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO:"):
			f.mu.Lock()
			f.rcpt = append(f.rcpt, strings.TrimSpace(line[len("RCPT TO:"):]))
			f.mu.Unlock()
			say("250 ok")
		case cmd == "DATA":
			say("354 go")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil || l == ".\r\n" {
					break
				}
				sb.WriteString(l)
			}
			f.mu.Lock()
			f.data = sb.String()
			f.mu.Unlock()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func TestEmailRuleSendsAPlainReport(t *testing.T) {
	srv, store, d, tok := alertSetup(t)
	t.Setenv("KAVACH_SMTP_ADDR", "")
	if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "email", "to": []string{"a@example.com"}}); c != 400 || !strings.Contains(b, "KAVACH_SMTP_ADDR") {
		t.Fatalf("email without a mail server: %d %s", c, b)
	}
	sm := startFakeSMTP(t)
	t.Setenv("KAVACH_SMTP_ADDR", sm.ln.Addr().String())
	t.Setenv("KAVACH_SMTP_FROM", "kavach@example.com")
	for _, bad := range []any{[]string{}, []string{"not an address"}, []string{"Eve <eve@example.com>"}, []string{"a@example.com\r\nBcc: x@example.com"}, make([]string, 11)} {
		if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "email", "to": bad}); c != 400 {
			t.Errorf("accepted recipients %v: %d %s", bad, c, b)
		}
	}
	c, b := postRule(t, srv.URL, tok, map[string]any{"type": "email", "to": []string{"soc@example.com", "oncall@example.com"}, "min_severity": "high", "url": "https://ignored.example.com"})
	if c != 201 || strings.Contains(b, "ignored.example.com") {
		t.Fatalf("create: %d %s", c, b)
	}
	_ = store.Append(Finding{ID: "m1", Time: time.Now(), Host: "web-1\r\nBcc: attacker@example.com", Rule: "r\r\nX-Evil: 1", Severity: "critical", Description: "line one\r\n.\r\nline two"})
	waitDeliveries(d)
	if dl := d.Deliveries(); len(dl) != 1 || dl[0].Status != "delivered" || dl[0].Type != "email" {
		t.Fatalf("deliveries: %+v", dl)
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	if len(sm.rcpt) != 2 || !strings.Contains(sm.from, "kavach@example.com") {
		t.Fatalf("envelope: from=%q rcpt=%v", sm.from, sm.rcpt)
	}
	head := sm.data[:strings.Index(sm.data, "\r\n\r\n")]
	// The text may appear inside the Subject line, but no line of the header block may start as a new header.
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(line, "Bcc:") || strings.HasPrefix(line, "X-Evil") {
			t.Fatalf("a finding field added a header:\n%s", head)
		}
	}
	if n := strings.Count(head, "\r\n"); n != 5 {
		t.Fatalf("the header block has %d line breaks, want 5:\n%s", n, head)
	}
	if !strings.Contains(head, "Subject: [Kavach CRITICAL]") || !strings.Contains(sm.data, "nothing was blocked") {
		t.Fatalf("message:\n%s", sm.data)
	}
}

func TestEmailFailureIsRecordedNotPanicked(t *testing.T) {
	srv, store, d, tok := alertSetup(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close() // nothing listens there now
	t.Setenv("KAVACH_SMTP_ADDR", addr)
	if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "email", "to": []string{"a@example.com"}}); c != 201 {
		t.Fatalf("create: %d %s", c, b)
	}
	_ = store.Append(Finding{ID: "e1", Time: time.Now(), Host: "h", Rule: "r", Severity: "high"})
	waitDeliveries(d)
	dl := d.Deliveries()
	if len(dl) != 1 || dl[0].Status != "failed" || dl[0].Attempts != deliveryTries || dl[0].Error == "" {
		t.Fatalf("deliveries: %+v", dl)
	}
	if strings.Contains(dl[0].Error, "a@example.com") {
		t.Fatalf("the error names a recipient: %q", dl[0].Error)
	}
}

func TestUnknownAlertTypeIsRefused(t *testing.T) {
	srv, _, _, tok := alertSetup(t)
	if c, b := postRule(t, srv.URL, tok, map[string]any{"type": "sms", "url": "https://example.com/x"}); c != 400 || !strings.Contains(b, "pagerduty") {
		t.Fatalf("%d %s", c, b)
	}
}
