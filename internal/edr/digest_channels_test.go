// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func digestSeeded(t *testing.T) (*tuneService, *time.Time) {
	t.Helper()
	s, _ := testStore(t, t.TempDir()+"/f.jsonl", 100)
	now := time.Now().UTC()
	tuneSeed(t, s, "k", "r1", "critical", map[string]int{"web-1": 2, "db-1": 1}, now)
	return tuneService_(t, s, &now), &now
}

func TestSlackDigestCarriesTheNumbersNotJustATitle(t *testing.T) {
	sink := &tuneSink{}
	ts := httptest.NewServer(http.HandlerFunc(sink.handler))
	defer ts.Close()
	svc, _ := digestSeeded(t)
	for _, kind := range []string{"shift-report", "soc-metrics", "top-risks"} {
		d := Digest{ID: "dg-" + kind, Name: "Weekly", Schedule: "weekly", Content: kind, Type: "slack", URL: ts.URL}
		if rec := svc.send(context.Background(), d, "2026-W50", "manual"); rec.Status != "delivered" {
			t.Fatalf("%s: %+v", kind, rec)
		}
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var texts []string
	for _, b := range sink.got {
		var m map[string]string
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		texts = append(texts, m["text"])
	}
	if !strings.Contains(texts[0], "Weekly") || !strings.Contains(texts[0], "web-1") || !strings.Contains(texts[0], "Unresolved critical findings: 3") {
		t.Fatalf("shift report: %q", texts[0])
	}
	if !strings.Contains(texts[1], "Open backlog:") || !strings.Contains(texts[1], "SLA breaches:") {
		t.Fatalf("soc metrics: %q", texts[1])
	}
	if !strings.Contains(texts[2], "1. web-1: risk") {
		t.Fatalf("top risks: %q", texts[2])
	}
	for _, x := range texts {
		for _, bad := range []string{"SECRETCMD", "token", "/usr/bin"} {
			if strings.Contains(x, bad) {
				t.Fatalf("leaks %q: %s", bad, x)
			}
		}
	}
}

func TestTeamsDigestIsAnAdaptiveCard(t *testing.T) {
	sink := &tuneSink{}
	ts := httptest.NewServer(http.HandlerFunc(sink.handler))
	defer ts.Close()
	svc, _ := digestSeeded(t)
	d := Digest{ID: "dg-t", Name: "Weekly", Schedule: "weekly", Content: "top-risks", Type: "teams", URL: ts.URL}
	if rec := svc.send(context.Background(), d, "2026-W50", "manual"); rec.Status != "delivered" || rec.Type != "teams" {
		t.Fatalf("%+v", rec)
	}
	var m struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type string           `json:"type"`
				Body []map[string]any `json:"body"`
			} `json:"content"`
		} `json:"attachments"`
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if err := json.Unmarshal(sink.got[0], &m); err != nil || m.Type != "message" || len(m.Attachments) != 1 ||
		m.Attachments[0].ContentType != "application/vnd.microsoft.card.adaptive" || m.Attachments[0].Content.Type != "AdaptiveCard" {
		t.Fatalf("not an adaptive card: %v %s", err, sink.got[0])
	}
	if len(m.Attachments[0].Content.Body) < 3 || !strings.Contains(string(sink.got[0]), "web-1") {
		t.Fatalf("card has no rows: %s", sink.got[0])
	}
}

func TestEmailDigestSendsOneMessageToTheRecipients(t *testing.T) {
	t.Setenv("KAVACH_SMTP_ADDR", "mail.example.com:587")
	t.Setenv("KAVACH_SMTP_FROM", "kavach@example.com")
	svc, _ := digestSeeded(t)
	var mu sync.Mutex
	var gotTo []string
	var gotMsg string
	var calls int
	svc.disp.mail = func(cfg smtpConfig, to []string, msg []byte) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		gotTo, gotMsg = to, string(msg)
		if calls == 1 {
			return context.DeadlineExceeded // the first attempt fails: the retry must send once more
		}
		return nil
	}
	d := Digest{ID: "dg-e", Name: "Weekly\r\nBcc: evil@example.com", Schedule: "weekly", Content: "shift-report", Type: "email", To: []string{"soc@example.com", "lead@example.com"}}
	rec := svc.send(context.Background(), d, "2026-W50", "manual")
	if rec.Status != "delivered" || rec.Attempts != 2 || rec.Host != "mail.example.com" {
		t.Fatalf("%+v", rec)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotTo) != 2 || !strings.Contains(gotMsg, "To: soc@example.com, lead@example.com\r\n") || !strings.Contains(gotMsg, "web-1") {
		t.Fatalf("message: %q to=%v", gotMsg, gotTo)
	}
	head, _, _ := strings.Cut(gotMsg, "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(line, "Bcc:") {
			t.Fatalf("header injection through the digest name: %q", head)
		}
	}
	if !strings.Contains(gotMsg, "Subject: [Kavach] ") || strings.Contains(gotMsg, "SECRETCMD") {
		t.Fatalf("message: %q", gotMsg)
	}
}

func TestEmailDigestWithoutAMailServerFailsAndSaysWhy(t *testing.T) {
	t.Setenv("KAVACH_SMTP_ADDR", "")
	svc, _ := digestSeeded(t)
	rec := svc.send(context.Background(), Digest{ID: "dg-e", Name: "n", Content: "top-risks", Type: "email", To: []string{"a@example.com"}}, "p", "manual")
	if rec.Status != "failed" || !strings.Contains(rec.Error, "KAVACH_SMTP_ADDR") {
		t.Fatalf("%+v", rec)
	}
}

func TestDigestAPIAcceptsTeamsAndEmailAndRefusesBadOnes(t *testing.T) {
	srv, _, tok := obsServer(t)
	post := func(body string) (int, string) { return tuneReq(t, "POST", srv.URL+"/v1/digests", tok, body) }
	base := `"name":"n","schedule":"weekly","hour_utc":9,"content":"top-risks"`
	if c, b := post(`{` + base + `,"type":"teams","url":"https://example.webhook.office.com/secret/path"}`); c != 201 || strings.Contains(b, "secret/path") {
		t.Fatalf("teams: %d %s", c, b)
	}
	if c, _ := post(`{` + base + `,"type":"teams","url":"https://10.0.0.5/x"}`); c != 400 {
		t.Fatalf("teams to a private address: %d", c)
	}
	if c, b := post(`{` + base + `,"type":"email","to":["a@example.com"]}`); c != 400 || !strings.Contains(b, "KAVACH_SMTP_ADDR") {
		t.Fatalf("email without a mail server: %d %s", c, b)
	}
	t.Setenv("KAVACH_SMTP_ADDR", "mail.example.com:587")
	if c, b := post(`{` + base + `,"type":"email","to":["Ana <a@example.com>"]}`); c != 400 {
		t.Fatalf("display name accepted: %d %s", c, b)
	}
	if c, _ := post(`{` + base + `,"type":"email","to":[]}`); c != 400 {
		t.Fatal("no recipients accepted")
	}
	if c, _ := post(`{` + base + `,"type":"email","to":["a@example.com\r\nBcc: x@example.com"]}`); c != 400 {
		t.Fatal("injected recipient accepted")
	}
	c, b := post(`{` + base + `,"type":"email","to":["a@example.com"],"url":"https://ignored.example.com/x"}`)
	if c != 201 || strings.Contains(b, "ignored.example.com") || !strings.Contains(b, "a@example.com") {
		t.Fatalf("email: %d %s", c, b)
	}
	if c, _ := post(`{` + base + `,"type":"pagerduty","url":"https://events.pagerduty.com/v2/enqueue"}`); c != 400 {
		t.Fatal("pagerduty digest accepted")
	}
}
