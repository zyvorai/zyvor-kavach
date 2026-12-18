// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func invFixture() (Finding, provSnapshot, map[string][]TelemetryEvent) {
	t0 := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	sec := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Second) }
	f := Finding{ID: "f1", Host: "h1", PID: 100, Time: sec(8), Rule: "download-execute", Severity: "high", Description: "curl piped to sh password=hunter2", Evidence: Event{GUID: "g100"}}
	sn := provSnapshot{}
	sn.events = []Event{
		{Host: "h1", PID: 100, PPID: 1, Time: sec(0), ProcessStart: "S", GUID: "g100", Executable: "/bin/sh", Command: "sh -c fetch"},
		{Host: "h1", PID: 200, PPID: 100, Time: sec(2), ProcessStart: "S2", GUID: "g200", Executable: "/usr/bin/curl", Command: "curl http://x"},
	}
	sn.network = []NetworkEvent{{Host: "h1", PID: 100, Time: sec(5), Destination: "203.0.113.9:4444", GUID: "g100"}}
	sn.findings = []Finding{f,
		{ID: "f2", Host: "h1", PID: 300, Time: sec(60), Rule: "other", Severity: "low"},
		{ID: "f3", Host: "h1", PID: 300, Time: sec(7200), Rule: "far", Severity: "low"}, // outside the hour
		{ID: "f4", Host: "h2", PID: 300, Time: sec(60), Rule: "elsewhere", Severity: "low"},
	}
	tel := map[string][]TelemetryEvent{"process_exit": {{Host: "h1", PID: 100, Time: sec(40), GUID: "g100"}}}
	return f, sn, tel
}

func TestInvestigationObservationsCiteEvidenceThatExists(t *testing.T) {
	f, sn, tel := invFixture()
	res := BuildInvestigation(f, sn, tel)
	known := map[string]bool{}
	for _, e := range res.Evidence {
		known[e.ID] = true
	}
	if !known["finding:f1"] || !known["related:f2"] || known["related:f3"] || known["related:f4"] {
		t.Fatalf("evidence ids %v", known)
	}
	if len(res.Observations) < 4 {
		t.Fatalf("observations %+v", res.Observations)
	}
	for _, o := range res.Observations {
		if len(o.Evidence) == 0 {
			t.Fatalf("observation without evidence: %+v", o)
		}
		for _, id := range o.Evidence {
			if !known[id] {
				t.Fatalf("observation cites unknown id %s", id)
			}
		}
	}
	for _, e := range res.Evidence {
		if strings.Contains(e.Summary, "hunter2") {
			t.Fatalf("secret leaked into evidence: %s", e.Summary)
		}
	}
	if !strings.Contains(strings.Join(res.NotAvailable, " "), "Prevalence") {
		t.Fatalf("gaps not stated: %v", res.NotAvailable)
	}
}

func TestInvestigationWithoutAProcessSaysSo(t *testing.T) {
	res := BuildInvestigation(Finding{ID: "x", Host: "h", Rule: "r", Severity: "low", Time: time.Now()}, provSnapshot{}, nil)
	if len(res.Observations) != 1 || !strings.Contains(strings.Join(res.NotAvailable, " "), "no process story") {
		t.Fatalf("%+v", res)
	}
}

func TestModelClaimsWithoutEvidenceAreDropped(t *testing.T) {
	f, sn, tel := invFixture()
	res := BuildInvestigation(f, sn, tel)
	text := `Here you go: {"verdict":"malicious","confidence":0.9,"claims":[
	 {"text":"It connected out.","evidence":["story:3"]},
	 {"text":"It is a known implant.","evidence":[]},
	 {"text":"Made up.","evidence":["story:999"]},
	 {"text":"","evidence":["finding:f1"]}],
	 "next_steps":["Hunt for the destination on other hosts","Isolate the host","kill the process"]}`
	invApplyModel(&res, text)
	m := res.Model
	if !m.Used || m.Status != "ok" || m.Verdict != "malicious" || m.Confidence != 0.9 {
		t.Fatalf("%+v", m)
	}
	if len(m.Claims) != 1 || m.Claims[0].Evidence[0] != "story:3" || m.DroppedClaims != 3 {
		t.Fatalf("claims %+v dropped %d", m.Claims, m.DroppedClaims)
	}
	if len(m.NextSteps) != 1 || !strings.HasPrefix(m.NextSteps[0], "Hunt") {
		t.Fatalf("an action on the host must not be offered: %v", m.NextSteps)
	}
}

func TestModelVerdictWithoutSupportedClaimIsUnknown(t *testing.T) {
	f, sn, tel := invFixture()
	res := BuildInvestigation(f, sn, tel)
	invApplyModel(&res, `{"verdict":"malicious","confidence":1,"claims":[{"text":"x","evidence":["nope"]}]}`)
	if res.Model.Verdict != "unknown" || res.Model.Confidence != 0 || res.Model.DroppedClaims != 1 {
		t.Fatalf("%+v", res.Model)
	}
	res2 := BuildInvestigation(f, sn, tel)
	invApplyModel(&res2, "I cannot answer in JSON")
	if res2.Model.Status != "unparseable" || res2.Model.Used {
		t.Fatalf("%+v", res2.Model)
	}
}

func TestRedactsCredentialLookingText(t *testing.T) {
	for in, bad := range map[string]string{
		"curl -H 'Authorization: Bearer abc.def' x": "abc.def",
		"run --password=hunter2 --x":                "hunter2",
		"API_KEY: sk-12345 end":                     "sk-12345",
		"token=zzz":                                 "zzz",
	} {
		if out := invRedact(in); strings.Contains(out, bad) || !strings.Contains(out, "[redacted]") {
			t.Errorf("%q -> %q", in, out)
		}
	}
	if got := invRedact("ordinary text"); got != "ordinary text" {
		t.Fatal(got)
	}
}

func TestInvestigateHTTP(t *testing.T) {
	st, err := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	f, _, _ := invFixture()
	f.ID = "fx"
	if err := st.Append(f); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerAIInvestigate(mux, "tok", st)
	post := func(body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/v1/ai/investigate", bytes.NewBufferString(body))
		if auth {
			req.Header.Set("Authorization", "Bearer tok")
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	if w := post(`{"finding_id":"fx"}`, false); w.Code != 401 {
		t.Fatalf("unauth %d", w.Code)
	}
	if w := post(`{}`, true); w.Code != 400 {
		t.Fatalf("empty %d", w.Code)
	}
	if w := post(`{"finding_id":"nope"}`, true); w.Code != 404 {
		t.Fatalf("missing %d", w.Code)
	}

	called := 0
	invModelFn = func(ctx context.Context, prompt string) (string, error) {
		called++
		if strings.Contains(prompt, "hunter2") {
			t.Error("a secret reached the model prompt")
		}
		return `{"verdict":"suspicious","confidence":0.6,"claims":[{"text":"Rule fired.","evidence":["finding:fx"]}]}`, nil
	}
	defer func() { invModelFn = invCallModel }()
	run := func(body string) InvModel {
		w := post(body, true)
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		var m struct {
			Investigation struct{ Model InvModel }
			Method        string
			Limitations   []string
		}
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil || m.Method == "" || len(m.Limitations) == 0 {
			t.Fatalf("envelope %v %s", err, w.Body.String())
		}
		return m.Investigation.Model
	}

	t.Setenv("KAVACH_LLM_URL", "")
	if m := run(`{"finding_id":"fx"}`); m.Status != "not_configured" || m.Used || called != 0 {
		t.Fatalf("with no model configured nothing may be called: %+v calls=%d", m, called)
	}
	t.Setenv("KAVACH_LLM_URL", "http://model.invalid/")
	if m := run(`{"finding_id":"fx"}`); m.Status != "ok" || m.Verdict != "suspicious" || len(m.Claims) != 1 || called != 1 {
		t.Fatalf("%+v calls=%d", m, called)
	}
	if m := run(`{"finding_id":"fx","model":false}`); m.Status != "skipped" || called != 1 {
		t.Fatalf("model:false must skip the call: %+v calls=%d", m, called)
	}
	invModelFn = func(ctx context.Context, prompt string) (string, error) { return "", errors.New("down") }
	if m := run(`{"finding_id":"fx"}`); m.Status != "unreachable" || m.Used {
		t.Fatalf("%+v", m)
	}
}
