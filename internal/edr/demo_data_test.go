// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// Most tests were written against the sample rows. TestNoSampleDataByDefault empties the stores to look at
// what a real installation shows.
func init() { loadDemoData() }

func TestNoSampleDataByDefault(t *testing.T) {
	t.Setenv(demoDataEnv, "")
	iocMu.Lock()
	oldIOCs := iocs
	iocs = []IOC{}
	iocMu.Unlock()
	owMu.Lock()
	oldActors, oldIntel := actors, intelIOC
	actors, intelIOC = []ThreatActor{}, []IntelIndicator{}
	owMu.Unlock()
	worldMu.Lock()
	oldRules, oldBAS, oldITSM := customRules, basRuns, itsmTickets
	customRules, basRuns, itsmTickets = []map[string]any{}, nil, nil
	worldMu.Unlock()
	financeMu.Lock()
	oldFin := financeEvents
	financeEvents = nil
	financeMu.Unlock()
	sectorMu.Lock()
	oldSec := sectorEvents
	sectorEvents = nil
	sectorMu.Unlock()
	t.Cleanup(func() {
		iocMu.Lock()
		iocs = oldIOCs
		iocMu.Unlock()
		owMu.Lock()
		actors, intelIOC = oldActors, oldIntel
		owMu.Unlock()
		worldMu.Lock()
		customRules, basRuns, itsmTickets = oldRules, oldBAS, oldITSM
		worldMu.Unlock()
		financeMu.Lock()
		financeEvents = oldFin
		financeMu.Unlock()
		sectorMu.Lock()
		sectorEvents = oldSec
		sectorMu.Unlock()
	})

	store, err := testStore(t, filepath.Join(t.TempDir(), "findings.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Append(Finding{ID: "node:1:r:2", Host: "node", Rule: "r", Severity: "critical"}); err != nil {
		t.Fatal(err)
	}
	const tok = "test-token-nodemo1"
	mux := http.NewServeMux()
	RegisterWorldPlatform(mux, tok, store, nil)
	RegisterFinancePlatform(mux, tok, store, nil)
	RegisterSectorsPlatform(mux, tok, store, nil)
	RegisterIntel(mux, tok)
	get := func(p string) string {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s -> %d %s", p, w.Code, w.Body.String())
		}
		return strings.TrimSpace(w.Body.String())
	}
	for _, p := range []string{"/v1/deception", "/v1/itsm/tickets", "/v1/bas", "/v1/rules", "/v1/intel/actors",
		"/v1/intel/indicators", "/v1/finance/atms", "/v1/finance/events", "/v1/finance/workstations",
		"/v1/finance/core-banking", "/v1/finance/fraud", "/v1/sectors/railways", "/v1/sectors/events",
		"/v1/sectors/critical-sites"} {
		if got := get(p); got != "[]" {
			t.Errorf("%s = %s, want []", p, got)
		}
	}
	for _, p := range []string{"/v1/sectors/scada", "/v1/sectors/manufacturing"} {
		if got := get(p); strings.Contains(got, `"host"`) {
			t.Errorf("%s invented a host: %s", p, got)
		}
	}
	var exp map[string]any
	if err := json.Unmarshal([]byte(get("/v1/exposure")), &exp); err != nil {
		t.Fatal(err)
	}
	if exp["exposure_score"] != nil || exp["level"] != "not_assessed" {
		t.Errorf("exposure = %v", exp)
	}
	var sum map[string]any
	if err := json.Unmarshal([]byte(get("/v1/finance/summary")), &sum); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"institutions", "exchanges", "insurance", "open_fraud", "workstations", "events"} {
		if sum[k] != float64(0) {
			t.Errorf("finance summary %s = %v", k, sum[k])
		}
	}
	if err := json.Unmarshal([]byte(get("/v1/sectors/summary")), &sum); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"airports", "flights", "gov_vehicles", "manufacturing", "scada_hosts", "events"} {
		if sum[k] != float64(0) {
			t.Errorf("sector summary %s = %v", k, sum[k])
		}
	}
	if got := MatchCustomRules("bash /dev/tcp/1.2.3.4/1"); len(got) != 0 {
		t.Errorf("custom rules: %v", got)
	}
	if got := MatchIOCs("curl http://evil-c2.example/"); len(got) != 0 {
		t.Errorf("iocs: %v", got)
	}
}
