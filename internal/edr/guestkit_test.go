// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func gkFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/guestkit/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func gkDo(mux *http.ServeMux, method, path, tok, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestGuestKitIngestFixtures(t *testing.T) {
	path := t.TempDir() + "/f.jsonl"
	store, err := NewStore(path, 100)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterGuestKit(mux, "tok", store)

	w := gkDo(mux, "POST", "/v1/guestkit/report", "tok", gkFixture(t, "inspect.json"))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var res struct {
		Host, Format, Level     string
		Findings, Issues, Score int
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	// root login 20 + password auth 10 + selinux 3 + telnet 10 + cron 20
	if res.Host != "app01" || res.Format != "inspect" || res.Findings != 5 || res.Score != 63 || res.Level != "high" {
		t.Fatalf("%+v", res)
	}
	// The same report again adds nothing.
	_ = json.Unmarshal(gkDo(mux, "POST", "/v1/guestkit/report", "tok", gkFixture(t, "inspect.json")).Body.Bytes(), &res)
	if res.Findings != 0 || len(store.List()) != 5 {
		t.Fatalf("re-ingest duplicated: %+v, %d stored", res, len(store.List()))
	}

	if gkDo(mux, "POST", "/v1/guestkit/report", "tok", gkFixture(t, "profile-security.json")).Code != 400 {
		t.Fatal("a profile has no host name and must need ?host=")
	}
	w = gkDo(mux, "POST", "/v1/guestkit/report?host=app01", "tok", gkFixture(t, "profile-security.json"))
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || res.Format != "security-profile" || res.Issues != 2 || res.Score != 100 {
		t.Fatal(w.Code, w.Body.String())
	}

	// Assets survive a restart and keep the inventory the profile does not carry.
	mux2 := http.NewServeMux()
	RegisterGuestKit(mux2, "tok", store)
	var list struct {
		Count  int            `json:"count"`
		Assets []OfflineAsset `json:"assets"`
	}
	_ = json.Unmarshal(gkDo(mux2, "GET", "/v1/guestkit/assets", "tok", "").Body.Bytes(), &list)
	if list.Count != 1 {
		t.Fatalf("%+v", list)
	}
	a := list.Assets[0]
	if a.Kind != "offline-vm" || a.Distribution != "rocky" || a.Version != "9.4" || a.PackageCount != 612 || len(a.Users) != 1 || len(a.Issues) != 2 {
		t.Fatalf("%+v", a)
	}
	// Offline configuration issues are not "active threat" signals.
	for _, s := range apStoredSignals(store) {
		if s.Kind == APActive {
			t.Fatalf("offline finding classified as activity: %+v", s)
		}
	}
}

func TestGuestKitRejects(t *testing.T) {
	store, err := NewStore(t.TempDir()+"/f.jsonl", 100)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterGuestKit(mux, "tok", store)
	ok := gkFixture(t, "inspect.json")
	for name, c := range map[string]struct {
		tok, path, body string
		code            int
	}{
		"no token":      {"", "/v1/guestkit/report", ok, 401},
		"wrong token":   {"nope", "/v1/guestkit/report", ok, 401},
		"not json":      {"tok", "/v1/guestkit/report", "<html>", 400},
		"two objects":   {"tok", "/v1/guestkit/report", ok + ok, 400},
		"unrelated":     {"tok", "/v1/guestkit/report", `{"a":1}`, 400},
		"localhost":     {"tok", "/v1/guestkit/report", `{"os":{"root":"/dev/sda1","hostname":"localhost"}}`, 400},
		"bad host":      {"tok", "/v1/guestkit/report?host=a%0Ab", ok, 400},
		"other profile": {"tok", "/v1/guestkit/report?host=h", `{"profile_name":"Migration Readiness","sections":[]}`, 400},
		"too large":     {"tok", "/v1/guestkit/report", `{"x":"` + strings.Repeat("a", gkMaxBody) + `"}`, 413},
	} {
		if w := gkDo(mux, "POST", c.path, c.tok, c.body); w.Code != c.code {
			t.Errorf("%s: %d, want %d (%s)", name, w.Code, c.code, w.Body.String())
		}
	}
	if len(store.List()) != 0 {
		t.Fatal("a rejected report must store nothing")
	}
	if gkDo(mux, "GET", "/v1/guestkit/assets", "", "").Code != 401 {
		t.Fatal("assets need auth")
	}
	// The earlier summary shape still works.
	if w := gkDo(mux, "POST", "/v1/guestkit/report", "tok", `{"host":"old1","findings":[{"rule":"x","severity":"high","description":"d"}]}`); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}

// `guestkit inventory --format cyclonedx` output goes to the existing SBOM route for package matching.
func TestGuestKitInventoryIsAnAcceptedSBOM(t *testing.T) {
	store, err := NewStore(t.TempDir()+"/f.jsonl", 100)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterExposure(mux, "tok", store)
	if w := gkDo(mux, "PUT", "/v1/exposure/sboms/app01", "tok", gkFixture(t, "inventory-cyclonedx.json")); w.Code/100 != 2 {
		t.Fatal(w.Code, w.Body.String())
	}
}
