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

func TestContainmentLedger(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "f.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	newMux := func() *http.ServeMux {
		mux := http.NewServeMux()
		RegisterHostMgmt(mux, "tok", store, nil)
		return mux
	}
	mux := newMux()
	do := func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	code, body := do("POST", "/v1/containment", `{"host":"h1","action":"contain_request","actor":"user:root","enforced":true,"status":"approved"}`)
	var c ContainmentRequest
	if code != 200 || json.Unmarshal([]byte(body), &c) != nil {
		t.Fatalf("%d %s", code, body)
	}
	if c.Status != "recorded" || c.Enforced || c.Actor != "shared credential (claimed: user:root)" {
		t.Fatalf("client controlled the record: %+v", c)
	}
	if code, body = do("POST", "/v1/containment/"+c.ID+"/decision", `{"decision":"enforce"}`); code != 400 {
		t.Fatalf("%d %s", code, body)
	}
	code, body = do("POST", "/v1/containment/"+c.ID+"/decision", `{"decision":"approve","note":"ok"}`)
	if code != 200 || !strings.Contains(body, `"status":"approved"`) || !strings.Contains(body, `"enforced":false`) {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ = do("POST", "/v1/containment/"+c.ID+"/decision", `{"decision":"reject"}`); code != 409 {
		t.Fatalf("decided twice: %d", code)
	}
	if code, _ = do("POST", "/v1/containment/nope/decision", `{"decision":"reject"}`); code != 404 {
		t.Fatalf("%d", code)
	}
	mux = newMux() // restart
	_, body = do("GET", "/v1/containment?host=h1&status=approved", "")
	if !strings.Contains(body, c.ID) || strings.Count(body, `"decision"`) != 2 {
		t.Fatalf("not persisted: %s", body)
	}
}

func TestContainRequested(t *testing.T) {
	req := func(action, status string) ContainmentRequest {
		return ContainmentRequest{Host: "h", Action: action, Status: status}
	}
	for i, c := range []struct {
		list []ContainmentRequest
		want bool
	}{
		{[]ContainmentRequest{req("contain_request", "recorded")}, true},
		{[]ContainmentRequest{req("contain_request", "rejected")}, false},
		{[]ContainmentRequest{req("contain_request", "approved"), req("lift_request", "recorded")}, true},
		{[]ContainmentRequest{req("contain_request", "approved"), req("lift_request", "approved")}, false},
	} {
		if containRequested(c.list, "h") != c.want {
			t.Fatalf("case %d", i)
		}
	}
}
