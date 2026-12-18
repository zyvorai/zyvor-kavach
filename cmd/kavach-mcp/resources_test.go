// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func resourceServer(t *testing.T) (*httptest.Server, *client, *[]string) {
	t.Helper()
	var paths []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		switch r.URL.Path {
		case "/v1/findings":
			_, _ = w.Write([]byte(`[{"id":"f-1","host":"h1","rule":"x"},{"id":"f-2","host":"h1","rule":"y"}]`))
		case "/v1/storyline/host":
			if r.URL.Query().Get("host") == "nostory" {
				http.Error(w, "no", 500)
				return
			}
			_, _ = w.Write([]byte(`{"events":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	t.Setenv("KAVACH_URL", ts.URL)
	t.Setenv("KAVACH_TOKEN", "tok")
	return ts, newClient(), &paths
}

func TestResourceTemplates(t *testing.T) {
	_, c, paths := resourceServer(t)
	srv, err := buildServer(c, false)
	if err != nil {
		t.Fatal(err)
	}
	r := rpc(t, srv,
		`{"jsonrpc":"2.0","id":1,"method":"resources/templates/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"kavach://finding/f-2"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"kavach://finding/nope"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"kavach://host/my%20host"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"kavach://host/a/b"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"kavach://host/"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"resources/read","params":{"uri":"kavach://summary"}}`,
	)
	tpls, _ := r[1]["result"].(map[string]any)["resourceTemplates"].([]any)
	if len(tpls) != 2 {
		t.Fatalf("templates: %v", r[1])
	}
	text := func(id int) string {
		res, _ := r[id]["result"].(map[string]any)
		cs, _ := res["contents"].([]any)
		if len(cs) != 1 {
			return ""
		}
		return cs[0].(map[string]any)["text"].(string)
	}
	if got := text(2); !strings.Contains(got, `"f-2"`) || strings.Contains(got, `"f-1"`) {
		t.Errorf("finding: %q", got)
	}
	if e, _ := r[3]["error"].(map[string]any); e == nil || e["code"] != float64(-32002) || r[3]["result"] != nil {
		t.Errorf("missing finding should be a JSON-RPC resource error: %v", r[3])
	}
	var host map[string]any
	if err := json.Unmarshal([]byte(text(4)), &host); err != nil || host["host"] != "my host" || host["findings"] == nil || host["storyline"] == nil {
		t.Errorf("host: %q %v", text(4), err)
	}
	for _, id := range []int{5, 6} {
		if r[id]["error"] == nil {
			t.Errorf("id %d should be an unknown resource: %v", id, r[id])
		}
	}
	found := false
	for _, p := range *paths {
		if strings.HasPrefix(p, "/v1/findings?host=my+host") {
			found = true
		}
	}
	if !found {
		t.Errorf("host not escaped in the query: %v", *paths)
	}
}

func TestHostResourceSurvivesAStorylineFailure(t *testing.T) {
	_, c, _ := resourceServer(t)
	srv, _ := buildServer(c, false)
	r := rpc(t, srv, `{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"kavach://host/nostory"}}`)
	res, _ := r[1]["result"].(map[string]any)
	cs, _ := res["contents"].([]any)
	if len(cs) != 1 || !strings.Contains(cs[0].(map[string]any)["text"].(string), "storyline_error") {
		t.Fatalf("%v", r[1])
	}
}

func TestExposureAndCloudAuditReadTools(t *testing.T) {
	srv, err := buildServer(&client{}, false)
	if err != nil {
		t.Fatal(err)
	}
	names := listedNames(t, srv)
	for _, n := range []string{"kavach_exposure_sboms", "kavach_exposure_sbom", "kavach_exposure_report", "kavach_exposure_advisories", "kavach_cloud_audit_sources"} {
		d, ok := names[n]
		if !ok {
			t.Errorf("%s not listed in read-only mode", n)
			continue
		}
		if a, _ := d["annotations"].(map[string]any); a["readOnlyHint"] != true {
			t.Errorf("%s is not read-only", n)
		}
		if toolsetFor(n) != "posture" {
			t.Errorf("%s toolset %q", n, toolsetFor(n))
		}
	}
}
