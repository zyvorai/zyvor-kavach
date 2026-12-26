// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func k8sTestServer(t *testing.T) (*Store, func(method, path, body string) (int, string)) {
	t.Helper()
	store, err := NewStore(filepath.Join(t.TempDir(), "f.jsonl"), 1000)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterK8sObservation(mux, "tok", store)
	return store, func(method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer tok")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
}

func hubbleLine(verdict, reason, dstPod string, port int) string {
	return fmt.Sprintf(`{"flow":{"time":"2026-12-01T10:00:00Z","verdict":%q,"drop_reason_desc":%q,"node_name":"n1","IP":{"source":"10.0.0.1","destination":"10.0.0.2"},"l4":{"TCP":{"destination_port":%d}},"source":{"namespace":"a","pod_name":"src"},"destination":{"namespace":"b","pod_name":%q}},"node_name":"n1"}`, verdict, reason, port, dstPod)
}

func TestHubbleImport(t *testing.T) {
	store, do := k8sTestServer(t)
	lines := []string{
		hubbleLine("FORWARDED", "", "web", 80),
		hubbleLine("DROPPED", "CT_MAP_INSERTION_FAILED", "web", 81), // a drop that is not policy
		`{"node_status":{"state_change":"NODE_CONNECTED"},"time":"2026-12-01T10:00:00Z"}`,
	}
	for i := 0; i < k8sFanoutAt; i++ {
		lines = append(lines, hubbleLine("DROPPED", "POLICY_DENIED", fmt.Sprintf("db%d", i), 5432))
	}
	code, body := do("POST", "/v1/k8s/hubble", strings.Join(lines, "\n"))
	if code != 200 || !strings.Contains(body, `"policy_denied":10`) || !strings.Contains(body, `"findings":11`) || !strings.Contains(body, `"skipped":1`) {
		t.Fatalf("%d %s", code, body)
	}
	if _, again := do("POST", "/v1/k8s/hubble", strings.Join(lines, "\n")); !strings.Contains(again, `"findings":0`) {
		t.Fatalf("findings raised twice: %s", again)
	}
	rules := map[string]int{}
	for _, f := range store.List() {
		rules[f.Rule]++
	}
	if rules["k8s-hubble-policy-denied"] != 10 || rules["k8s-hubble-denied-fanout"] != 1 {
		t.Fatalf("rules %v", rules)
	}
	if _, body = do("GET", "/v1/k8s/flows?denied=1", ""); strings.Contains(body, `"b/web"`) || !strings.Contains(body, `"b/db0"`) {
		t.Fatalf("denied filter: %s", body)
	}
	if code, _ = do("POST", "/v1/k8s/hubble", "not json"); code != 400 {
		t.Fatalf("bad input gave %d", code)
	}
}

func TestK8sInventoryImport(t *testing.T) {
	store, do := k8sTestServer(t)
	inv := `{"kind":"List","items":[
	 {"kind":"Node","metadata":{"name":"n1"},"status":{"conditions":[{"type":"Ready","status":"True"}]}},
	 {"kind":"Pod","metadata":{"name":"p1","namespace":"a"},"spec":{"nodeName":"n1"},"status":{"phase":"Running"}},
	 {"kind":"VirtualMachineInstance","metadata":{"name":"vm1","namespace":"a"},"status":{"phase":"Failed","nodeName":"n1"}},
	 {"kind":"VirtualMachine","metadata":{"name":"vm1","namespace":"a"},"status":{"printableStatus":"Stopped"}},
	 {"kind":"Event","involvedObject":{"kind":"VirtualMachineInstance","name":"vm1","namespace":"a"},"reason":"SyncFailed","type":"Warning","message":"x","lastTimestamp":"2026-12-01T10:00:00Z"},
	 {"kind":"Service","metadata":{"name":"s"}}]}`
	code, body := do("POST", "/v1/k8s/inventory", inv)
	if code != 200 || !strings.Contains(body, `"nodes":1,"pods":1,"vms":1,"vm_events":1,"ignored":1,"findings":2`) {
		t.Fatalf("%d %s", code, body)
	}
	if len(store.List()) != 2 {
		t.Fatalf("%d findings", len(store.List()))
	}
	// A later import of pods only replaces pods and leaves nodes and VMs.
	do("POST", "/v1/k8s/inventory", `{"kind":"List","items":[{"kind":"Pod","metadata":{"name":"p2","namespace":"a"}}]}`)
	_, body = do("GET", "/v1/k8s/assets", "")
	if strings.Contains(body, `"p1"`) || !strings.Contains(body, `"p2"`) || !strings.Contains(body, `"vm1"`) || !strings.Contains(body, `"n1"`) {
		t.Fatalf("%s", body)
	}
	k := newK8sStore(store.eventPath + ".k8s.json")
	if len(k.st.Assets) != 3 {
		t.Fatalf("persisted %d assets", len(k.st.Assets))
	}
	if code, _ = do("GET", "/v1/k8s/assets?kind=x", ""); code != 400 {
		t.Fatalf("kind filter gave %d", code)
	}
}
