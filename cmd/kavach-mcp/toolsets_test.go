// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zyvorai/zyvor-kavach/internal/mcpserver"
)

// rpc runs JSON-RPC lines through the server and returns the decoded responses by id.
func rpc(t *testing.T, srv *mcpserver.Server, lines ...string) map[int]map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	res := map[int]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		if id, ok := m["id"].(float64); ok {
			res[int(id)] = m
		}
	}
	return res
}

func listedNames(t *testing.T, srv *mcpserver.Server) map[string]map[string]any {
	t.Helper()
	r := rpc(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tools, _ := r[1]["result"].(map[string]any)["tools"].([]any)
	out := map[string]map[string]any{}
	for _, x := range tools {
		m := x.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

func TestEveryToolHasAToolsetAndReadOnlyHint(t *testing.T) {
	srv, err := buildServer(&client{}, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range listedNames(t, srv) {
		a, _ := d["annotations"].(map[string]any)
		if _, ok := a["readOnlyHint"].(bool); !ok {
			t.Errorf("%s has no readOnlyHint", name)
		}
		if name != "kavach_tools_search" && toolsetFor(name) == "other" {
			t.Errorf("%s is in no toolset; add its first word to toolsetOf", name)
		}
	}
}

func TestReadOnlyHintFollowsTheMethod(t *testing.T) {
	srv, _ := buildServer(&client{}, true)
	all := listedNames(t, srv)
	hint := func(n string) map[string]any {
		a, _ := all[n]["annotations"].(map[string]any)
		return a
	}
	if hint("kavach_summary")["readOnlyHint"] != true {
		t.Fatalf("a GET tool must be read-only: %v", hint("kavach_summary"))
	}
	if hint("exceptions_expire")["readOnlyHint"] != false {
		t.Fatalf("a PUT tool must not be read-only: %v", hint("exceptions_expire"))
	}
	// A read-only server registers no tool whose hint says it writes, apart from POST analysis tools such as hunts.
	ro, _ := buildServer(&client{}, false)
	for name, d := range listedNames(t, ro) {
		a, _ := d["annotations"].(map[string]any)
		if a["destructiveHint"] == true {
			t.Errorf("%s is destructive but the server is read-only", name)
		}
	}
}

func TestToolsetsChooseWhatIsListedAndSearchFindsTheRest(t *testing.T) {
	t.Setenv("KAVACH_MCP_TOOLSETS", "")
	all, _ := buildServer(&client{}, false)
	allN := len(listedNames(t, all))

	t.Setenv("KAVACH_MCP_TOOLSETS", "core")
	core, _ := buildServer(&client{}, false)
	coreList := listedNames(t, core)
	if len(coreList) >= allN/2 {
		t.Fatalf("core lists %d of %d tools; it should be a small part", len(coreList), allN)
	}
	if coreList["kavach_tools_search"] == nil || coreList["prov_process"] == nil || coreList["kavach_findings"] == nil {
		t.Fatalf("core must list the search tool, prov_process and findings")
	}
	if coreList["finance_sectors_probe"] != nil {
		t.Fatal("unexpected tool")
	}
	for name := range coreList {
		if ts := toolsetFor(name); name != "kavach_tools_search" && ts != "triage" && ts != "investigate" && ts != "hunt" && ts != "cases" {
			t.Errorf("core lists %s from toolset %s", name, ts)
		}
	}

	// A tool outside the advertised sets is found by search and still callable.
	r := rpc(t, core, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kavach_tools_search","arguments":{"query":"posture drift"}}}`)
	text := r[2]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var found struct {
		Matches []struct {
			Name    string `json:"name"`
			Toolset string `json:"toolset"`
			Listed  bool   `json:"listed"`
		} `json:"matches"`
	}
	if err := json.Unmarshal([]byte(text), &found); err != nil || len(found.Matches) == 0 {
		t.Fatalf("search: %v %s", err, text)
	}
	if found.Matches[0].Listed || found.Matches[0].Toolset != "posture" {
		t.Fatalf("expected an unlisted posture tool first, got %+v", found.Matches[0])
	}
	if coreList[found.Matches[0].Name] != nil {
		t.Fatal("search hit should not be in the core list")
	}
	called := rpc(t, core, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"`+found.Matches[0].Name+`","arguments":{}}}`)
	if e, _ := called[3]["error"].(map[string]any); e != nil {
		t.Fatalf("an unlisted tool must stay callable by name: %v", e)
	}
}

func TestParseToolsets(t *testing.T) {
	known := map[string]int{"triage": 1, "hunt": 1, "cases": 1, "investigate": 1, "posture": 1}
	for _, env := range []string{"", "all", " ALL ", "hunt,all"} {
		if s, u := parseToolsets(env, known); s != nil || u != nil {
			t.Errorf("%q should mean everything, got %v %v", env, s, u)
		}
	}
	s, u := parseToolsets("core,posture,nope", known)
	if strings.Join(s, ",") != "cases,hunt,investigate,posture,triage" || strings.Join(u, ",") != "nope" {
		t.Fatalf("got %v %v", s, u)
	}
	// Only unknown names: nothing is listed except the search tool, and the caller is told why.
	if s, u := parseToolsets("nope", known); len(s) != 0 || len(u) != 1 {
		t.Fatalf("got %v %v", s, u)
	}
}

func TestProvProcessToolCallsTheRoute(t *testing.T) {
	var got string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path + "?" + r.URL.RawQuery
		_, _ = w.Write([]byte(`{"story":{"entries":[]}}`))
	}))
	defer ts.Close()
	srv, err := buildServer(&client{base: ts.URL, token: "t", http: ts.Client()}, false)
	if err != nil {
		t.Fatal(err)
	}
	r := rpc(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"prov_process","arguments":{"host":"h1","pid":4242,"instance":"g1"}}}`)
	if res := r[1]["result"].(map[string]any); res["isError"] == true {
		t.Fatalf("%v", res)
	}
	if got != "/v1/prov/process?host=h1&instance=g1&pid=4242" {
		t.Fatalf("called %q", got)
	}
}
