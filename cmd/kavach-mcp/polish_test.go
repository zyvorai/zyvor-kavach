// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func promptText(t *testing.T, r map[int]map[string]any, id int) string {
	t.Helper()
	res, _ := r[id]["result"].(map[string]any)
	if res == nil {
		t.Fatalf("no result for id %d: %v", id, r[id])
	}
	var sb strings.Builder
	for _, m := range res["messages"].([]any) {
		sb.WriteString(m.(map[string]any)["content"].(map[string]any)["text"].(string))
	}
	return sb.String()
}

func TestEveryPromptRendersWithoutPlaceholders(t *testing.T) {
	srv, err := buildServer(&client{}, true)
	if err != nil {
		t.Fatal(err)
	}
	r := rpc(t, srv, `{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`)
	prompts, _ := r[1]["result"].(map[string]any)["prompts"].([]any)
	if len(prompts) == 0 {
		t.Fatal("no prompts registered")
	}
	for _, x := range prompts {
		p := x.(map[string]any)
		name := p["name"].(string)
		args, _ := p["arguments"].([]any)

		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": map[string]any{"name": name}})
		if text := promptText(t, rpc(t, srv, string(raw)), 2); strings.Contains(text, "{{") || strings.Contains(text, "}}") {
			t.Errorf("%s with no arguments leaves a placeholder: %q", name, text)
		}

		supplied := map[string]string{}
		for _, a := range args {
			supplied[a.(map[string]any)["name"].(string)] = "ZZ-" + a.(map[string]any)["name"].(string)
		}
		raw, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "prompts/get", "params": map[string]any{"name": name, "arguments": supplied}})
		text := promptText(t, rpc(t, srv, string(raw)), 3)
		if strings.Contains(text, "{{") {
			t.Errorf("%s with all arguments leaves a placeholder: %q", name, text)
		}
		// Every declared argument must be used by the text, or declaring it is a lie.
		for k, v := range supplied {
			if !strings.Contains(text, v) {
				t.Errorf("%s declares argument %q but its text never uses it: %q", name, k, text)
			}
		}
	}
}

func TestPromptArgumentValueIsNotReExpanded(t *testing.T) {
	srv, _ := buildServer(&client{}, false)
	r := rpc(t, srv, `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"kavach_compliance_gap_review","arguments":{"framework":"{{framework}}"}}}`)
	if !strings.Contains(promptText(t, r, 1), "framework={{framework}} and") {
		t.Fatal("a supplied value must be inserted literally")
	}
}

func TestReadOnlyHintDerivesFromTheMutationGate(t *testing.T) {
	t.Setenv("KAVACH_MCP_TOOLSETS", "all")
	ro, err := buildServer(&client{}, false)
	if err != nil {
		t.Fatal(err)
	}
	rw, err := buildServer(&client{}, true)
	if err != nil {
		t.Fatal(err)
	}
	readList, writeList := listedNames(t, ro), listedNames(t, rw)
	hint := func(d map[string]any, k string) any { a, _ := d["annotations"].(map[string]any); return a[k] }

	for name, d := range readList {
		if hint(d, "readOnlyHint") != true {
			t.Errorf("%s is exposed in read-only mode but readOnlyHint is %v", name, hint(d, "readOnlyHint"))
		}
		if hint(d, "destructiveHint") == true {
			t.Errorf("%s is read-only but destructive", name)
		}
		// The same tool must carry the same hint when mutations are allowed.
		if hint(writeList[name], "readOnlyHint") != true {
			t.Errorf("%s changes readOnlyHint between modes", name)
		}
	}
	mutators := 0
	for name, d := range writeList {
		if _, ok := readList[name]; ok {
			continue
		}
		mutators++
		if v := hint(d, "readOnlyHint"); v == true {
			t.Errorf("mutation-only tool %s has readOnlyHint true", name)
		}
		if _, ok := hint(d, "destructiveHint").(bool); !ok {
			t.Errorf("mutation-only tool %s has no destructiveHint", name)
		}
	}
	if mutators == 0 {
		t.Fatal("found no mutation-only tools")
	}
	if hint(writeList["kavach_ioc_delete"], "destructiveHint") != true {
		t.Error("a DELETE mutator must stay destructive")
	}
	for _, n := range []string{"hunt_seq", "hunt_seq_explain", "inspect_cmdline", "inspect_domain", "inspect_script", "ml_synthesize",
		"syslog_parse", "validate_run", "content_custom_export", "content_import_sigma_dryrun", "detections_scheduled_dryrun"} {
		if hint(readList[n], "readOnlyHint") != true {
			t.Errorf("%s should be read-only", n)
		}
	}
	t.Log(fmt.Sprintf("read-only mode lists %d tools, mutation mode %d (%d mutation-only)", len(readList), len(writeList), mutators))
}
