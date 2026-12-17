// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The signals pack is evaluated on the live path: process_exit and module events through POST /v1/events/{type},
// and network events (with the host agent's five-tuple) through POST /v1/network-events.
func TestSignalRulesFireOnTheLivePath(t *testing.T) {
	withContentPacks(t)
	st, _ := telStore(t)
	h := API("tok", st)
	now := time.Now().UTC().Format(time.RFC3339)
	post := func(path, body string) {
		t.Helper()
		if w := telDo(h, "POST", path, body, "tok"); w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	seen := func() map[string]int {
		m := map[string]int{}
		for _, f := range st.List() {
			m[f.Rule]++
		}
		return m
	}
	tuple := func(local int, direction string) string {
		b, _ := json.Marshal(map[string]any{"host": "h1", "time": now, "pid": 77, "destination": "198.51.100.20:51234",
			"source": "kavach-agent", "proto": "tcp", "state": "established", "direction": direction, "src_ip": "10.0.0.5",
			"src_port": local, "dst_ip": "198.51.100.20", "dst_port": 51234})
		return string(b)
	}

	post("/v1/events/module", `{"host":"h1","time":"`+now+`","pid":5,"module_path":"/memfd:payload (deleted)","kind":"so"}`)
	post("/v1/events/module", `{"host":"h1","time":"`+now+`","pid":5,"module_path":"/opt/app/libhook.so (deleted)","kind":"so","signed":true}`)
	post("/v1/events/process_exit", `{"host":"h1","time":"`+now+`","pid":9,"executable":"/home/ann/dl/payload (deleted)","observed_ms":3000}`)
	post("/v1/network-events", tuple(4444, "inbound"))
	got := seen()
	for _, want := range []string{"sig-module-memfd-library", "sig-module-deleted-library", "sig-exit-deleted-executable",
		"sig-net-inbound-on-implant-port"} {
		if got[want] != 1 {
			t.Errorf("%s fired %d times, want 1 (all: %v)", want, got[want], got)
		}
	}

	// Near misses and events without a five-tuple fire none of the signals rules. (Older rules that read the
	// destination of a network event may still fire on them; only this pack is checked.)
	sigCount := func() int {
		n := 0
		for r, c := range seen() {
			if strings.HasPrefix(r, "sig-") {
				n += c
			}
		}
		return n
	}
	before := sigCount()
	post("/v1/events/module", `{"host":"h1","time":"`+now+`","pid":5,"module_path":"/usr/lib/x86_64-linux-gnu/libz.so.1","kind":"so","signed":true}`)
	post("/v1/events/process_exit", `{"host":"h1","time":"`+now+`","pid":10,"executable":"/usr/bin/sshd (deleted)","observed_ms":3000}`)
	post("/v1/network-events", tuple(4444, "outbound"))
	post("/v1/network-events", tuple(443, "inbound"))
	post("/v1/network-events", `{"host":"h1","time":"`+now+`","pid":77,"destination":"203.0.113.7:4444","source":"netra"}`)
	if after := sigCount(); after != before {
		t.Errorf("near misses fired %d signals findings: %v", after-before, seen())
	}
}
