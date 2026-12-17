// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestExitReportedOnceWhenProcessDisappears(t *testing.T) {
	root, exe := fakeProc(t, "400", "50", []byte("x"))
	addFakeProc(t, root, "401", "60", exe)
	s := NewScanner(root, "h")
	s.Scan(time.Now())
	if len(s.DrainExits()) != 0 {
		t.Fatal("no exit expected while both run")
	}
	os.RemoveAll(filepath.Join(root, "401"))
	s.Scan(time.Now().Add(2 * time.Second))
	ex := s.DrainExits()
	if len(ex) != 1 || ex[0].PID != 401 || ex[0].GUID != ProcessGUID("h", 401, "60") || ex[0].Executable != exe || ex[0].ObservedMS < 1900 {
		t.Fatalf("exits: %+v", ex)
	}
	if err := ex[0].Validate("process_exit"); err != nil {
		t.Fatal(err)
	}
	s.Scan(time.Now().Add(4 * time.Second))
	if len(s.DrainExits()) != 0 {
		t.Fatal("an exit must be reported once")
	}
}

func TestReusedPIDIsAnExitOfTheOldProcess(t *testing.T) {
	root, exe := fakeProc(t, "500", "10", []byte("x"))
	s := NewScanner(root, "h")
	s.Scan(time.Now())
	os.RemoveAll(filepath.Join(root, "500"))
	addFakeProc(t, root, "500", "99", exe)
	s.Scan(time.Now().Add(time.Second))
	ex := s.DrainExits()
	if len(ex) != 1 || ex[0].GUID != ProcessGUID("h", 500, "10") {
		t.Fatalf("exits: %+v", ex)
	}
}

func TestModulesReportOnlyUnusualLibraries(t *testing.T) {
	root, exe := fakeProc(t, "600", "5", []byte("x"))
	lib := filepath.Join(t.TempDir(), "evil.so")
	os.WriteFile(lib, []byte("lib"), 0o600)
	maps := "7f00-7f10 r-xp 00000000 08:01 11 /usr/lib/x86_64-linux-gnu/libc.so.6\n" +
		"7f20-7f30 r-xp 00000000 08:01 12 " + lib + "\n" +
		"7f40-7f50 r--p 00000000 08:01 13 /tmp/readonly.so\n" +
		"7f60-7f70 r-xp 00000000 00:00 0 \n" +
		"7f80-7f90 r-xp 00000000 08:01 14 " + exe + "\n"
	os.WriteFile(filepath.Join(root, "600", "maps"), []byte(maps), 0o600)
	s := NewScanner(root, "h")
	s.Scan(time.Now())
	mods := s.ScanModules(time.Now())
	if len(mods) != 1 || mods[0].ModulePath != lib || mods[0].Kind != "so" || mods[0].PID != 600 {
		t.Fatalf("modules: %+v", mods)
	}
	if err := mods[0].Validate("module"); err != nil {
		t.Fatal(err)
	}
	if again := s.ScanModules(time.Now()); len(again) != 0 {
		t.Fatalf("reported twice: %+v", again)
	}
}

func TestParseHexAddr(t *testing.T) {
	ip, port, ok := parseHexAddr("0100007F:1F90")
	if !ok || ip != "127.0.0.1" || port != 8080 {
		t.Fatalf("v4: %s %d %v", ip, port, ok)
	}
	ip, port, ok = parseHexAddr("00000000000000000000000001000000:0050")
	if !ok || ip != "::1" || port != 80 {
		t.Fatalf("v6: %s %d %v", ip, port, ok)
	}
	if _, _, ok := parseHexAddr("zz:1"); ok {
		t.Fatal("garbage accepted")
	}
}

const procNetHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func TestConnectionsFiveTupleDirectionAndOnce(t *testing.T) {
	root, _ := fakeProc(t, "700", "5", []byte("x"))
	dir := filepath.Join(root, "700")
	os.MkdirAll(filepath.Join(dir, "net"), 0o700)
	os.MkdirAll(filepath.Join(dir, "fd"), 0o700)
	tcp := procNetHeader +
		"   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  0 0 111 1\n" + // listening 8080
		"   1: 0100007F:C350 0A00000A:01BB 01 00000000:00000000 00:00000000 00000000  0 0 222 1\n" + // outbound established
		"   2: 0100007F:1F90 0100007F:D000 01 00000000:00000000 00:00000000 00000000  0 0 333 1\n" + // inbound to 8080
		"   3: 0100007F:C351 0A00000A:01BB 06 00000000:00000000 00:00000000 00000000  0 0 444 1\n" // time_wait: skipped
	os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(tcp), 0o600)
	for _, in := range []string{"111", "222", "333", "444"} {
		os.Symlink("socket:["+in+"]", filepath.Join(dir, "fd", in))
	}
	s := NewScanner(root, "h")
	s.Scan(time.Now())
	got := s.ScanConnections(time.Now())
	if len(got) != 2 {
		t.Fatalf("conns: %+v", got)
	}
	by := map[string]NetworkEvent{}
	for _, c := range got {
		by[c.Direction] = c
		if !c.validTuple() || c.Proto != "tcp" || c.State != "established" || c.GUID == "" {
			t.Fatalf("bad event: %+v", c)
		}
	}
	o := by["outbound"]
	if o.DstIP != "10.0.0.10" || o.DstPort != 443 || o.SrcPort != 50000 || o.Destination != "10.0.0.10:443" {
		t.Fatalf("outbound: %+v", o)
	}
	if by["inbound"].SrcPort != 8080 {
		t.Fatalf("inbound: %+v", by["inbound"])
	}
	if again := s.ScanConnections(time.Now()); len(again) != 0 {
		t.Fatalf("reported twice: %+v", again)
	}
	// Gone, then back: reported again.
	os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(procNetHeader), 0o600)
	s.ScanConnections(time.Now())
	os.WriteFile(filepath.Join(dir, "net", "tcp"), []byte(tcp), 0o600)
	if back := s.ScanConnections(time.Now()); len(back) != 2 {
		t.Fatalf("expected both again, got %d", len(back))
	}
}

func TestNetworkEventTupleValidation(t *testing.T) {
	good := NetworkEvent{Proto: "udp", SrcIP: "10.0.0.1", DstIP: "::1", DstPort: 53, State: "connected", Direction: "outbound"}
	if !good.validTuple() {
		t.Fatal("good tuple refused")
	}
	for _, bad := range []NetworkEvent{{Proto: "icmp"}, {DstIP: "nope"}, {DstPort: 70000}, {State: "x"}, {Direction: "sideways"}} {
		if bad.validTuple() {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestProcessExitIngestAndMatchView(t *testing.T) {
	e := TelemetryEvent{Time: time.Now(), Host: "h", PID: 9, GUID: "g", Executable: "/bin/x", ObservedMS: 5}
	if err := e.Validate("process_exit"); err != nil {
		t.Fatal(err)
	}
	if v := TelemetryMatchView("process_exit", e); v["executable"] != "/bin/x" || v["observed_ms"] != "5" {
		t.Fatalf("view: %v", v)
	}
	bad := TelemetryEvent{Time: time.Now(), Host: "h", PID: 0}
	if bad.Validate("process_exit") == nil {
		t.Fatal("pid 0 accepted")
	}
}

func TestCollectSignalsPostsAndKeepsWhatFailed(t *testing.T) {
	root, exe := fakeProc(t, "800", "1", []byte("x"))
	addFakeProc(t, root, "801", "2", exe)
	var mu sync.Mutex
	fail := true
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			http.Error(w, "no", 500)
			return
		}
		var arr []json.RawMessage
		json.NewDecoder(r.Body).Decode(&arr)
		got = append(got, r.URL.Path)
	}))
	defer srv.Close()
	s := NewScanner(root, "h")
	s.SetSignals(SignalOptions{Exits: true})
	s.Scan(time.Now())
	os.RemoveAll(filepath.Join(root, "801"))
	s.Scan(time.Now().Add(time.Second))
	if _, err := s.CollectSignals(context.Background(), srv.URL, "t", srv.Client(), time.Now()); err == nil {
		t.Fatal("expected an error while the server refuses")
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	n, err := s.CollectSignals(context.Background(), srv.URL, "t", srv.Client(), time.Now())
	if err != nil || n != 1 || len(got) != 1 || got[0] != "/v1/events/process_exit" {
		t.Fatalf("n=%d err=%v got=%v", n, err, got)
	}
}
