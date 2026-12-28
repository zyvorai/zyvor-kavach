// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const helperEnv = "KAVACH_TEST_SLEEP_HELPER"

// TestSleepHelper is not a test: it is the child process the tests below look for.
func TestSleepHelper(t *testing.T) {
	if os.Getenv(helperEnv) == "1" {
		time.Sleep(time.Minute)
	}
}

func startSleeper(t *testing.T, marker string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestSleepHelper$", "--", marker)
	cmd.Env = append(os.Environ(), helperEnv+"=1", "KAVACH_TEST_ENV_CANARY=must-not-be-read")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	return cmd
}

func needProcessSource(t *testing.T) {
	t.Helper()
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
	default:
		t.Skip("no process source on " + runtime.GOOS)
	}
}

// The running system's own process source reads a real child process.
func TestRealProcessSource(t *testing.T) {
	needProcessSource(t)
	child := startSleeper(t, "marker-source")
	s := NewScanner(DefaultProcRoot(), "host-a")
	var got Event
	for deadline := time.Now().Add(20 * time.Second); got.PID == 0 && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		for _, e := range s.Scan(time.Now()) {
			if e.PID == child.Process.Pid && strings.Contains(e.Command, "marker-source") {
				got = e
			}
		}
		if got.PID == 0 {
			s = NewScanner(DefaultProcRoot(), "host-a") // it may have been read before it had started the program
		}
	}
	if got.PID == 0 {
		t.Fatal("the child process was not seen")
	}
	wantOS := ""
	if runtime.GOOS != "linux" {
		wantOS = runtime.GOOS
	}
	if got.OS != wantOS || got.PPID != os.Getpid() || got.ProcessStart == "" || got.GUID == "" || len(got.ExeSHA256) != 64 {
		t.Errorf("incomplete event: %+v", got)
	}
	want, _ := filepath.EvalSymlinks(os.Args[0])
	for name, p := range map[string]string{"executable": got.Executable, "parent": got.ParentExe} {
		if real, _ := filepath.EvalSymlinks(p); !strings.EqualFold(real, want) {
			t.Errorf("%s = %q, want %q", name, p, want)
		}
	}
	if runtime.GOOS == "windows" {
		if got.UID != -1 {
			t.Errorf("uid = %d, want -1 (Windows has none)", got.UID)
		}
	} else if got.UID != os.Getuid() {
		t.Errorf("uid = %d, want %d", got.UID, os.Getuid())
	}
	if strings.Contains(got.Command, "must-not-be-read") {
		t.Error("the environment is in the command line")
	}
	if processGone(s.Root, child.Process.Pid) {
		t.Error("a running process reported gone")
	}
	_ = child.Process.Kill()
	_, _ = child.Process.Wait()
	if !processGone(s.Root, child.Process.Pid) {
		t.Error("an ended process not reported gone")
	}
}

// The agent loop against a real server: enrol, see a process started while it runs, deliver it, heartbeat.
func TestRealAgentDeliversAProcess(t *testing.T) {
	needProcessSource(t)
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "findings.jsonl"), 100)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := OpenCredentialRegistry(filepath.Join(dir, "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	const admin = "test-admin-token-0123456789abcdef"
	srv := httptest.NewServer(APIWithCredentials(admin, store, registry))
	defer srv.Close()
	token, err := registry.Issue("host-a")
	if err != nil {
		t.Fatal(err)
	}
	old := heartbeatEvery
	heartbeatEvery = 200 * time.Millisecond
	t.Cleanup(func() { heartbeatEvery = old })
	watched := filepath.Join(dir, "watched")
	if err := os.Mkdir(watched, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunAgentWithOptions(ctx, NewScanner(DefaultProcRoot(), "host-a"), srv.URL, token, time.Second,
			Queue{Dir: filepath.Join(dir, "outbox"), Limit: 10000}, &http.Client{Timeout: 5 * time.Second}, watched)
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	time.Sleep(500 * time.Millisecond)
	child := startSleeper(t, "marker-agent")
	if err := os.WriteFile(filepath.Join(watched, "dropped"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	filed := func() bool {
		return slices.ContainsFunc(store.ListFiles(), func(e FileEvent) bool {
			return e.Path == filepath.Join(watched, "dropped") && e.Operation == "create"
		})
	}
	seen := func() bool {
		store.mu.Lock()
		defer store.mu.Unlock()
		return slices.ContainsFunc(store.recentEvents, func(e Event) bool {
			return e.PID == child.Process.Pid && e.Host == "host-a" && strings.Contains(e.Command, "marker-agent")
		})
	}
	online := func() bool {
		st := registry.Status(time.Now(), time.Minute)
		return len(st) == 1 && st[0].State == "online"
	}
	for deadline := time.Now().Add(45 * time.Second); !(seen() && online() && filed()); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("process delivered: %v, file change delivered: %v, host online: %v", seen(), filed(), online())
		}
	}
}

// A rule written for one system is not matched against another's events, and Linux events are matched as before.
func TestRulesFollowTheEventsOS(t *testing.T) {
	reg := contentReg.Load()
	ran := map[string]int{}
	for _, r := range reg.rules {
		if r.EventType != "process" || r.PendingTelemetry || r.Tests == nil {
			continue
		}
		for _, sample := range r.Tests.Positive {
			for _, os := range []string{"", "darwin", "windows"} {
				ev := sample
				ev.OS = os
				found := contentEvaluateWith(reg, "process", ev, Finding{})
				has := slices.ContainsFunc(found, func(f Finding) bool { return f.Rule == r.ID })
				applies := os == "" || r.OS == "any" || (os == "darwin" && r.OS == "macos") || r.OS == os
				if has && !applies {
					t.Fatalf("%s (os %s) fired on a %s event", r.ID, r.OS, os)
				}
				if !has && applies && len(found) < contentMaxPerEvent {
					t.Fatalf("%s (os %s) did not fire on its own sample as a %q event", r.ID, r.OS, os)
				}
				if has {
					ran[os+"/"+r.OS]++
				}
			}
		}
	}
	for _, want := range []string{"/linux", "/macos", "darwin/macos", "darwin/any", "windows/windows"} {
		if ran[want] == 0 {
			t.Errorf("no sample exercised %q", want)
		}
	}
}

func TestFileScanFollowsALinkedRootAndSkipsWhatItCannotRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symbolic links and Unix permissions")
	}
	dir := t.TempDir()
	real, link := filepath.Join(dir, "private-etc"), filepath.Join(dir, "etc")
	locked := filepath.Join(real, "locked")
	for _, err := range []error{os.MkdirAll(locked, 0700), os.Symlink(real, link),
		os.WriteFile(filepath.Join(real, "a"), []byte("1"), 0600), os.WriteFile(filepath.Join(locked, "kept"), []byte("1"), 0600)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	s := NewFileScanner(link, "h")
	if _, err := s.Scan(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0700) })
	if err := os.WriteFile(filepath.Join(real, "b"), []byte("1"), 0600); err != nil {
		t.Fatal(err)
	}
	events, err := s.Scan(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Path != filepath.Join(link, "b") || events[0].Operation != "create" {
		t.Fatalf("want one create of etc/b under the watched name, got %+v", events)
	}
}

func TestLaunchdAndPersistenceRisk(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"Library/LaunchDaemons/com.example.sync.plist", "Library/LaunchAgents/com.example.nc.plist",
		"Users/u/Library/LaunchAgents/com.example.launcher.plist", "Library/LaunchDaemons/readme.txt"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	risk := map[any]any{}
	for _, row := range collectLaunchd("h", root) {
		risk[row["name"]] = row["risk"]
	}
	if len(risk) != 3 || risk["com.example.sync.plist"] != "low" || risk["com.example.launcher.plist"] != "low" || risk["com.example.nc.plist"] != "high" {
		t.Fatalf("got %v", risk)
	}
}

func TestPostureFindsMacHomes(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"Users/alice", "Users/Shared", "Users/.hidden"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(d)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	c := AIPostureCollector{Root: root}
	homes := c.homes()
	if len(homes) != 1 || filepath.Base(homes[0].path) != "alice" {
		t.Fatalf("got %+v", homes)
	}
}
