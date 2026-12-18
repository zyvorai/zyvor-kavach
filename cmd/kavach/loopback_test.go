package main

import (
	"strings"
	"testing"
)

func TestLoopbackURL(t *testing.T) {
	yes := []string{"http://127.0.0.1:8099", "http://127.0.0.1:8097", "http://localhost:3000", "http://localhost", "http://[::1]:8099", "http://127.1.2.3:80"}
	no := []string{"http://example.com", "http://10.0.0.5:8099", "http://127.0.0.1.example.com:8099", "http://localhost.example.com", "http://0.0.0.0:8099", "http://192.0.2.1", "http://%zz", "http://"}
	for _, u := range yes {
		if !loopbackURL(u) {
			t.Errorf("%s should be loopback", u)
		}
	}
	for _, u := range no {
		if loopbackURL(u) {
			t.Errorf("%s must not be treated as loopback", u)
		}
	}
}

func TestProcMissing(t *testing.T) {
	if msg := procMissing(t.TempDir(), "linux"); msg != "" {
		t.Errorf("an existing root should give no warning, got %q", msg)
	}
	msg := procMissing(t.TempDir()+"/nope", "darwin")
	for _, want := range []string{"/nope", "darwin", "observes no processes", "Linux-only"} {
		if !strings.Contains(msg, want) {
			t.Errorf("warning %q should mention %q", msg, want)
		}
	}
}
