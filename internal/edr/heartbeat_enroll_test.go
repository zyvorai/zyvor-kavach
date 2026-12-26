// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func selfEnrollServer(t *testing.T) (*httptest.Server, *CredentialRegistry, string) {
	t.Helper()
	admin := "0123456789abcdef0123456789abcdef"
	r, err := OpenCredentialRegistry(filepath.Join(t.TempDir(), "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	r.RegisterRoutes(mux, admin)
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s, r, admin
}

func TestHeartbeaterSelfEnrolls(t *testing.T) {
	s, r, admin := selfEnrollServer(t)
	dir := t.TempDir()
	ctx := context.Background()

	t.Setenv(selfEnrollEnv, "")
	if err := newHeartbeater(s.URL, admin, "node-1", dir, nil).send(ctx, "proc-poll", 0); err == nil {
		t.Fatal("the admin token must not heartbeat without self-enrollment")
	}

	t.Setenv(selfEnrollEnv, "1")
	h := newHeartbeater(s.URL, admin, "node-1", dir, nil)
	if err := h.send(ctx, "proc-poll", 0); err != nil {
		t.Fatal(err)
	}
	st := r.Status(time.Now(), time.Minute)
	if len(st) != 1 || st[0].State != "online" {
		t.Fatalf("status = %+v", st)
	}
	if again := newHeartbeater(s.URL, admin, "node-1", dir, nil); again.cred != h.cred {
		t.Fatal("the credential is not kept across restarts")
	}
	if other := newHeartbeater(s.URL, admin, "node-2", dir, nil); other.cred != "" {
		t.Fatal("a credential of another host was loaded")
	}
	// A new pod has no file and enrolls again.
	if err := newHeartbeater(s.URL, admin, "node-1", t.TempDir(), nil).send(ctx, "proc-poll", 0); err != nil {
		t.Fatal(err)
	}
	// Revocation sticks.
	if err := r.Revoke("node-1"); err != nil {
		t.Fatal(err)
	}
	if err := h.send(ctx, "proc-poll", 0); err == nil {
		t.Fatal("a revoked host enrolled itself again")
	}
}

func TestSelfEnrollDoesNotReplaceACredentialInUse(t *testing.T) {
	_, r, _ := selfEnrollServer(t)
	// Enrolled by hand and never used: the host's own agent may take it over.
	if _, err := r.Issue("unused"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.IssueSelf("unused"); err != nil {
		t.Fatal(err)
	}
	token, err := r.Issue("manual")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Heartbeat("manual", token, "proc-poll", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := r.IssueSelf("manual"); err != errCredentialInUse {
		t.Fatalf("err = %v", err)
	}
	if !r.Verify("manual", token) {
		t.Fatal("the credential in use was replaced")
	}
}
