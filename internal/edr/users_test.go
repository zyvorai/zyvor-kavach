// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUserPasswordIsSaltedAndVerifies(t *testing.T) {
	us, _ := NewUserStore("")
	if err := us.Add("Ana", "correct horse", "analyst"); err != nil {
		t.Fatal(err)
	}
	if err := us.Add("ben", "correct horse", "analyst"); err != nil {
		t.Fatal(err)
	}
	a, ok := us.Authenticate("ana", "correct horse")
	if !ok || a.Username != "Ana" {
		t.Fatalf("right password refused: %v %+v", ok, a)
	}
	if _, ok := us.Authenticate("ana", "wrong"); ok {
		t.Fatal("wrong password accepted")
	}
	if _, ok := us.Authenticate("nobody", "correct horse"); ok {
		t.Fatal("unknown user accepted")
	}
	b, _ := us.Authenticate("ben", "correct horse")
	if !strings.HasPrefix(a.Hash, "pbkdf2-sha256$600000$") {
		t.Fatalf("hash is not the new format: %q", a.Hash)
	}
	if a.Hash == b.Hash {
		t.Fatal("two users with the same password share a hash: it is not salted")
	}
	if strings.Contains(a.Hash, "correct horse") {
		t.Fatal("hash contains the password")
	}
}

func TestLegacySHA256HashStillWorksAndIsUpgraded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	sum := sha256.Sum256([]byte("old secret"))
	legacy := hex.EncodeToString(sum[:])
	seed := `[{"username":"old","hash":"` + legacy + `","role":"admin","created":"2026-01-01T00:00:00Z"}]`
	if err := os.WriteFile(path, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	us, err := NewUserStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := us.Authenticate("old", "nope"); ok {
		t.Fatal("wrong password accepted against a legacy hash")
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), legacy) {
		t.Fatal("a failed sign-in changed the stored hash")
	}
	u, ok := us.Authenticate("old", "old secret")
	if !ok || u.Role != "admin" {
		t.Fatalf("legacy sign-in refused: %v %+v", ok, u)
	}
	if !strings.HasPrefix(u.Hash, "pbkdf2-sha256$") {
		t.Fatalf("hash was not upgraded: %q", u.Hash)
	}
	b, _ = os.ReadFile(path)
	if strings.Contains(string(b), legacy) || !strings.Contains(string(b), "pbkdf2-sha256$") {
		t.Fatalf("upgrade was not saved: %s", b)
	}
	again, err := NewUserStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := again.Authenticate("old", "old secret"); !ok {
		t.Fatal("upgraded hash does not verify after a reload")
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("users file mode %v, want 0600", info.Mode().Perm())
	}
}

func TestMalformedStoredHashIsRefusedNotPanicked(t *testing.T) {
	for _, h := range []string{
		"", "pbkdf2-sha256$", "pbkdf2-sha256$x$y$z", "pbkdf2-sha256$600000$!!$!!", "pbkdf2-sha256$0$AAAA$AAAA",
		"pbkdf2-sha256$99999999999$AAAA$AAAA", "pbkdf2-sha256$600000$AAAA$", "pbkdf2-sha256$600000$AAAA$AAAA$extra", "not-a-hash",
	} {
		if ok, _ := verifyPassword("x", h); ok {
			t.Errorf("accepted malformed hash %q", h)
		}
	}
}

func TestLowerIterationHashIsAcceptedAndMarkedForUpgrade(t *testing.T) {
	// A hash written with fewer iterations (an older release) must still verify and ask to be replaced.
	salt := []byte("0123456789abcdef")
	key, err := pbkdf2.Key(sha256.New, "pw", salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawStdEncoding
	old := "pbkdf2-sha256$1000$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(key)
	if ok, up := verifyPassword("pw", old); !ok || !up {
		t.Fatalf("low-iteration hash: ok=%v upgrade=%v, want true true", ok, up)
	}
	if ok, _ := verifyPassword("other", old); ok {
		t.Fatal("wrong password accepted")
	}
	h, _ := hashPassword("pw")
	if ok, up := verifyPassword("pw", h); !ok || up {
		t.Fatalf("current hash: ok=%v upgrade=%v, want true false", ok, up)
	}
}

func TestOnlyTheSharedTokenManagesConsoleUsers(t *testing.T) {
	master := "0123456789abcdef"
	mux := http.NewServeMux()
	s, _ := testStore(t, filepath.Join(t.TempDir(), "f.jsonl"), 10)
	RegisterUsers(mux, master, s)
	RegisterUserTokens(mux, master, s)
	srv2 := httptest.NewServer(mux)
	t.Cleanup(srv2.Close)
	ts := time.Now().Unix()
	cookie := "zyvor_session=" + strconvI(ts) + "." + sessionSignature(master, strconvI(ts))
	_, analyst, _ := mint(t, srv2, master, `{"user":"ana","role":"analyst"}`)
	_, viewer, _ := mint(t, srv2, master, `{"user":"vic","role":"viewer"}`)
	body := `{"username":"eve","password":"correct horse battery","role":"analyst"}`
	do := func(method, auth, cookie string) int {
		req, _ := http.NewRequest(method, srv2.URL+"/v1/users", strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if cookie != "" {
			req.Header.Set("Cookie", cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, method := range []string{"POST", "GET"} {
		if c := do(method, "", ""); c != 401 {
			t.Errorf("%s with no credentials: %d, want 401", method, c)
		}
		if c := do(method, "wrong", ""); c != 401 {
			t.Errorf("%s with a wrong token: %d, want 401", method, c)
		}
		for name, c := range map[string]int{"analyst token": do(method, analyst, ""), "viewer token": do(method, viewer, ""), "console session": do(method, "", cookie)} {
			if c != 403 {
				t.Errorf("%s with a %s: %d, want 403", method, name, c)
			}
		}
	}
	if us := globalUsers; us != nil {
		if _, ok := us.Authenticate("eve", "correct horse battery"); ok {
			t.Fatal("a refused request still created the user")
		}
	}
	if c := do("POST", master, ""); c != 200 {
		t.Fatalf("the shared token creating a user: %d", c)
	}
	if c := do("GET", master, ""); c != 200 {
		t.Fatalf("the shared token listing users: %d", c)
	}
}
