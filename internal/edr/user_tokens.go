// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Per-user API tokens. The shared KAVACH_TOKEN is one secret for everyone and names nobody; a user token belongs to
// one named person, has a role and an expiry, and can be revoked on its own. Observation only: a token grants the
// same access a console session does (or read access, for the viewer role), never more.
//
// A token looks like kvt_<id>_<secret>. Only a SHA-256 of the secret is stored (the secret has 256 bits of
// randomness, so a fast hash is enough), the full token is shown once at creation, and the list never returns it.
// The master token alone creates and revokes tokens, and no user token is ever the master.

const (
	userTokenPrefix = "kvt_"
	maxUserTokens   = 200
	userTokenMaxDay = 365
	userTokenDefDay = 90
)

var userNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// UserToken is the stored record. Hash is never sent to a client.
type UserToken struct {
	ID       string     `json:"id"`
	User     string     `json:"user"`
	Role     string     `json:"role"` // viewer | analyst
	Label    string     `json:"label,omitempty"`
	Created  time.Time  `json:"created"`
	Expires  time.Time  `json:"expires"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Hash     string     `json:"hash,omitempty"`
}

type userTokenPrincipal struct {
	ID, User, Role string
}

type UserTokenStore struct {
	path string
	mu   sync.Mutex
	list []UserToken
	now  func() time.Time
	// lastFlush limits how often a use of a token is written to disk.
	lastFlush time.Time
}

var globalTokens *UserTokenStore

func NewUserTokenStore(path string) (*UserTokenStore, error) {
	ts := &UserTokenStore{path: path, now: time.Now}
	if path == "" {
		return ts, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return ts, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(b, &ts.list); err != nil {
		return nil, err
	}
	return ts, nil
}

func (ts *UserTokenStore) saveLocked() error {
	if ts.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(ts.list, "", "  ")
	if err != nil {
		return err
	}
	tmp := ts.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ts.path)
}

func tokenSecretHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// Create makes a token and returns the full text, which is not recoverable afterwards.
func (ts *UserTokenStore) Create(user, role, label string, days int) (string, UserToken, error) {
	idb, secb := make([]byte, 6), make([]byte, 32)
	if _, err := rand.Read(idb); err != nil {
		return "", UserToken{}, err
	}
	if _, err := rand.Read(secb); err != nil {
		return "", UserToken{}, err
	}
	enc := base64.RawURLEncoding
	id, secret := hex.EncodeToString(idb), enc.EncodeToString(secb)
	now := ts.now().UTC()
	t := UserToken{ID: id, User: user, Role: role, Label: label, Created: now, Expires: now.Add(time.Duration(days) * 24 * time.Hour), Hash: tokenSecretHash(secret)}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if len(ts.list) >= maxUserTokens {
		return "", UserToken{}, errTooManyTokens
	}
	ts.list = append(ts.list, t)
	if err := ts.saveLocked(); err != nil {
		ts.list = ts.list[:len(ts.list)-1]
		return "", UserToken{}, err
	}
	return userTokenPrefix + id + "_" + secret, t, nil
}

type tokenErr string

func (e tokenErr) Error() string { return string(e) }

const errTooManyTokens = tokenErr("too many tokens: revoke some first")

// Authenticate resolves a presented bearer value to its owner, or reports false. Expired and unknown tokens are
// refused alike; the comparison is constant time.
func (ts *UserTokenStore) Authenticate(presented string) (userTokenPrincipal, bool) {
	if ts == nil || !strings.HasPrefix(presented, userTokenPrefix) {
		return userTokenPrincipal{}, false
	}
	rest := strings.TrimPrefix(presented, userTokenPrefix)
	i := strings.IndexByte(rest, '_')
	if i != 12 || len(rest) < 12+1+20 || len(rest) > 200 {
		return userTokenPrincipal{}, false
	}
	id, secret := rest[:i], rest[i+1:]
	want := tokenSecretHash(secret)
	ts.mu.Lock()
	defer ts.mu.Unlock()
	now := ts.now().UTC()
	for k := range ts.list {
		t := &ts.list[k]
		if t.ID != id {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(t.Hash)) != 1 || !now.Before(t.Expires) {
			return userTokenPrincipal{}, false
		}
		t.LastUsed = &now
		// Writing on every request would be a disk write per call; once a minute is enough for "last used".
		if now.Sub(ts.lastFlush) > time.Minute {
			ts.lastFlush = now
			_ = ts.saveLocked()
		}
		return userTokenPrincipal{ID: t.ID, User: t.User, Role: consoleRole(t.Role)}, true
	}
	return userTokenPrincipal{}, false
}

// List returns the records without their hashes.
func (ts *UserTokenStore) List() []UserToken {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]UserToken, len(ts.list))
	for i, t := range ts.list {
		t.Hash = ""
		out[i] = t
	}
	return out
}

func (ts *UserTokenStore) Revoke(id string) (UserToken, bool) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for i, t := range ts.list {
		if t.ID == id {
			ts.list = append(ts.list[:i:i], ts.list[i+1:]...)
			_ = ts.saveLocked()
			t.Hash = ""
			return t, true
		}
	}
	return UserToken{}, false
}

// requestUserToken returns the owner of the user token the request presents, if it presents a valid one.
func requestUserToken(r *http.Request) (userTokenPrincipal, bool) {
	if globalTokens == nil {
		return userTokenPrincipal{}, false
	}
	return globalTokens.Authenticate(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
}

// actorOf names who made a change: the person for a personal token or a named session, otherwise the master
// token or a shared-token console session.
func actorOf(r *http.Request, admin bool) string {
	if who := namedUser(r); who != "" {
		return withVia(r, "user:"+who)
	}
	if p, ok := requestPrincipal(r); ok && p.Kind == "session" {
		admin = false
	}
	return withVia(r, tuneActor(admin))
}

// namedUser is the person behind the request, "" for the shared token in either form.
func namedUser(r *http.Request) string {
	if p, ok := requestPrincipal(r); ok {
		return p.User
	}
	if p, ok := requestUserToken(r); ok {
		return p.User
	}
	if who, ok := requestSessionWho(r); ok {
		return who.User
	}
	return ""
}

var viaRe = regexp.MustCompile(`^[A-Za-z0-9._@:+-]{1,64}$`)

// withVia appends the caller's own label for itself (the X-Kavach-Actor header, sent by kavach-mcp from
// KAVACH_MCP_ACTOR) to who authenticated: "admin-token via claude-desktop". It is only a label the caller chose,
// so it is shown next to the authenticated identity and never in place of it; a value outside the allowed
// characters or length is ignored.
func withVia(r *http.Request, who string) string {
	if v := strings.TrimSpace(r.Header.Get("X-Kavach-Actor")); v != "" && viaRe.MatchString(v) {
		return who + " via " + v
	}
	return who
}

// wsActorR names the person when there is one, otherwise wsActor, with the caller's label added.
func wsActorR(r *http.Request, admin bool) string {
	if who := namedUser(r); who != "" {
		return withVia(r, "user:"+who)
	}
	if p, ok := requestPrincipal(r); ok && p.Kind == "session" {
		admin = false
	}
	return withVia(r, wsActor(admin))
}

func RegisterUserTokens(mux *http.ServeMux, token string, store *Store) {
	path := os.Getenv("KAVACH_TOKENS_FILE")
	if path == "" && store != nil {
		path = store.path + ".tokens.json"
	}
	ts, err := NewUserTokenStore(path)
	if err != nil {
		return
	}
	globalTokens = ts

	// Only the master token, or a console session, manages tokens. A personal token never qualifies, so a token
	// cannot mint another. With KAVACH_RBAC, rbacGuard also requires the session to be an administrator's.
	masterOnly := func(w http.ResponseWriter, r *http.Request) bool {
		if !secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) && !validSession(r, token) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("POST /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		if !masterOnly(w, r) {
			return
		}
		var in struct {
			User          string `json:"user"`
			Role          string `json:"role"`
			Label         string `json:"label"`
			ExpiresInDays int    `json:"expires_in_days"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			http.Error(w, "invalid json", 400)
			return
		}
		in.Role = strings.ToLower(strings.TrimSpace(in.Role))
		if in.Role == "" {
			in.Role = "analyst"
		}
		if !assignableRole(in.Role) {
			http.Error(w, "role must be analyst or viewer (admin and mssp need KAVACH_RBAC)", 400)
			return
		}
		if privilegedRole(in.Role) && !secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) && !isNamedAdmin(r) {
			http.Error(w, "forbidden: the shared token or an administrator's sign-in is required for that role", http.StatusForbidden)
			return
		}
		if !userNameRe.MatchString(in.User) {
			http.Error(w, "user must be 1 to 64 letters, digits or . _ @ -", 400)
			return
		}
		if len(in.Label) > 128 {
			http.Error(w, "label too long", 400)
			return
		}
		if in.ExpiresInDays == 0 {
			in.ExpiresInDays = userTokenDefDay
		}
		if in.ExpiresInDays < 1 || in.ExpiresInDays > userTokenMaxDay {
			http.Error(w, "expires_in_days must be 1 to 365", 400)
			return
		}
		full, rec, err := ts.Create(in.User, in.Role, in.Label, in.ExpiresInDays)
		if err == errTooManyTokens {
			http.Error(w, err.Error(), 409)
			return
		}
		if err != nil {
			http.Error(w, "storage error", 500)
			return
		}
		AppendAudit(token, "token.create", rec.ID+" user="+rec.User+" role="+rec.Role)
		rec.Hash = ""
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": full, "record": rec,
			"note": "This is the only time the token is shown. Store it now."})
	})
	mux.HandleFunc("GET /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		if !masterOnly(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"tokens": ts.List()})
	})
	mux.HandleFunc("DELETE /v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		if !masterOnly(w, r) {
			return
		}
		rec, ok := ts.Revoke(r.URL.Query().Get("id"))
		if !ok {
			http.Error(w, "not found", 404)
			return
		}
		AppendAudit(token, "token.revoke", rec.ID+" user="+rec.User)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		who := map[string]any{"kind": "session", "role": requestRole(r, token)}
		if secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) {
			who = map[string]any{"kind": "master-token", "role": "admin"}
		}
		if p, ok := requestUserToken(r); ok {
			who = map[string]any{"kind": "user-token", "user": p.User, "role": p.Role, "token_id": p.ID}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(who)
	})
}
