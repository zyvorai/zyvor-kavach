// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Simple file-backed multi-user store.
// Activated when the users file exists (default <state>.users.json).
// When empty or missing, behaviour falls back to the single admin token.
// Observation-only.

type User struct {
	Username string `json:"username"`
	// Hash is "pbkdf2-sha256$<iterations>$<salt>$<key>" (base64). A bare 64-character hex string is an older,
	// unsalted SHA-256: it is still accepted so existing users can sign in, and is replaced on their next login.
	Hash    string    `json:"hash"`
	Role    string    `json:"role"`
	Created time.Time `json:"created"`
}

type UserStore struct {
	path  string
	mu    sync.Mutex
	users map[string]User
}

func NewUserStore(path string) (*UserStore, error) {
	us := &UserStore{path: path, users: map[string]User{}}
	if path == "" {
		return us, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return us, nil
		}
		return nil, err
	}
	var list []User
	if json.Unmarshal(b, &list) == nil {
		for _, u := range list {
			us.users[strings.ToLower(u.Username)] = u
		}
	}
	return us, nil
}

func (us *UserStore) save() error {
	if us.path == "" {
		return nil
	}
	us.mu.Lock()
	defer us.mu.Unlock()
	list := make([]User, 0, len(us.users))
	for _, u := range us.users {
		list = append(list, u)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := us.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, us.path)
}

// passwordIterations is the PBKDF2-HMAC-SHA256 work factor (OWASP's 2023 figure). It is stored in each hash, so it
// can be raised later without locking anyone out.
var passwordIterations = 600000 // a variable only so tests can lower it

// hashPassword returns a salted PBKDF2 hash of the password in the stored format.
func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", passwordIterations, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// verifyPassword reports whether the password matches the stored hash, and whether the hash should be replaced
// with a current one (it is the old unsalted SHA-256, or uses fewer iterations than now).
func verifyPassword(password, stored string) (ok, upgrade bool) {
	if strings.HasPrefix(stored, "pbkdf2-sha256$") {
		parts := strings.Split(stored, "$")
		if len(parts) != 4 {
			return false, false
		}
		var iter int
		if _, err := fmt.Sscanf(parts[1], "%d", &iter); err != nil || iter < 1 || iter > 10_000_000 {
			return false, false
		}
		enc := base64.RawStdEncoding
		salt, err1 := enc.DecodeString(parts[2])
		want, err2 := enc.DecodeString(parts[3])
		if err1 != nil || err2 != nil || len(want) == 0 {
			return false, false
		}
		got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
		if err != nil {
			return false, false
		}
		return secureEqual(hex.EncodeToString(got), hex.EncodeToString(want)), iter < passwordIterations
	}
	sum := sha256.Sum256([]byte(password))
	return secureEqual(hex.EncodeToString(sum[:]), stored), true
}

// dummyHash is checked against when the user does not exist, so a sign-in costs the same either way.
var dummyHash, _ = hashPassword("kavach-no-such-user")

func (us *UserStore) Authenticate(username, password string) (User, bool) {
	key := strings.ToLower(username)
	us.mu.Lock()
	u, found := us.users[key]
	us.mu.Unlock()
	if !found {
		verifyPassword(password, dummyHash)
		return User{}, false
	}
	// The slow hash is computed outside the lock so one sign-in does not hold up the others.
	ok, upgrade := verifyPassword(password, u.Hash)
	if !ok {
		return User{}, false
	}
	if upgrade {
		if h, err := hashPassword(password); err == nil {
			us.mu.Lock()
			if cur, still := us.users[key]; still && cur.Hash == u.Hash {
				cur.Hash = h
				us.users[key] = cur
				u = cur
			}
			us.mu.Unlock()
			_ = us.save()
		}
	}
	return u, true
}

func (us *UserStore) Add(username, password, role string) error {
	h, err := hashPassword(password)
	if err != nil {
		return err
	}
	us.mu.Lock()
	us.users[strings.ToLower(username)] = User{
		Username: username,
		Hash:     h,
		Role:     role,
		Created:  time.Now().UTC(),
	}
	us.mu.Unlock()
	return us.save()
}

var globalUsers *UserStore

func RegisterUsers(mux *http.ServeMux, token string, store *Store) {
	path := os.Getenv("KAVACH_USERS_FILE")
	if path == "" && store != nil {
		path = store.path + ".users.json"
	}
	us, err := NewUserStore(path)
	if err != nil {
		return
	}
	globalUsers = us
	spath := os.Getenv("KAVACH_SESSIONS_FILE")
	if spath == "" && store != nil {
		spath = store.path + ".sessions.json"
	}
	if ss, err := NewSessionStore(spath); err == nil {
		globalSessions = ss
	} else {
		globalSessions = nil // without a record no console-user sign-in is possible; the shared token still works
	}

	// Console users carry a role, and creating one is a grant of access, so only the shared token may do it: not a
	// console session, a personal token, or a viewer. (The shared token is what a session is minted from, but a
	// session left open on a laptop should not be able to add an administrator.)
	masterOnly := func(w http.ResponseWriter, r *http.Request) bool {
		if !requireAuth(w, r, token) {
			return false
		}
		if !secureEqual(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) && !isNamedAdmin(r) {
			http.Error(w, "forbidden: the shared token or an administrator's sign-in is required to manage console users", http.StatusForbidden)
			return false
		}
		return true
	}

	mux.HandleFunc("POST /v1/users", func(w http.ResponseWriter, r *http.Request) {
		if !masterOnly(w, r) {
			return
		}
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8*1024)
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Username == "" || body.Password == "" {
			http.Error(w, "bad request", 400)
			return
		}
		if body.Role == "" {
			body.Role = "analyst"
		}
		if !validConsoleUsername(body.Username) {
			http.Error(w, "username must be 1 to 64 letters, digits or . _ @ + -", 400)
			return
		}
		if !assignableRole(body.Role) {
			http.Error(w, "role must be analyst or viewer (admin and mssp need KAVACH_RBAC)", 400)
			return
		}
		if err := us.Add(body.Username, body.Password, body.Role); err != nil {
			http.Error(w, "store error", 500)
			return
		}
		if globalSessions != nil {
			globalSessions.RevokeAll(body.Username, "") // a replaced password or role starts from a clean sign-in
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "created", "username": body.Username})
	})

	mux.HandleFunc("GET /v1/users", func(w http.ResponseWriter, r *http.Request) {
		if !masterOnly(w, r) {
			return
		}
		us.mu.Lock()
		list := make([]map[string]any, 0, len(us.users))
		for _, u := range us.users {
			list = append(list, map[string]any{"username": u.Username, "role": u.Role, "created": u.Created})
		}
		us.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(list)
	})
	if globalSessions != nil {
		registerAccount(mux, token, us)
	}
}

// validConsoleUsername keeps names to what can be typed, logged and shown without surprises. (The session cookie
// carries the name in hex, so no character could break it; this is for the people reading the journal.)
func validConsoleUsername(n string) bool {
	if n == "" || len(n) > maxConsoleUserLen {
		return false
	}
	for _, c := range n {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '@', c == '+', c == '-':
		default:
			return false
		}
	}
	return true
}

// SetPassword replaces an existing user's password and keeps everything else about them.
func (us *UserStore) SetPassword(username, password string) error {
	h, err := hashPassword(password)
	if err != nil {
		return err
	}
	key := strings.ToLower(username)
	us.mu.Lock()
	u, ok := us.users[key]
	if !ok {
		us.mu.Unlock()
		return os.ErrNotExist
	}
	u.Hash = h
	us.users[key] = u
	us.mu.Unlock()
	return us.save()
}
