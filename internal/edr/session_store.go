// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Console-user sessions are recorded on the server as well as signed into the cookie, so a person can see where they
// are signed in, end one, and so a password change or a reset can end the others. (A shared-token session stays a
// plain signed cookie: it names nobody, so there is nobody to list it under.) The exception is "keep me signed in":
// such a sign-in lasts for days, so it is always recorded, the shared token's under sharedSessionUser.
//
// A record lives as long as its cookie: an hour, or KAVACH_REMEMBER_DAYS when remembered. It is kept in a file so a restart does not
// sign everybody out, and so a revoked session does not come back to life with the process.

const (
	maxSessionsPerUser = 25
	maxSessionsTotal   = 5000
	maxSessionAgentLen = 160
)

// consoleSession is one sign-in of a console user.
type consoleSession struct {
	ID      string    `json:"id"`
	User    string    `json:"user"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
	Addr    string    `json:"addr,omitempty"`
	Agent   string    `json:"agent,omitempty"`
	Role    string    `json:"role,omitempty"` // single sign-on only: the role the provider gave at sign-in
	// Remembered marks a "keep me signed in" record; Stamp is what it was made with (see credentialStamp).
	Remembered bool   `json:"remembered,omitempty"`
	Stamp      string `json:"stamp,omitempty"`
}

// SessionStore holds the open console-user sessions.
type SessionStore struct {
	path string
	mu   sync.Mutex
	byID map[string]consoleSession
	now  func() time.Time
}

var globalSessions *SessionStore

func NewSessionStore(path string) (*SessionStore, error) {
	s := &SessionStore{path: path, byID: map[string]consoleSession{}, now: time.Now}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	var list []consoleSession
	if json.Unmarshal(b, &list) == nil {
		for _, c := range list {
			if c.ID != "" && c.User != "" && c.Expires.After(s.now()) {
				s.byID[c.ID] = c
			}
		}
	}
	return s, nil
}

// saveLocked writes the file; the caller holds s.mu. Expired sessions are dropped on the way.
func (s *SessionStore) saveLocked() {
	now := s.now()
	list := make([]consoleSession, 0, len(s.byID))
	for id, c := range s.byID {
		if !c.Expires.After(now) {
			delete(s.byID, id)
			continue
		}
		list = append(list, c)
	}
	if s.path == "" {
		return
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	b, err := json.Marshal(list)
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if os.WriteFile(tmp, b, 0600) == nil {
		_ = os.Rename(tmp, s.path)
	}
}

// Create records a new sign-in and returns its id (128 random bits). The oldest sessions of a user, or overall, are
// dropped when a cap is reached, so neither a loop of sign-ins nor a long uptime can grow the file without bound.
func (s *SessionStore) Create(user, addr, agent string) (string, error) {
	return s.CreateWithRole(user, "", addr, agent)
}

// CreateWithRole is Create for a sign-in whose role is not in the user store.
func (s *SessionStore) CreateWithRole(user, role, addr, agent string) (string, error) {
	now := s.now()
	return s.add(consoleSession{User: user, Created: now.UTC(), Expires: now.Add(sessionLifetime).UTC(), Addr: addr, Agent: agent, Role: role})
}

// CreateRemembered records a "keep me signed in" sign-in that ends at expires.
func (s *SessionStore) CreateRemembered(user, stamp, addr, agent string, expires time.Time) (string, error) {
	return s.add(consoleSession{User: user, Created: s.now().UTC(), Expires: expires.UTC(), Addr: addr, Agent: agent, Remembered: true, Stamp: stamp})
}

func (s *SessionStore) add(c consoleSession) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	if len(c.Agent) > maxSessionAgentLen {
		c.Agent = c.Agent[:maxSessionAgentLen]
	}
	c.ID = id
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[id] = c
	s.evictLocked(strings.ToLower(c.User), maxSessionsPerUser)
	s.evictLocked("", maxSessionsTotal)
	s.saveLocked()
	return id, nil
}

// evictLocked drops the oldest sessions of one user (or of everyone when user is "") above the limit.
func (s *SessionStore) evictLocked(user string, limit int) {
	var mine []consoleSession
	for _, c := range s.byID {
		if user == "" || strings.ToLower(c.User) == user {
			mine = append(mine, c)
		}
	}
	if len(mine) <= limit {
		return
	}
	sort.Slice(mine, func(i, j int) bool { return mine[i].Created.Before(mine[j].Created) })
	for _, c := range mine[:len(mine)-limit] {
		delete(s.byID, c.ID)
	}
}

// Valid reports whether the session exists, belongs to that user and has not expired.
func (s *SessionStore) Valid(id, user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.byID[id]
	return ok && strings.EqualFold(c.User, user) && c.Expires.After(s.now())
}

// ValidRemembered is Valid for a remembered sign-in: the cookie's expiry and the credentials it was made with must
// still be the recorded ones, and it must be younger than the longest a sign-in may now last.
func (s *SessionStore) ValidRemembered(id, user, stamp string, exp int64, longest time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.byID[id]
	now := s.now()
	return ok && c.Remembered && strings.EqualFold(c.User, user) && c.Stamp == stamp && c.Expires.Unix() == exp &&
		c.Expires.After(now) && c.Created.Add(longest).After(now)
}

// Restamp moves a remembered sign-in to new credentials: the one a person changed their password from carries on.
func (s *SessionStore) Restamp(id, stamp string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.byID[id]; ok && c.Remembered {
		c.Stamp = stamp
		s.byID[id] = c
		s.saveLocked()
	}
}

// Role is the role recorded with a sign-in.
func (s *SessionStore) Role(id string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID[id].Role
}

// List returns a user's open sessions, newest first.
func (s *SessionStore) List(user string) []consoleSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []consoleSession
	for _, c := range s.byID {
		if strings.EqualFold(c.User, user) && c.Expires.After(now) {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}

// Revoke ends one session of that user. It reports whether there was one.
func (s *SessionStore) Revoke(user, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.byID[id]
	if !ok || !strings.EqualFold(c.User, user) {
		return false
	}
	delete(s.byID, id)
	s.saveLocked()
	return true
}

// RevokeAll ends every session of the user except the one named (use "" to keep none) and returns how many it ended.
func (s *SessionStore) RevokeAll(user, except string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, c := range s.byID {
		if id != except && strings.EqualFold(c.User, user) {
			delete(s.byID, id)
			n++
		}
	}
	if n > 0 {
		s.saveLocked()
	}
	return n
}
