package edr

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// CredentialRegistry persists SHA-256 hashes of randomly generated bearer tokens.
// It is intended for lab enrollment; production deployments should use mTLS identities.
type CredentialRegistry struct {
	mu     sync.Mutex
	path   string
	agents map[string]AgentCredential
}
type AgentCredential struct {
	Host     string    `json:"host"`
	Hash     string    `json:"hash"`
	Created  time.Time `json:"created"`
	Revoked  bool      `json:"revoked"`
	LastSeen time.Time `json:"last_seen,omitempty"`
	Sensor   string    `json:"sensor,omitempty"`
	Queued   int       `json:"queued,omitempty"`
	// Self marks a credential an agent enrolled for itself (see IssueSelf).
	Self bool `json:"self,omitempty"`
}

var (
	errCredentialRevoked = errors.New("this host's credential is revoked; an administrator has to enroll it again")
	errCredentialInUse   = errors.New("this host has a credential that was not self-enrolled and is in use; revoke it or enroll the host by hand")
)

var hostPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

func OpenCredentialRegistry(path string) (*CredentialRegistry, error) {
	r := &CredentialRegistry{path: path, agents: map[string]AgentCredential{}}
	if p := activeState.Load(); p != nil {
		p.setAlias(path, credentialsState)
	}
	b, err := stateReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &r.agents); err != nil {
		// Fail closed: a credential registry silently reset to empty would drop every
		// enrolled host's credential. Refuse to start, with an actionable message, and
		// never print the file contents (they are credential hashes).
		return nil, fmt.Errorf("credential registry %s is not valid JSON (%v); refusing to start. Restore it from backup, or move it aside to re-enroll hosts", path, err)
	}
	return r, nil
}
func (r *CredentialRegistry) save() error {
	b, err := json.MarshalIndent(r.agents, "", "  ")
	if err != nil {
		return err
	}
	if p, name, ok := inDatabase(r.path); ok {
		return p.write(name, r.path, b)
	}
	f, err := os.CreateTemp(filepath.Dir(r.path), ".credentials-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), r.path)
}
func (r *CredentialRegistry) Issue(host string) (string, error) {
	return r.issue(host, false, false)
}

// IssueSelf is enrollment asked for by the host's own agent, which does it again whenever it has lost its
// credential (a new pod). Unlike Issue it never lifts a revocation, and it does not replace a credential an
// administrator enrolled once an agent has used it.
func (r *CredentialRegistry) IssueSelf(host string) (string, error) {
	return r.issue(host, true, false)
}

// issueForIngest is IssueSelf asked with the ingest token, which every agent holds: it also leaves alone a credential
// an administrator issued that no agent has used yet.
func (r *CredentialRegistry) issueForIngest(host string) (string, error) {
	return r.issue(host, true, true)
}

// selfEnrolled reports whether the host's credential is one its agent asked for.
func (r *CredentialRegistry) selfEnrolled(host string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.agents[host].Self
}

func (r *CredentialRegistry) issue(host string, self, unattended bool) (string, error) {
	if !hostPattern.MatchString(host) {
		return "", fmt.Errorf("invalid host name")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := "zedr_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	r.mu.Lock()
	defer r.mu.Unlock()
	old, exists := r.agents[host]
	if self && exists {
		if old.Revoked {
			return "", errCredentialRevoked
		}
		if !old.Self && (unattended || !old.LastSeen.IsZero()) {
			return "", errCredentialInUse
		}
	}
	r.agents[host] = AgentCredential{Host: host, Hash: hex.EncodeToString(sum[:]), Created: time.Now().UTC(), Self: self}
	if err := r.save(); err != nil {
		if exists {
			r.agents[host] = old
		} else {
			delete(r.agents, host)
		}
		return "", err
	}
	return token, nil
}
func (r *CredentialRegistry) Revoke(host string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, exists := r.agents[host]
	if !exists {
		return os.ErrNotExist
	}
	v := old
	v.Revoked = true
	r.agents[host] = v
	if err := r.save(); err != nil {
		r.agents[host] = old
		return err
	}
	return nil
}
func (r *CredentialRegistry) Verify(host, token string) bool {
	if len(token) > 256 || len(token) < 32 {
		return false
	}
	r.mu.Lock()
	cred, exists := r.agents[host]
	r.mu.Unlock()
	if !exists || cred.Revoked {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	want, err := hex.DecodeString(cred.Hash)
	return err == nil && subtle.ConstantTimeCompare(sum[:], want) == 1
}

// Heartbeat validates the scoped token and records liveness atomically.
func (r *CredentialRegistry) Heartbeat(host, token, sensor string, queued int) error {
	if !hostPattern.MatchString(host) || queued < 0 || queued > 1000000 || len(sensor) > 80 {
		return fmt.Errorf("invalid heartbeat")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.agents[host]
	if !ok || c.Revoked || len(token) < 32 || len(token) > 256 {
		return fmt.Errorf("unauthorized")
	}
	sum := sha256.Sum256([]byte(token))
	want, err := hex.DecodeString(c.Hash)
	if err != nil || subtle.ConstantTimeCompare(sum[:], want) != 1 {
		return fmt.Errorf("unauthorized")
	}
	old := c
	c.LastSeen = time.Now().UTC()
	c.Sensor = sensor
	c.Queued = queued
	r.agents[host] = c
	if err := r.save(); err != nil {
		r.agents[host] = old
		return err
	}
	return nil
}

type AgentStatus struct {
	Host     string    `json:"host"`
	State    string    `json:"state"`
	LastSeen time.Time `json:"last_seen,omitzero"`
	Sensor   string    `json:"sensor,omitempty"`
	Queued   int       `json:"queued"`
}

func (r *CredentialRegistry) Status(now time.Time, staleAfter time.Duration) []AgentStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	statuses := make([]AgentStatus, 0, len(r.agents))
	for _, c := range r.agents {
		state := "pending"
		if c.Revoked {
			state = "revoked"
		} else if !c.LastSeen.IsZero() {
			if now.Sub(c.LastSeen) > staleAfter {
				state = "offline"
			} else {
				state = "online"
			}
		}
		statuses = append(statuses, AgentStatus{Host: c.Host, State: state, LastSeen: c.LastSeen, Sensor: c.Sensor, Queued: c.Queued})
	}
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Host < statuses[j].Host })
	return statuses
}

func (r *CredentialRegistry) RegisterRoutes(mux *http.ServeMux, admin string) {
	isAdmin := func(w http.ResponseWriter, req *http.Request) bool {
		token := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		if secureEqual(token, admin) || validSession(req, admin) || isAdminRequest(req, admin) {
			return true
		}
		http.Error(w, "unauthorized", 401)
		return false
	}
	mux.HandleFunc("POST /v1/agents/heartbeat", func(w http.ResponseWriter, req *http.Request) {
		req.Body = http.MaxBytesReader(w, req.Body, 4096)
		defer req.Body.Close()
		var payload struct {
			Host   string `json:"host"`
			Sensor string `json:"sensor"`
			Queued int    `json:"queued"`
		}
		if json.NewDecoder(req.Body).Decode(&payload) != nil {
			http.Error(w, "bad json", 400)
			return
		}
		bearer := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		if err := r.Heartbeat(payload.Host, bearer, payload.Sensor, payload.Queued); err != nil {
			http.Error(w, "unauthorized or invalid heartbeat", 401)
			return
		}
		markAuthenticated(req)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/agents", func(w http.ResponseWriter, req *http.Request) {
		if !isAdmin(w, req) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(r.Status(time.Now(), 90*time.Second))
	})
	mux.HandleFunc("POST /v1/agents/enroll", func(w http.ResponseWriter, req *http.Request) {
		ingest := isIngestRequest(req)
		if !ingest && !isAdmin(w, req) {
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, 4096)
		defer req.Body.Close()
		var payload struct {
			Host string `json:"host"`
			Self bool   `json:"self"`
		}
		if json.NewDecoder(req.Body).Decode(&payload) != nil {
			http.Error(w, "bad json", 400)
			return
		}
		issue := r.Issue
		if payload.Self {
			issue = r.IssueSelf
		}
		if ingest {
			// Only an agent enrolling itself, and never over a credential an administrator issued.
			if !payload.Self {
				http.Error(w, "forbidden: the ingest token only enrolls a host for itself", http.StatusForbidden)
				return
			}
			issue = r.issueForIngest
		}
		token, err := issue(payload.Host)
		if errors.Is(err, errCredentialRevoked) || errors.Is(err, errCredentialInUse) {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if err != nil {
			http.Error(w, "invalid host or persistence failure", 400)
			return
		}
		if ingest {
			recordAction("ingest-token", "ingest", req.Method, req.URL.Path+" "+payload.Host, http.StatusOK)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"host": payload.Host, "token": token})
	})
	mux.HandleFunc("POST /v1/agents/revoke", func(w http.ResponseWriter, req *http.Request) {
		if !isAdmin(w, req) {
			return
		}
		req.Body = http.MaxBytesReader(w, req.Body, 4096)
		defer req.Body.Close()
		var payload struct {
			Host string `json:"host"`
		}
		if json.NewDecoder(req.Body).Decode(&payload) != nil || !hostPattern.MatchString(payload.Host) {
			http.Error(w, "bad host", 400)
			return
		}
		if err := r.Revoke(payload.Host); err != nil {
			http.Error(w, "unknown host", 404)
			return
		}
		w.WriteHeader(204)
	})
}
