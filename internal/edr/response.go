// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

// Response actions: ending one process and isolating a host from the network. Both are off unless the host's own
// operator turns them on with a policy file on that host; nothing the server sends can do that. See docs/response.md.
//
// Everything the server sends the agent is one signed reply to one poll. The signature is an HMAC under a key derived
// from the host's own credential, and covers the random nonce the agent put in that poll, so a reply cannot be made
// without the credential's hash, moved to another host, or played again. A reply carries no command line, path or
// rule: only a process identity or a duration, which the host's policy and the agent's own checks still bound.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// DefaultResponsePolicy is where the host's consent is expected; nothing is read unless -response-policy is given.
const DefaultResponsePolicy = "/etc/kavach/response.json"

const (
	responseKill    = "kill"
	responseIsolate = "isolate"
	responseRelease = "release"

	// responseMaxMinutes is the longest isolation that can be asked for. A host's policy can only lower it.
	responseMaxMinutes     = 240
	responseDefaultMinutes = 60
	// responseCredentialPrefix marks a per-host credential, as CredentialRegistry issues them.
	responseCredentialPrefix = "zedr_"
)

// responseCommand is one approved order.
type responseCommand struct {
	ID      string `json:"id"`
	Action  string `json:"action"`
	PID     int    `json:"pid,omitempty"`
	Start   string `json:"process_start,omitempty"`
	Minutes int    `json:"minutes,omitempty"`
}

// responseReply is what the signature covers.
type responseReply struct {
	Host     string            `json:"host"`
	Nonce    string            `json:"nonce"`
	Commands []responseCommand `json:"commands,omitempty"`
	// Keep names the isolation the server still wants. The agent renews only that one.
	Keep string `json:"keep,omitempty"`
}

type responseEnvelope struct {
	Payload []byte `json:"payload"`
	MAC     string `json:"mac"`
}

// responseKey derives the signing key from the SHA-256 of the host credential, which is all the server keeps of it.
func responseKey(credentialHash []byte) []byte {
	m := hmac.New(sha256.New, credentialHash)
	m.Write([]byte("kavach-response-v1"))
	return m.Sum(nil)
}

func agentResponseKey(credential string) []byte {
	sum := sha256.Sum256([]byte(credential))
	return responseKey(sum[:])
}

func signResponse(key []byte, reply responseReply) (responseEnvelope, error) {
	b, err := json.Marshal(reply)
	if err != nil {
		return responseEnvelope{}, err
	}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return responseEnvelope{Payload: b, MAC: hex.EncodeToString(m.Sum(nil))}, nil
}

// openResponse checks the signature, then that the reply was made for this host and this poll.
func openResponse(key []byte, env responseEnvelope, host, nonce string) (responseReply, error) {
	var reply responseReply
	got, err := hex.DecodeString(env.MAC)
	m := hmac.New(sha256.New, key)
	m.Write(env.Payload)
	if err != nil || !hmac.Equal(got, m.Sum(nil)) {
		return reply, errors.New("the server's reply is not signed with this host's credential")
	}
	dec := json.NewDecoder(bytes.NewReader(env.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&reply); err != nil {
		return responseReply{}, fmt.Errorf("unreadable reply: %w", err)
	}
	if reply.Host != host || nonce == "" || reply.Nonce != nonce {
		return responseReply{}, errors.New("the server's reply was made for another host or another poll")
	}
	return reply, nil
}

// ResponsePolicy is the host operator's consent. It is read from a file on the host and nowhere else.
type ResponsePolicy struct {
	Kill    bool `json:"kill"`
	Isolate bool `json:"isolate"`
	// ManagementAllow is the addresses or CIDR blocks that stay reachable while the host is isolated.
	ManagementAllow []string `json:"management_allow"`
	// Protect adds executables that are never killed: a full path, or a file name.
	Protect []string `json:"protect"`
	// MaxIsolationMinutes caps one isolation; 0 means 60.
	MaxIsolationMinutes int `json:"max_isolation_minutes"`

	allow []netip.Prefix
}

// LoadResponsePolicy reads the policy. It is refused unless it is a regular file, owned by root or by the user the
// agent runs as, that nobody else can write.
func LoadResponsePolicy(path string) (ResponsePolicy, error) {
	var p ResponsePolicy
	f, err := os.Open(path)
	if err != nil {
		return p, err
	}
	defer f.Close()
	for _, check := range []struct {
		path string
		stat func() (os.FileInfo, error)
	}{{path, f.Stat}, {filepath.Dir(path), func() (os.FileInfo, error) { return os.Stat(filepath.Dir(path)) }}} {
		st, err := check.stat()
		if err != nil {
			return p, err
		}
		if check.path == path && !st.Mode().IsRegular() {
			return p, fmt.Errorf("%s is not a regular file", path)
		}
		if st.Mode().Perm()&0o022 != 0 {
			return p, fmt.Errorf("%s can be written by its group or by everyone", check.path)
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 && int(sys.Uid) != os.Geteuid() {
			return p, fmt.Errorf("%s is owned by user %d, not by root", check.path, sys.Uid)
		}
	}
	dec := json.NewDecoder(io.LimitReader(f, 64<<10))
	dec.DisallowUnknownFields() // a mistyped key must not silently mean "no allowlist" or "no protection"
	if err := dec.Decode(&p); err != nil {
		return ResponsePolicy{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := p.validate(); err != nil {
		return ResponsePolicy{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func (p *ResponsePolicy) validate() error {
	if p.MaxIsolationMinutes < 0 || p.MaxIsolationMinutes > responseMaxMinutes {
		return fmt.Errorf("max_isolation_minutes must be between 1 and %d", responseMaxMinutes)
	}
	if p.MaxIsolationMinutes == 0 {
		p.MaxIsolationMinutes = responseDefaultMinutes
	}
	p.allow = nil
	if len(p.ManagementAllow) > 256 {
		return errors.New("management_allow has more than 256 entries")
	}
	for _, s := range p.ManagementAllow {
		prefix, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil || a.Zone() != "" {
				return fmt.Errorf("management_allow: %q is not an address or a CIDR block", s)
			}
			prefix = netip.PrefixFrom(a, a.BitLen())
		}
		if prefix.Bits() == 0 {
			return fmt.Errorf("management_allow: %q allows everything, so isolation would do nothing", s)
		}
		if prefix.Addr().Is4In6() {
			return fmt.Errorf("management_allow: write %q as an IPv4 address", s)
		}
		p.allow = append(p.allow, prefix.Masked())
	}
	if p.Isolate && len(p.allow) == 0 {
		return errors.New("isolate needs management_allow: name at least one address you administer this host from")
	}
	return nil
}

func isolationMinutes(asked, max int) time.Duration {
	if asked <= 0 || asked > max {
		asked = max
	}
	return time.Duration(asked) * time.Minute
}

func fileOwner(path string) (uint32, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return sys.Uid, true
}
