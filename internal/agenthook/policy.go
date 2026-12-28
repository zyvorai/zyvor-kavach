// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

// The per-host blocking policy. Without the file, or with kavach-hook run without -enforce, nothing is judged.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	DefaultPolicyFile = "/etc/kavach/agent-policy.json"
	// OffSwitch, a file of any content beside the policy, turns judging off.
	OffSwitch        = "agent-block.off"
	DefaultBlockLog  = "/var/log/kavach/agent-blocks.jsonl"
	ModeOff          = "off"
	ModeAudit        = "audit"
	ModeBlock        = "block"
	OutcomeBlocked   = "blocked"
	OutcomeWouldHave = "would_block"
)

// Policy is the file.
type Policy struct {
	Mode           string   `json:"mode"`
	Rules          []string `json:"rules,omitempty"` // empty: all
	AllowedRemotes []string `json:"allowed_remotes,omitempty"`
	AllowPaths     []string `json:"allow_paths,omitempty"`
	Log            string   `json:"log,omitempty"`
	// Kernel is the mode of the host agent's kernel enforcement (kavach -agent-enforce): off, the default, audit or
	// block. The hook does not use it, and Mode does not set it.
	Kernel string `json:"kernel,omitempty"`
	// KernelPersist keeps the kernel enforcement in place when the host agent exits.
	KernelPersist bool `json:"kernel_persist,omitempty"`
}

// LoadPolicy reads the policy in force. A missing file or a present off switch is mode off, with no error. A file
// that cannot be used is an error, and the caller allows the call.
func LoadPolicy(file string) (Policy, error) {
	off := Policy{Mode: ModeOff}
	if _, err := os.Stat(filepath.Join(filepath.Dir(file), OffSwitch)); err == nil {
		return off, nil
	}
	s, err := readSmall(file)
	if err != nil {
		if _, serr := os.Stat(file); errors.Is(serr, os.ErrNotExist) {
			return off, nil
		}
		return off, fmt.Errorf("policy %s cannot be read: %w", file, err)
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return off, fmt.Errorf("policy %s: %w", file, err)
	}
	if p.Mode != ModeOff && p.Mode != ModeAudit && p.Mode != ModeBlock {
		return off, fmt.Errorf("policy %s: mode must be off, audit or block", file)
	}
	if p.Kernel != "" && p.Kernel != ModeOff && p.Kernel != ModeAudit && p.Kernel != ModeBlock {
		return off, fmt.Errorf("policy %s: kernel must be off, audit or block", file)
	}
	for _, r := range p.Rules {
		if _, ok := ruleReasons[r]; !ok {
			return off, fmt.Errorf("policy %s: unknown rule %q", file, r)
		}
	}
	return p, nil
}

// blockRecord is one line of the local log of what was, or would have been, blocked.
type blockRecord struct {
	Time time.Time `json:"time"`
	Rule string    `json:"rule"`
	ToolCall
}

// logBlock appends the record to the policy's log, or if that cannot be written, under the user's home.
func logBlock(p Policy, c ToolCall) error {
	paths := []string{p.Log}
	if p.Log == "" {
		paths = []string{DefaultBlockLog}
	}
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, ".kavach", "agent-blocks.jsonl"))
	}
	line, err := json.Marshal(blockRecord{time.Now().UTC(), c.Rule, c})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	for i, file := range slices.Compact(paths) {
		if i > 0 {
			_ = os.MkdirAll(filepath.Dir(file), 0700)
		}
		if st, serr := os.Stat(file); serr == nil && !st.Mode().IsRegular() {
			err = errors.New(file + " is not a regular file")
			continue
		}
		var f *os.File
		if f, err = os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600); err != nil {
			continue
		}
		_, err = f.Write(line)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err == nil {
			return nil
		}
	}
	return err
}
