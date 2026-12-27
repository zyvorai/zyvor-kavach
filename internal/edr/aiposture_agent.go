// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// How often an unchanged snapshot is sent again, so that a server that lost its state gets it back.
const aipResend = time.Hour

const aipKnownFile = "ai-posture-projects.json"

// RunAIPosture collects and sends a snapshot every interval until ctx ends. A snapshot is sent when something in it
// changed. Project directories seen once are remembered in stateDir, so that a project's configuration does not
// appear to be removed when the agent working in it exits.
func RunAIPosture(ctx context.Context, c AIPostureCollector, endpoint, token string, client *http.Client, interval time.Duration, stateDir string) {
	if interval < time.Minute {
		interval = time.Minute
	}
	known := map[string]bool{}
	path := ""
	if stateDir != "" && os.MkdirAll(stateDir, 0o700) == nil {
		path = filepath.Join(stateDir, aipKnownFile)
		if b, err := os.ReadFile(path); err == nil {
			var l []string
			if json.Unmarshal(b, &l) == nil {
				for _, p := range l {
					known[p] = true
				}
			}
		}
	}
	base := c.Projects
	var lastDigest string
	var lastSent time.Time
	var sigLog changeLogger
	sigLog.failed, sigLog.recovered = "cannot send the AI agent posture (retried next time)", "sending the AI agent posture again"
	for {
		c.Projects = append([]string(nil), base...)
		for p := range known {
			c.Projects = append(c.Projects, p)
		}
		sort.Strings(c.Projects)
		snap := c.Collect(time.Now())
		changed := false
		for _, f := range snap.Files {
			if f.Scope != "project" {
				continue
			}
			if dir := c.projectDir(f.Path); dir != "" && !known[dir] && len(known) < aipMaxProjects {
				known[dir], changed = true, true
			}
		}
		if changed && path != "" {
			l := make([]string, 0, len(known))
			for p := range known {
				l = append(l, p)
			}
			sort.Strings(l)
			if b, err := json.Marshal(l); err == nil {
				if err := os.WriteFile(path, b, 0o600); err != nil {
					log.Printf("agent: could not remember AI project directories: %v", err)
				}
			}
		}
		same := snap
		same.Time = time.Time{}
		if d := aipDigest(same); d != lastDigest || time.Since(lastSent) >= aipResend {
			err := postSignal(ctx, client, endpoint+"/v1/ai-posture", token, snap)
			if ctx.Err() != nil {
				return
			}
			sigLog.report(err)
			if err == nil {
				lastDigest, lastSent = d, time.Now()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

// projectDir is the project that a reported project file belongs to.
func (c *AIPostureCollector) projectDir(shown string) string {
	longest := 0 // ".opencode/opencode.json" also ends in "opencode.json"
	for _, cand := range aipProjectFiles {
		suffix := string(filepath.Separator) + filepath.FromSlash(cand.rel)
		if len(shown) > len(suffix) && len(suffix) > longest && strings.HasSuffix(shown, suffix) {
			longest = len(suffix)
		}
	}
	if longest == 0 {
		return ""
	}
	return shown[:len(shown)-longest]
}
