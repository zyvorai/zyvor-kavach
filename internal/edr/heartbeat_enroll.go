// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Heartbeats are accepted only with a per-host credential. An agent that was given the admin token (the chart's
// DaemonSet) can enroll its own host once and heartbeat with what it gets back: set KAVACH_SELF_ENROLL=1.

const selfEnrollEnv = "KAVACH_SELF_ENROLL"

// hostCredentialFile is kept next to the event queue. It does not end in .json, so the queue never sends it.
const hostCredentialFile = "host.credential"

var errHeartbeatUnauthorized = errors.New("heartbeat returned 401")

type heartbeater struct {
	endpoint, token, host string
	client                *http.Client
	selfEnroll            bool
	file                  string
	cred                  string
}

func newHeartbeater(endpoint, token, host, dir string, client *http.Client) *heartbeater {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	h := &heartbeater{endpoint: endpoint, token: token, host: host, client: client,
		selfEnroll: os.Getenv(selfEnrollEnv) == "1", file: filepath.Join(dir, hostCredentialFile)}
	if h.selfEnroll {
		if b, err := os.ReadFile(h.file); err == nil {
			// The first line names the host it was issued for.
			if name, cred, ok := strings.Cut(strings.TrimSpace(string(b)), "\n"); ok && name == host {
				h.cred = cred
			}
		}
	}
	return h
}

func (h *heartbeater) send(ctx context.Context, sensor string, queued int) error {
	if !h.selfEnroll {
		return SendHeartbeat(ctx, h.endpoint, h.token, h.host, sensor, queued, h.client)
	}
	if h.cred != "" {
		err := SendHeartbeat(ctx, h.endpoint, h.cred, h.host, sensor, queued, h.client)
		if !errors.Is(err, errHeartbeatUnauthorized) {
			return err
		}
		h.cred = "" // replaced, revoked or lost by the server: ask again, and the server decides
	}
	if err := h.enroll(ctx); err != nil {
		return err
	}
	return SendHeartbeat(ctx, h.endpoint, h.cred, h.host, sensor, queued, h.client)
}

func (h *heartbeater) enroll(ctx context.Context) error {
	body, err := json.Marshal(map[string]any{"host": h.host, "self": true})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.endpoint+"/v1/agents/enroll", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		return fmt.Errorf("enroll this host: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("enroll this host: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enroll this host returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var out struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(b, &out) != nil || out.Token == "" {
		return errors.New("enroll this host: no token in the answer")
	}
	h.cred = out.Token
	// Best effort: without the file the agent enrolls again after a restart.
	if err := os.MkdirAll(filepath.Dir(h.file), 0700); err == nil {
		_ = os.WriteFile(h.file, []byte(h.host+"\n"+h.cred+"\n"), 0600)
	}
	return nil
}
