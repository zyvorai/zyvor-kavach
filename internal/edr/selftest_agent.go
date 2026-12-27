// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"time"
)

// The agent side of self-tests, off unless the agent was started with -selftest. The server can only name a probe
// compiled in here and give it a code of 32 hex digits; no command, path or argument comes from the server.

var selfTestPollEvery = 10 * time.Second // a variable for tests

type selfTestWork struct {
	ID    string `json:"id"`
	Probe string `json:"probe"`
	Code  string `json:"code"`
}

type selfTestClaim struct {
	Host string `json:"host"`
	ID   string `json:"id"`
	PID  int    `json:"pid"`
	Exe  string `json:"exe"`
}

type selfTestReport struct {
	Host    string `json:"host"`
	ID      string `json:"id"`
	Refused string `json:"refused,omitempty"`
}

// EnableSelfTest lets the server order self-test probes on this host. Call it before the agent is run.
func (s *Scanner) EnableSelfTest() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.selfTest = true
}

func (s *Scanner) selfTestEnabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.selfTest
}

type selfTestRunner struct {
	endpoint, token, host string
	client                *http.Client
	// run starts the probe and returns when it has ended. started is called once it is running.
	run func(ctx context.Context, probe selfTestProbe, code string, started func()) error
}

func (t *selfTestRunner) loop(ctx context.Context) {
	failures := changeLogger{failed: "cannot ask the server for self-test orders", recovered: "asking for self-test orders again"}
	tick := time.NewTicker(selfTestPollEvery)
	defer tick.Stop()
	for {
		err := t.once(ctx)
		if ctx.Err() != nil {
			return
		}
		failures.report(err)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// once takes and runs at most one order.
func (t *selfTestRunner) once(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.endpoint+"/v1/selftest/agent?host="+url.QueryEscape(t.host), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t.token)
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("self-test orders returned %d: %s", resp.StatusCode, bytes.TrimSpace(body))
	}
	var work selfTestWork
	if err := json.Unmarshal(body, &work); err != nil {
		return errors.New("self-test order is not readable")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := t.post(ctx, "/v1/selftest/agent/claim", selfTestClaim{Host: t.host, ID: work.ID, PID: os.Getpid(), Exe: exe}); err != nil {
		return err
	}
	refuse := func(why string) error {
		log.Printf("agent: self-test %s not run: %s", work.ID, why)
		return t.post(ctx, "/v1/selftest/agent/report", selfTestReport{Host: t.host, ID: work.ID, Refused: why})
	}
	probe, ok := selfTestProbeByID(work.Probe)
	if !ok {
		return refuse("this agent has no such probe")
	}
	if !selfTestCode.MatchString(work.Code) {
		return refuse("the order's code is not 32 hex digits")
	}
	var reportErr error
	log.Printf("agent: running self-test probe %s (order %s)", probe.ID, work.ID)
	if err := t.run(ctx, probe, work.Code, func() {
		reportErr = t.post(ctx, "/v1/selftest/agent/report", selfTestReport{Host: t.host, ID: work.ID})
	}); err != nil {
		return refuse(err.Error())
	}
	return reportErr
}

func (t *selfTestRunner) post(ctx context.Context, path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+t.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("%s returned %d", path, resp.StatusCode)
	}
	return nil
}

// runSelfTestProbe starts a probe with an empty environment (so no BASH_ENV file is read) and waits for it to end by
// itself. Nothing is killed: stopping the agent closes the probe's standard input, which ends it.
func runSelfTestProbe(ctx context.Context, probe selfTestProbe, code string, started func()) error {
	if runtime.GOOS != "linux" {
		return errors.New("process observation is Linux-only")
	}
	program := ""
	for _, p := range probe.Programs {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			program = p
			break
		}
	}
	if program == "" {
		return errors.New("bash is not installed where the agent runs")
	}
	cmd := exec.Command(program, probe.args(code)...)
	cmd.Env, cmd.Dir = []string{}, "/"
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the probe: %w", err)
	}
	ended := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = stdin.Close()
		case <-ended:
		}
	}()
	started()
	_ = cmd.Wait() // bash exits 0 after the read times out; how it ended says nothing about detection
	close(ended)
	return nil
}
