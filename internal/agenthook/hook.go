// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package agenthook

// The hook side: kavach-hook, run by the AI agent for each tool call. It must never block, noticeably delay or fail
// the agent, so it prints nothing, gives up quickly, and always exits 0. A panic would exit 2, which these agents
// read as "block the call", so it is recovered.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// DefaultListen is where kavach-hook looks for the host agent's receiver.
const DefaultListen = "127.0.0.1:8097"

const (
	stdinMax    = 16 << 20 // a Write call carries the whole file
	postTimeout = 500 * time.Millisecond
	deadline    = 2 * time.Second
)

// send reads one hook event and hands it to the host agent's receiver.
func send(args []string, stdin io.Reader) error {
	fs := flag.NewFlagSet("kavach-hook", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	source := fs.String("source", "claude-code", "claude-code or codex")
	endpoint := fs.String("url", "http://"+DefaultListen, "")
	tokenFile := fs.String("token-file", "/etc/kavach/agent-hooks.token", "")
	fs.Bool("debug", false, "say on stderr why a call was not delivered")
	if err := fs.Parse(args); err != nil {
		return err
	}
	src := ToolSourceClaudeHook
	switch *source {
	case "claude-code":
	case "codex":
		src = ToolSourceCodexHook
	default:
		return errors.New("unknown -source")
	}
	u, err := url.Parse(*endpoint)
	if err != nil {
		return err
	}
	// The token and the calls stay on this machine.
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "http" || ip == nil || !ip.IsLoopback() {
		return errors.New("-url must be http on a loopback address")
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, stdinMax))
	if err != nil {
		return err
	}
	call, err := ParseToolHook(src, raw)
	if err != nil {
		return err
	}
	call.CallerPID = os.Getppid()
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	body, err := json.Marshal(call)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), postTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(*endpoint, "/")+"/v1/hook", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("receiver returned " + resp.Status)
	}
	return nil
}

// Run is the whole of hook mode: it returns the exit code, which is always 0. With -debug the reason a call
// was not delivered is written to stderr.
func Run(args []string, stdin io.Reader, stderr io.Writer) (code int) {
	defer func() { _ = recover() }()
	if err := send(args, stdin); err != nil {
		for _, a := range args {
			if a == "-debug" || a == "--debug" {
				_, _ = io.WriteString(stderr, "kavach-hook: "+err.Error()+"\n")
			}
		}
	}
	return 0
}

// Main runs hook mode for this process and ends it, within a fixed time even if stdin never closes.
func Main(args []string) {
	time.AfterFunc(deadline, func() { os.Exit(0) })
	os.Exit(Run(args, os.Stdin, os.Stderr))
}
