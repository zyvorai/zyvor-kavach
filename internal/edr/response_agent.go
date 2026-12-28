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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	responsePollEvery  = 5 * time.Second
	responseRenewEvery = 20 * time.Second
)

const (
	responseKillsPerMinute = 10
	responseDoneKept       = 500
	responseStateFile      = "response-state.json"
	responseAuditFile      = "response-audit.jsonl"
)

// ServerPin lets the agent keep reaching its server while DNS is cut off: once pinned, dials to the server's name go
// to the addresses the isolation rules allow. TLS still checks the certificate against the name.
type ServerPin struct {
	mu       sync.Mutex
	hostport string
	port     uint16
	name     string
	addrs    []netip.AddrPort
}

// PinServerDialer wraps the client's dialer. Call it before the client is used.
func PinServerDialer(client *http.Client, endpoint string) (*ServerPin, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("server URL %q has no host", endpoint)
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("server URL %q has a bad port", endpoint)
	}
	t, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("this HTTP client cannot be pinned to the server's address")
	}
	if t.Proxy != nil {
		return nil, errors.New("response actions do not work through an HTTP proxy")
	}
	p := &ServerPin{hostport: net.JoinHostPort(u.Hostname(), port), name: u.Hostname(), port: uint16(n)}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var pinned []netip.AddrPort
		if strings.EqualFold(addr, p.hostport) {
			p.mu.Lock()
			pinned = slices.Clone(p.addrs)
			p.mu.Unlock()
		}
		if len(pinned) == 0 {
			return dialer.DialContext(ctx, network, addr)
		}
		var last error
		for _, a := range pinned {
			c, err := dialer.DialContext(ctx, network, a.String())
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	return p, nil
}

func (p *ServerPin) resolve(ctx context.Context) ([]netip.AddrPort, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", p.name)
	if err != nil {
		return nil, fmt.Errorf("resolve the server: %w", err)
	}
	var out []netip.AddrPort
	for _, ip := range ips {
		if ip = ip.Unmap(); ip.Zone() == "" && len(out) < 16 {
			out = append(out, netip.AddrPortFrom(ip, p.port))
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the server has no usable address")
	}
	return out, nil
}

func (p *ServerPin) set(addrs []netip.AddrPort) {
	p.mu.Lock()
	p.addrs = addrs
	p.mu.Unlock()
}

type responsePoll struct {
	Host    string `json:"host"`
	Nonce   string `json:"nonce"`
	Kill    bool   `json:"kill"`
	Isolate bool   `json:"isolate"`
	// Isolated is the id of the isolation in force on the host.
	Isolated string `json:"isolated,omitempty"`
	// Check asks only for a signed answer, to prove the server is still reachable.
	Check bool `json:"check,omitempty"`
}

type responseResult struct {
	Host    string `json:"host"`
	ID      string `json:"id"`
	Status  string `json:"status"` // done | failed | lifted
	Message string `json:"message,omitempty"`
}

type isolationState struct {
	ID       string           `json:"id"`
	Deadline time.Time        `json:"deadline"`
	Renewed  time.Time        `json:"renewed"`
	Servers  []netip.AddrPort `json:"servers"`
	Boot     string           `json:"boot,omitempty"`
}

type responseState struct {
	Done      []string        `json:"done,omitempty"` // command ids already acted on
	Isolation *isolationState `json:"isolation,omitempty"`
}

// ResponseAgentOptions sets up the host side. Credential must be the host's own, not the shared admin token.
type ResponseAgentOptions struct {
	Endpoint   string
	Credential string
	Host       string
	Client     *http.Client
	PolicyFile string
	StateDir   string
	Pin        *ServerPin
}

type responseAgent struct {
	opt     ResponseAgentOptions
	key     []byte
	state   responseState
	fw      isolationFirewall
	kill    func(pid int, start string, protect []string) error
	now     func() time.Time
	boot    string
	kills   []time.Time
	unsent  []responseResult
	polls   changeLogger
	policyL changeLogger
}

func newResponseAgent(opt ResponseAgentOptions) (*responseAgent, error) {
	if !strings.HasPrefix(opt.Credential, responseCredentialPrefix) {
		return nil, errors.New("KAVACH_TOKEN must be this host's own credential (enroll the host; see docs/response.md): " +
			"a host that holds the admin token could approve its own orders")
	}
	if opt.Pin == nil || opt.Client == nil || opt.PolicyFile == "" || opt.StateDir == "" {
		return nil, errors.New("response actions are not set up")
	}
	if _, err := LoadResponsePolicy(opt.PolicyFile); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opt.StateDir, 0o700); err != nil {
		return nil, err
	}
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	a := &responseAgent{opt: opt, key: agentResponseKey(opt.Credential), fw: nftFirewall{}, kill: killProcess, now: time.Now,
		boot:    strings.TrimSpace(string(boot)),
		polls:   changeLogger{failed: "cannot ask the server for response orders", recovered: "asking for response orders again"},
		policyL: changeLogger{failed: "response policy cannot be used, response actions are off", recovered: "response policy read again"}}
	b, err := os.ReadFile(filepath.Join(opt.StateDir, responseStateFile))
	if err == nil {
		err = json.Unmarshal(b, &a.state)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// Without the record of what was already done, an order could run twice.
		return nil, fmt.Errorf("response state cannot be read: %w", err)
	}
	if iso := a.state.Isolation; iso != nil {
		if iso.Boot != a.boot {
			a.state.Isolation = nil
		} else {
			opt.Pin.set(iso.Servers)
		}
	}
	return a, nil
}

// StartResponseAgent turns response actions on for this host.
func StartResponseAgent(ctx context.Context, opt ResponseAgentOptions) error {
	a, err := newResponseAgent(opt)
	if err != nil {
		return err
	}
	go a.loop(ctx)
	return nil
}

func (a *responseAgent) loop(ctx context.Context) {
	t := time.NewTicker(responsePollEvery)
	defer t.Stop()
	for {
		err := a.once(ctx)
		if ctx.Err() != nil {
			return
		}
		a.polls.report(err)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *responseAgent) save() error {
	b, err := json.Marshal(a.state)
	if err != nil {
		return err
	}
	return stateWriteFileLocal(filepath.Join(a.opt.StateDir, responseStateFile), b)
}

func stateWriteFileLocal(path string, b []byte) error {
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// record is the host's own account of what was asked of it, beside the server's audit log.
func (a *responseAgent) record(res responseResult, action string) {
	log.Printf("agent: response %s %s: %s %s", action, res.ID, res.Status, res.Message)
	line, _ := json.Marshal(map[string]any{"time": a.now().UTC(), "id": res.ID, "action": action, "status": res.Status, "message": res.Message})
	f, err := os.OpenFile(filepath.Join(a.opt.StateDir, responseAuditFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		_, err = f.Write(append(line, '\n'))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		log.Printf("agent: response audit not written: %v", err)
	}
	if len(a.unsent) < 50 {
		a.unsent = append(a.unsent, res)
	}
}

// lift ends the isolation and says why. It is kept in the state until the rules are gone.
func (a *responseAgent) lift(ctx context.Context, why string) {
	iso := a.state.Isolation
	if iso == nil {
		return
	}
	if a.fw.Present(ctx) {
		if err := a.fw.Remove(ctx); err != nil {
			log.Printf("agent: isolation %s not removed yet (its rules expire by themselves): %v", iso.ID, err)
			return
		}
	}
	a.state.Isolation = nil
	a.opt.Pin.set(nil)
	if err := a.save(); err != nil {
		log.Printf("agent: response state: %v", err)
	}
	a.record(responseResult{Host: a.opt.Host, ID: iso.ID, Status: "lifted", Message: why}, responseIsolate)
}

// expire ends an isolation that may not go on, without asking the server.
func (a *responseAgent) expire(ctx context.Context, policy ResponsePolicy, policyErr error) {
	iso := a.state.Isolation
	switch now := a.now(); {
	case iso == nil:
	case policyErr != nil || !policy.Isolate:
		a.lift(ctx, "isolation is turned off in the host's policy")
	case !now.Before(iso.Deadline):
		a.lift(ctx, "its time ran out")
	case now.Sub(iso.Renewed) >= responseLease:
		a.lift(ctx, "it was not renewed: the server could not be reached in time")
	case !a.fw.Present(ctx):
		a.lift(ctx, "the rules were removed on the host")
	}
}

// once does one poll: end what has to end, take the signed reply, act on it, renew.
func (a *responseAgent) once(ctx context.Context) error {
	policy, policyErr := LoadResponsePolicy(a.opt.PolicyFile)
	a.policyL.report(policyErr)
	a.expire(ctx, policy, policyErr)
	defer a.flush(ctx)

	reply, err := a.poll(ctx, policy, false)
	if err != nil {
		return err
	}
	for _, c := range reply.Commands {
		if slices.Contains(a.state.Done, c.ID) {
			continue
		}
		// Recorded before it is done: an order is never carried out twice.
		a.state.Done = append(a.state.Done, c.ID)
		if len(a.state.Done) > responseDoneKept {
			a.state.Done = a.state.Done[len(a.state.Done)-responseDoneKept:]
		}
		if err := a.save(); err != nil {
			a.record(responseResult{Host: a.opt.Host, ID: c.ID, Status: "failed", Message: "not run: the agent cannot write its state"}, c.Action)
			continue
		}
		// Read again, so that turning a thing off takes effect at once.
		policy, policyErr = LoadResponsePolicy(a.opt.PolicyFile)
		msg, err := a.run(ctx, c, policy, policyErr)
		res := responseResult{Host: a.opt.Host, ID: c.ID, Status: "done", Message: msg}
		if err != nil {
			res.Status, res.Message = "failed", apClip(err.Error(), 300)
		}
		a.record(res, c.Action)
	}
	iso := a.state.Isolation
	if iso == nil {
		return nil
	}
	if reply.Keep != iso.ID {
		a.lift(ctx, "the server no longer asks for it")
		return nil
	}
	if now := a.now(); now.Sub(iso.Renewed) >= responseRenewEvery {
		lease := min(responseLease, iso.Deadline.Sub(now))
		if lease <= 0 {
			a.lift(ctx, "its time ran out")
			return nil
		}
		// A renewal fails when the table is gone, so rules removed by hand stay removed.
		if err := a.fw.Apply(ctx, isolationRules(policy.allow, iso.Servers, lease, true)); err != nil {
			if !a.fw.Present(ctx) {
				a.lift(ctx, "the rules were removed on the host")
				return nil
			}
			return fmt.Errorf("renew the isolation: %w", err)
		}
		iso.Renewed = now
		return a.save()
	}
	return nil
}

func (a *responseAgent) run(ctx context.Context, c responseCommand, policy ResponsePolicy, policyErr error) (string, error) {
	if policyErr != nil {
		return "", errors.New("the host's response policy cannot be used")
	}
	switch c.Action {
	case responseKill:
		if !policy.Kill {
			return "", errors.New("killing processes is not turned on in this host's policy")
		}
		now := a.now()
		a.kills = slices.DeleteFunc(a.kills, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
		if len(a.kills) >= responseKillsPerMinute {
			return "", fmt.Errorf("more than %d kills in a minute are refused", responseKillsPerMinute)
		}
		a.kills = append(a.kills, now)
		if err := a.kill(c.PID, c.Start, policy.Protect); err != nil {
			return "", err
		}
		return fmt.Sprintf("process %d was killed", c.PID), nil
	case responseIsolate:
		return a.isolate(ctx, c, policy)
	case responseRelease:
		if a.fw.Present(ctx) {
			if err := a.fw.Remove(ctx); err != nil {
				return "", err
			}
		}
		a.state.Isolation = nil
		a.opt.Pin.set(nil)
		return "the host is not isolated", a.save()
	}
	return "", errors.New("unknown order")
}

func (a *responseAgent) isolate(ctx context.Context, c responseCommand, policy ResponsePolicy) (string, error) {
	if !policy.Isolate {
		return "", errors.New("isolation is not turned on in this host's policy")
	}
	servers, err := a.opt.Pin.resolve(ctx)
	if err != nil {
		return "", err
	}
	if old := a.state.Isolation; old != nil {
		a.record(responseResult{Host: a.opt.Host, ID: old.ID, Status: "lifted", Message: "replaced by " + c.ID}, responseIsolate)
	}
	now := a.now()
	duration := isolationMinutes(c.Minutes, policy.MaxIsolationMinutes)
	lease := min(responseLease, duration)
	// Saved first, so that a restart in the middle finds it.
	a.state.Isolation = &isolationState{ID: c.ID, Deadline: now.Add(duration), Renewed: now, Servers: servers, Boot: a.boot}
	if err := a.save(); err != nil {
		a.state.Isolation = nil
		return "", errors.New("the agent cannot write its state")
	}
	a.opt.Pin.set(servers)
	undo := func() {
		if a.fw.Present(ctx) {
			if err := a.fw.Remove(ctx); err != nil {
				log.Printf("agent: isolation rules not removed (they expire by themselves): %v", err)
			}
		}
		a.state.Isolation = nil
		a.opt.Pin.set(nil)
		_ = a.save()
	}
	if err := a.fw.Apply(ctx, isolationRules(policy.allow, servers, lease, false)); err != nil {
		undo()
		return "", err
	}
	// Proof on a new connection that the server can still be reached; otherwise the rules come off again.
	a.opt.Client.CloseIdleConnections()
	for attempt := 0; ; attempt++ {
		if _, err = a.poll(ctx, policy, true); err == nil {
			break
		}
		if attempt == 2 {
			undo()
			return "", fmt.Errorf("rolled back: the server could not be reached with the rules in place (%v)", err)
		}
	}
	return fmt.Sprintf("isolated for %d minutes; the server and %d management entries stay reachable", int(duration/time.Minute), len(policy.allow)), nil
}

func (a *responseAgent) post(ctx context.Context, path string, v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.opt.Endpoint+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.opt.Credential)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.opt.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, &responseStatusError{resp.StatusCode, apClip(strings.TrimSpace(string(body)), 200)}
	}
	return body, nil
}

type responseStatusError struct {
	code int
	body string
}

func (e *responseStatusError) Error() string {
	return fmt.Sprintf("the server answered %d: %s", e.code, e.body)
}

func (a *responseAgent) poll(ctx context.Context, policy ResponsePolicy, check bool) (responseReply, error) {
	nonce, err := randomHex(16)
	if err != nil {
		return responseReply{}, err
	}
	p := responsePoll{Host: a.opt.Host, Nonce: nonce, Kill: policy.Kill, Isolate: policy.Isolate, Check: check}
	if a.state.Isolation != nil {
		p.Isolated = a.state.Isolation.ID
	}
	body, err := a.post(ctx, "/v1/response/agent/poll", p)
	if err != nil {
		return responseReply{}, err
	}
	var env responseEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return responseReply{}, errors.New("the server's reply is not readable")
	}
	return openResponse(a.key, env, a.opt.Host, nonce)
}

// flush sends the results not yet delivered. One the server refuses outright is dropped.
func (a *responseAgent) flush(ctx context.Context) {
	for len(a.unsent) > 0 {
		_, err := a.post(ctx, "/v1/response/agent/result", a.unsent[0])
		var status *responseStatusError
		if err != nil && !(errors.As(err, &status) && status.code < 500) {
			return
		}
		a.unsent = a.unsent[1:]
	}
}
