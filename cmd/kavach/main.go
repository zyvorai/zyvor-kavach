package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
	"github.com/zyvorai/zyvor-kavach/internal/edr"
	"github.com/zyvorai/zyvor-kavach/internal/licence"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// checkToken refuses a token that is too short, or still the placeholder of deploy/env/*.env.example: that value is
// public, so anyone could sign in as admin with it.
func checkToken(token string) error {
	if len(token) < 8 {
		return errors.New("set KAVACH_TOKEN to a secret of at least 8 characters")
	}
	if strings.Contains(token, "REPLACE_WITH_") {
		return errors.New("KAVACH_TOKEN is still the placeholder from the example env file: set a random secret (openssl rand -hex 32)")
	}
	return nil
}

// checkIngestToken refuses an ingest token that would be weak or would not be a separate credential. Empty is fine.
func checkIngestToken(ingest, admin string) error {
	switch {
	case ingest == "":
		return nil
	case len(ingest) < 16:
		return errors.New("KAVACH_INGEST_TOKEN must be a secret of at least 16 characters")
	case strings.Contains(ingest, "REPLACE_WITH_"):
		return errors.New("KAVACH_INGEST_TOKEN is still a placeholder: set a random secret (openssl rand -hex 32)")
	case ingest == admin:
		return errors.New("KAVACH_INGEST_TOKEN must differ from KAVACH_TOKEN")
	}
	return nil
}

func main() {
	mode := flag.String("mode", "server", "server or agent")
	listen := flag.String("listen", "127.0.0.1:8099", "API listen address")
	url := flag.String("url", "http://127.0.0.1:8099", "server URL (HTTPS required unless the host is this machine: localhost or a loopback address, any port)")
	state := flag.String("state", "./data/findings.jsonl", "persistent finding file")
	queue := flag.String("queue", "./data/outbox", "durable agent event queue directory")
	registryPath := flag.String("credentials", "./data/agents.json", "hashed host credential registry (server)")
	tlsCert := flag.String("tls-cert", "", "server TLS certificate PEM")
	tlsKey := flag.String("tls-key", "", "server TLS private key PEM")
	clientCA := flag.String("client-ca", "", "optional client CA for mTLS on server")
	clientAuth := flag.String("client-auth", "require", "with -client-ca: require (strict) or optional (verify a certificate only if presented)")
	ca := flag.String("ca", "", "agent trusted CA bundle")
	agentCert := flag.String("agent-cert", "", "agent client certificate PEM")
	agentKey := flag.String("agent-key", "", "agent client key PEM")
	fileRoot := flag.String("watch-files", "", "opt-in file metadata watch directory")
	hooksListen := flag.String("agent-hooks-listen", "", "agent: opt-in; receive AI coding agents' own tool-call reports (hooks, OTLP/HTTP JSON logs) on this loopback address, e.g. "+agenthook.DefaultListen+" (agent_tool events; needs a server that knows the type)")
	hooksToken := flag.String("agent-hooks-token-file", "./data/agent-hooks.token", "agent: file holding the token those senders must present; created if missing")
	period := flag.Duration("interval", 3*time.Second, "process polling interval")
	reportExits := flag.Bool("report-exits", false, "agent: report processes that have ended (process_exit events; needs a server that knows the type)")
	reportModules := flag.Bool("report-modules", false, "agent: report libraries mapped from outside the system library directories (module events; run as root to see other users' processes)")
	kernelExits := flag.Bool("ebpf-exits", false, "agent: take process exits, with exit codes and short-lived processes, from the kernel (build with -tags kavachbpf; needs root, BTF and kavach_process.o; implies -report-exits; falls back to polling if it cannot load)")
	kernelSensors := flag.String("ebpf-sensors", "", "agent: comma-separated kernel sensors to attach, from exec, file, priv, net, or all (build with -tags kavachbpf; needs root, BTF and the kavach_*.o objects; observation only; sent to the server as kernel_* events; default none)")
	reportAI := flag.Bool("report-ai-agents", false, "agent: report running AI coding agents, MCP servers and local model servers, by name shape only (ai_agent events; needs a server that knows the type)")
	reportPosture := flag.Bool("report-ai-posture", false, "agent: report which AI coding agents are installed or running and what their MCP, hook and permission settings allow (names and settings only; needs a server that knows /v1/ai-posture; run as root to see every user)")
	postureEvery := flag.Duration("ai-posture-interval", 5*time.Minute, "how often the AI agent configuration is looked at (at least 1m)")
	postureProjects := flag.String("ai-posture-projects", "", "agent: comma-separated project directories to include, besides those found")
	postureRoot := flag.String("ai-posture-root", "/", "agent: where the host filesystem is mounted, when the agent runs in a container")
	reportSessions := flag.Bool("report-agent-sessions", false, "agent: attribute commands, sensitive file opens and connections to the AI coding agent they descend from (agent_activity events; needs a server that knows the type; complete only with -ebpf-exits and -ebpf-sensors exec,file)")
	reportConns := flag.Bool("report-connections", false, "agent: report TCP and connected-UDP connections with the five-tuple (network events; run as root to see other users' processes)")
	enforceAgent := flag.Bool("agent-enforce", false, "agent: opt-in; load the kernel (BPF LSM) rules that stop AI agent sessions reading credential files or changing agent and hook settings. Does nothing until the policy file has \"kernel\": \"audit\" or \"block\". Needs -report-agent-sessions, root and a kernel with BPF LSM (docs/agent-tool-blocking.md)")
	enforcePolicy := flag.String("agent-enforce-policy", agenthook.DefaultPolicyFile, "agent: the policy file for -agent-enforce")
	enforceDetach := flag.Bool("agent-enforce-detach", false, "remove a kernel enforcement left in place by \"kernel_persist\", then exit (needs root)")
	selfTest := flag.Bool("selftest", false, "agent: opt-in; let the server order harmless, compiled-in self-test probes on this host (a bash process that only waits; needs a server with KAVACH_SELFTEST=1)")
	responsePolicy := flag.String("response-policy", "", "agent: opt-in; the file on this host that allows the server to order a process kill or network isolation, e.g. "+edr.DefaultResponsePolicy+" (off when unset; needs root, this host's own credential in KAVACH_TOKEN, and nftables to isolate; docs/response.md)")
	responseRelease := flag.Bool("response-release", false, "remove this host's network isolation now, without the server, then exit (needs root)")
	flag.Parse()
	if *responseRelease {
		found, err := edr.ReleaseIsolation(context.Background())
		if err != nil {
			log.Fatal(err)
		}
		if found {
			fmt.Println("removed the network isolation")
		} else {
			fmt.Println("this host is not isolated")
		}
		return
	}
	if *enforceDetach {
		found, err := edr.DetachAgentEnforcer()
		if err != nil {
			log.Fatal(err)
		}
		if found {
			fmt.Println("removed the pinned kernel enforcement")
		} else {
			fmt.Println("no kernel enforcement is pinned on this host")
		}
		return
	}
	token := os.Getenv("KAVACH_TOKEN")
	if token == "" {
		token = os.Getenv("ZYVOR_EDR_TOKEN") // legacy alias
	}
	if err := checkToken(token); err != nil {
		log.Fatal(err)
	}
	if len(token) < 16 {
		log.Printf("WARNING: KAVACH_TOKEN is shorter than 16 characters; use a random 32+ character secret")
	}
	switch *mode {
	case "server":
		if err := checkIngestToken(os.Getenv(edr.IngestTokenEnv), token); err != nil {
			log.Fatal(err)
		}
		store, err := edr.OpenStore(*state, 1000)
		if err != nil {
			log.Fatal(err)
		}
		registry, err := edr.OpenCredentialRegistry(*registryPath)
		if err != nil {
			log.Fatal(err)
		}
		if poller := edr.NewNetraPollerFromEnv(); poller != nil {
			go poller.Run(edr.LifecycleContext()) // cancelled by StopAll
		}
		log.Printf("Licence: %s", licence.Current().Message) // soft: informational only, nothing is disabled
		handler := edr.APIWithCredentials(token, store, registry)
		log.Printf("Kavach API listening on %s (sensor probe: %s)", *listen, edr.ProbeSensor())
		if (*tlsCert == "") != (*tlsKey == "") {
			log.Fatal("TLS certificate and key must be supplied together")
		}
		srv := &http.Server{
			Addr: *listen, Handler: handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       2 * time.Minute, // covers the largest (32 MiB) evidence upload; stops slow-body clients
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
			// No WriteTimeout: /v1/stream is long-lived SSE.
		}
		if *tlsCert == "" {
			if !strings.HasPrefix(*listen, "127.0.0.1:") && !strings.HasPrefix(*listen, "localhost:") {
				log.Fatal("non-loopback listener requires TLS")
			}
		} else {
			cfg, err := edr.ServerTLSConfigMode(*clientCA, *clientAuth)
			if err != nil {
				log.Fatal(err)
			}
			srv.TLSConfig = cfg
		}
		sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stopSig()
		errCh := make(chan error, 1)
		go func() {
			if *tlsCert == "" {
				errCh <- srv.ListenAndServe()
			} else {
				errCh <- srv.ListenAndServeTLS(*tlsCert, *tlsKey)
			}
		}()
		select {
		case err := <-errCh:
			log.Fatal(err) // listener failed before any signal (e.g. address in use)
		case <-sigCtx.Done():
		}
		stopSig() // a second signal now kills the process the default way
		shutdownServer(srv)
		return
	case "agent":
		host := agentHost()
		if strings.HasPrefix(*url, "http://") && !loopbackURL(*url) {
			log.Fatal("remote server requires HTTPS")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if *responsePolicy == "" {
			fmt.Printf("Kavach observation-only agent on %s\n", host)
		} else {
			fmt.Printf("Kavach agent on %s, response actions asked for by -response-policy\n", host)
		}
		client, err := edr.NewMutualTLSClient(*ca, *agentCert, *agentKey)
		if err != nil {
			log.Fatal(err)
		}
		if *responsePolicy != "" {
			startResponse(ctx, *responsePolicy, *url, token, host, filepath.Join(*queue, "response"), client)
		}
		procRoot := edr.DefaultProcRoot()
		scanner := edr.NewScanner(procRoot, host)
		for _, msg := range []string{procMissing(procRoot, runtime.GOOS), platformLimits(procRoot, runtime.GOOS)} {
			if msg != "" {
				log.Print(msg)
			}
		}
		if *selfTest {
			scanner.EnableSelfTest()
			log.Printf("agent: self-test probes are allowed on this host")
		}
		kernelRunning := false
		if *kernelExits {
			*reportExits = true
			stopK, err := edr.StartKernelExits(ctx, "", *reportSessions, func(ev edr.KernelEvent) { scanner.IngestKernelExit(ev, time.Now()) }, func(n uint64) { scanner.AddKernelLost("exit", n) })
			if err != nil {
				log.Printf("agent: kernel exit sensor not started, exits stay polled (no exit codes): %v", err)
			} else {
				defer stopK()
				kernelRunning = true
				log.Printf("agent: process exits and exit codes come from the kernel")
			}
		}
		sensors, err := edr.ParseKernelSensors(*kernelSensors)
		if err != nil {
			log.Fatal(err)
		}
		if len(sensors) > 0 && startKernelSensors(ctx, scanner, sensors) {
			kernelRunning = true
		}
		if kernelRunning {
			edr.SetAgentSensor(edr.SensorEBPF)
		} else if *kernelExits || len(sensors) > 0 {
			edr.SetAgentSensor(edr.SensorProcPoll)
			log.Printf("agent: WARNING: eBPF was asked for but no kernel sensor could be loaded; falling back to polling, so processes that live less than %s can be missed", *period)
		}
		scanner.SetSignals(edr.SignalOptions{Exits: *reportExits, Modules: *reportModules, Connections: *reportConns, AIAgents: *reportAI, AgentSessions: *reportSessions})
		if *reportExits || *reportModules || *reportConns || *reportAI {
			// Undelivered signals survive a restart of the agent; they sit next to the durable event queue.
			if err := scanner.SetSpool(filepath.Join(*queue, "signals")); err != nil {
				log.Printf("agent: signal spool unavailable, undelivered signals will not survive a restart: %v", err)
			}
		}
		if *enforceAgent {
			startAgentEnforcer(ctx, scanner, *reportSessions, *enforcePolicy)
		}
		if *hooksListen != "" {
			receiver, err := edr.StartToolReceiver(edr.ToolReceiverConfig{Listen: *hooksListen, TokenFile: *hooksToken,
				Endpoint: *url, Token: token, Client: client, Host: host, ProcRoot: procRoot})
			if err != nil {
				log.Fatal(err)
			}
			defer receiver.Close()
			log.Printf("agent: receiving AI tool-call reports on %s", receiver.Addr())
		}
		if *reportPosture {
			collector := edr.AIPostureCollector{Host: host, Root: *postureRoot, ProcRoot: procRoot, System: true}
			for _, p := range strings.Split(*postureProjects, ",") {
				if p = strings.TrimSpace(p); p != "" {
					collector.Projects = append(collector.Projects, p)
				}
			}
			go edr.RunAIPosture(ctx, collector, *url, token, client, *postureEvery, filepath.Join(*queue, "signals"))
		}
		if err := edr.RunAgentWithOptions(ctx, scanner, *url, token, *period, edr.Queue{Dir: *queue, Limit: 10000}, client, *fileRoot); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("invalid mode")
	}
}

// agentHost is the name the agent reports for heartbeats, events, findings and inventory: NODE_NAME (the chart sets it
// from the downward API; Netra uses the same variable), else the hostname. In a pod the hostname is the pod name, which
// would leave a stale host behind at every restart.
func agentHost() string {
	if n := strings.TrimSpace(os.Getenv("NODE_NAME")); n != "" {
		return n
	}
	if h, _ := os.Hostname(); h != "" {
		return h
	}
	return "unknown"
}

// Shutdown budget. Helm terminationGracePeriodSeconds is 20 s; the worst case below is
// httpDrain (7 s) + stopBudget (5 s) = 12 s, so 15 s is never exceeded: both phases run on
// context deadlines, per-stopper timeouts (edr.StopTimeout = 2 s) are clamped by stopBudget, and
// a hung HTTP drain (e.g. long-lived SSE streams) falls through to srv.Close().
const (
	httpDrain  = 7 * time.Second
	stopBudget = 5 * time.Second
)

func shutdownServer(srv *http.Server) {
	log.Print("shutdown: signal received, draining")
	edr.BeginShutdown() // /readyz -> 503 immediately so load balancers stop routing
	ctx, cancel := context.WithTimeout(context.Background(), httpDrain)
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("shutdown: http drain: %v; closing connections", err)
		_ = srv.Close()
	}
	cancel()
	sctx, scancel := context.WithTimeout(context.Background(), stopBudget)
	defer scancel()
	for _, r := range edr.StopAll(sctx) {
		if r.TimedOut || r.Err != "" {
			log.Printf("shutdown: %s: timed_out=%v panicked=%v err=%s", r.Name, r.TimedOut, r.Panicked, r.Err)
		}
	}
	log.Print("shutdown: complete")
}

// loopbackURL reports whether a plain-HTTP URL points at this machine (any port), the only case where HTTPS is not required.
func loopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// startKernelSensors attaches the opt-in kernel sensors. What they report is filtered and queued on the scanner and
// sent with the other signals (see docs/ebpf.md); the agent also logs a count by type once a minute, and only when
// it changed. No path, command or argument is logged. A sensor that fails to start is logged and the agent carries
// on without it.
func startKernelSensors(ctx context.Context, scanner *edr.Scanner, sensors []string) (running bool) {
	var counts edr.KernelEventCounter
	stop, statuses, err := edr.StartKernelSensors(ctx, "", sensors, func(_ string, ev edr.KernelEvent) {
		counts.Add(ev.Type)
		scanner.IngestKernelEvent(ev, time.Now())
	}, scanner.AddKernelLost)
	for _, st := range statuses {
		if st.Err != nil {
			log.Printf("agent: kernel sensor %s not started: %v", st.Sensor, st.Err)
			continue
		}
		log.Printf("agent: kernel sensor %s attached %v", st.Sensor, st.Attached)
		for prog, why := range st.Failed {
			log.Printf("agent: kernel sensor %s: %s not attached: %s", st.Sensor, prog, why)
		}
	}
	if err != nil {
		log.Printf("agent: no kernel sensor running: %v", err)
		return false
	}
	_ = stop // StartKernelSensors detaches everything when ctx ends
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		var last string
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if cur := fmt.Sprint(counts.Snapshot()); cur != last {
					last = cur
					log.Printf("agent: kernel sensor events so far: %s", cur)
				}
			}
		}
	}()
	return true
}

// startResponse turns on response actions. A failure is said plainly and the agent carries on observing.
func startResponse(ctx context.Context, policy, endpoint, token, host, dir string, client *http.Client) {
	off := func(why any) { log.Printf("agent: WARNING: response actions are off: %v", why) }
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		off("they need Linux and root")
		return
	}
	// Before anything uses the client: its dialer is wrapped.
	pin, err := edr.PinServerDialer(client, endpoint)
	if err != nil {
		off(err)
		return
	}
	if err := edr.StartResponseAgent(ctx, edr.ResponseAgentOptions{Endpoint: endpoint, Credential: token, Host: host,
		Client: client, PolicyFile: policy, StateDir: dir, Pin: pin}); err != nil {
		off(err)
		return
	}
	log.Printf("agent: response actions are on, as far as %s allows", policy)
}

// startAgentEnforcer loads the kernel enforcement. A failure is said plainly and the agent carries on without it.
func startAgentEnforcer(ctx context.Context, scanner *edr.Scanner, sessions bool, policy string) {
	if !sessions {
		log.Printf("agent: WARNING: kernel enforcement is off: -agent-enforce needs -report-agent-sessions")
		return
	}
	e, err := edr.StartAgentEnforcer(ctx, scanner, edr.AgentEnforceOptions{PolicyFile: policy})
	if err != nil {
		log.Printf("agent: WARNING: kernel enforcement is off, nothing is refused: %v", err)
		return
	}
	keeps := "it ends when this process ends"
	if e.Persists() {
		keeps = "it stays when this process ends"
	}
	log.Printf("agent: kernel enforcement loaded, mode %s (from %s); %s", e.Mode(), policy, keeps)
}

// procMissing returns a warning when the /proc the agent reads does not exist (a container without it, or a system
// with no process source at all), and "" when it is there. Without it the agent still enrols and sends heartbeats, but it
// observes no process, signal or finding, and nothing else says so.
func procMissing(root, goos string) string {
	if root == edr.NativeProcRoot {
		return "" // read from the operating system; see platformLimits
	}
	if _, err := os.Stat(root); err == nil {
		return ""
	}
	return fmt.Sprintf("agent: %s is not available on this system (%s): this agent enrols and sends heartbeats but observes no processes, so no events, signals or findings will come from it; the -report-* and -ebpf-* options have no effect here. Process observation needs Linux, macOS or Windows", root, goos)
}

// platformLimits says, once at start, what the macOS and Windows process sources do not do, so that an option which
// reports nothing is not mistaken for a quiet host.
func platformLimits(root, goos string) string {
	if root != edr.NativeProcRoot {
		return ""
	}
	msg := fmt.Sprintf("agent: on %s processes are read by polling; a process that starts and ends between two polls is not seen. -report-connections, -report-modules, -ebpf-* and -agent-enforce do nothing here (docs/platforms.md)", goos)
	switch goos {
	case "darwin":
		msg += ". Run as root to see the program path and arguments of other users' processes"
	case "windows":
		msg += ". Only processes this account may open are seen, and there is no user id"
	}
	return msg
}
