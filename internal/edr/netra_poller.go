// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NetraPoller pulls normalized-ish events from a live Netra controller and
// posts them into Kavach /v1/network-events. Kavach never touches Netra BPF maps.

type NetraPoller struct {
	NetraURL   string
	APIKey     string
	KavachURL  string
	KavachTok  string
	Insecure   bool
	Interval   time.Duration
	client     *http.Client
	kClient    *http.Client
	lastCursor string
}

// PollerStatus is updated by the background poller for Integrations UI.
var (
	pollerMu                      sync.Mutex
	pollerLastOK                  time.Time
	pollerLastEr                  string
	pollerURL                     string
	pollerIngested, pollerSkipped int
	pollerUnattributed            int
)

func NetraPollerStatus() map[string]any {
	pollerMu.Lock()
	defer pollerMu.Unlock()
	out := map[string]any{
		"configured":   pollerURL != "",
		"url":          pollerURL,
		"last_error":   pollerLastEr,
		"ingested":     pollerIngested,
		"skipped":      pollerSkipped,
		"unattributed": pollerUnattributed,
	}
	if !pollerLastOK.IsZero() {
		out["last_ok"] = pollerLastOK.Format(time.RFC3339)
	}
	return out
}

func NewNetraPollerFromEnv() *NetraPoller {
	enabled := firstEnv("KAVACH_NETRA_POLLER_ENABLED", "KAVACH_NETRA_ENABLED")
	if enabled == "false" || enabled == "0" || enabled == "no" {
		return nil
	}
	u := firstEnv("KAVACH_NETRA_URL", "KAVACH_NETRA_POLLER_URL")
	if u == "" {
		return nil
	}
	// When ENABLED is explicitly true, URL is required (already checked).
	if enabled == "" {
		// URL alone still arms the poller (backward compatible).
	}
	insecure, _ := strconv.ParseBool(firstEnv("KAVACH_NETRA_TLS_INSECURE", "KAVACH_NETRA_POLLER_INSECURE_SKIP_VERIFY"))
	interval := 15 * time.Second
	if v := firstEnv("KAVACH_NETRA_POLL_INTERVAL", "KAVACH_NETRA_POLLER_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			interval = d
		}
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: insecure} //nolint:gosec // lab opt-in
	if ca := os.Getenv("KAVACH_NETRA_CA_FILE"); ca != "" {
		pem, err := os.ReadFile(ca)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			log.Printf("netra poller: KAVACH_NETRA_CA_FILE %q unusable (%v); not armed", ca, err)
			return nil
		}
		tlsCfg.RootCAs = pool
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	pollerMu.Lock()
	pollerURL = strings.TrimRight(u, "/")
	pollerMu.Unlock()
	return &NetraPoller{
		NetraURL:  strings.TrimRight(u, "/"),
		APIKey:    firstEnv("KAVACH_NETRA_API_KEY", "KAVACH_NETRA_POLLER_API_KEY"),
		KavachURL: kavachURLFromEnv(),
		KavachTok: firstEnv("KAVACH_TOKEN", "ZYVOR_EDR_TOKEN"),
		Insecure:  insecure,
		Interval:  interval,
		client:    &http.Client{Timeout: 10 * time.Second, Transport: tr},
		kClient:   &http.Client{Timeout: 10 * time.Second},
	}
}

// kavachURLFromEnv is where the poller posts events: KAVACH_URL, else this server's default loopback address.
// (firstEnv takes variable names, so a literal default passed to it is looked up as a name and never used.)
func kavachURLFromEnv() string {
	u := firstEnv("KAVACH_URL")
	if u == "" {
		u = "http://127.0.0.1:8099"
	}
	return strings.TrimRight(u, "/")
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func (p *NetraPoller) Run(ctx context.Context) {
	if p == nil {
		return
	}
	log.Printf("netra poller → %s every %s", p.NetraURL, p.Interval)
	t := time.NewTicker(p.Interval)
	defer t.Stop()
	if err := p.tick(ctx); err != nil {
		pollerMu.Lock()
		pollerLastEr = err.Error()
		pollerMu.Unlock()
		log.Printf("netra poller: %v", err)
	} else {
		pollerMu.Lock()
		pollerLastOK = time.Now().UTC()
		pollerLastEr = ""
		pollerMu.Unlock()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := p.tick(ctx); err != nil {
				pollerMu.Lock()
				pollerLastEr = err.Error()
				pollerMu.Unlock()
				log.Printf("netra poller: %v", err)
			} else {
				pollerMu.Lock()
				pollerLastOK = time.Now().UTC()
				pollerLastEr = ""
				pollerMu.Unlock()
			}
		}
	}
}

// netraFlowRecord is one row of Netra's GET /api/v1/flows/history (internal/flowlog.Record on the Netra side).
type netraFlowRecord struct {
	ObservedAt time.Time `json:"observedAt"`
	Node       string    `json:"node"`
	Peer       string    `json:"peer"`
	Port       int       `json:"port"`
	Protocol   string    `json:"protocol"`
	Direction  string    `json:"direction"`
	PID        int       `json:"pid"`
	Comm       string    `json:"comm"`

	Namespace    string `json:"namespace"`
	Pod          string `json:"pod"`
	WorkloadKind string `json:"workloadKind"`
	WorkloadName string `json:"workloadName"`
	AppProtocol  string `json:"appProtocol"`
	Packets      uint64 `json:"packets"`
	Bytes        uint64 `json:"bytes"`
	Blocked      uint64 `json:"blocked"`
	DNSName      string `json:"dnsName"`
	TLSSNI       string `json:"tlsSni"`
}

// tick reads Netra's observed flows since the last one seen and posts each as a network event. A record whose
// blocked counter is above zero had packets dropped by Netra's datapath and is posted with verdict "deny";
// any other record carries no verdict.
func (p *NetraPoller) tick(ctx context.Context) error {
	since := p.lastCursor
	if since == "" {
		since = time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339Nano)
	}
	q := url.Values{"since": {since}, "limit": {"1000"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.NetraURL+"/api/v1/flows/history?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	if p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("netra unreachable: %w", err)
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("netra /api/v1/flows/history → HTTP %d", resp.StatusCode)
	}
	events, newest, skipped, err := normalizeNetraFlows(body)
	if err != nil {
		return err
	}
	for _, n := range events {
		if err := p.post(ctx, n); err != nil {
			return err
		}
	}
	if !newest.IsZero() {
		p.lastCursor = newest.Format(time.RFC3339Nano)
	}
	pollerMu.Lock()
	pollerIngested += len(events)
	pollerSkipped += skipped
	for _, n := range events {
		if n.PID == 0 {
			pollerUnattributed++
		}
	}
	pollerMu.Unlock()
	return nil
}

// normalizeNetraFlows maps Netra flow records to Kavach network events. A record without a PID is kept as an
// unattributed, host-level flow (Netra only fills the pid from its TCP health join). A record Kavach cannot
// represent (no node or peer, not TCP/UDP) is skipped and counted; nothing is invented. Returns the newest
// observedAt seen, so the next poll can start there (events are de-duplicated by their stable ID).
//
// Netra's peer is the packet's destination address. For an ingress record that is normally the local side, not
// the remote sender, so Kavach never treats an inbound peer as a remote host. The history row has no source address
// at all (flowlog.Record drops it), so an inbound record cannot say where a connection came from; xdr_edges.go uses
// it only to find which node an outbound flow's destination is on.
func normalizeNetraFlows(body []byte) (out []NetworkEvent, newest time.Time, skipped int, err error) {
	var res struct {
		Records []netraFlowRecord `json:"records"`
	}
	if err = json.Unmarshal(body, &res); err != nil {
		return nil, time.Time{}, 0, err
	}
	for _, r := range res.Records {
		if r.ObservedAt.After(newest) {
			newest = r.ObservedAt
		}
		proto := strings.ToLower(r.Protocol)
		if r.PID < 0 || r.Node == "" || r.Peer == "" || r.ObservedAt.IsZero() || (proto != "tcp" && proto != "udp") || r.Port < 0 || r.Port > 65535 {
			skipped++
			continue
		}
		n := NetworkEvent{
			ID:          netraFlowID(r),
			Time:        r.ObservedAt.UTC(),
			Host:        r.Node,
			PID:         r.PID,
			Destination: net.JoinHostPort(r.Peer, strconv.Itoa(r.Port)),
			Source:      "netra",
			Proto:       proto,
			DstPort:     r.Port,
			Comm:        apClip(r.Comm, 64),
			Namespace:   apClip(r.Namespace, 253),
			Pod:         apClip(r.Pod, 253),
			DNSName:     apClip(r.DNSName, 253),
			TLSSNI:      apClip(r.TLSSNI, 253),
			AppProtocol: apClip(r.AppProtocol, 32),
			Packets:     r.Packets,
			Bytes:       r.Bytes,
			Blocked:     r.Blocked,
		}
		if r.WorkloadName != "" {
			n.Workload = apClip(r.WorkloadKind+"/"+r.WorkloadName, 320)
		}
		if net.ParseIP(r.Peer) != nil {
			n.DstIP = r.Peer
		}
		switch strings.ToLower(r.Direction) {
		case "ingress":
			n.Direction = "inbound"
		case "egress":
			n.Direction = "outbound"
		}
		if r.Blocked > 0 {
			n.Verdict = "deny"
		}
		if !n.validTuple() {
			skipped++
			continue
		}
		out = append(out, n)
	}
	return out, newest, skipped, nil
}

func netraFlowID(r netraFlowRecord) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|%d|%s|%s|%d|%s|%s", r.Node, r.ObservedAt.UnixNano(), r.Peer, r.Port, r.Protocol, r.Direction, r.PID, r.Namespace, r.Pod)))
	return "netra-" + hex.EncodeToString(h[:12])
}

func (p *NetraPoller) post(ctx context.Context, n NetworkEvent) error {
	b, _ := json.Marshal(n)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.KavachURL+"/v1/network-events", strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.KavachTok)
	resp, err := p.kClient.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("kavach ingest HTTP %d", resp.StatusCode)
	}
	return nil
}
