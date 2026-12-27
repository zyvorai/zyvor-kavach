package edr

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// NetworkEvent is a deliberately small, normalized Netra adapter contract.
// No dependency on Netra's internal maps, schemas or enforcement logic.
type NetworkEvent struct {
	ID           string    `json:"id,omitempty"`
	Time         time.Time `json:"time"`
	Host         string    `json:"host"`
	PID          int       `json:"pid"`
	ProcessStart string    `json:"process_start,omitempty"`
	Destination  string    `json:"destination"`
	Verdict      string    `json:"verdict,omitempty"`
	Source       string    `json:"source,omitempty"`
	// The connection's five-tuple, when the reporter knows it (the host agent reads it from /proc/net). Destination
	// stays "ip:port" for everything that already reads it. Direction is "outbound" unless the local port is one the
	// process is listening on. State is the socket state at the time it was seen: established or syn_sent.
	GUID      string `json:"guid,omitempty"`
	Proto     string `json:"proto,omitempty"`
	SrcIP     string `json:"src_ip,omitempty"`
	SrcPort   int    `json:"src_port,omitempty"`
	DstIP     string `json:"dst_ip,omitempty"`
	DstPort   int    `json:"dst_port,omitempty"`
	State     string `json:"state,omitempty"`
	Direction string `json:"direction,omitempty"`
	// Fields taken from a Netra flow record (GET /api/v1/flows/history). All are best-effort on the Netra
	// side and stay empty when Netra did not report them. PID is 0 for a Netra flow without attribution.
	Comm        string `json:"comm,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Pod         string `json:"pod,omitempty"`
	Workload    string `json:"workload,omitempty"` // "Kind/name"
	DNSName     string `json:"dns_name,omitempty"`
	TLSSNI      string `json:"tls_sni,omitempty"`
	AppProtocol string `json:"app_protocol,omitempty"`
	Packets     uint64 `json:"packets,omitempty"`
	Bytes       uint64 `json:"bytes,omitempty"`
	Blocked     uint64 `json:"blocked,omitempty"` // packets Netra's datapath dropped
}

// acceptablePID reports whether a network event's pid is usable: positive, or 0 for a Netra flow that carries
// no process attribution. An unattributed flow never correlates with a process.
func (n NetworkEvent) acceptablePID() bool {
	return n.PID > 0 || (n.PID == 0 && n.Source == "netra")
}

// validTuple checks the optional five-tuple fields of a network event.
func (n NetworkEvent) validTuple() bool {
	if n.Proto != "" && n.Proto != "tcp" && n.Proto != "udp" {
		return false
	}
	if n.State != "" && n.State != "established" && n.State != "syn_sent" && n.State != "connected" {
		return false
	}
	if n.Direction != "" && n.Direction != "inbound" && n.Direction != "outbound" {
		return false
	}
	for _, ip := range []string{n.SrcIP, n.DstIP} {
		if ip != "" && net.ParseIP(ip) == nil {
			return false
		}
	}
	if n.SrcPort < 0 || n.SrcPort > 65535 || n.DstPort < 0 || n.DstPort > 65535 || len(n.GUID) > 64 {
		return false
	}
	return true
}

type ledgerEntry struct {
	At      time.Time     `json:"ingested_at"` // when the server received it; retention goes by this
	Process *Event        `json:"process,omitempty"`
	Network *NetworkEvent `json:"network,omitempty"`
	File    *FileEvent    `json:"file,omitempty"`
}

func eventID(e Event) string {
	if e.ID != "" {
		return e.ID
	}
	b, _ := json.Marshal(e)
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}
func networkID(e NetworkEvent) string {
	if e.ID != "" {
		return e.ID
	}
	b, _ := json.Marshal(e)
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// appendRecords appends one line per value and syncs once, so a large batch costs one disk flush rather than one
// per record.
func appendRecords(path string, values []any) error {
	if len(values) == 0 {
		return nil
	}
	var buf []byte
	var lines [][]byte
	p, name, db := inDatabase(path)
	for _, v := range values {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		if db {
			lines = append(lines, b)
			continue
		}
		buf = append(append(buf, b...), '\n')
	}
	if db {
		return p.appendLines(name, path, lines) // one transaction
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(buf); err != nil {
		return err
	}
	return syncFile(f)
}

func appendRecord(path string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if p, name, ok := inDatabase(path); ok {
		return p.appendLine(name, path, b, false)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(append(b, '\n')); err != nil {
		return err
	}
	return syncFile(f)
}
func (s *Store) loadEvents() error {
	corrupt := false
	err := stateEachLine(s.eventPath, func(line []byte) {
		var v ledgerEntry
		if corrupt || json.Unmarshal(line, &v) != nil {
			corrupt = true
			return
		}
		if v.Process != nil {
			e := maskEvent(*v.Process) // a ledger written before masking; the id stays what it was
			s.markSeen("p:" + eventID(e))
			s.recentEvents = append(s.recentEvents, e)
		}
		if v.File != nil {
			fe := *v.File
			s.markSeen("f:" + fileID(fe))
			s.fileEvents = append(s.fileEvents, fe)
		}
		if v.Network != nil {
			n := *v.Network
			s.markSeen("n:" + networkID(n))
			s.networkEvents = append(s.networkEvents, n)
		}
		// Trim as we go, so a long ledger is not held in memory whole.
		if len(s.recentEvents)+len(s.fileEvents)+len(s.networkEvents) > 4*s.max+3000 {
			s.trimRecent()
		}
	})
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if corrupt {
		return fmt.Errorf("corrupt event ledger")
	}
	s.trimRecent()
	return nil
}
func (s *Store) trimRecent() {
	if len(s.recentEvents) > s.max {
		s.recentEvents = s.recentEvents[len(s.recentEvents)-s.max:]
	}
	s.networkEvents = trimNetworkEvents(s.networkEvents, s.max)
	if len(s.fileEvents) > s.max {
		s.fileEvents = s.fileEvents[len(s.fileEvents)-s.max:]
	}
}

// trimNetworkEvents keeps the newest max Netra flows and the newest max events from every other source, so a
// busy Netra poller cannot push the host agents' own connections out of the window.
func trimNetworkEvents(in []NetworkEvent, max int) []NetworkEvent {
	netra := 0
	for _, n := range in {
		if n.Source == "netra" {
			netra++
		}
	}
	dropNetra, dropOther := netra-max, len(in)-netra-max
	if dropNetra <= 0 && dropOther <= 0 {
		return in
	}
	out := make([]NetworkEvent, 0, len(in))
	for _, n := range in {
		switch {
		case n.Source == "netra" && dropNetra > 0:
			dropNetra--
		case n.Source != "netra" && dropOther > 0:
			dropOther--
		default:
			out = append(out, n)
		}
	}
	return out
}

// Ingest persists before ACK; replay of the same event ID is idempotent.
func (s *Store) Ingest(e Event) ([]Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.ID != "" && len(e.ID) > 128 {
		return nil, fmt.Errorf("oversized id")
	}
	key := "p:" + eventID(e)
	if _, ok := s.seen[key]; ok {
		return nil, nil
	}
	// Rules run on the event as it arrived; only the masked copy is stored (and findings are masked as they are).
	stored := maskEvent(e)
	e.ID = stored.ID
	if err := appendRecord(s.eventPath, ledgerEntry{At: time.Now().UTC(), Process: &stored}); err != nil {
		return nil, err
	}
	s.markSeen(key)
	s.eventRetention.apply(s.eventPath, time.Now())
	s.recentEvents = append(s.recentEvents, stored)
	s.trimRecent()
	findings := s.divertSelfTest(e, Detect(e))
	for _, n := range s.networkEvents {
		if correlates(e, n) {
			findings = append(findings, correlationFinding(e, n))
		}
	}
	for _, x := range findings {
		if err := s.appendFindingLocked(x); err != nil {
			return findings, err
		}
	}
	return findings, nil
}

// IngestBatch is Ingest for many events at once: the event lines are written with one sync, then the findings they
// raise with one more, before anything is acknowledged. Events already seen are skipped. On an error no event of the
// batch is marked as seen, so sending the batch again processes it again; the ledger may then hold a line twice.
func (s *Store) IngestBatch(events []Event) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fresh, stored []Event
	var keys []string
	var lines []any
	inBatch := map[string]struct{}{}
	at := time.Now().UTC()
	for i := range events {
		e := events[i]
		if len(e.ID) > 128 {
			return 0, fmt.Errorf("oversized id")
		}
		key := "p:" + eventID(e)
		if _, ok := s.seen[key]; ok {
			continue
		}
		if _, ok := inBatch[key]; ok {
			continue
		}
		inBatch[key] = struct{}{}
		m := maskEvent(e)
		e.ID = m.ID
		fresh, keys = append(fresh, e), append(keys, key)
		stored = append(stored, m)
		lines = append(lines, ledgerEntry{At: at, Process: &m})
	}
	if len(fresh) == 0 {
		return 0, nil
	}
	if err := appendRecords(s.eventPath, lines); err != nil {
		return 0, err
	}
	var findings []Finding
	for _, e := range fresh {
		findings = append(findings, s.divertSelfTest(e, Detect(e))...)
		for _, n := range s.networkEvents {
			if correlates(e, n) {
				findings = append(findings, correlationFinding(e, n))
			}
		}
	}
	if err := s.appendFindingsLocked(findings); err != nil {
		return len(findings), err
	}
	for _, key := range keys {
		s.markSeen(key)
	}
	s.recentEvents = append(s.recentEvents, stored...)
	s.trimRecent()
	s.eventRetention.apply(s.eventPath, time.Now())
	return len(findings), nil
}

// appendFindingsLocked is appendFindingLocked for many findings. The file store writes them with one sync; a shared
// backend takes them one at a time.
func (s *Store) appendFindingsLocked(in []Finding) error {
	if s.shared() || s.backend != nil {
		var first error
		for _, x := range in {
			if err := s.appendFindingLocked(x); err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	var keep []Finding
	var values []any
	for _, x := range in {
		if ruleShadowed(x) || exceptionSuppress(x) {
			continue
		}
		m := maskFinding(x)
		keep, values = append(keep, m), append(values, m)
	}
	if len(keep) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	if err := appendRecords(s.path, values); err != nil {
		return err
	}
	for _, x := range keep {
		s.keepLocked(x)
		if DefaultSIEM != nil {
			DefaultSIEM.ExportFinding(x)
		}
	}
	return nil
}
func correlates(e Event, n NetworkEvent) bool {
	d := e.Time.Sub(n.Time)
	return e.Host == n.Host && e.PID == n.PID && (e.ProcessStart == "" || n.ProcessStart == "" || e.ProcessStart == n.ProcessStart) && d >= -5*time.Minute && d <= 5*time.Minute && strings.EqualFold(n.Verdict, "deny")
}
func correlationFinding(e Event, n NetworkEvent) Finding {
	desc := "XDR: process correlated with a denied Netra network flow"
	if n.Destination != "" {
		desc += " → " + n.Destination
	}
	return Finding{
		ID: "netra:" + eventID(e) + ":" + networkID(n), Time: e.Time, Host: e.Host, PID: e.PID,
		Rule: "netra-denied-process", Severity: "medium", Description: desc, Evidence: e,
		Tags: []string{"xdr", "multi-signal", "netra"}, Destination: n.Destination,
	}
}
func (s *Store) IngestNetwork(n NetworkEvent) ([]Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n.ID != "" && len(n.ID) > 128 {
		return nil, fmt.Errorf("oversized id")
	}
	key := "n:" + networkID(n)
	if _, ok := s.seen[key]; ok {
		return nil, nil
	}
	if err := appendRecord(s.eventPath, ledgerEntry{At: time.Now().UTC(), Network: &n}); err != nil {
		return nil, err
	}
	s.markSeen(key)
	s.eventRetention.apply(s.eventPath, time.Now())
	s.networkEvents = append(s.networkEvents, n)
	s.trimRecent()
	findings := contentNetworkFindings(n)
	for _, e := range s.recentEvents {
		if correlates(e, n) {
			findings = append(findings, correlationFinding(e, n))
		}
	}
	for _, x := range findings {
		if err := s.appendFindingLocked(x); err != nil {
			return findings, err
		}
	}
	return findings, nil
}
func (s *Store) appendFindingLocked(x Finding) error {
	if ruleShadowed(x) { // rule lifecycle "testing": recorded as a shadow finding, not in the main list
		return nil
	}
	if exceptionSuppress(x) { // active exception: reporting suppressed, kept in the suppressed list
		return nil
	}
	return s.storeLocked(x, true)
}

// IngestFile persists file metadata before any detection, then stores findings.
func (s *Store) IngestFile(e FileEvent, detector *FileDetections) ([]Finding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(e.ID) > 128 {
		return nil, fmt.Errorf("oversized id")
	}
	key := "f:" + fileID(e)
	if _, exists := s.seen[key]; exists {
		return nil, nil
	}
	if err := appendRecord(s.eventPath, ledgerEntry{At: time.Now().UTC(), File: &e}); err != nil {
		return nil, err
	}
	s.markSeen(key)
	s.eventRetention.apply(s.eventPath, time.Now())
	s.fileEvents = append(s.fileEvents, e)
	if len(s.fileEvents) > s.max {
		s.fileEvents = s.fileEvents[len(s.fileEvents)-s.max:]
	}
	findings := detector.Observe(e)
	findings = append(findings, RansomwareFindings(e.Host, []FileEvent{e}, e.Time)...)
	findings = append(findings, contentFileFindings(e)...)
	for _, f := range findings {
		if err := s.appendFindingLocked(f); err != nil {
			return findings, err
		}
	}
	return findings, nil
}
