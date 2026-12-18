// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The process story: everything the retained telemetry says about one process, in time order. It reads what the
// other pages already read (process, network and file events, content telemetry, findings) and joins it on the
// process, so an analyst can follow one process from start to exit without cross-referencing five lists. It is
// observation only and it says what it could not join.

const (
	procStoryEntryCap    = 500
	procStoryInstanceCap = 20
	procStoryTelemetry   = 1000 // TelemetryStore.Recent returns at most this many per type
)

// ProcStoryEntry is one dated thing that happened to or around the process.
type ProcStoryEntry struct {
	Time   time.Time         `json:"time"`
	Kind   string            `json:"kind"` // start, child, connect, file, module, exit, finding
	Title  string            `json:"title"`
	Detail string            `json:"detail,omitempty"`
	Attrs  map[string]string `json:"attrs,omitempty"`
	// FindingID and Severity are set on finding entries so the console can link to the finding.
	FindingID string `json:"finding_id,omitempty"`
	Severity  string `json:"severity,omitempty"`
}

// ProcStoryInstance names one process that used the pid; a pid is reused, so a host and pid can be several.
type ProcStoryInstance struct {
	Key     string    `json:"key"` // guid when the reporter sent one, else the process start, else empty
	Start   string    `json:"process_start,omitempty"`
	GUID    string    `json:"guid,omitempty"`
	First   time.Time `json:"first_seen"`
	Exe     string    `json:"exe,omitempty"`
	Command string    `json:"command,omitempty"`
}

// ProcStory is the answer for one process instance.
type ProcStory struct {
	Host      string              `json:"host"`
	PID       int                 `json:"pid"`
	Instance  ProcStoryInstance   `json:"instance"`
	Instances []ProcStoryInstance `json:"instances"`
	PPID      int                 `json:"ppid,omitempty"`
	ParentExe string              `json:"parent_exe,omitempty"`
	Entries   []ProcStoryEntry    `json:"entries"`
	Counts    map[string]int      `json:"counts"`
	Exited    bool                `json:"exited"`
	Truncated bool                `json:"truncated"`
	Notes     []string            `json:"notes"`
}

func procInstanceKey(guid, start string) string {
	if guid != "" {
		return guid
	}
	return start
}

// procSelect lists the instances of a pid seen in the events (oldest first) and returns the chosen one: the one
// whose key, guid or process start equals want, else the newest.
func procInstances(events []Event, host string, pid int) []ProcStoryInstance {
	byKey := map[string]*ProcStoryInstance{}
	var order []string
	for _, e := range events {
		if e.Host != host || e.PID != pid {
			continue
		}
		k := procInstanceKey(e.GUID, e.ProcessStart)
		in, ok := byKey[k]
		if !ok {
			in = &ProcStoryInstance{Key: k, Start: e.ProcessStart, GUID: e.GUID, First: e.Time, Exe: e.Executable, Command: e.Command}
			byKey[k] = in
			order = append(order, k)
		}
		if e.Time.Before(in.First) {
			in.First = e.Time
		}
	}
	out := make([]ProcStoryInstance, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].First.Before(out[j].First) })
	return out
}

// procBelongs says whether something recorded against this pid belongs to the chosen instance. When the item and
// the instance both carry a guid or a start time they must agree. When they cannot be compared, the item belongs
// if it falls between this instance's first sighting and the next instance's.
func procBelongs(all []ProcStoryInstance, idx int, guid, start string, t time.Time) bool {
	in := all[idx]
	if guid != "" && in.GUID != "" {
		return guid == in.GUID
	}
	if start != "" && in.Start != "" {
		return start == in.Start
	}
	if t.Before(in.First) {
		return false
	}
	if idx+1 < len(all) && !t.Before(all[idx+1].First) {
		return false
	}
	return true
}

// BuildProcStory joins the retained telemetry for one process. want selects an instance by key (guid or start);
// empty means the newest instance of the pid.
func BuildProcStory(host string, pid int, want string, sn provSnapshot, tel map[string][]TelemetryEvent) ProcStory {
	st := ProcStory{Host: host, PID: pid, Entries: []ProcStoryEntry{}, Counts: map[string]int{}, Notes: []string{}}
	all := procInstances(sn.events, host, pid)
	if len(all) > procStoryInstanceCap {
		all = all[len(all)-procStoryInstanceCap:]
	}
	st.Instances = all
	if len(all) == 0 {
		st.Instances = []ProcStoryInstance{}
		st.Notes = append(st.Notes, "No process event for this host and pid is retained, so the start of the process and its parent are unknown. Anything recorded against the pid is shown without being tied to one process.")
	}
	idx := len(all) - 1
	if want != "" {
		for i := range all {
			if all[i].Key == want || all[i].GUID == want || all[i].Start == want {
				idx = i
			}
		}
	}
	if idx >= 0 {
		st.Instance = all[idx]
		if len(all) > 1 {
			st.Notes = append(st.Notes, fmt.Sprintf("This pid was used by %d processes in the retained window. Only the selected one is shown; items that carry no guid or start time are placed by time.", len(all)))
		}
	}
	belongs := func(guid, start string, t time.Time) bool {
		if idx < 0 {
			return true
		}
		return procBelongs(all, idx, guid, start, t)
	}
	add := func(e ProcStoryEntry) {
		if len(st.Entries) >= procStoryEntryCap {
			st.Truncated = true
			return
		}
		st.Entries = append(st.Entries, e)
		st.Counts[e.Kind]++
	}

	// The process itself: its first event is the start, the rest are re-sightings and are not listed.
	if idx >= 0 {
		for _, e := range sn.events {
			if e.Host == host && e.PID == pid && procInstanceKey(e.GUID, e.ProcessStart) == all[idx].Key {
				st.PPID, st.ParentExe = e.PPID, e.ParentExe
				break
			}
		}
		in := all[idx]
		attrs := map[string]string{}
		if in.Start != "" {
			attrs["process_start"] = in.Start
		}
		if st.PPID > 0 {
			attrs["ppid"] = strconv.Itoa(st.PPID)
		}
		if st.ParentExe != "" {
			attrs["parent"] = st.ParentExe
		}
		add(ProcStoryEntry{Time: in.First, Kind: "start", Title: "First seen running", Detail: procFirst(in.Command, in.Exe), Attrs: attrs})
	}

	// Children: events whose parent pid is this one and that began after this process was first seen.
	seenChild := map[string]bool{}
	for _, e := range sn.events {
		if e.Host != host || e.PPID != pid || e.PID == pid || idx < 0 {
			continue
		}
		if e.Time.Before(all[idx].First) || (idx+1 < len(all) && !e.Time.Before(all[idx+1].First)) {
			continue
		}
		k := strconv.Itoa(e.PID) + "|" + procInstanceKey(e.GUID, e.ProcessStart)
		if seenChild[k] {
			continue
		}
		seenChild[k] = true
		add(ProcStoryEntry{Time: e.Time, Kind: "child", Title: "Started child pid " + strconv.Itoa(e.PID), Detail: procFirst(e.Command, e.Executable),
			Attrs: map[string]string{"pid": strconv.Itoa(e.PID)}})
	}

	for _, n := range sn.network {
		if n.Host != host || n.PID != pid || !belongs(n.GUID, n.ProcessStart, n.Time) {
			continue
		}
		title := "Connection to " + n.Destination
		if n.Direction == "inbound" {
			title = "Inbound connection from " + procFirst(n.SrcIP+":"+strconv.Itoa(n.SrcPort), n.Destination)
		}
		attrs := map[string]string{}
		for k, v := range map[string]string{"proto": n.Proto, "state": n.State, "direction": n.Direction, "verdict": n.Verdict, "source": n.Source} {
			if v != "" {
				attrs[k] = v
			}
		}
		if n.SrcIP != "" {
			attrs["local"] = n.SrcIP + ":" + strconv.Itoa(n.SrcPort)
		}
		add(ProcStoryEntry{Time: n.Time, Kind: "connect", Title: title, Attrs: attrs})
	}

	for _, f := range sn.files {
		if f.Host != host || f.PID != pid || !belongs("", "", f.Time) {
			continue
		}
		attrs := map[string]string{"operation": f.Operation}
		if f.Size > 0 {
			attrs["size"] = strconv.FormatInt(f.Size, 10)
		}
		add(ProcStoryEntry{Time: f.Time, Kind: "file", Title: "File " + f.Operation + ": " + f.Path, Attrs: attrs})
	}

	for _, e := range tel["module"] {
		if e.Host != host || e.PID != pid || !belongs(e.GUID, "", e.Time) {
			continue
		}
		attrs := map[string]string{}
		if e.Kind != "" {
			attrs["kind"] = e.Kind
		}
		if e.Hash != "" {
			attrs["sha256"] = e.Hash
		}
		add(ProcStoryEntry{Time: e.Time, Kind: "module", Title: "Mapped library " + e.ModulePath, Attrs: attrs})
	}

	for _, e := range tel["process_exit"] {
		if e.Host != host || e.PID != pid || !belongs(e.GUID, "", e.Time) {
			continue
		}
		st.Exited = true
		attrs := map[string]string{}
		if e.ObservedMS > 0 {
			attrs["observed_for"] = (time.Duration(e.ObservedMS) * time.Millisecond).String()
		}
		title, detail := "No longer running", "The exit code is not known: a poll sees that the process is gone, not how it ended."
		if e.Source == "ebpf" {
			title, detail = "Exited", "Reported by the kernel sensor."
			attrs["source"] = "ebpf"
			switch {
			case e.Signal > 0:
				title = fmt.Sprintf("Killed by signal %d", e.Signal)
				attrs["signal"] = strconv.Itoa(e.Signal)
			case e.ExitCode != nil:
				title = fmt.Sprintf("Exited with code %d", *e.ExitCode)
				attrs["exit_code"] = strconv.Itoa(*e.ExitCode)
			}
		}
		add(ProcStoryEntry{Time: e.Time, Kind: "exit", Title: title, Detail: detail, Attrs: attrs})
	}

	for _, f := range sn.findings {
		if f.Host != host || f.PID != pid || !belongs(f.Evidence.GUID, f.Evidence.ProcessStart, f.Time) {
			continue
		}
		add(ProcStoryEntry{Time: f.Time, Kind: "finding", Title: f.Rule, Detail: f.Description, FindingID: f.ID, Severity: f.Severity})
	}

	sort.SliceStable(st.Entries, func(i, j int) bool {
		a, b := st.Entries[i], st.Entries[j]
		if !a.Time.Equal(b.Time) {
			return a.Time.Before(b.Time)
		}
		return procKindRank(a.Kind) < procKindRank(b.Kind)
	})

	if !st.Exited {
		st.Notes = append(st.Notes, "No exit was recorded. The process may still be running, or it ended while exit reporting was off or between polls.")
	}
	if len(tel["module"]) >= procStoryTelemetry || len(tel["process_exit"]) >= procStoryTelemetry {
		st.Notes = append(st.Notes, "Library and exit events are read from the newest 1000 of each; older ones for this process may be missing.")
	}
	if st.Counts["file"] == 0 {
		st.Notes = append(st.Notes, "Most file events name no writing process, so file activity is largely absent here.")
	}
	st.Notes = append(st.Notes, "Built from polled telemetry. Short-lived processes and activity between polls are not seen.")
	return st
}

func procKindRank(k string) int {
	switch k {
	case "start":
		return 0
	case "exit":
		return 9
	}
	return 5
}

func procFirst(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" && s != ":0" {
			return s
		}
	}
	return ""
}

func procTelemetry() map[string][]TelemetryEvent {
	out := map[string][]TelemetryEvent{}
	defaultTelemetryMu.RLock()
	ts := DefaultTelemetry
	defaultTelemetryMu.RUnlock()
	if ts == nil {
		return out
	}
	for _, t := range []string{"module", "process_exit"} {
		out[t] = ts.Recent(t, "", procStoryTelemetry)
	}
	return out
}

func registerProcStory(mux *http.ServeMux, token string, store *Store) {
	mux.HandleFunc("GET /v1/prov/process", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		q := r.URL.Query()
		host := strings.TrimSpace(q.Get("host"))
		pid, err := strconv.Atoi(q.Get("pid"))
		if host == "" || len(host) > 255 || err != nil || pid <= 0 {
			http.Error(w, "host and a positive pid are required", http.StatusBadRequest)
			return
		}
		want := q.Get("instance")
		if len(want) > 128 {
			http.Error(w, "invalid instance", http.StatusBadRequest)
			return
		}
		st := BuildProcStory(host, pid, want, provTake(store), procTelemetry())
		prevWrite(w, provEnvelope(map[string]any{"story": st, "entry_cap": procStoryEntryCap}))
	})
}
