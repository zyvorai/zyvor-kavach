// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Operator-supplied Kubernetes exports: Cilium Hubble flows and `kubectl get -o json` output. Offline and
// observation-only: nothing here contacts a cluster, and no policy is read, written or applied.

const (
	k8sImportMax  = 16 << 20 // body cap of one import
	k8sEdgeMax    = 5000
	k8sAssetMax   = 20000
	k8sEventMax   = 1000
	k8sFanoutAt   = 10 // distinct denied destinations from one source in one import
	k8sFieldMax   = 253
	k8sFindingMax = 200 // findings stored per import
)

// K8sEdge is traffic between two workloads, summed over every import.
type K8sEdge struct {
	Source      string    `json:"source"`      // namespace/pod, or an IP or reserved identity
	Destination string    `json:"destination"` // likewise
	Port        int       `json:"port,omitempty"`
	Protocol    string    `json:"protocol,omitempty"`
	Forwarded   int       `json:"forwarded"`
	Dropped     int       `json:"dropped"`
	Denied      int       `json:"policy_denied"` // dropped, or audited, because of network policy
	Node        string    `json:"node,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

// K8sAsset is a node, pod or KubeVirt VM from the latest inventory import.
type K8sAsset struct {
	Kind      string `json:"kind"` // node | pod | vm
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Node      string `json:"node,omitempty"`
	Phase     string `json:"phase,omitempty"`
}

// K8sVMEvent is a KubeVirt VM lifecycle event.
type K8sVMEvent struct {
	Time      time.Time `json:"time"`
	Namespace string    `json:"namespace,omitempty"`
	VM        string    `json:"vm"`
	Reason    string    `json:"reason"`
	Type      string    `json:"type,omitempty"` // Normal | Warning
	Message   string    `json:"message,omitempty"`
}

type k8sState struct {
	Edges    map[string]*K8sEdge  `json:"edges"`
	Assets   map[string]K8sAsset  `json:"assets"`
	Events   []K8sVMEvent         `json:"vm_events"`
	Reported map[string]time.Time `json:"reported"` // finding ids already raised
}

type k8sStore struct {
	mu   sync.Mutex
	path string
	st   k8sState
}

func newK8sStore(path string) *k8sStore {
	k := &k8sStore{path: path}
	if path != "" {
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			if jerr := json.Unmarshal(b, &k.st); jerr != nil {
				log.Printf("k8s: %s is unreadable (%v); moved aside, starting empty", path, jerr)
				_ = os.Rename(path, path+".corrupt-"+time.Now().UTC().Format("20060102T150405Z"))
				k.st = k8sState{}
			}
		case !errors.Is(err, os.ErrNotExist):
			log.Printf("k8s: read %s: %v", path, err)
		}
	}
	if k.st.Edges == nil {
		k.st.Edges = map[string]*K8sEdge{}
	}
	if k.st.Assets == nil {
		k.st.Assets = map[string]K8sAsset{}
	}
	if k.st.Reported == nil {
		k.st.Reported = map[string]time.Time{}
	}
	return k
}

func (k *k8sStore) saveLocked() error {
	if k.path == "" {
		return nil
	}
	b, err := json.Marshal(k.st)
	if err != nil {
		return err
	}
	tmp := k.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, k.path)
}

func k8sClip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return labTruncate(s, k8sFieldMax)
}

type hubbleEndpoint struct {
	Namespace string   `json:"namespace"`
	PodName   string   `json:"pod_name"`
	Labels    []string `json:"labels"`
}

type hubbleL4 struct {
	TCP *struct {
		DestinationPort int `json:"destination_port"`
	} `json:"TCP"`
	UDP *struct {
		DestinationPort int `json:"destination_port"`
	} `json:"UDP"`
	SCTP *struct {
		DestinationPort int `json:"destination_port"`
	} `json:"SCTP"`
}

type hubbleFlow struct {
	Time       time.Time `json:"time"`
	Verdict    string    `json:"verdict"`
	DropReason string    `json:"drop_reason_desc"`
	NodeName   string    `json:"node_name"`
	IP         struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
	} `json:"IP"`
	L4          hubbleL4       `json:"l4"`
	Source      hubbleEndpoint `json:"source"`
	Destination hubbleEndpoint `json:"destination"`
	IsReply     *bool          `json:"is_reply"`
}

func (e hubbleEndpoint) name(ip string) string {
	if e.PodName != "" {
		return k8sClip(e.Namespace + "/" + e.PodName)
	}
	for _, l := range e.Labels {
		if r, ok := strings.CutPrefix(l, "reserved:"); ok {
			if ip != "" {
				return k8sClip(r + " " + ip)
			}
			return k8sClip(r)
		}
	}
	return k8sClip(ip)
}

// parseHubble reads `hubble observe -o json` output (or -o jsonpb): one object per line, either {"flow":{...}} or
// the flow itself. Lines that are not a flow (node status, lost events) are counted as skipped.
func parseHubble(b []byte) (flows []hubbleFlow, skipped int, err error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		t := bytes.TrimSpace(sc.Bytes())
		if len(t) == 0 {
			continue
		}
		var w struct {
			Flow *hubbleFlow `json:"flow"`
			Time time.Time   `json:"time"`
		}
		if e := json.Unmarshal(t, &w); e != nil {
			return nil, 0, fmt.Errorf("line %d is not JSON", line)
		}
		var f hubbleFlow
		if w.Flow != nil {
			f = *w.Flow
			if f.Time.IsZero() {
				f.Time = w.Time
			}
		} else if e := json.Unmarshal(t, &f); e != nil {
			return nil, 0, fmt.Errorf("line %d is not a flow", line)
		}
		if f.Verdict == "" || f.Time.IsZero() {
			skipped++
			continue
		}
		flows = append(flows, f)
	}
	if e := sc.Err(); e != nil {
		return nil, 0, fmt.Errorf("line %d: %w", line+1, e)
	}
	return flows, skipped, nil
}

func hubblePolicyDenied(f hubbleFlow) bool {
	v := strings.ToUpper(f.Verdict)
	r := strings.ToUpper(f.DropReason)
	return v == "AUDIT" || (v == "DROPPED" && strings.HasPrefix(r, "POLICY_DEN"))
}

// HubbleResult is what one flow import did.
type HubbleResult struct {
	Flows    int `json:"flows"`
	Skipped  int `json:"skipped"`
	Denied   int `json:"policy_denied"`
	Edges    int `json:"edges"`
	Findings int `json:"findings"`
}

// importFlows merges flows into the edges and returns the findings not raised before. Importing the same file again
// adds to the counts (the export has no flow id) but raises no finding twice.
func (k *k8sStore) importFlows(flows []hubbleFlow) (HubbleResult, []Finding, error) {
	res := HubbleResult{Flows: len(flows)}
	denied := map[string]*K8sEdge{} // edge key -> this import's denials
	fan := map[string]map[string]bool{}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, f := range flows {
		if f.IsReply != nil && *f.IsReply {
			continue
		}
		src, dst := f.Source.name(f.IP.Source), f.Destination.name(f.IP.Destination)
		if src == "" || dst == "" {
			res.Skipped++
			continue
		}
		port, proto := 0, ""
		switch {
		case f.L4.TCP != nil:
			port, proto = f.L4.TCP.DestinationPort, "tcp"
		case f.L4.UDP != nil:
			port, proto = f.L4.UDP.DestinationPort, "udp"
		case f.L4.SCTP != nil:
			port, proto = f.L4.SCTP.DestinationPort, "sctp"
		}
		key := src + "|" + dst + "|" + proto + "|" + strconv.Itoa(port)
		e := k.st.Edges[key]
		if e == nil {
			if len(k.st.Edges) >= k8sEdgeMax {
				res.Skipped++
				continue
			}
			e = &K8sEdge{Source: src, Destination: dst, Port: port, Protocol: proto}
			k.st.Edges[key] = e
		}
		e.Node = k8sClip(f.NodeName)
		if f.Time.After(e.LastSeen) {
			e.LastSeen = f.Time.UTC()
		}
		switch strings.ToUpper(f.Verdict) {
		case "FORWARDED", "REDIRECTED", "TRANSLATED":
			e.Forwarded++
		case "DROPPED":
			e.Dropped++
		}
		if hubblePolicyDenied(f) {
			e.Denied++
			res.Denied++
			d := *e
			denied[key] = &d
			if fan[src] == nil {
				fan[src] = map[string]bool{}
			}
			fan[src][dst+":"+strconv.Itoa(port)] = true
		}
	}
	res.Edges = len(k.st.Edges)
	var out []Finding
	raise := func(f Finding) {
		if _, done := k.st.Reported[f.ID]; done || len(out) >= k8sFindingMax {
			return
		}
		k.st.Reported[f.ID] = f.Time
		out = append(out, f)
	}
	keys := make([]string, 0, len(fan))
	for s := range fan {
		keys = append(keys, s)
	}
	sort.Strings(keys)
	for _, src := range keys { // fan-out first, so the cap never hides it behind single edges
		if len(fan[src]) < k8sFanoutAt {
			continue
		}
		var last time.Time
		var node string
		for _, e := range denied {
			if e.Source == src && e.LastSeen.After(last) {
				last, node = e.LastSeen, e.Node
			}
		}
		raise(Finding{ID: "k8s-fanout:" + hashID("", src+last.Format("2006-01-02")), Time: last, Host: node, Rule: "k8s-hubble-denied-fanout", Severity: "medium",
			Description: fmt.Sprintf("%s was denied by network policy to %d different destinations", src, len(fan[src])), Tags: []string{"kubernetes", "hubble", "T1046"}, Destination: src})
	}
	keys = keys[:0]
	for key := range denied {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		e := denied[key]
		raise(Finding{ID: "k8s-deny:" + hashID("", key+e.LastSeen.Format("2006-01-02")), Time: e.LastSeen, Host: e.Node, Rule: "k8s-hubble-policy-denied", Severity: "low",
			Description: fmt.Sprintf("network policy denied %s -> %s %s/%d", e.Source, e.Destination, e.Protocol, e.Port), Tags: []string{"kubernetes", "hubble"}, Destination: e.Destination})
	}
	k.pruneReportedLocked()
	return res, out, k.saveLocked()
}

func (k *k8sStore) pruneReportedLocked() {
	if len(k.st.Reported) <= 4*k8sEdgeMax {
		return
	}
	ids := make([]string, 0, len(k.st.Reported))
	for id := range k.st.Reported {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return k.st.Reported[ids[i]].Before(k.st.Reported[ids[j]]) })
	for _, id := range ids[:len(ids)/2] {
		delete(k.st.Reported, id)
	}
}

type kubeObject struct {
	Kind     string       `json:"kind"`
	Items    []kubeObject `json:"items"`
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		NodeName string `json:"nodeName"`
	} `json:"spec"`
	Status struct {
		Phase      string `json:"phase"`
		NodeName   string `json:"nodeName"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		PrintableStatus string `json:"printableStatus"`
	} `json:"status"`
	// Event fields.
	InvolvedObject struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"involvedObject"`
	Reason        string    `json:"reason"`
	Message       string    `json:"message"`
	Type          string    `json:"type"`
	LastTimestamp time.Time `json:"lastTimestamp"`
	EventTime     time.Time `json:"eventTime"`
}

// InventoryResult is what one inventory import did.
type InventoryResult struct {
	Nodes    int `json:"nodes"`
	Pods     int `json:"pods"`
	VMs      int `json:"vms"`
	VMEvents int `json:"vm_events"`
	Ignored  int `json:"ignored"`
	Findings int `json:"findings"`
}

// importInventory reads a `kubectl get nodes,pods,vm,vmi,events -A -o json` document (a List, or one object). A
// kind of asset present in the import replaces what was stored for that kind; VM events are added.
func (k *k8sStore) importInventory(b []byte, now time.Time) (InventoryResult, []Finding, error) {
	var res InventoryResult
	var root kubeObject
	if err := json.Unmarshal(b, &root); err != nil || root.Kind == "" {
		return res, nil, errors.New("not a kubectl JSON object or list")
	}
	items := []kubeObject{root}
	if strings.HasSuffix(root.Kind, "List") {
		items = root.Items
	}
	assets := map[string]K8sAsset{}
	kinds := map[string]bool{}
	var events []K8sVMEvent
	for _, o := range items {
		name, ns := k8sClip(o.Metadata.Name), k8sClip(o.Metadata.Namespace)
		a := K8sAsset{Namespace: ns, Name: name}
		switch o.Kind {
		case "Node":
			a.Kind, a.Node, a.Phase = "node", name, "NotReady"
			for _, c := range o.Status.Conditions {
				if c.Type == "Ready" && c.Status == "True" {
					a.Phase = "Ready"
				}
			}
		case "Pod":
			a.Kind, a.Node, a.Phase = "pod", k8sClip(o.Spec.NodeName), k8sClip(o.Status.Phase)
		case "VirtualMachineInstance":
			a.Kind, a.Node, a.Phase = "vm", k8sClip(o.Status.NodeName), k8sClip(o.Status.Phase)
		case "VirtualMachine":
			a.Kind, a.Phase = "vm", k8sClip(o.Status.PrintableStatus)
		case "Event":
			obj := o.InvolvedObject
			if (obj.Kind != "VirtualMachine" && obj.Kind != "VirtualMachineInstance") || obj.Name == "" {
				res.Ignored++
				continue
			}
			t := o.LastTimestamp
			if t.IsZero() {
				t = o.EventTime
			}
			if t.IsZero() {
				t = now
			}
			events = append(events, K8sVMEvent{Time: t.UTC(), Namespace: k8sClip(obj.Namespace), VM: k8sClip(obj.Name), Reason: k8sClip(o.Reason), Type: k8sClip(o.Type), Message: k8sClip(o.Message)})
			continue
		default:
			res.Ignored++
			continue
		}
		if name == "" {
			res.Ignored++
			continue
		}
		key := a.Kind + "|" + ns + "|" + name
		if _, ok := assets[key]; ok && o.Kind == "VirtualMachine" {
			continue // the running instance says more (node, phase) than the VM object
		}
		kinds[a.Kind] = true
		assets[key] = a
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, a := range k.st.Assets {
		if kinds[a.Kind] {
			delete(k.st.Assets, key)
		}
	}
	for key, a := range assets {
		if len(k.st.Assets) >= k8sAssetMax {
			res.Ignored++
			continue
		}
		k.st.Assets[key] = a
		switch a.Kind {
		case "node":
			res.Nodes++
		case "pod":
			res.Pods++
		case "vm":
			res.VMs++
		}
	}
	var out []Finding
	raise := func(f Finding) {
		if _, done := k.st.Reported[f.ID]; !done && len(out) < k8sFindingMax {
			k.st.Reported[f.ID] = f.Time
			out = append(out, f)
		}
	}
	seen := map[K8sVMEvent]bool{}
	for _, e := range k.st.Events {
		seen[e] = true
	}
	for _, e := range events {
		if !seen[e] {
			seen[e] = true
			k.st.Events = append(k.st.Events, e)
			res.VMEvents++
		}
		if e.Type == "Warning" {
			raise(Finding{ID: "k8s-vmev:" + hashID("", e.Namespace+"/"+e.VM+e.Reason+e.Time.Format(time.RFC3339)), Time: e.Time, Host: e.VM, Rule: "k8s-kubevirt-vm-warning", Severity: "low",
				Description: fmt.Sprintf("KubeVirt warning for %s/%s: %s %s", e.Namespace, e.VM, e.Reason, e.Message), Tags: []string{"kubernetes", "kubevirt"}})
		}
	}
	for _, a := range assets {
		if a.Kind == "vm" && (a.Phase == "Failed" || a.Phase == "CrashLoopBackOff") {
			raise(Finding{ID: "k8s-vmfail:" + hashID("", a.Namespace+"/"+a.Name+now.Format("2006-01-02")), Time: now.UTC(), Host: a.Name, Rule: "k8s-kubevirt-vm-failed", Severity: "medium",
				Description: fmt.Sprintf("KubeVirt VM %s/%s is in state %s", a.Namespace, a.Name, a.Phase), Tags: []string{"kubernetes", "kubevirt"}})
		}
	}
	sort.SliceStable(k.st.Events, func(i, j int) bool { return k.st.Events[i].Time.Before(k.st.Events[j].Time) })
	if n := len(k.st.Events); n > k8sEventMax {
		k.st.Events = append([]K8sVMEvent(nil), k.st.Events[n-k8sEventMax:]...)
	}
	k.pruneReportedLocked()
	return res, out, k.saveLocked()
}

func (k *k8sStore) edges(deniedOnly bool, limit int) []K8sEdge {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := []K8sEdge{}
	for _, e := range k.st.Edges {
		if !deniedOnly || e.Denied > 0 {
			out = append(out, *e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Denied != b.Denied {
			return a.Denied > b.Denied
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Destination != b.Destination {
			return a.Destination < b.Destination
		}
		return a.Port < b.Port
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// assets lists the inventory and the recorded VM events.
func (k *k8sStore) assets(kind string) ([]K8sAsset, []K8sVMEvent) {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := []K8sAsset{}
	for _, a := range k.st.Assets {
		if kind == "" || a.Kind == kind {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out, append([]K8sVMEvent{}, k.st.Events...)
}
