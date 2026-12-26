// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// Kubernetes / Cilium / KubeVirt observation summary.
// Aggregates findings and events that look like container or VM activity.
// Observation-only.

func RegisterK8sObservation(mux *http.ServeMux, token string, store *Store) {
	path := ""
	if store != nil {
		path = store.eventPath + ".k8s.json"
	}
	k := newK8sStore(path)
	registerK8sImports(mux, token, store, k)
	mux.HandleFunc("GET /v1/k8s/summary", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		var container, vm, policy int
		for _, f := range store.List() {
			s := strings.ToLower(f.Rule + " " + f.Description)
			if strings.Contains(s, "pod") || strings.Contains(s, "container") || strings.Contains(s, "k8s") || strings.Contains(s, "kubernetes") {
				container++
			}
			if strings.Contains(s, "kubevirt") || strings.Contains(s, "virtualmachine") || strings.Contains(s, "vm ") {
				vm++
			}
			if strings.Contains(s, "networkpolicy") || strings.Contains(s, "cilium") || strings.Contains(s, "hubble") {
				policy++
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"container_signals": container,
			"vm_signals":        vm,
			"policy_signals":    policy,
			"note":              "observation-only counts from existing findings. No live cluster calls.",
			"time":              time.Now().UTC(),
		})
	})
}

func registerK8sImports(mux *http.ServeMux, token string, store *Store, k *k8sStore) {
	body := func(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
		if !requireAuth(w, r, token) {
			return nil, false
		}
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, k8sImportMax))
		if err != nil || len(b) == 0 {
			http.Error(w, "empty or oversized body (limit 16 MiB)", http.StatusBadRequest)
			return nil, false
		}
		return b, true
	}
	record := func(fs []Finding) int {
		n := 0
		for _, f := range fs {
			store.mu.Lock()
			err := store.appendFindingLocked(f) // lifecycle, exceptions and SIEM export apply
			store.mu.Unlock()
			if err != nil {
				log.Printf("k8s: store finding: %v", err)
				continue
			}
			n++
		}
		return n
	}
	mux.HandleFunc("POST /v1/k8s/hubble", func(w http.ResponseWriter, r *http.Request) {
		b, ok := body(w, r)
		if !ok {
			return
		}
		flows, skipped, err := parseHubble(b)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, fs, err := k.importFlows(flows)
		res.Findings = record(fs)
		res.Skipped += skipped
		if err != nil {
			http.Error(w, "storage error", http.StatusInternalServerError)
			return
		}
		writeJSON(w, res)
	})
	mux.HandleFunc("POST /v1/k8s/inventory", func(w http.ResponseWriter, r *http.Request) {
		b, ok := body(w, r)
		if !ok {
			return
		}
		res, fs, err := k.importInventory(b, time.Now())
		res.Findings = record(fs)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, res)
	})
	mux.HandleFunc("GET /v1/k8s/flows", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		writeJSON(w, map[string]any{"edges": k.edges(r.URL.Query().Get("denied") == "1", 500)})
	})
	mux.HandleFunc("GET /v1/k8s/assets", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		kind := r.URL.Query().Get("kind")
		if kind != "" && kind != "node" && kind != "pod" && kind != "vm" {
			http.Error(w, "kind must be node, pod or vm", http.StatusBadRequest)
			return
		}
		assets, events := k.assets(kind)
		writeJSON(w, map[string]any{"assets": assets, "vm_events": events, "note": "from the last operator import; no live cluster calls"})
	})
}
