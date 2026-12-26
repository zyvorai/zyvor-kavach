// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// India-focused finance observation signals.
// Detects common UPI, IMPS, NEFT/RTGS and banking-app log patterns
// from operator-supplied events or findings. Observation-only.

func RegisterIndiaFinance(mux *http.ServeMux, token string, store *Store) {
	mux.HandleFunc("GET /v1/finance/india/mapping", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		writeJSON(w, map[string]any{"references": indiaReferences, "note": indiaMappingNote})
	})
	mux.HandleFunc("GET /v1/finance/india", func(w http.ResponseWriter, r *http.Request) {
		if !requireAuth(w, r, token) {
			return
		}
		var signals []map[string]any
		for _, f := range store.List() {
			if isIndiaFinance(f) {
				signals = append(signals, map[string]any{
					"id":          f.ID,
					"time":        f.Time,
					"host":        f.Host,
					"rule":        f.Rule,
					"severity":    f.Severity,
					"description": f.Description,
				})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"region":  "india",
			"signals": len(signals),
			"recent":  signals[:min(40, len(signals))],
			"note":    "observation-only; patterns from logs the operator supplies. Never freezes or moves money.",
			"time":    time.Now().UTC(),
		})
	})
}

var indiaFinanceWords = regexp.MustCompile(`(?i)(^|[^a-z])(upi|imps|neft|rtgs|nach|rbi|irdai|gst|ifsc|npci)([^a-z]|$)`)

// IndiaReference relates a public Indian publication to rules that observe something it is concerned with. It is a
// reading aid: it does not say a control is met, and no clause is quoted or assessed.
type IndiaReference struct {
	Publisher string   `json:"publisher"`
	Title     string   `json:"title"`
	Date      string   `json:"date"`
	Source    string   `json:"source"`
	Theme     string   `json:"theme"`
	Rules     []string `json:"rules"`
}

const indiaMappingNote = "Informational only. Not a compliance assessment, certification or legal advice; read the current text at the source."

var indiaReferences = []IndiaReference{
	{"Reserve Bank of India", "Master Direction on Digital Payment Security Controls (RBI/2020-21/74)", "2021-02-18", "https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12032",
		"security of digital payment channels and data", []string{"fin-in-payment-file-archive", "fin-in-payment-file-transfer", "fin-in-payment-file-inplace-edit", "fin-in-upi-vpa-harvest", "fin-in-sensitive-auth-data-search", "fin-in-ifsc-account-harvest", "fin-in-payment-table-dump", "fin-in-hsm-key-file-access", "fin-in-upi-psp-key-access"}},
	{"Reserve Bank of India", "Migration to .bank.in domain (RBI/2025-26/28)", "2025-04-22", "https://website.rbi.org.in/web/rbi/-/notifications/circular-migration-to-.bank.in-domain",
		"look-alike domains used against bank customers and staff", []string{"fin-in-lookalike-bank-domain", "fin-in-lookalike-payment-domain"}},
	{"IRDAI", "Information and Cyber Security Guidelines, 2023", "2023-04-24", "https://irdai.gov.in",
		"protection of insurer data and credentials", []string{"fin-in-payment-table-dump", "fin-in-sensitive-auth-data-search", "fin-in-ifsc-account-harvest"}},
}

func isIndiaFinance(f Finding) bool {
	// Whole words only: "occupied" is not UPI and "logstash" is not GST.
	return strings.HasPrefix(f.Rule, "fin-in-") || indiaFinanceWords.MatchString(f.Rule+" "+f.Description)
}
