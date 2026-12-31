// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"os"
	"strings"
)

// demoDataEnv turns on the built-in sample rows: invented indicators, actors, rules and the finance, sector,
// deception, exposure, ITSM, BAS and eBPF examples. Without it those surfaces hold only what was observed,
// ingested or added by an operator, so nothing invented is shown as this installation's data.
const demoDataEnv = "KAVACH_DEMO_DATA"

const demoDataOffNote = "not configured: no data has been collected or ingested (" + demoDataEnv + "=1 shows sample data)"

func demoDataEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(demoDataEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func init() {
	if demoDataEnabled() {
		loadDemoData()
	}
}

// loadDemoData fills the stores with the sample rows. Package variables are initialised before any init, so
// the stores exist by now.
func loadDemoData() {
	iocMu.Lock()
	iocs = defaultIOCs()
	iocMu.Unlock()
	owMu.Lock()
	actors, intelIOC = defaultActors(), defaultIntelIndicators()
	owMu.Unlock()
	worldMu.Lock()
	customRules = defaultCustomRules()
	worldMu.Unlock()
	seedFinanceDemo()
	seedSectorDemo()
	seedEBPFDemoEvents()
}
