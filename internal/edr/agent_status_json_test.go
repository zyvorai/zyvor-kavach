// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package edr

import (
	"encoding/json"
	"strings"
	"testing"
)

// An agent that never sent a heartbeat must not report a year-1 time.
func TestAgentStatusOmitsZeroLastSeen(t *testing.T) {
	b, err := json.Marshal(AgentStatus{Host: "h", State: "observed"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "last_seen") {
		t.Fatalf("zero last_seen serialised: %s", b)
	}
}
