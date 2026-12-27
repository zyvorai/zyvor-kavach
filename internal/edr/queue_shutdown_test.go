// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package edr

import (
	"testing"
	"time"
)

// Writing what is left at shutdown is bounded in time.
func TestPersistStopsAtDeadline(t *testing.T) {
	q := Queue{Dir: t.TempDir(), Limit: 10}
	in := &intake{limit: 10, scanner: NewScanner(t.TempDir(), "h")}
	in.add(Event{Host: "h", PID: 1}, Event{Host: "h", PID: 2})
	if err := in.persist(q, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Pending(); err != nil || n != 0 || in.len() != 2 {
		t.Fatalf("wrote %d events past the deadline: %v", n, err)
	}
}
