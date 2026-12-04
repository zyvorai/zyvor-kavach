// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

package edr

import (
	"context"
	"testing"
)

func TestEnqueueAllStopsOnCancel(t *testing.T) {
	q := Queue{Dir: t.TempDir(), Limit: 10}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := enqueueAll(ctx, q, []Event{{Host: "h", PID: 1}, {Host: "h", PID: 2}}); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Pending(); err != nil || n != 0 {
		t.Fatalf("queued %d after cancel (err %v)", n, err)
	}
}
