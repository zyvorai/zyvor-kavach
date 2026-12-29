// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
//go:build linux

package edr

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// killProcess ends exactly the process that was seen: same pid and same start time. The pidfd is taken first, so the
// checks and the signal are about one process even if the pid is reused in between. It needs Linux 5.3 or later.
func killProcess(pid int, start string, protect []string) error {
	if start == "" {
		return errors.New("no start time: a pid alone does not name a process")
	}
	if pid <= 1 {
		return errors.New("pid 1 and below are never killed")
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("open process %d: %w", pid, err)
	}
	defer unix.Close(fd)
	p, err := readProcess("/proc", pid)
	if err != nil {
		return fmt.Errorf("process %d cannot be read: %w", pid, err)
	}
	if p.Start != start {
		return fmt.Errorf("process %d is not the one that was seen: it started at a different time", pid)
	}
	if err := protectedProcess("/proc", pid, os.Getpid(), protect); err != nil {
		return err
	}
	if err := unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0); err != nil {
		return fmt.Errorf("signal process %d: %w", pid, err)
	}
	return nil
}
