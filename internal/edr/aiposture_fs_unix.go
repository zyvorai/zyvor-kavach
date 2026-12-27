// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build unix

package edr

import (
	"os"
	"syscall"
)

// openNonblock opens without waiting, so that a named pipe put where a file is expected cannot hang the agent.
func openNonblock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}

// sameOwner reports whether the file belongs to whoever owns dir.
func sameOwner(dir string, fi os.FileInfo) bool {
	d, err := os.Stat(dir)
	if err != nil {
		return false
	}
	a, ok1 := d.Sys().(*syscall.Stat_t)
	b, ok2 := fi.Sys().(*syscall.Stat_t)
	return ok1 && ok2 && a.Uid == b.Uid
}
