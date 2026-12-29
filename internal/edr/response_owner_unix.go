// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
//go:build !windows

package edr

import (
	"os"
	"syscall"
)

func infoOwner(st os.FileInfo) (uint32, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return sys.Uid, true
}
