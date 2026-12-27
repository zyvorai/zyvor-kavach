// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build !unix

package edr

import "os"

func openNonblock(path string) (*os.File, error) { return os.Open(path) }

func sameOwner(string, os.FileInfo) bool { return true }
