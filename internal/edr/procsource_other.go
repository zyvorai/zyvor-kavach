// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build !darwin && !windows

package edr

func nativePIDs() ([]int, error)             { return nil, errNoProcessSource }
func nativeGone(int) bool                    { return false }
func readNativeProcess(int) (Process, error) { return Process{}, errNoProcessSource }
