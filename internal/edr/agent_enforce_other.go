// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

//go:build !linux || !kavachbpf

package edr

import (
	"context"
	"errors"
)

// AgentEnforcer is not available in this build.
type AgentEnforcer struct{}

// StartAgentEnforcer is not available in this build: kernel enforcement needs Linux and -tags kavachbpf.
func StartAgentEnforcer(context.Context, *Scanner, AgentEnforceOptions) (*AgentEnforcer, error) {
	return nil, errors.New("kernel enforcement needs a Linux build with -tags kavachbpf")
}

// DetachAgentEnforcer is not available in this build.
func DetachAgentEnforcer() (bool, error) {
	return false, errors.New("kernel enforcement needs a Linux build with -tags kavachbpf")
}

func (*AgentEnforcer) Mode() string                    { return "off" }
func (*AgentEnforcer) Persists() bool                  { return false }
func (*AgentEnforcer) Close()                          {}
func (*AgentEnforcer) member(int, string, int, string) {}
