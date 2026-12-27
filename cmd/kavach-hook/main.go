// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

// Command kavach-hook is run by an AI coding agent's hooks to report a tool call to the Kavach host agent. See
// docs/agent-tool-events.md.
package main

import (
	"os"

	"github.com/zyvorai/zyvor-kavach/internal/agenthook"
)

func main() { agenthook.Main(os.Args[1:]) }
