# Platforms: Linux, macOS, Windows

Linux is the platform Kavach is built and evaluated on. The agent also reads processes on macOS and Windows, by polling, with far less than it does on Linux. There are no macOS or Windows releases, installers or services: you build the binary and run it yourself.

## What the agent does on each

| | Linux | macOS | Windows |
|---|---|---|---|
| Processes (path, arguments, parent, start) | `/proc` poll; eBPF opt-in | `sysctl` poll | user-mode snapshot poll |
| Short-lived processes | with eBPF | missed | missed |
| Other users' processes | as root | name, parent and user only unless root | only those the account may open |
| User id | yes | yes | no (`-1`) |
| Process exits, AI agent and MCP process detection, agent sessions (processes) | yes | yes | code is shared; not tested |
| Attributing an AI tool call to its agent process | yes | code is shared; not tested | code is shared; not tested |
| AI agent configuration posture (`-report-ai-posture`) | yes | yes (tested on fixtures only) | no |
| Agent session working directory and project | yes | no | no |
| Connections (`-report-connections`), libraries (`-report-modules`) | yes | no | no |
| Sensitive file opens in agent sessions | eBPF | no | no |
| File change watch (`-watch-files`) | yes | yes | yes |
| Persistence inventory | systemd, cron, OpenRC | launchd job files | none |
| Firewall, package, TLS and browser inventories | yes | not ported | not ported |
| Kernel enforcement (`-agent-enforce`) | opt-in (BPF LSM) | no | no |

## Rules

Content rules name an operating system. A process or file event from a macOS agent is matched against the `macos` and `any` rules, and one from a Windows agent against `windows` and `any`. Events from Linux agents carry no OS and are matched as before. Consequence: a rule labelled `linux` that would also make sense on macOS (some cloud and container command rules) is not applied there until it is relabelled. The built-in heuristics, indicators, IOA patterns and custom rules have no OS label and apply everywhere. Upgrade the server first: an older server ignores the OS and matches every rule.

## Evidence

- **macOS, real hardware:** one Apple silicon Mac (macOS 27.4), agent unprivileged, server on loopback, about two minutes. Processes of the running user had path, arguments and executable hash; other users' had name and parent only. A file change under a watched directory arrived, and process exits, AI agent processes and agent session activity were reported. The agent used about 1.6 s of CPU over 75 s and 42 MB of memory with about 680 processes. In one 90 s window on a developer machine, three keychain rules fired on `gh` reading its own token with `security`: expect that kind of noise, and it has not been measured further.
- **Not run on a real Mac:** the agent as root or under launchd, Intel Macs, older macOS releases, agent tool-call hooks end to end.
- **macOS and Windows in CI:** the `macos` job runs the whole test suite; the `windows` job builds everything and runs a few tests, including an agent that delivers a child process to a server. A CI runner is not a real workstation.
- **Windows, real hardware:** never run.
- **Detection quality on macOS or Windows:** not measured at all. Rules passing their own samples says nothing about misses or false alarms.

## What a real macOS sensor needs

Polling misses short-lived processes and sees no file opens. Apple's Endpoint Security framework gives process, file and authorisation events. It needs an entitlement Apple grants on request, a signed and notarised system extension (Developer ID), user or MDM approval, and code in Swift, C or cgo. Connections need a Network Extension. Rough estimate, not a plan: 2 to 4 engineer-months for observation, after the entitlement is granted.

## What a real Windows agent needs

The snapshot poll is a demonstration that the pipeline works on Windows. It is not endpoint protection.

**Stage 1, user mode, observation.**
- Events from ETW kernel providers (process, image load, file, registry, network, DNS), plus the Security and PowerShell event logs and AMSI for script content. This needs a real-time ETW consumer with loss accounting, and mapping to the existing event types.
- A Windows service with a restricted install directory and ACLs on its queue and token, an MSI installer, upgrades and uninstall.
- Authenticode code signing for the binaries and installer (a certificate from a public CA, with the key in hardware or a signing service).
- Testing the `windows` rules against real telemetry: field formats (paths, quoting, parent) decide whether they match.

**Stage 2, kernel driver, needed only to refuse actions and resist an administrator.**
- Process and image callbacks (`PsSetCreateProcessNotifyRoutineEx`), a file system minifilter, registry callbacks, the Windows Filtering Platform for network, object callbacks to protect the agent.
- Signing through Microsoft's Hardware Dev Center (an EV certificate and attestation or WHQL signing). Running as a protected anti-malware process needs an early-launch driver and membership of the Microsoft Virus Initiative.
- Driver testing across Windows releases: a driver fault stops the machine. Check Microsoft's current direction for endpoint security outside the kernel before starting.

| Piece | Rough effort (one experienced Windows engineer; an estimate, not a commitment) |
|---|---|
| ETW consumer and event mapping | 6 to 10 weeks |
| Service, installer, signing, upgrades | 3 to 4 weeks |
| Rule validation and false-alarm work | 4 weeks or more, continuing |
| Kernel driver with refusal, signed and tested | 6 to 9 months, plus certificate and programme lead time |
