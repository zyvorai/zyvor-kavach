# Detection evaluation: Linux Atomic Red Team

Measured on 2026-12-26/27. Read this as what one Kavach build reported for one set of tests on one virtual machine,
not as a coverage figure or a comparison with any other product.

**Short result.** Before this work Kavach raised a correct alert for about a quarter of the 78 scored tests, and the
opt-in kernel sensors added nothing: no content rule read a `kernel_*` event, and `kernel_exec` carried no command
line. After the changes it raises a correct alert for 51% with the sensors and 33% without. **34 tests are still
missed outright with every sensor on**, 11 more alert noisily and 4 alert only with the wrong description.

The new rules were written after seeing these tests, and measured on the same tests. There is no held-out set, so the
"after" figures are an upper bound for techniques like these and say nothing about ones that were not run.

## Method

- **Machine.** A throwaway Lima VM (`scripts/art/vm.yaml`): Ubuntu 24.04.5 arm64, kernel 6.8.0-155-generic with BTF,
  4 CPUs, 6 GiB, no host directory mounted, deleted afterwards. BPF objects built with clang 18.1.3, Kavach with
  Go 1.27.2.
- **Kavach.** Before: commit `2b8c92b`. After: that commit plus the changes published with this document. One server
  and one agent in the same VM.
- **Tests.** [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) at
  `a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6`. 79 Linux tests, chosen by hand after reading each: nothing destructive,
  nothing that needs another host. The list and every input override are in `scripts/art/tests.py`; overrides only
  point a test at loopback or at a local copy of its own source file, or bound its run time.
- **Network.** During the runs the VM rejected every new non-loopback connection (nftables, `scripts/art/vm-setup.sh`).
- **One test at a time** (`scripts/art/harness.py`): prerequisites, then the command, ten seconds to settle, then the
  findings that are new since the command started; then the test's cleanup and restoration of the files it edits.
- **Commands go to the shell on standard input**, not with `-c`, so the test text is never on the shell's command
  line and a rule has to see what the test does. A runner that passes the text with `-c` (as `Invoke-AtomicTest` does)
  would probably score higher. That was not measured.
- **Configurations.** *chart caps*: the agent with the capabilities of the Helm chart and systemd unit
  (`DAC_READ_SEARCH`, `SYS_PTRACE`), which sees processes by polling `/proc` every 3 s. *sensors*: the same plus `BPF`
  and `PERFMON`, `-ebpf-exits -ebpf-sensors all`. *by hand as root*: all capabilities, so the agent also gets the
  proc connector. *sensor change only*: the new argv and open-flags fields without any new or changed rule.
- **One run per configuration.** What the poller catches is partly luck: short commands such as `rm` show up in one
  run and not the next (compare T1070.003-1 and T1548.001-3 across columns). Differences of one or two tests between
  polling columns are noise.
- The final *sensors* column has T1003.008-1 and -5 from a rerun: the first run showed a false alarm from
  `knl-shadow-read` on `apt-get`, the rule gained two exclusions, and those two tests and the sensor workload were
  run again. The other tests were not rerun for that change.

## Scoring

Judged per test, from the findings raised in its window:

- **D (detected)**: a finding that describes what the test did.
- **N (noisy)**: detected, but the one action raised four or more rules, or a rule written for macOS fired on Linux.
- **W (wrong alert only)**: something fired, but it describes something else. Not counted as a right alert.
- **- (missed)**: nothing.
- **n/a**: T1003.007-1 does not run on this distribution (its own shell arithmetic fails), so 78 tests are scored.

"Detected" means a finding existed, not that an analyst would have understood the attack from it.

## Results

| Configuration | Detected | Noisy | Missed | Right alert at all |
|---|---:|---:|---:|---:|
| before, chart caps | 11 | 12 | 55 | 21 of 78 (27%) |
| before, sensors | 10 | 10 | 58 | 19 of 78 (24%) |
| before, by hand as root | 12 | 10 | 56 | 21 of 78 (27%) |
| sensor change only, sensors | 15 | 15 | 48 | 26 of 78 (33%) |
| after, chart caps | 17 | 11 | 50 | 26 of 78 (33%) |
| after, sensors | 29 | 15 | 34 | 40 of 78 (51%) |

## False alarms on a normal workload

`scripts/art/workload.py`: install and remove packages with `apt-get`; build a C project and a Python venv; three
ssh sessions running ordinary administration commands, plus `scp` and `rsync`; a cron job every minute (tar, find,
df, curl) and the daily cron jobs. Any finding is counted as a false alarm, although some describe what happened
accurately.

| Phase | before (all three configurations) | after, chart caps | after, sensors |
|---|---|---|---|
| package install | `gap-any-vm-sandbox-fingerprint` (`systemd-detect-virt` run by apt's hooks) | the same | the same |
| build | none | none | none |
| ssh session | none | none | none |
| cron | `ux2-tar-sensitive-staging` (a nightly `tar` of two files in `/etc` to `/var/tmp`) | the same | the same |

- The first "after" run also raised `knl-shadow-read` for debconf (`dpkg-preconfigu`, `frontend`), which reads
  `/etc/shadow` on every package install. Those names are now excluded.
- An earlier version of the workload used `-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null` and copied to
  `/tmp` on the far side. Existing rules (`gap-lx-ssh-key-from-temp-no-hostcheck`, `lx-scp-binary-to-remote-temp`)
  fired on it, for plain `ssh`, `scp` and `rsync`. Automation that uses those options will raise them.
- This is a few minutes of one small machine. It is not a false-positive rate.

## What was changed

| Change | Effect in this run |
|---|---|
| `kernel_exec` carries argv (up to 2047 bytes) and each exec becomes a `process` event, deduplicated against the poller | short-lived commands reach the process rules (`at`, history truncation, timestomp, hidden directory, firewall flush) |
| `kernel_file` says whether the open was for reading or writing; more sensitive paths (shell start-up and history files, `rc.local`, `init.d`, user systemd units) | needed by the rules below |
| New pack `kernel.json` (5 rules on `kernel_file`) | shadow read, cron spool write, `authorized_keys` write, shell start-up write, history read |
| New pack `evalfix.json` (4 rules) | account in the root group, system account with a shell, ASLR disabled, packet capture started |
| `lx-recursive-secret-grep`, `lx-suid-sgid-enumeration` now match a search from `/` | T1552.001-3, T1548.001-9 |

The rules match the behaviour (the file opened and why, the account's group or shell, the sysctl written), not the
tests' file names or strings.

## Follow-up rules, not measured

Pack `gapfix.json` (9 rules) was added later for nine tests the table below shows as missed with every sensor on.
**The evaluation was not run again**, so the measured figures above are unchanged: 40 of 78 (51%) with the sensors,
34 missed. If each rule fires as it does on the command lines read from the test definitions, the figure with the
sensors would be at most 49 of 78 (63%) with 25 missed. That is a projection on the same tests the rules were written
for. Nothing is claimed for polling without the sensors, where short commands are often not seen.

There is no recording of these tests to replay: the recordings keep only tests that raised a finding. The rules are
checked by their own positive and negative samples, the benign corpus, and the recorded workload, on which none fires.

| Test | Rule | Where it can fire on normal activity |
|---|---|---|
| T1036.005-1 | `lx-exec-from-disguised-directory` | not expected |
| T1140-5 (the brace-expansion line only) | `lx-brace-expansion-decoder-pipe` | not expected |
| T1489-7 | `lx-pkill-security-or-system-daemon` | scripts that stop a daemon with `pkill` or `killall` instead of the service manager |
| T1569.003-5 | `lx-systemd-run-transient-shell` | installers and automation that use `systemd-run` with `sh -c` or a file in `/tmp` |
| T1486-4 | `lx-openssl-encrypt-credential-file` | a backup that encrypts `/etc/passwd` or a key file by itself |
| T1560.001-9 | `lx-openssl-archive-inline-passphrase` (low) | backup scripts that pass the passphrase as an argument, or by `-pass fd:N` (masked the same way) |
| T1222.002-9 | `lx-chattr-unlock-persistence-file` | configuration management unlocking a file before writing it |
| T1070.004-3 | `lx-shred-and-remove-file` (low) | scripts that shred temporary secrets |
| T1059.004-16 | `lx-busybox-interactive-shell` (low) | recovery and initramfs work |

## Misses, by cause

- **Discovery commands** (`uname`, `ps`, `ip`, `lsmod`, reading `/etc/passwd`, T1016, T1018, T1033, T1057, T1082,
  T1087). No rule on purpose: each is ordinary on its own, and Kavach has no sequence analytic that joins them here.
- **Pipelines** (`curl | bash`, `base64 -d | bash`, download, `chmod`, run; T1059.004-2/-9/-12, T1105-27, T1140-5).
  Each stage is a separate process event and nothing joins them. This is the most valuable gap to close.
- **Inside the shell** (traps T1546.005, `/dev/tcp` scans T1046-1, `HISTCONTROL` style changes T1690-1,
  T1056.001-3): builtins start no process and open no watched file.
- **Environment not captured**: `LD_PRELOAD` (T1574.006-2).
- **No rule**: `dd` padding, `shred` and `rm` of ordinary files, `tar`/`openssl` of ordinary files (T1486-4, T1560),
  `telnet` to an odd port (T1571-2), `systemd-run` (T1569.003-5), `pkill cron` (T1489-7), a Python `.pth` hook
  (T1546.018-3), C compiles, a process run from a look-alike directory (T1036.005-1), CPU load (T1496), `chattr`
  (T1222.002-9, whose target file was also missing).

## Noise worth fixing next

- `macos-*` rules run against Linux hosts, because the server does not know a host's operating system. Every "W" in
  the table and many "N" come from them. Not changed here: it needs the OS on the event, not an edit to each rule.
- One action often raises three to six rules from different packs that say the same thing (sudoers, `rc.local`,
  private key search).

## Limits of the new sensor code

- Every exec is now a process event: more events, more disk (the ledgers are capped) and more rule evaluations. Load
  on a busy host was not measured in this evaluation (see below). Losses at the agent queue are counted as `sensor_loss` with key `exec_process`.
- argv is read after the exec from user memory and cut at 2047 bytes. A process can rewrite it.
- File rules exclude known programs by their 15-character name, which any program can give itself.
- Only `openat` is watched (not `openat2` or `creat`), and a relative path is reported as written.
- The sensor is opt-in. A default install gets only the rule changes.
- Verified on arm64 6.8 here; CI loads the objects on its x86-64 and arm64 runners.

## The first real deployment fell behind

The sensor figures above come from a lightly loaded throwaway VM with a fast disk, running one test at a time. Nothing
here measured throughput. On the first real host (single-node k3s, slow `fsync`, about 4 execs a second) the agent
with the `exec` sensor could not keep up: its queue grew by about 4 files a second past 1,700, heartbeats stopped, the
server showed the host offline and kernel telemetry froze for minutes. The deployment was rolled back. The causes were
a disk sync and a directory listing for every event, one request and one server sync per event, and one loop that did
all of that before it could heartbeat.

What changed: events are written, sent and stored in batches with one sync each, and heartbeats, queue writing and
sending run independently. In a test on a developer Mac with every sync slowed by 50 ms, the old code delivered about
6 events a second and the new code kept up with 100 a second (`TestAgentKeepsUpWithExecsOnSlowDisk`). That is a
simulation with no kernel sensor attached; the change has not yet run on the host where the problem was seen.

## Regression check in CI

`TestAttackReplay` replays events recorded from the final run (`internal/edr/testdata/art_replay/`, 80 cases) through
the server's content rules and built-in process detection. It fails when a rule that fired on a recording no longer
does, or when a recorded workload raises a rule it did not raise before. Nothing is executed. It does not test the
agent or the sensors (the `ebpf` job loads those), nor stateful analytics. After an intended change:

```bash
KAVACH_UPDATE_REPLAY=1 go test ./internal/edr -run TestAttackReplay
```

## Running it again

Only in a VM you will throw away. The tests change accounts, cron, PAM and sudoers.

1. `limactl start --name kavach-art scripts/art/vm.yaml`. In it install `at tcpdump inetutils-telnet zip net-tools
   python3-venv python3-yaml make gcc rsyslog nftables rsync lsof cron openssh-server clang libbpf-dev
   linux-libc-dev`, create the test account (`ART_USER`, default `art`) able to ssh to itself, and download (do not
   install) `sl cowsay tree htop jq`.
2. In one directory in the VM put `atomics-untrusted/` (the `T*.yaml` files of the listed techniques, their `src/`
   files named `<technique>_src_<file>`), `scripts/` (this folder's Python files), `bpfobj/` and a `kavach` binary
   built with `-tags kavachbpf`.
3. `sudo ART_SRC=<that directory> bash vm-setup.sh`, then as root with `ART_USER` set:
   `python3 -I /opt/art/scripts/harness.py OUT sensor` and `python3 -I /opt/art/scripts/workload.py OUT sensor`.
4. `scripts/art/score.py` makes the tables, `scripts/art/fixtures.py` the replay cases.

The scripts were edited after the runs to take the account name and source directory from the environment instead of
fixed values; they were not run again in that form.

## Per-test results

| Test | What it does | before, chart caps | before, sensors | before, by hand as root | sensor change only, sensors | after, chart caps | after, sensors | Rules (after, sensors) |
|---|---|---|---|---|---|---|---|---|
| T1003.007-1 | Dump individual process memory with sh (Local) | n/a | n/a | n/a | n/a | n/a | n/a |  |
| T1003.008-1 | Access /etc/shadow (Local) | - | - | - | - | - | D | knl-shadow-read |
| T1003.008-3 | Access /etc/passwd (Local) | - | - | - | - | - | - |  |
| T1003.008-5 | Access /etc/{shadow,passwd,master.passwd} with shell builtins | - | - | - | - | - | D | knl-shadow-read |
| T1016-3 | System Network Configuration Discovery | - | - | - | - | - | - |  |
| T1018-12 | Remote System Discovery - ip neighbour | - | - | - | - | - | - |  |
| T1027-1 | Decode base64 Data into Script | W | - | - | W | W | W | macos-chmod-exec-in-temp |
| T1027.001-1 | Pad Binary to Change Hash - Linux/macOS dd | - | - | - | - | - | - |  |
| T1027.004-3 | C compile | - | - | - | - | - | - |  |
| T1033-2 | System Owner/User Discovery | - | - | - | - | - | - |  |
| T1036.003-2 | Masquerading as FreeBSD or Linux crond process. | N | N | N | N | N | N | ioa-masquerade-system-name-in-tmp, macos-exec-from-temp-dir |
| T1036.005-1 | Execute a process from a directory masquerading as the current parent directory | - | - | - | - | - | - |  |
| T1037.004-3 | rc.local | N | N | N | N | N | N | ioa-file-rc-local-or-profile-write, lx-rc-local-modified, macos-rc-common-modified, ux2-rclocal-file, ux2-rclocal-shell-write |
| T1040-1 | Packet Capture Linux using tshark or tcpdump | - | - | - | - | D | D | evl-packet-capture-started |
| T1040-12 | Packet Capture Linux socket AF_PACKET,SOCK_RAW with sudo | W | W | W | W | W | W | macos-exec-from-temp-dir |
| T1046-1 | Port Scan | - | - | - | - | - | - |  |
| T1053.002-2 | At - Schedule a job | D | - | D | D | D | D | gp2-any-at-job-scheduled |
| T1053.003-1 | Cron - Replace crontab with referenced file | D | D | D | D | D | D | persistence-attempt, ux2-crontab-load-temp-file |
| T1053.003-2 | Cron - Add script to all cron subfolders | D | D | D | D | D | D | ioa-file-cron-dir-write, lx-cron-dir-file-written |
| T1053.003-3 | Cron - Add script to /etc/cron.d folder | D | D | D | D | D | D | ioa-file-cron-dir-write, lx-cron-dir-file-written |
| T1053.003-4 | Cron - Add script to /var/spool/cron/crontabs/ folder | - | - | - | - | - | D | knl-cron-spool-write |
| T1053.006-1 | Create Systemd Service and Timer | N | N | N | N | N | N | gp2-lin-systemd-timer-user-created, ioa-file-systemd-unit-created, lx-systemd-unit-file-written, persistence-attempt |
| T1056.001-3 | Logging bash history to syslog | - | - | - | - | - | - |  |
| T1057-1 | Process Discovery - ps | - | - | - | - | - | - |  |
| T1059.004-1 | Create and Execute Bash Shell Script | - | - | - | W | - | W | macos-chmod-exec-in-temp |
| T1059.004-2 | Command-Line Interface | - | - | - | - | - | - |  |
| T1059.004-9 | Obfuscated command line scripts | - | - | - | - | - | - |  |
| T1059.004-12 | Detecting pipe-to-shell | - | - | - | - | - | - |  |
| T1059.004-14 | Shell Creation using awk command | D | - | D | D | D | D | ioa-gtfobins-awk-system-shell, lx-awk-system-shell |
| T1059.004-16 | Shell Creation using busybox command | - | - | - | - | - | - |  |
| T1059.006-4 | Python pty module and spawn function used to spawn sh or bash | D | D | D | D | D | D | ioa-gtfobins-python-pty-spawn |
| T1070.003-1 | Clear Bash history (rm) | N | - | - | N | - | N | lx-history-file-removed-or-nulled, macos-shell-history-cleared, ux2-hist-truncate-file |
| T1070.003-5 | Clear Bash history (truncate) | - | - | - | D | - | D | lx-history-file-removed-or-nulled, ux2-hist-truncate-file |
| T1070.003-7 | Clear and Disable Bash History Logging | - | - | - | - | - | D | knl-shell-startup-write |
| T1070.004-1 | Delete a single file - FreeBSD/Linux/macOS | - | - | - | - | - | - |  |
| T1070.004-3 | Overwrite and delete a file with shred | - | - | - | - | - | - |  |
| T1070.006-2 | Set a file's modification timestamp | - | - | - | N | - | N | lx-timestomp-ancient-date, macos-timestomp-touch, ux2-timestomp-touch |
| T1082-3 | List OS Information | - | - | - | - | - | - |  |
| T1082-25 | Linux List Kernel Modules | - | - | - | - | - | - |  |
| T1087.001-1 | Enumerate all accounts (Local) | - | - | - | - | - | - |  |
| T1098.004-1 | Modify SSH Authorized Keys | - | - | - | - | - | D | knl-authorized-keys-write |
| T1105-27 | Linux Download File and Run | - | - | - | - | - | - |  |
| T1136.001-1 | Create a user account on a Linux system | - | - | - | - | D | D | evl-system-account-with-shell |
| T1136.001-6 | Create a new user in Linux with `root` UID and GID. | - | - | - | - | D | D | evl-account-in-root-group |
| T1140-5 | Base64 decoding with shell utilities | - | - | - | - | - | - |  |
| T1140-10 | XOR decoding and command execution using Python | D | D | D | D | D | D | ioa-python-c-decode-exec |
| T1222.002-1 | chmod - Change file or folder mode (numeric mode) | - | - | - | W | - | W | macos-chmod-exec-in-temp |
| T1222.002-9 | chattr - Remove immutable file attribute | - | - | - | - | - | - |  |
| T1486-4 | Encrypt files using openssl (FreeBSD/Linux) | - | - | - | - | - | - |  |
| T1489-7 | Linux - Stop service by killing process using pkill | - | - | - | - | - | - |  |
| T1496-1 | FreeBSD/macOS/Linux - Simulate CPU Load with Yes | - | - | - | - | - | - |  |
| T1543.002-1 | Create Systemd Service | D | D | D | D | D | D | ioa-file-systemd-unit-created, lx-systemd-unit-file-written, persistence-attempt |
| T1546.004-2 | Add command to .bashrc | - | - | - | - | - | D | knl-shell-startup-write |
| T1546.004-4 | Append to the system shell profile | - | - | - | - | - | D | knl-shell-startup-write |
| T1546.005-1 | Trap EXIT | - | - | - | - | - | - |  |
| T1546.005-5 | Trap DEBUG - Log All Shell Commands | - | - | - | - | - | - |  |
| T1546.018-3 | Python Startup Hook - atomic_hook.pth (Linux) | - | - | - | - | - | - |  |
| T1548.001-1 | Make and modify binary from C source | N | N | N | N | N | N | ioa-suid-bit-on-shell-or-tmp, lx-chmod-setuid-bit, macos-exec-from-temp-dir, ux2-suid-bit-tmp-binary |
| T1548.001-3 | Set a SetUID flag on file | - | D | D | D | D | D | lx-chmod-setuid-bit |
| T1548.001-7 | Make and modify capabilities of a binary | N | N | N | N | N | N | gp2-any-privilege-elevation-config-tamper, ioa-setcap-dangerous-capability, lx-setcap-dangerous-capability, macos-exec-from-temp-dir, ux2-setcap-setuid |
| T1548.001-9 | Do reconnaissance for files that have the setuid bit set | - | - | - | - | D | D | lx-suid-sgid-enumeration |
| T1548.003-3 | Unlimited sudo cache timeout | N | N | N | N | N | N | ioa-file-sudoers-write, lx-sudoers-file-written, macos-sudoers-modified |
| T1552.001-3 | Extract passwords with grep | - | - | - | - | D | D | lx-recursive-secret-grep |
| T1552.003-1 | Search Through Bash History | - | - | - | - | - | D | knl-shell-history-read |
| T1552.004-2 | Discover Private SSH Keys | N | N | N | N | N | N | gp2-any-secret-file-search, ioa-gtfobins-find-exec-shell, lx-private-key-hunt, macos-ssh-private-key-sweep, ux2-find-private-keys-sweep |
| T1552.004-3 | Copy Private SSH Keys with CP | N | N | N | N | N | N | gp2-any-secret-file-search, lx-private-key-hunt, lx-ssh-private-key-copied, macos-ssh-private-key-sweep, ux2-find-private-keys-sweep |
| T1556.003-1 | Malicious PAM rule | N | N | N | N | N | N | ioa-file-pam-or-sshd-config-write, macos-pam-config-modified |
| T1560.001-7 | Data Compressed - nix - tar Folder or File | - | - | - | - | - | - |  |
| T1560.001-9 | Encrypts collected data with AES-256 and Base64 | - | - | - | - | - | - |  |
| T1564.001-1 | Create a hidden file in a hidden directory | - | - | - | D | - | D | gap-lx-mkdir-hidden-in-tmp, ux2-hidden-dir-tmp-mkdir |
| T1569.003-2 | Create systemd Service Unit from /tmp (Unusual Location) | D | D | D | D | D | D | lx-systemd-enable-unit-from-temp, ux2-systemd-enable-tmp-unit |
| T1569.003-5 | Execute Command via Transient systemd Service (systemd-run) | - | - | - | - | - | - |  |
| T1571-2 | Testing usage of uncommonly used port | - | - | - | - | - | - |  |
| T1574.006-1 | Shared Library Injection via /etc/ld.so.preload | D | D | D | D | D | D | ioa-file-ld-so-preload-write, lx-ld-so-preload-written, ux2-ldso-preload-write |
| T1574.006-2 | Shared Library Injection via LD_PRELOAD | - | - | - | - | - | - |  |
| T1685-4 | Disable syslog | D | D | D | D | D | D | lx-stop-security-or-logging-service, ux2-security-agent-stop |
| T1685-62 | Disable ASLR Via sysctl parameters - Linux | - | - | - | - | - | D | evl-aslr-disabled |
| T1686-18 | Disable iptables | - | - | - | D | - | D | ioa-evasion-disable-security-services, lx-firewall-flushed |
| T1690-1 | Disable history collection | - | - | - | - | - | - |  |
