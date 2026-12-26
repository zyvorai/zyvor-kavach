# GuestKit offline VM ingest

[GuestKit](https://github.com/zyvorai/zyvor-guestkit) reads a VM disk image without booting it. Kavach takes
the JSON GuestKit prints and shows the VM as an **offline VM** asset. Both sides work with no network: copy the
file across and import it.

## Import

```bash
guestkit inspect app01.qcow2 --output json > app01.json
kavachctl guestkit ingest app01.json

# The security profile has no host name, so give one.
guestkit inspect app01.qcow2 --profile security --output json > app01-sec.json
kavachctl guestkit ingest app01-sec.json --host app01

kavachctl guestkit assets
```

`POST /v1/guestkit/report?host=` (admin token, at most 4 MiB) accepts those two shapes and the earlier summary
(`{"host": ..., "findings": [{"rule","severity","description"}]}`). `host=` overrides the name in the report;
`localhost` is refused. `GET /v1/guestkit/assets` lists assets; the console shows them under **Hosts**, and
MCP has `kavach_guestkit_assets`. 

GuestKit's HTML and PDF exports are accepted too:

```bash
guestkit inspect app01.qcow2 --export html --export-output app01.html   # or: --export pdf
kavachctl guestkit ingest app01.html
```

They are summaries (host name, OS, kernels, regular users) with no SSH, service or crontab data, so they describe
the asset and **add no findings**; import the JSON for those. The PDF lists at most 15 users and only the kernels
that fit on its one page. An export adds to what is already known about a host and never erases it.

## What becomes a finding

| Source | Rule | Severity |
|---|---|---|
| inspect: `PermitRootLogin yes` | `guestkit-ssh-root-login` | high |
| inspect: `PermitEmptyPasswords yes` | `guestkit-ssh-empty-passwords` | critical |
| inspect: `PasswordAuthentication yes` | `guestkit-ssh-password-auth` | medium |
| inspect: SELinux configured permissive | `guestkit-selinux-permissive` | low |
| inspect: telnet, rsh, rlogin, rexec or tftp enabled | `guestkit-cleartext-service-*` | medium |
| inspect: crontab piping a download into an interpreter | `guestkit-cron-download-exec-*` | high |
| security profile: each `Fail` or `Warning` | `guestkit-<item>` | its `risk_level`, else high / medium |

Findings are tagged `guestkit` and `offline-vm`, are not duplicated on re-import, and go through rule
exceptions like any other. The asset score is the sum of issue points (critical 40, high 20, medium 10, low 3),
capped at 100. Reports of the two formats add up, so the same setting can be counted by both; a newer report of
one format replaces only its own.

## Packages and vulnerabilities

The inspection report carries a package count, not package names. For advisory matching, send GuestKit's SBOM
for the same host:

```bash
guestkit inventory app01.qcow2 --format cyclonedx --output app01.cdx.json
curl -X PUT -H "Authorization: Bearer $KAVACH_TOKEN" --data-binary @app01.cdx.json \
  "$KAVACH_URL/v1/exposure/sboms/app01"
```

## Limits

- JSON fixtures are written from GuestKit's Rust types. The HTML and PDF fixtures were produced by GuestKit's
  exporter code with made-up data. Kavach was not run against a real disk image.
- HTML and PDF reading depends on GuestKit's layout; a changed layout is refused or read only in part.
- A finding describes the image when it was inspected, not a running system. Fixing the VM does not close old
  findings; import a new report and triage the old ones.
- A finding and an agent with the same host name are treated as the same asset.
- Up to 500 assets are kept in `<store>.guestkit.json`; the oldest import is dropped first.
