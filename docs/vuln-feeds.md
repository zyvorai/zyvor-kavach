# Vulnerability feeds

Kavach is observation-only: it matches the software inventory against advisories and gives advice; it never patches.

## Sources

| Source | Enabled by | Helm value | Notes |
|---|---|---|---|
| Embedded SAMPLE set | default | | Demo only, labelled `embedded-sample`. Not used while `osv` is on |
| CISA KEV | `KAVACH_VULN_FEED=kev` | `vulnFeeds.kev=true` | Matched CVEs get `known_exploited: true`; exposure score +20. KEV alone adds no matches |
| OSV.dev | `KAVACH_VULN_FEED=osv` | `vulnFeeds.osv=true` | The actual matching, per package, release and version |
| FIRST EPSS | `KAVACH_EPSS_FEED=on` | `vulnFeeds.epss=true` | Exploit likelihood on [priority](vuln-priority.md) |
| CERT advisories | `KAVACH_CERT_FEEDS=cisa,...` | `vulnFeeds.cert` | See [cert-feeds.md](cert-feeds.md) |
| Advisory file | `KAVACH_CVE_FILE` (path to a JSON array) | `vulnFeeds.offlineAdvisories.existingConfigMap` | Offline. Parse/read failures are reported in `feed_errors`; the sample set is then the visible fallback |
| Imported KEV and EPSS | `POST /v1/intel/exploit-feeds` | | Offline, see [exploit-intel.md](exploit-intel.md) |

`KAVACH_VULN_FEED` is a comma list (`kev,osv`). Every network feed is off by default.

```sh
helm upgrade kavach ./helm/kavach -n kavach-system --reuse-values --set vulnFeeds.kev=true --set vulnFeeds.osv=true
```

## What is sent to each service

| Service | Request | What it receives |
|---|---|---|
| `api.osv.dev` (OSV, run by Google) | `POST /v1/querybatch` | For each distinct inventory package: **package name, ecosystem including the distro release (for example `Debian:12`), and version**. For OS packages the name and version are the source package's. A paging token on follow-up pages |
| `api.osv.dev` | `GET /v1/vulns/{id}` | The advisory id returned by the query above |
| `www.cisa.gov` (KEV) | `GET` the catalogue file | Nothing about this install |
| `epss.empiricalsecurity.com` (EPSS) | `GET` the daily file | Nothing about this install; it is filtered locally |
| CERT feeds | `GET` each feed | Nothing about this install |

Every request also shows the service your egress IP address, the time, and a fixed `User-Agent` (`kavach-vuln-feed`, `kavach-epss-feed`, `kavach-cert-feed`). No host names, host IPs, user or tenant data are sent.

The OSV query is the one that sends data out. Together the package list describes what you run, and it includes **language packages from uploaded SBOMs (npm, PyPI, Maven, Go and so on), so the names of your own private packages would be sent**. If that is not acceptable, leave `osv` off and use the offline sources.

Only `www.cisa.gov`/`cisa.gov` and `api.osv.dev` are contacted by this feed, over https, max 3 redirects (re-checked against the allowlist), no user-controlled URLs, 30s request timeout, size limits (KEV 16 MiB, OSV 8 MiB), OSV batches of 500, at most 5000 advisory records fetched per refresh, 8 at a time. Proxies set with `HTTPS_PROXY` are honoured.

## Loading a host's real packages

OSV matching needs the distro release and, for OS packages, the source package. An SBOM from [syft](https://github.com/anchore/syft) carries both. Run this on the host you want to see (not in the Kavach pod):

```sh
sudo SYFT_FILE_METADATA_SELECTION=none syft dir:/ --select-catalogers os -o cyclonedx-json > host.cdx.json
curl -sS --cacert ca.crt -H "Authorization: Bearer $KAVACH_TOKEN" \
  --data-binary @host.cdx.json https://<console>/v1/exposure/sboms/<host-name>
curl -sS --cacert ca.crt -X POST -H "Authorization: Bearer $KAVACH_TOKEN" https://<console>/v1/vulns/feeds/refresh
```

The last call queries OSV now; otherwise the next 6 h refresh does. An SBOM upload is limited to 8 MiB and 20,000 components. `--select-catalogers os` keeps it to OS packages (drop it to include language packages, and note the privacy point above); `SYFT_FILE_METADATA_SELECTION=none` leaves out the file list, which Kavach does not use.

An agent running directly on a Linux host (not in a container) also reports its release and source packages, up to 3000. **An agent in a container, including the Kubernetes DaemonSet, reports no packages**: they would be its own image's, not the node's. The node is left out of the vulnerability views until you upload an SBOM of it.

## Matching

- OS packages: Debian, Ubuntu, Alpine, Rocky Linux and AlmaLinux, by release, taken from the purl `distro` qualifier and `upstream` (source package). A package without a release, or from another distro (RHEL, CentOS, Amazon Linux, SUSE and so on), is **not checked**: it is counted in `skipped_packages` rather than matched against the wrong release. Not checked is not the same as clean.
- Language packages: PyPI, npm, Go, crates.io, RubyGems, Maven, NuGet.
- One finding per host, package, version and CVE. CVE ids are read from the record's id, `aliases` and `upstream`.
- CVSS is the base score computed from the record's CVSS v3 vector, else its severity label, else a neutral 5.0.
- Distro data includes CVEs the distro has not fixed (and may never fix), so `fixed_in` can be empty and counts are high.

## Cache and refresh

Results are cached at `<store path>.vulncache.json` (OSV per-package TTL 24h). When a feed is enabled, a background refresh runs at start and every 6h. Findings are served from cache; requests never block on the network. A failed refresh keeps the previous cache and is listed in `feed_errors`.

The console's Vulnerabilities page shows each source with the time its data was fetched or imported, its age, and `Stale` when a network feed is older than 48 h (or packages are still unchecked), or an import is expired or older than 45 days.

## API

- `GET /v1/vulns/feeds/status` (auth): enabled feeds, last refresh, KEV/OSV counts, `feed_errors`, source, `feeds` (name, mode, `as_of`, `age_hours`, `stale`), `skipped_packages`, `osv_pending_packages`, `osv_pending_vulns`.
- `POST /v1/vulns/feeds/refresh` (auth): refresh now; 409 if feeds are disabled.
- `/v1/vulns/{advisories,findings,exposure,top}` include `source_status` and `feed_errors`.

## Grouping, the default view and export

- `GET /v1/vulns/findings?host=&view=all|actionable&limit=&offset=` returns one row per host, source package and CVE, with `binaries` and `versions`, sorted by known exploited, then EPSS, then CVSS. `limit` is 1 to 1000 (default 100); follow `next_offset`. `summary` counts what `view=actionable` leaves out.
- `view` defaults to `all`. The console asks for `actionable`: known exploited, or a fix is available and the row is not limited to a kernel that is not running.
- `kernel_status` is `running`, `not_running` or `unknown`. The agent reports the running kernel on its kernel packages. For an uploaded SBOM, add `?running_kernel=$(uname -r)` to the upload, or a CycloneDX `metadata.properties` entry named `kavach:running_kernel`. If it is unknown, rows are grouped and none are left out of the default view for that reason.
- `GET /v1/vulns/findings/export?format=json|csv` returns every matched binary and CVE, ungrouped and unpaged.
- The exposure score leaves out rows that concern only a kernel that is not running, unless they are known exploited.

## Worked examples

```sh
# opt in (server environment), then:
KAVACH_VULN_FEED=kev,osv go run ./cmd/kavach -mode server -listen 127.0.0.1:8099
curl -s -H "Authorization: Bearer $KAVACH_TOKEN" http://127.0.0.1:8099/v1/vulns/feeds/status
# {"enabled":["kev","osv"],"source":"feeds:kev,osv","last_refresh":"...","kev_count":1200,
#  "osv_cached_packages":87,"osv_cached_vulns":143,"feed_errors":[],"offline_file":"","note":"osv.dev receives package name, ecosystem with distro release, and version only; cisa.gov receives a plain GET","feeds":[...],"skipped_packages":{},...}
curl -s -X POST -H "Authorization: Bearer $KAVACH_TOKEN" http://127.0.0.1:8099/v1/vulns/feeds/refresh
# 200 with the same status object; 409 {"error":"network feeds disabled; set KAVACH_VULN_FEED=kev,osv","status":{...}} when disabled
```

With no feed enabled, status reports `source: "embedded-sample"` and a note saying so (`offline_file` shows `KAVACH_CVE_FILE` when set). The `source_status` block on `/v1/vulns/{advisories,findings,exposure,top}` carries `advisory_source`, `source`, `enabled_feeds`, `last_refresh`, `kev_count`, `feed_errors` and `note`. Values above are illustrative.

## Details and limits

- Exposure score per host (`vmExposure`): `min(100, int(8 x highest CVSS) + 2 x grouped findings)`, plus 20 when any finding is KEV-listed. Advisory summaries are cut at 200 characters.
- Refresh budgets: 10 min per background run, 5 min for a manual refresh.
- Offline sources for air-gapped installs keep working with every network feed off. The advisory file matches OS packages by name and a plain version comparison, without release or source package awareness.
- Cache: `<store path>.vulncache.json` (KEV map with date added, OSV per-package results, OSV advisory records), written atomically with mode 0600.
- Relationship to other features: priority ranking on top of these matches is in [vuln-priority.md](vuln-priority.md); SBOM-based exposure (offline, operator-imported advisories) is in [exposure.md](exposure.md).
