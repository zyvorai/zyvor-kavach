# Screenshots

The Kavach console, in its dark and light themes. Every screenshot is of a local preview filled with **synthetic data**: ten made-up hosts (`web-01`, `db-01`, `dev-laptop-17` and so on), findings produced by sending crafted process events to a real Kavach server, and example-domain addresses. No customer or real host appears in any of them.

The console only observes: nothing on these pages blocks, kills or isolates anything.

## Overview

Findings, high-severity count, fleet presence, detections per hour and the severity split.

![Overview](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/overview-dark.jpg)

## Risk

The fleet risk index as a dial, hosts by band, and the riskiest hosts.

![Risk](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/risk-dark.jpg)

## ATT&CK coverage

Which techniques have a rule, and which were observed (red, deeper means more hits).

![ATT&CK coverage](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/attack-matrix-dark.jpg)

## Host timeline

Seven days per host: bars are activity, dots are findings.

![Host timeline](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/host-timeline-dark.jpg)

## Attack chain

Findings grouped into a chain, laid out by tactic with the link strength between them.

![Attack chain](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/attack-chain-dark.jpg)

## Process tree

Where a flagged process came from and what it started, in the finding drawer.

![Process tree](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/process-tree-dark.jpg)

## API tokens

Personal tokens with a role and an expiry; the secret is shown once when created.

![API tokens](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/api-tokens-dark.jpg)

## Light theme

The same pages in the light theme (the console follows the system setting by default; the sun and moon button in the top bar overrides it).

![Overview, light theme](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/overview-light.jpg)

![Risk, light theme](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/risk-light.jpg)

![ATT&CK coverage, light theme](https://raw.githubusercontent.com/zyvorai/zyvor-kavach/main/docs/screenshots/attack-matrix-light.jpg)

## How these were made

- A Kavach server was started on `127.0.0.1` from the current `main` with an empty state directory.
- Ten agents were enrolled and sent crafted process events (reverse-shell, download-and-run, cron persistence, cloud-metadata and cryptominer command lines) with event times spread over a day, with different amounts of activity per host so the risk bands differ. Several hosts have multi-step chains, one with a five-step process lineage (`sshd` to `bash` to `curl` to a reverse shell to `crontab`). The findings, chains, risk scores and ATT&CK hits are what Kavach computed from those events; nothing was drawn by hand.
- Three personal API tokens were created for the tokens page (example addresses; the secrets are not shown anywhere).
- Each image is a headless Chrome capture of a 1440 by 760 viewport at 1.5x device scale (2160 by 1140 pixels), scrolled to the part of the page it shows, in both the dark and the light theme. A headless capture has no mouse cursor in it.

## Known limits

- The data is invented to show the console, so the figures say nothing about how Kavach performs on a real fleet.
- The hero card in the README (`docs/social/kavach-hero-dark.jpg`) is separate: it is rendered from `docs/social/kavach-hero-dark.html` (see `docs/social/README.md`).
- Retake these when a page's layout changes. There is no script in the repository for it; the capture was driven by a throwaway script that is not committed.
