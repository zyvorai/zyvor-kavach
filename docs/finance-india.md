# India finance observation

Kavach observes; it never freezes accounts, blocks payments or changes a message.

## Rules (`content/fin_in.json`)

| Rule | Looks for | Severity |
|---|---|---|
| `fin-in-payment-file-archive` | archiving files named for NEFT, RTGS, IMPS, UPI or NACH | medium |
| `fin-in-payment-file-transfer` | sending such files to a remote host | high |
| `fin-in-payment-file-inplace-edit` | `sed -i` / `perl -pi` on a payment batch file | high |
| `fin-in-upi-vpa-harvest` | searching files for UPI handles | medium |
| `fin-in-sensitive-auth-data-search` | searching logs or trees for UPI PIN, MPIN, CVV, OTP | high |
| `fin-in-ifsc-account-harvest` | searching with the IFSC code shape | medium |
| `fin-in-payment-table-dump` | dumping payment transaction tables | medium |
| `fin-in-hsm-key-file-access` | reading or copying LMK, ZMK or ZPK files | critical |
| `fin-in-upi-psp-key-access` | reading or copying UPI, NPCI or PSP private keys and keystores | high |
| `fin-in-lookalike-payment-domain` | DNS: payment brand or RBI joined with a lure word | medium |
| `fin-in-lookalike-bank-domain` | DNS: bank name joined with a lure word, outside `.bank.in` | medium |

The command rules read the command line of processes the agent sees (or that you send as process events); the DNS
rules need `dns` telemetry. They match names and shapes, so scheduled bank jobs can trigger the file rules: add an
exception for a known job. They were tested with constructed examples (`kavachctl content selftest`), not with data
from a bank.

## India filter

The console **Finance** page has an **India filter**; `GET /v1/finance/india` returns the same findings.

## Publications (informational)

`GET /v1/finance/india/mapping` relates rules to the themes of public documents. It is not a compliance assessment or
certification, and quotes or evaluates no clause. Read the current text at the source.

- RBI, Master Direction on Digital Payment Security Controls, RBI/2020-21/74, 18 February 2021:
  <https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12032>
- RBI, migration of banks to the `.bank.in` domain, RBI/2025-26/28, 22 April 2025:
  <https://website.rbi.org.in/web/rbi/-/notifications/circular-migration-to-.bank.in-domain>
- IRDAI, Information and Cyber Security Guidelines, 2023 (issued 24 April 2023): published by IRDAI at
  <https://irdai.gov.in>. The date was checked against secondary summaries only.
