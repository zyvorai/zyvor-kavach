# Authentication and console users

Kavach has three kinds of credential, plus optional single sign-on. Only the first is needed to run it.

| Credential | What it is | What it can do |
|---|---|---|
| The shared token (`KAVACH_TOKEN`, legacy alias `ZYVOR_EDR_TOKEN`) | One secret of at least 8 characters, set when the server starts | Everything, including managing console users and tokens |
| A console user (name and password) | A person with their own password and a role | Analyst: what a shared-token console session can do. Viewer: read and query only |
| A personal API token (`kvt_...`) | A token for one person, for scripts and tools, with a role and an expiry (see [console.md](console.md), API tokens) | As the role says |

Agents use the [ingest token](#the-ingest-token) and their own enrolment credentials.

## The shared token

The same token authenticates bearer requests (`Authorization: Bearer <token>`), the console (username `admin`, the token as the password), and agent enrolment and ingest (agents should be given the [ingest token](#the-ingest-token) instead). A console sign-in sets an HttpOnly `zyvor_session` cookie (one hour, SameSite=Strict), signed with the token so it cannot be forged. Nothing about this changes if you never create a console user.

## The ingest token

`KAVACH_INGEST_TOKEN` on the server is a second secret for agents: at least 16 characters and different from the shared token. An agent is given it as its `KAVACH_TOKEN`. The Helm chart does this by default (`ingest.*`, Secret `kavach-ingest`, generated on the first install and kept across upgrades).

| Allowed | Route |
|---|---|
| Enrol a host for itself (`self: true`), never over a credential an administrator issued | `POST /v1/agents/enroll` |
| Events and telemetry | `POST /v1/events`, `/v1/events/batch`, `/v1/events/{type}` |
| File and network events, AI posture | `POST /v1/file-events`, `/v1/network-events`, `/v1/ai-posture` |
| The host's own inventory (`persistence`, `firewall`, `browser`, `sbom`, `tls`, `fim`) | `POST /v1/inventory` |
| Self-test orders | `GET /v1/selftest/agent`, `POST /v1/selftest/agent/claim` and `/report` |

Everything else answers `403`, including every read, sign-in and every administrative route. Heartbeats take the host's own credential, which the agent gets by enrolling. Response orders take a credential an administrator issued for that host ([response.md](response.md)). Whoever holds the ingest token can send data under any host name, so keep it secret, and enable [mTLS](agent-mtls.md) where that matters.

## Keep me signed in

The sign-in form has a **Keep me signed in on this device** box, unchecked by default. Unchecked, a sign-in lasts one hour. Checked, it lasts 30 days: set `KAVACH_REMEMBER_DAYS` (Helm: `session.rememberDays`) to another number of days up to 365, or to `0` to switch it off and remove the box. A value that is not a whole number also switches it off. The same is `"remember": true` on `POST /v1/session`.

The browser holds only the `zyvor_session` cookie (HttpOnly, SameSite=Strict, and `Secure` over TLS or behind a proxy that sends `X-Forwarded-Proto: https`). The console never stores the password or the token; your browser's password manager may offer to, as for any sign-in form. The end time is inside the signed cookie, so it cannot be moved.

Every remembered sign-in, the shared token's included, is recorded on the server and stops working when:

- it is ended by **Sign out**, or on the **Account** page (a shared-token session sees and can end the remembered shared-token sign-ins);
- the shared token lists or ends it with `/v1/users/sessions?user=<name>` (`user=~token` for the shared token's own);
- the shared token is rotated;
- the user is removed, or their password or role changes (a password changed on the Account page keeps that one browser signed in);
- `KAVACH_REMEMBER_DAYS` is lowered below its age, or set to `0`.

A remembered sign-in on a shared or unmanaged computer stays usable for whoever uses that browser next, so leave the box unchecked there.

**Single sign-on** sign-ins are not remembered and last one hour. The identity provider decides whether someone still has access, and Kavach only hears from it at sign-in: a 30-day session would keep a person in after the provider had removed them. While the provider's own session lasts, signing in again is one click.

## Console users

Only the shared token creates or lists console users. A console session, a personal token and a viewer cannot, because creating a user is a grant of access:

```bash
curl -X POST -H "Authorization: Bearer $KAVACH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"a long passphrase","role":"analyst"}' \
  http://127.0.0.1:8099/v1/users
```

- **Name:** 1 to 64 letters, digits or `. _ @ + -` (so an address such as `ana.k@example.com` works). Names are not case sensitive when signing in.
- **Role:** `analyst` or `viewer`, and with `KAVACH_RBAC=1` also `admin` or `mssp`. Anything else is refused when creating a user. If an older users file holds some other role, that user is treated as a viewer: a value this version does not recognise never gets write access.
- **Storage:** `<state>.users.json`, or the file named by `KAVACH_USERS_FILE`. Passwords are salted PBKDF2-SHA256 hashes and are never written in the clear. An older unsalted hash still works and is replaced the next time that user signs in.

Sign in on the console with the user's own name and password, or send `{"username": "...", "password": "..."}` to `POST /v1/session`. When a username is sent the shared token is not tried as well.

### What a signed-in console user can do

The cookie names the user and the sign-in (an id the server also keeps a record of), and nothing else. It does not carry a role, so there is no role to edit. On every request the server checks the signature, that the sign-in is still on record and not expired, and then looks the user up in the user store:

- **Analyst:** may do what a shared-token console session may.
- **Viewer:** may read and run queries, hunts and previews. Every other write is refused with `403`, by a default-deny check in front of all routes, so a write endpoint added later is closed to viewers without anyone remembering to do it. That includes creating an API token, which would otherwise be a way to mint more access.
- **Changed or removed:** a role change applies to a session that is already open. A removed user's session stops working at once.
- **Ended:** a sign-in ended by its owner, by signing out, by a password change or by the shared token stops working at once, and a copy of its cookie is worthless. The record is kept in `<state>.sessions.json` (or `KAVACH_SESSIONS_FILE`), so a restart does not sign anyone out and does not bring an ended session back. A user has at most 25 open sign-ins; the oldest is dropped past that.

Without `KAVACH_RBAC`, no session can manage console users: that stays with the shared token. With it, a user or single sign-on account with the `admin` role can too.

### Your own account

A console user, whatever the role, can look after their own account (the **Account** page in the console):

- `POST /v1/account/password` with `{"current_password", "new_password"}` changes the password. The new one must be 12 to 128 bytes and different. A wrong current password is answered `403`, and five wrong ones lock further attempts for that user for fifteen minutes, from any address. On success every other sign-in of that user ends and the one that changed it carries on.
- `GET /v1/account/sessions` lists the user's sign-ins (when, from which address, which browser, and which is this one).
- `DELETE /v1/account/sessions?id=<id>` ends one (the current one signs you out); `?others=1` ends all but this one.

These need a console-user session: the shared token, a personal token and a shared-token console session are not a person with a password and are refused. A viewer may use them: they change only the caller's own password and sign-ins.

The shared token can list a user's sign-ins (`GET /v1/users/sessions?user=`) and end all of them (`DELETE /v1/users/sessions?user=`), which is what to do when someone leaves. Replacing a user with `POST /v1/users` (a password reset, or a role change) also ends their sign-ins.

Sign-in attempts are limited per address (a burst of ten, then about one every two seconds), whichever way you sign in, and a sign-in for a user that does not exist takes as long as one for a user that does, so the response does not reveal which names exist.

## Roles as a boundary (`KAVACH_RBAC=1`)

With `KAVACH_RBAC=1` (Helm: `rbac.enforce=true`) the four built-in roles are enforced on every route. The role comes from the credential alone: the `X-Kavach-Role` header and `KAVACH_ROLE`, which older versions honoured, are ignored.

| Role | May do |
|---|---|
| `admin` | Everything. The shared token, and a console sign-in made with it, are admin |
| `analyst` | Read and query, triage, hunt, cases, detection content and other operator writes, ingest |
| `mssp` | Read and query, triage (incident status, detection triage, feedback), ingest |
| `viewer` | Read and query only |

Every role may sign out and, for a console user, manage their own password and sign-ins.

- **Default deny.** A write route that has not been classified needs `admin`. The list is `routeRules` in `internal/edr/rbac.go`.
- **Admin only** includes users, tokens, agent enrolment and revocation, data governance, exposure and GuestKit imports, content snapshots, case templates, fleet SLO and posture trend settings, and custom role definitions. `GET /v1/users`, `/v1/users/sessions` and `/v1/tokens` are admin reads.
- **Handlers keep their own checks**, so a few routes still want more than the role table says.
- **Handing out access.** An `admin` personal token works as admin on the API but cannot create users or tokens. A console sign-in made with the shared token can mint `analyst` and `viewer` tokens; creating an `admin` or `mssp` user or token needs the shared token or an administrator's own sign-in.
- **Custom roles** added with `POST /v1/rbac/roles` cannot be assigned to users or tokens.
- **Turning it off again** makes `admin` and `mssp` users and tokens read-only until it is turned back on.

Without `KAVACH_RBAC` nothing changes from before: analysts and viewers as above. Note that in that mode an analyst console user can create personal tokens under any user name; turn RBAC on if names in the audit record must be trustworthy.

## Single sign-on (OpenID Connect)

Optional. Kavach uses the authorization code flow with PKCE and verifies the ID token itself (RS256, PS256, ES256, ES384 or EdDSA).

| Variable | Meaning |
|---|---|
| `KAVACH_OIDC_ISSUER` | Issuer URL, exactly as the provider's discovery document states it. Setting it turns SSO on |
| `KAVACH_OIDC_CLIENT_ID` | Required |
| `KAVACH_OIDC_CLIENT_SECRET` | For a confidential client; omit for a public one |
| `KAVACH_OIDC_REDIRECT_URL` | Required: `https://<console>/v1/oidc/callback`, registered with the provider |
| `KAVACH_OIDC_ROLE_CLAIM` | ID token claim holding the role, a string or a list. Default `kavach_role` |
| `KAVACH_OIDC_ROLE_MAP` | `value=role,...` to translate provider values (a leading `/` is ignored). With a map, only mapped values count |
| `KAVACH_OIDC_DEFAULT_ROLE` | Role when the claim names none. Empty (default) refuses the sign-in |
| `KAVACH_OIDC_USERNAME_CLAIM` | Default `preferred_username`, then `email` |
| `KAVACH_OIDC_SCOPES` | Default `openid profile email` |
| `KAVACH_OIDC_CA_FILE` | Extra CA for a provider with a private certificate |
| `KAVACH_OIDC_NAME` | Button label |

The issuer and redirect URL must be `https` (`http` only on localhost). A wrong configuration turns SSO off and logs why; the server still starts.

- **Names.** A single sign-on account is `oidc:<name>` and appears as `user:oidc:<name>` in records, so it can never be confused with a console user. A name that is not 1 to 64 letters, digits or `. _ @ + -` is replaced by a digest of the subject.
- **Role changes** at the provider apply at the next sign-in; a session lasts one hour. To end one now: `DELETE /v1/users/sessions?user=oidc:<name>` with the shared token.
- **Provider unavailable.** It is contacted only during a sign-in. The shared token, console users, personal tokens and SSO sessions already open keep working; new SSO sign-ins answer `503`.
- **Air-gapped** installs work with a provider inside the network. Without one, leave SSO off.
- `admin` and `mssp` from the provider need `KAVACH_RBAC=1`; without it they are read-only.

### Zyvor Haven

Haven is Zyvor's OpenID Connect server. Its issuer is `https://<haven>/realms/<realm>` and it signs ID tokens with ES256. Register a confidential client with the redirect URI above and give it claim mappings (Haven's `docs/claim-mapping.md`), for example:

```yaml
claimMappings:
  - {claim: kavach_role, from: group, match: kavach-admins,   value: admin,   priority: 100}
  - {claim: kavach_role, from: group, match: kavach-analysts, value: analyst, priority: 50}
  - {claim: kavach_role, from: group, match: kavach-viewers,  value: viewer}
```

Haven puts mapped claims in the ID token only when the `profile` scope is granted, which the default scopes include. This was written from Haven's documentation; it has not been run against a live Haven.

## Audit

Every request that changes something, made with a recognised credential, is recorded with the actor, role, method, path and status, including refusals. Sign-ins are recorded too. It is an append-only, hash-chained file, `<state>.audit.jsonl` (or `KAVACH_AUDIT_FILE`), rotated once at 20 MiB:

- `GET /v1/audit/actions?limit=&actor=` lists recent entries;
- `GET /v1/audit/actions/verify` checks the chain. An edited or removed line shows; lines cut from the very end do not.

Request bodies and query strings are never recorded, so the entry says which route was called, not what was sent. Telemetry ingest is not recorded. The actor is `user:<name>` for a console user, personal token or SSO account, `admin-token` for the shared token and `session` for a console sign-in made with it. Records that already carried an author (cases, notes, exceptions, tuning, incidents and so on) now name the person too, in place of any name sent in the request.

## Not done yet

- Removing a console user through the API. Today a user is removed by editing the users file and restarting the server.
- Password rules beyond length, and a minimum length when a user is created.
- Signing out of the identity provider when signing out of Kavach.

See also [security-review.md](security-review.md) and [architecture.md](architecture.md).
