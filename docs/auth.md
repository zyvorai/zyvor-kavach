# Authentication and multi-user access

Kavach supports two modes of authentication. The shared token mode is the default and requires no configuration. Real multi-user accounts are optional and activated when a users file exists.

## Shared token (default)

Set `KAVACH_TOKEN` (or the legacy alias `ZYVOR_EDR_TOKEN`) to a secret of at least 8 characters. The same token authenticates:

- Bearer requests (`Authorization: Bearer <token>`)
- The console (username `admin`, password = the token)
- Agent enrollment and ingest (or a per-host agent credential)

A successful console login sets an HttpOnly `zyvor_session` cookie (1 hour, SameSite=Strict). The cookie is HMAC-signed with the token so it cannot be forged.

## Multi-user accounts

Create users with `POST /v1/users` (requires the shared token or an existing admin session):

```bash
curl -X POST -H "Authorization: Bearer $KAVACH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"s3cret","role":"analyst"}' \
  http://127.0.0.1:8099/v1/users
```

Users are stored in `<state>.users.json` (or the path given by `KAVACH_USERS_FILE`) as salted PBKDF2-SHA256 hashes. Passwords are never written in the clear.

Once at least one user exists, the console login form accepts real usernames and passwords. A successful login sets a session cookie that embeds the username and role (`ts.username.role.sig`). Legacy token sessions remain valid.

### Roles

Built-in roles:

| Role | Permissions |
|------|-------------|
| admin / administrator | `*` (all) |
| analyst | read, triage, hunt, cases, write, ingest |
| viewer | read |
| mssp | read, triage, tenants, ingest |

Set `KAVACH_RBAC=1` to enforce these roles as a hard boundary on routes that call `requireRole`. Without the flag, roles are advisory only (the shared token still has full access).

The actor recorded in the analyst journal is the real username when a multi-user session is used, `admin` for the shared token, or `session` for a legacy token cookie.

## Backward compatibility

- An empty or missing users file falls back to the shared token.
- Existing deployments continue to work without changes.
- Session cookies issued before this change remain valid for their lifetime.

## Audit

Every mutating action that writes to the analyst journal records the actor. The journal is hash-chained and can be verified with `GET /v1/journal/verify`.

See also [security-review.md](security-review.md) and [architecture.md](architecture.md).
