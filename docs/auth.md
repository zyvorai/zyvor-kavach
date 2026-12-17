# Authentication and console users

Kavach has three kinds of credential. Only the first is needed to run it.

| Credential | What it is | What it can do |
|---|---|---|
| The shared token (`KAVACH_TOKEN`, legacy alias `ZYVOR_EDR_TOKEN`) | One secret of at least 8 characters, set when the server starts | Everything, including managing console users and tokens |
| A console user (name and password) | A person with their own password and a role | Analyst: what a shared-token console session can do. Viewer: read and query only |
| A personal API token (`kvt_...`) | A token for one person, for scripts and tools, with a role and an expiry (see [console.md](console.md), API tokens) | As the role says |

Agents use their own enrolment credentials and are not covered here.

## The shared token

The same token authenticates bearer requests (`Authorization: Bearer <token>`), the console (username `admin`, the token as the password), and agent enrolment and ingest. A console sign-in sets an HttpOnly `zyvor_session` cookie (one hour, SameSite=Strict), signed with the token so it cannot be forged. Nothing about this changes if you never create a console user.

## Console users

Only the shared token creates or lists console users. A console session, a personal token and a viewer cannot, because creating a user is a grant of access:

```bash
curl -X POST -H "Authorization: Bearer $KAVACH_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"a long passphrase","role":"analyst"}' \
  http://127.0.0.1:8099/v1/users
```

- **Name:** 1 to 64 letters, digits or `. _ @ + -` (so an address such as `ana.k@example.com` works). Names are not case sensitive when signing in.
- **Role:** `analyst` or `viewer`. Anything else is refused when creating a user. If an older users file holds some other role, that user is treated as a viewer: a value this version does not recognise never gets write access.
- **Storage:** `<state>.users.json`, or the file named by `KAVACH_USERS_FILE`. Passwords are salted PBKDF2-SHA256 hashes and are never written in the clear. An older unsalted hash still works and is replaced the next time that user signs in.

Sign in on the console with the user's own name and password, or send `{"username": "...", "password": "..."}` to `POST /v1/session`. When a username is sent the shared token is not tried as well.

### What a signed-in console user can do

The cookie names the user and nothing else. It does not carry a role, so there is no role to edit. On every request the server looks the user up in the user store:

- **Analyst:** may do what a shared-token console session may.
- **Viewer:** may read and run queries, hunts and previews. Every other write is refused with `403`, by a default-deny check in front of all routes, so a write endpoint added later is closed to viewers without anyone remembering to do it. That includes creating an API token, which would otherwise be a way to mint more access.
- **Changed or removed:** a role change applies to a session that is already open. A removed user's session stops working at once.

No session, whatever the role, can manage console users. That stays with the shared token.

Sign-in attempts are limited per address (a burst of ten, then about one every two seconds), whichever way you sign in, and a sign-in for a user that does not exist takes as long as one for a user that does, so the response does not reveal which names exist.

## Roles that are only advisory

`KAVACH_RBAC=1` makes routes that call `requireRole` check a role: for the shared token it is `admin`, for a personal token or a console user it is the role in the store, and for anyone else it is the `X-Kavach-Role` header or `KAVACH_ROLE`. A role that comes from a header is advisory, because the caller sets it. The role of a console user or a personal token never does: a header cannot raise it.

## Audit

Three kinds of change record who made them, as `user:<name>` for a console user's session or a personal token, `admin-token` for the shared token, and `session` for a shared-token console session:

- creating or deleting an alert rule, in the analyst journal, which is hash-chained and checked with `GET /v1/journal/verify`;
- applying or reverting a tuning change, in that change's own history (`applied_by`, `reverted_by`);
- setting a rule's lifecycle state, in the rule-health history (`by`).

Other mutating actions record the actor as they did before; moving them all to the real user is still to do.

## Not done yet

- Hard enforcement of all four built-in roles when `KAVACH_RBAC=1` (today only analyst and viewer are enforced for console users, by the checks above).
- Single sign-on (OIDC).
- Changing your own password from the console, and listing or revoking a user's open sessions (a session ends when the user is removed or after an hour).

See also [security-review.md](security-review.md) and [architecture.md](architecture.md).
