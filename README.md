# Strongroom

A security coprocessor for your apps: one authentication server for all of
them, backed by PostgreSQL.

You do not need a Strongroom per app. Run one, point many apps at it, and each
gets its own users, sessions, cookie and login settings. It is a single small
daemon plus a PostgreSQL database: a $5/month server can handle auth for
all your small apps.

```mermaid
flowchart LR
    shop[Shop] --> sr
    blog[Blog] --> sr
    admin[Admin panel] --> sr
    weekend[Weekend project] --> sr
    sr[Strongroom<br/>one $5 server] --> pg[(PostgreSQL<br/>password hashes, sessions)]
```

Vibe-coding 10 apps over the weekend? Go ahead. None of them stores a password
hash, so when one leaks its database on Monday, your users' credentials are not
in it.

Your app forwards a login and gets back an opaque session token. It never sees
or stores password hashes and never holds session state: Strongroom verifies
passwords, stores only digests of session tokens, and answers whether a token
is a live session for a given app.

One daemon serves up to 16 [named namespaces](#accountsname), normally one per
app. Namespaces do not share users: an account in `shop` is not an account in
`blog`.

> **Status: 0.x.** The API, configuration and schema may change between 0.x
> releases; breaking changes are marked in the
> [changelog](https://github.com/seuros/strongroom/blob/master/CHANGELOG.md).
> Strongroom has not had an independent security audit.

## What it is, and what it is not

It is:

- `strongroomd`, a daemon serving password login, session rotation, logout,
  session lookup and self-service password change over HTTP, plus
  [TOTP second factors with recovery codes](#multi-factor-authentication),
  [passkeys](#passkeys-webauthn), [federated login](#federated-login-oidc)
  through OIDC issuers, GitHub and Discord,
  self-service registration, email verification links, password recovery links,
  account suspension and session revocation, [devices](#devices) a member
  can list and sign out, imports of pre-hashed accounts
  and an account event feed for the application's server, short-lived
  audience tokens that let other services verify a live session offline, and
  [delegated grants](#delegated-grants): custody of the OAuth clients, codes,
  grants and personal access tokens of an application that serves OAuth 2.1
  (for MCP connectors, say);
- `strongroom-admin`, a local operator CLI for schema migrations, retention, importing
  pre-hashed accounts, replacing their password hashes, managing delegated-grant
  clients and [recovering members who lost a second factor](#operator-factor-recovery);
- `strongroom`, the light Rust SDK (no database driver, no password hashing):
  the rules Strongroom and an application's OAuth adapter share, a typed
  service-API client, a framework-neutral OAuth 2.1 adapter, offline
  audience-token verification and rama helpers ([the SDK](#the-strongroom-crate-sdk));
- two gems: `strongroomd`, whose platform gems bundle both binaries, and
  `strongroom-rails`, a pure-Ruby Rails adapter (login/logout helpers, a request
  resolver, an optional Warden strategy).

It is not:

- an identity provider: [federated login](#federated-login-oidc) relies on
  upstream OIDC issuers or OAuth profiles. Strongroom sends
  no mail (the application mails the verification and recovery links
  Strongroom issues);
- an OAuth2 or OpenID Connect server: Strongroom keeps OAuth grants for the
  application ([delegated grants](#delegated-grants)); the application serves
  the protocol (discovery, registration, consent, the token endpoint). Its only
  JWTs are [audience tokens](#audience-tokens), minutes-long assertions of a
  live session; delegated access and refresh tokens are opaque;
- an authorization system: roles and permissions stay in your application;
- a UI.

## Architecture

- **`strongroomd`** serves the public API in plaintext HTTP/1.1 on `server.listen`.
  Put it behind a TLS-terminating reverse proxy on loopback or a private
  network. Health and metrics are served on a second, unauthenticated listener,
  `server.admin_listen` (loopback by default). The service API (registration,
  verification and recovery links, the event feed) has a third listener of its
  own, `server.service_listen`, authenticated by per-namespace service keys; see
  [Registration](#registration) and [Password recovery](#password-recovery).
- **`strongroom-admin`** runs one operator command against the configured database
  and exits: `migrate`, `provision`, `replace-password`, `prune`,
  `delegation-client` or `factors`. It never opens a listener.
- **PostgreSQL 18+** holds all state in one configured schema. `strongroomd` refuses
  to start unless the schema is exactly at the version it serves;
  `strongroom-admin migrate` creates or upgrades it (`strongroomd --migrate` does the
  same at startup, for development only).
- The database connection uses TLS when its URL asks for it (rustls with the
  webpki root store): `sslmode=require` and stronger refuse a server that cannot
  negotiate it. Postgres' default `sslmode=prefer` falls back to plaintext
  silently, so set `sslmode=verify-full` (plus `sslrootcert=`) for any remote
  database; Strongroom warns at startup when a remote URL does not require TLS.

Passwords are verified with Argon2id. Imported bcrypt (`$2a$`, `$2b$`, `$2y$`,
cost 4 to 12), legacy peppered HMAC-SHA256 (`hmac_sha256$v1$`, see
[Legacy HMAC records](#legacy-hmac-records)) and below-policy Argon2id hashes
are upgraded to current Argon2id on the next successful login. Every attempt — success, wrong password or unknown
identity — costs about the most expensive verifier class in the stored
inventory, which is re-read at most once a minute, so an already-upgraded
account cannot be recognized by how fast it answers. Session tokens are `sr1_`
followed by 32 random bytes in base64url; the database stores only their
SHA-256 digests, together with the credential, identity and token family they
belong to. Verification links (`srv1_`), recovery links (`srr1_`) and service
keys (`srk1_`) have the same shape; each kind has its own digest domain.

The Rust workspace has four crates: `strongroom-core` (the kernel: configuration,
schema migrations, credentials, sessions), `strongroom-http` (the HTTP adapter,
built on Rama), `strongroomd` (both binaries) and `strongroom`, the client SDK
applications depend on. Only `strongroom` is published to crates.io; the other
three are the daemon's own.

## Install

- From a GitHub release: each `v<version>` release attaches the platform gems,
  which carry `strongroomd` and `strongroom-admin` (with `SHA256SUMS`).
- From source: `cargo build --release --locked -p strongroomd` (Rust 1.100.1+).
- With Ruby: `gem "strongroomd"`. Platform gems for `x86_64-linux-gnu`,
  `aarch64-linux-gnu` and `arm64-darwin` bundle both binaries; `bundle exec strongroomd` and
  `bundle exec strongroom-admin` run them after checking their SHA-256 digests
  against the gem's manifest. See [The strongroomd gem](#the-strongroomd-gem).

A Rails application adds `gem "strongroom-rails"`, which carries no binary: the
daemon can come from any of the above.

## Quickstart

You need PostgreSQL 18 or newer, an empty database you own, and both binaries
on your PATH. The steps below use a throwaway password.

1. Write a configuration file. Keep the database URL out of it:

   ```toml
   # strongroom.toml
   [server]
   listen = "127.0.0.1:8080"

   [database]
   schema = "strongroom"
   max_connections = 10

   [sessions]
   ttl_seconds = 1209600 # 14 days
   ```

   ```sh
   chmod 600 strongroom.toml
   export STRONGROOM_DATABASE_URL=postgres://strongroom@127.0.0.1:5432/strongroom
   # A remote database needs TLS in the URL, for example
   # ?sslmode=verify-full&sslrootcert=/etc/strongroom/rds.pem
   ```

2. Create the schema:

   ```sh
   strongroom-admin migrate
   # applied: schema created at version 31
   ```

3. Create an org and an app. There is no API for this yet; use SQL:

   ```sh
   psql "$STRONGROOM_DATABASE_URL" <<'SQL'
   INSERT INTO strongroom.orgs (id, name)
   VALUES ('00000000-0000-7000-8000-000000000001', 'Example org');
   INSERT INTO strongroom.apps (id, org_id, name)
   VALUES ('00000000-0000-7000-8000-000000000002',
           '00000000-0000-7000-8000-000000000001', 'Example app');
   SQL
   ```

4. Import a user from a password hash. Strongroom never takes a plaintext password
   at import time; here `htpasswd` (Apache utilities) makes a bcrypt hash:

   ```sh
   hash=$(htpasswd -nbBC 12 '' 'correct horse battery' | tr -d ':\n')
   umask 077
   cat > user.toml <<EOF
   org_id = "00000000-0000-7000-8000-000000000001"
   app_id = "00000000-0000-7000-8000-000000000002"
   source = "quickstart"
   external_id = "user-1"
   identity_kind = "email"
   identity = "user@example.com"
   account_state = "Active"
   grant_state = "Granted"
   identity_state = "Verified"
   credential_state = "Active"
   mfa_required = false
   password_hash = "$hash"
   EOF
   strongroom-admin provision user.toml          # dry-run: rolled back
   strongroom-admin provision user.toml --apply  # created user_id=... identity_id=... credential_id=...
   ```

5. Start the daemon (it logs to stderr):

   ```sh
   strongroomd
   ```

6. Log in, then look the session up:

   ```sh
   curl -si http://127.0.0.1:8080/auth/login \
     -H 'X-Strongroom-Request: 1' -H 'Content-Type: application/json' \
     -d '{"org_id":"00000000-0000-7000-8000-000000000001",
          "app_id":"00000000-0000-7000-8000-000000000002",
          "identity_kind":"email","identity":"user@example.com",
          "password":"correct horse battery"}'
   # 200 {"session_id":"...","user_id":"...","expires_at":"..."}
   # set-cookie: __Host-strongroom_session=sr1_...; Expires=...; Max-Age=...; Path=/; Secure; HttpOnly; SameSite=Lax

   curl -s http://127.0.0.1:8080/me -H 'Authorization: Bearer sr1_...'
   curl -s http://127.0.0.1:8081/admin/ready
   # {"schema_version":31,"status":"ready"}
   ```

7. Sweep retired sessions and old audit events periodically (cron, systemd
   timer). Nothing deletes them on its own:

   ```sh
   strongroom-admin prune
   # expired 0 sessions, deleted 0 sessions, 0 verification and recovery links, 0 events, 0 idle MFA lockouts and 0 devices (limit 10000 per class)
   # delegation: revoked 0 grants and invalidated 0 codes of retired clients; deleted 0 codes, 0 disconnect receipts, 0 grants, 0 personal tokens, 0 spent refresh tokens and 0 clients; 0 left for a later run
   ```

## Imported accounts

`strongroom-admin provision DOCUMENT [--apply]` imports one pre-hashed account
and records its binding: `org_id`, `app_id`, `source` and `external_id`. It only
ever creates. Replaying the same document answers `already-present` with the
same receipt; a changed document is refused as a conflict.

When the application that owns the account resets or changes its password, give
Strongroom the new hash with `strongroom-admin replace-password DOCUMENT [--apply]`:

```sh
new_hash=$(htpasswd -nbBC 12 '' 'another horse battery' | tr -d ':\n')
umask 077
cat > new-password.toml <<EOF
org_id = "00000000-0000-7000-8000-000000000001"
app_id = "00000000-0000-7000-8000-000000000002"
source = "quickstart"
external_id = "user-1"
password_hash = "$new_hash"
EOF
strongroom-admin replace-password new-password.toml          # dry-run: rolled back
strongroom-admin replace-password new-password.toml --apply
```

- The account is found through the binding `provision` recorded, never by
  email; a binding that was never provisioned is refused. An account that
  holds a username can be named by it instead, see
  [a forgotten username password](#a-forgotten-username-password); one the
  application registered, by the `external_id` it registered it under, see
  [a registered account](#a-registered-account).
- The document follows the import's rules: a regular file with no group or
  other permissions, at most 16 KiB, every key above required and unknown keys
  refused. The hash must pass the same checks as an import: bcrypt `$2a$`,
  `$2b$` or `$2y$` at cost 4 to 12, or Argon2id at or above the current policy.
- With the optional `expected_password_hash`, the replacement only happens
  while the active credential still holds that hash; otherwise it is refused
  and nothing is written (see [imports over the service API](#imports-over-the-service-api)).
- In one transaction it revokes the account's active password credential, adds
  a new one holding the hash and records a `PasswordReplace` audit event that
  names both credentials, never the hash. Without `--apply` it runs the same way
  and rolls back.
- Every session issued with the old credential stops authenticating at once,
  because each session read and rotation requires its credential to be active.
  Their rows stay until they expire and `prune` sweeps them.
- The original import receipt is kept. Replaying the original `provision`
  document afterwards still answers `already-present` with the original
  `credential_id`, now the revoked one, and writes nothing: the old password
  does not come back.

It prints one line, never a hash, in the receipt's `key=uuid` format:

| Output | Meaning |
| --- | --- |
| `would-replace: user_id=… identity_id=…` | Preview only; the new credential's ID would be provisional, so it is not shown |
| `replaced: user_id=… identity_id=… credential_id=<new> revoked_credential_id=<old>` | Applied |
| `unchanged: user_id=… identity_id=… credential_id=…` | The active credential already holds exactly this hash; nothing was written |

A refusal (unknown binding or username, an account whose credential is not active, an
invalid document or hash) exits non-zero with a message on stderr and nothing
on stdout. `unchanged` compares stored hashes, so a retry right after an
applied replacement is safe. A successful bcrypt login rewrites the stored hash
as Argon2id, though: sending the same bcrypt hash again after the user has
logged in replaces the credential again and ends their sessions. Send one
replacement per password change, or name the hash you replace in
`expected_password_hash`.

An importing namespace takes the same imports and replacements over the
[service API](#imports-over-the-service-api), so the application's server needs
neither the database nor this command.

### A forgotten username password

A member who signs in with a username has no address a recovery link could go
to, and one who registered through the service API has no provisioning binding.
The operator sets a new password for them with the same command, naming the
account by `username` in place of `source` and `external_id`:

```sh
new_hash=$(htpasswd -nbBC 12 '' 'a temporary password' | tr -d ':\n')
umask 077
cat > reset.toml <<EOF
org_id = "00000000-0000-7000-8000-000000000001"
app_id = "00000000-0000-7000-8000-000000000002"
username = "mac-mini-2012"
password_hash = "$new_hash"
EOF
strongroom-admin replace-password reset.toml          # dry-run: rolled back
strongroom-admin replace-password reset.toml --apply
rm reset.toml
```

- `org_id` and `app_id` are the namespace's, from its `[accounts.<name>]` block.
- The name is the one the member signs in with today, written exactly: 3 to 32
  bytes of lowercase letters, digits, `_` and `-`. A name they left by renaming
  is reserved for them but names nobody, and is refused like a name nobody
  holds. So is a member of another namespace.
- A document names a binding or a username, never both.
- Everything else is as above: the same hash rules, outputs, `PasswordReplace`
  event and optional `expected_password_hash`. The member's sessions from the
  old password end, and so do their connected apps, pending authorization codes
  and personal tokens, as after any password replacement. Passkeys and other
  enrolled factors are untouched.
- The command is the only way in. The service API has no such call: an
  application's service key does not get to set a member's password.

Whoever runs it is deciding that the person asking is the member. Strongroom
cannot check that for an account with no address; the operator has to, by
whatever the application knows about them. Give them a temporary password and
have them change it at once.

### A registered account

An account created through the service API's registrations has no provisioning
binding, and one that signs in by email has no username: an email-only member,
or an administrator of an application, could not have their password reset by
the operator at all. Name it by the `external_id` the application registered it
under, with no `source` and no `username`:

```sh
new_hash=$(htpasswd -nbBC 12 '' 'a temporary password' | tr -d ':\n')
umask 077
cat > reset.toml <<EOF
org_id = "00000000-0000-7000-8000-000000000001"
app_id = "00000000-0000-7000-8000-000000000002"
external_id = "app-user-31"
password_hash = "$new_hash"
EOF
strongroom-admin replace-password reset.toml          # dry-run: rolled back
strongroom-admin replace-password reset.toml --apply
rm reset.toml
```

- A document names an account one of three ways: `source` with `external_id`
  (a provisioning binding), `username`, or `external_id` alone (a registration
  binding). Any other combination is refused.
- `external_id` follows the registration's rules: 1 to 256 bytes, no
  surrounding whitespace, no control characters. Nothing registered under it
  in this `org_id` and `app_id` is refused, like an unknown binding.
- Everything else is as for a username: the same hash rules, outputs,
  `PasswordReplace` event, optional `expected_password_hash`, and the sweep of
  the member's sessions, connected apps, pending codes and personal tokens.
- As there, the operator is deciding that the person asking is the member.
  Give them a temporary password and have them change it at once.

### Legacy HMAC records

Some applications stored `hmac_sha256$v1$<salt>$<digest>`: the unpadded
base64url HMAC-SHA256, keyed by one application-wide pepper, of
`"<salt>:<password>"` with the salt used as written. Strongroom imports these
records like any other hash (structural validation only, no pepper needed to
import), verifies them with the pepper it reads at boot from
`STRONGROOM_LEGACY_HMAC_PEPPER` or `STRONGROOM_LEGACY_HMAC_PEPPER_FILE` (at
least 32 bytes), and replaces each with Argon2id on its first successful login.
Without a pepper they refuse as an unusable hash.

An HMAC check costs next to nothing, so a legacy record always pays at least
one Argon2id verification: refusing an account that never logged in since its
import takes as long as refusing an unknown identity. HMAC is not a password
hash. Before removing the pepper, use `replace-password` with a supported
non-HMAC hash for each account that still has a legacy HMAC record, or have
those accounts reset their passwords. Re-importing an HMAC record does not
remove its dependency on the pepper. Remove the pepper only after no legacy
HMAC records remain.

## Configuration

Both binaries read one TOML file: `--config PATH`, else `STRONGROOM_CONFIG`, else
`./strongroom.toml`. Unknown keys are errors. The file must be a regular file of at
most 64 KiB and not group- or world-writable; if it contains `database.url` it
must not be world-readable either (group-readable logs a warning).
[`strongroom.toml`](https://github.com/seuros/strongroom/blob/master/strongroom.toml) in
the repository is an annotated example.

### `[server]`

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | required | Public API socket address |
| `admin_listen` | `127.0.0.1:8081` | Health and metrics listener; must differ from `listen` |
| `admin_allow_remote` | `false` | Allow a non-loopback `admin_listen` (it is unauthenticated) |
| `service_listen` | none | Service API listener; required once a namespace sets `service_key_env`. Must differ from `listen` and `admin_listen` |
| `service_allow_remote` | `false` | Allow a non-loopback `service_listen` (keep it on a private network) |
| `trusted_proxies` | `[]` | Up to 64 addresses or CIDR blocks whose `X-Forwarded-For` is believed |
| `max_connections` | `1024` | Open connections per listener; extra ones are closed on accept |
| `header_timeout_seconds` | `5` | Time to receive request headers; also the keep-alive idle limit |
| `request_timeout_seconds` | `30` | Whole-request deadline; later answers are `503` |
| `max_session_requests` | `64` | Concurrent `/me`, rotate and logout handlers |
| `shutdown_grace_seconds` | `10` | Drain time after SIGTERM or SIGINT |

Without `trusted_proxies`, the client is the TCP peer, so every client behind
an unlisted proxy shares the proxy's login budget. Only the rightmost
`X-Forwarded-For` entry that is not itself a trusted proxy is used; the
`Forwarded` header and the PROXY protocol are not read.

### `[database]`

| Key | Default | Meaning |
| --- | --- | --- |
| `url` | `""` | Connection URL; prefer `STRONGROOM_DATABASE_URL` or `STRONGROOM_DATABASE_URL_FILE` |
| `schema` | required | Schema holding every table: `[a-z_][a-z0-9_]*`, at most 63 bytes, no `pg_` prefix |
| `max_connections` | required | Pool size, at least 1 |
| `statement_timeout_seconds` | `15` | Longest statement on a serving connection, lock waits included |
| `lock_timeout_seconds` | `10` | Longest wait for one row lock |
| `idle_in_transaction_timeout_seconds` | `60` | Open transaction with no statement running |
| `acquire_timeout_seconds` | `3` | Wait for a pooled connection before answering `503` |

Five unreachable-database failures (pool timeout, closed pool, I/O or TLS)
within 10 seconds open a circuit: every request then answers `503` with
`Retry-After` at once, without touching the pool, until a probe 5 seconds later
succeeds. Each of those failures already answers the same `503 {"error": "server
busy"}` with `Retry-After`; only unexpected database errors answer `500`.

Each bound must be at least one second: zero is Postgres' "no limit". Schema
migrations use their own maintenance bounds instead (unbounded statements, a
30-second wait for another migrator, and at most 3 seconds for each table lock,
so a migration that meets a busy table fails instead of queueing traffic
behind it; retry it). The URL decides the transport: `sslmode` and
`sslrootcert` are honored, so `sslmode=require` or stronger refuses a server
that cannot negotiate TLS rather than continuing in plaintext. Postgres'
default (`prefer`) downgrades silently, so Strongroom logs a warning at startup for
a URL that names a remote host without requiring TLS.

### `[sessions]`

| Key | Default | Meaning |
| --- | --- | --- |
| `ttl_seconds` | required | One token's lifetime, 1 second to 400 days |
| `max_lifetime_seconds` | `2592000` | Absolute lifetime of a token family (30 days), counted from the login that started it; at least `ttl_seconds` |
| `min_rotation_interval_seconds` | `60` | Shortest interval between two rotations of one session; `0` disables the throttle |

Every session belongs to a token family: each rotation inherits the family and
the original login's timestamp, and no successor outlives
`root + max_lifetime_seconds`, so a stolen token cannot be rotated forever.

### `[retention]`

| Key | Default | Meaning |
| --- | --- | --- |
| `sessions_days` | `30` | Days a revoked or expired session row is kept |
| `tokens_days` | `30` | Days a verification or recovery link is kept after its expiry, whatever its state |
| `events_days` | `90` | Days an audit event is kept |
| `prune_interval_minutes` | none | Minutes between the daemon's own sweeps, 1 to 1440; unset, the daemon never prunes |
| `prune_batch` | `1000` | Rows of each class one round of a daemon sweep handles, 1 to 10000 |

`strongroom-admin prune [--limit ROWS]` (default 10000 rows per class) applies them:
it records sessions past their expiry as `Expired`, then deletes terminal
sessions, verification and recovery links and audit events beyond their
window. A consumed verification link is kept until then so a second click still
lands on the success page; a consumed recovery link answers `invalid_token`. Each statement is bounded by the
limit and skips locked rows, so a sweep never blocks serving traffic. Run it on
a schedule and repeat while it still reports work.

Delegated grants are swept in the same run, with each namespace's own
`revoked_retention_days`, `refresh_ttl_days`, `provisional_idle_hours` and
`client_idle_days` (the defaults for an app whose delegation was removed):
first the retirement sweep of [retired clients](#retiring-a-client), then codes,
disconnect receipts, grants, personal access tokens, old spent refresh tokens
and clients nothing references any more, children before parents. Each stage
locks rows `FOR UPDATE SKIP LOCKED` and checks eligibility again after the lock;
a row another transaction holds is left for a later run and counted in
"left for a later run", so a sweep that skipped something is not drained.

[Devices](#devices) go after `sessions_days`: a revoked one that long after its
revocation, an active one that long after its last sign-in if no live session
or grant is on it.

With `prune_interval_minutes`, `strongroomd` sweeps by itself instead: a minute
after it starts (or one interval, if shorter), then every interval, rounds of
`prune_batch` rows per class until a round comes in short, at most 100 rounds
per interval. Only one daemon of a database sweeps at a time: a sweep first
takes a session-level advisory lock on a connection of its own, closed when the
sweep ends, and a daemon that finds it taken skips that interval. A failed sweep
is logged and retried at the next interval; shutdown waits for the round under
way, never for the next one.

### `[cookies]`

| Key | Default | Meaning |
| --- | --- | --- |
| `name` | `__Host-strongroom_session` | Cookie name; `__Host-` needs `secure = true` and `path = "/"` |
| `secure` | `true` | `false` is accepted only on a loopback `listen` |
| `http_only` | `true` | |
| `same_site` | `lax` | `lax`, `strict` or `none` (`none` needs `secure = true`) |
| `path` | `/` | |

No `Domain` attribute is ever sent.

### `[login_limits]`

Every login takes, in order: a body-reader slot, the client's budget (IPv6 by
/64), the global budget, a body read (16 KiB within 2 seconds), a work slot, its
org's share of the work slots and the identity's budget. Nothing queues: a full slot answers `503`, an exhausted
budget `429`, both with `Retry-After`. All values are integers from 1 to 65535.

| Key | Default | Meaning |
| --- | --- | --- |
| `max_body_readers` | `64` | Logins still receiving their bodies |
| `max_in_flight` | `4` | Logins doing database and hash work |
| `org_max_in_flight` | half of `max_in_flight`, rounded up | Of those, at most this many for one org (orgs hash onto 64 lanes; orgs sharing a lane share its slots) |
| `client_attempts` / `client_period_seconds` / `client_burst` | `1` / `1` / `10` | Per-client rate and burst |
| `client_keys_per_shard` | `1024` | 16 shards of tracked clients |
| `global_attempts` / `global_period_seconds` / `global_burst` | `20` / `1` / `40` | Router-wide breaker |
| `identity_period_seconds` / `identity_burst` | `10` / `10` | One sustained attempt per period per identity |
| `identity_keys_per_shard` | `256` | 16 shards of tracked identities |

`4 × (global_burst + global rate × identity_period_seconds)` must not exceed
`16 × identity_keys_per_shard`. These budgets are per process and in memory;
see [Not implemented](#not-implemented).

### `[rotation_limits]`

Every explicit rotation takes, before the database: the client's budget (IPv6
by /64), the router-wide breaker, then the presented token's own budget. Each
attempt locks its session row, so this bounds how often one session can be
held, by its owner or by whoever stole it. The minimum interval between two
rotations of one session (`[sessions] min_rotation_interval_seconds`) still
applies after these, with its own `429`.

| Key | Default | Meaning |
| --- | --- | --- |
| `client_attempts` / `client_period_seconds` / `client_burst` / `client_keys_per_shard` | `20` / `1` / `100` / `1024` | Per client. A Rails application rotating on its users' behalf is one client: size this for all of them |
| `global_attempts` / `global_period_seconds` / `global_burst` | `100` / `1` / `200` | Router-wide breaker |
| `session_period_seconds` / `session_burst` / `session_keys_per_shard` | `10` / `5` / `1024` | One sustained attempt per period per presented token |

Both keyed stores follow the capacity rule against the breaker, as
`[login_limits]`'s identity store does.

### The other limits and `[passwords]`

The other route families have budgets of their own, under the same capacity
rule for their keyed store. A full slot answers `503`, an exhausted budget
`429` with `Retry-After`. The service routes' budgets are per namespace, the
public routes' per process.

| Table | Key | Default | Meaning |
| --- | --- | --- | --- |
| `registration_limits` | `max_in_flight` | `2` | Registrations doing database and hash work (they share the four password workers with logins) |
| | `global_attempts` / `global_period_seconds` / `global_burst` | `2` / `1` / `20` | Router-wide, charged before the body |
| | `identity_period_seconds` / `identity_burst` / `identity_keys_per_shard` | `60` / `3` / `256` | Per identity, as stored (case and spacing variants share it) |
| `verification_issue_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `2` / `1` / `20` | Router-wide |
| | `user_period_seconds` / `user_burst` / `user_keys_per_shard` | `600` / `3` / `512` | Per user: no mail-bombing an address |
| `verify_limits` | `client_attempts` / `client_period_seconds` / `client_burst` / `client_keys_per_shard` | `1` / `1` / `10` / `1024` | Link confirmations, per client (IPv6 by /64, `trusted_proxies` honoured); the client store follows the capacity rule against the breaker |
| | `global_attempts` / `global_period_seconds` / `global_burst` | `20` / `1` / `40` | Router-wide |
| `recovery_issue_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `2` / `1` / `20` | Router-wide, charged before the body |
| | `identity_period_seconds` / `identity_burst` / `identity_keys_per_shard` | `600` / `3` / `512` | Per address as stored, whether or not it has an account: no mail-bombing it |
| `recovery_limits` | `max_in_flight` | `2` | Completions doing database and hash work (they share the four password workers with logins); the client store follows the capacity rule against the breaker |
| | `client_attempts` / `client_period_seconds` / `client_burst` / `client_keys_per_shard` | `1` / `1` / `10` / `1024` | Recovery completions, per client (IPv6 by /64, `trusted_proxies` honoured) |
| | `global_attempts` / `global_period_seconds` / `global_burst` | `5` / `1` / `20` | Router-wide |
| `password_change_limits` | `max_in_flight` | `2` | Changes doing database and hash work (they share the four password workers with logins) |
| | `global_attempts` / `global_period_seconds` / `global_burst` | `5` / `1` / `20` | Router-wide, charged before the body |
| | `user_period_seconds` / `user_burst` / `user_keys_per_shard` | `60` / `5` / `512` | Per user: each attempt verifies a guess of the current password |
| `registration_cancel_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `2` / `1` / `20` | Cancellations, charged before the body |
| `event_feed_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `20` / `1` / `40` | Feed reads, charged before the query is read |
| `account_control_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `5` / `1` / `50` | Suspensions, reinstatements and session revocations together, charged before the body |
| `import_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `20` / `1` / `100` | Imports and imported password replacements together, charged before the body; neither hashes anything |
| `delegation_client_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `2` / `1` / `20` | Dynamic client registrations (`POST .../delegation/clients`), charged before the body |
| `delegation_limits` | `global_attempts` / `global_period_seconds` / `global_burst` | `500` / `1` / `2000` | Every other delegated-grant request together (introspection runs on every protected request), charged before the body |
| `passwords` | `min_length` | `12` | Unicode scalar values, at least 8 |
| | `max_bytes` | `1024` | UTF-8 bytes, at most 4096; a NUL character is refused too |

The password policy applies to new passwords (registration, recovery and
password change) only: logins keep accepting existing passwords whatever their
length.

### `[browser]`

| Key | Default | Meaning |
| --- | --- | --- |
| `allowed_origins` | `[]` | Up to 32 origins allowed to call with credentials: exact HTTPS origins, HTTP on loopback, or `https://*.<domain>` for every subdomain of a domain of two labels or more (same port, not the domain itself) |

With the default empty list, any request carrying an `Origin` header is refused.

### `[accounts.<name>]`

Optional named namespaces, at most 16. Each one gets its own routes and cookie,
bound to a fixed org and app. Configuring any of them removes the unscoped
routes.

| Key | Default | Meaning |
| --- | --- | --- |
| `table` | required | Your application's table for these accounts; metadata only, never queried |
| `org_id`, `app_id` | required | Existing org and app the namespace is bound to |
| `register` | `false` | Serve registration, verification links and link confirmation; needs `service_key_env` |
| `register_kinds` | `["email"]` | Identity kinds registration creates accounts for: `email`, `username`, or both. Including `username` requires `register = true`. See [Registering a username](#registering-a-username) |
| `import` | `false` | Serve imports of pre-hashed accounts and replacements of their passwords; needs `service_key_env` |
| `service_key_env` | none | Environment variable holding the namespace's service key; enables its service routes (the event feed, recovery links and account control) and recovery completion |
| `verification_ttl_hours` | `72` | Lifetime of a verification link, 1 to 720 |
| `recovery_ttl_minutes` | `30` | Lifetime of a recovery link, 5 to 1440 |
| `unverified_grace_hours` | `0` | How long after its creation an unverified identity may log in, 0 to 8760 |
| `notify_events` | `false` | `NOTIFY strongroom_events` for the namespace's feed events; see [the event feed](#get-accountsnameserviceeventsaftercursorlimit1500) |
| `oidc_providers` | `[]` | Names of the `[[oidc.providers]]` the namespace trusts; see [Federated login](#federated-login-oidc) |
| `webauthn` | none | A `[accounts.<name>.webauthn]` table: [passkeys](#passkeys-webauthn) |
| `delegation` | none | A `[accounts.<name>.delegation]` table: [delegated grants](#delegated-grants); needs `service_key_env` and a loopback `service_listen` |

Names match `[a-z][a-z0-9_]*`, at most 32 bytes. Orgs, apps, tables and service
key variables must all be distinct across namespaces.

### `[tokens]`

Optional. Mints [audience tokens](#audience-tokens) and publishes the key set
that verifies them. Needs named namespaces.

```toml
[tokens]
issuer = "https://auth.example.com"
signing_key_env = "STRONGROOM_TOKEN_SIGNING_KEY"
# previous_key_env = "STRONGROOM_TOKEN_PREVIOUS_KEY"

[tokens.audiences.maps]
namespaces = ["users"]
ttl_seconds = 600
```

| Key | Default | Meaning |
| --- | --- | --- |
| `issuer` | required | The `iss` claim: a URI of at most 255 bytes, such as `urn:example:kernel`; an `http(s)` issuer must be `https` (`http` only on loopback), without query, fragment or credentials. A stable name, not where the daemon listens |
| `signing_key_env` | required | Environment variable holding the Ed25519 key that signs, as PKCS#8 PEM |
| `previous_key_env` | none | Environment variable holding the key that signed before the last rotation; only its public half is kept, and published |
| `audiences.<name>.namespaces` | required | Named namespaces whose sessions may mint for this audience |
| `audiences.<name>.ttl_seconds` | `600` | Token lifetime, 60 to 3600; a token never outlives its session |

Audience names match `[a-z][a-z0-9._-]*`, at most 64 bytes, at most 16 of
them. Generate a key with `openssl genpkey -algorithm ed25519`.

### Second factors and federated login

The top-level `mfa_key_file` enables TOTP; see
[Multi-factor authentication](#multi-factor-authentication). Each
`[[oidc.providers]]` entry declares a provider that namespaces opt into with
`oidc_providers`; see [Federated login](#federated-login-oidc).

### Environment

| Variable | Used by | Meaning |
| --- | --- | --- |
| `STRONGROOM_CONFIG` | both | Configuration file path (default `strongroom.toml`) |
| `STRONGROOM_DATABASE_URL` | both | Overrides `database.url` |
| `STRONGROOM_DATABASE_URL_FILE` | both | Reads `database.url` from a file (same permission rules); conflicts with `STRONGROOM_DATABASE_URL` |
| `STRONGROOM_ADMIN_LISTEN` | `strongroomd` | Overrides `server.admin_listen`; ignored by `strongroom-admin` |
| each `service_key_env` | `strongroomd` | A namespace's service key, read once at boot and removed from the environment; never needed by `strongroom-admin` |
| `tokens.signing_key_env`, `tokens.previous_key_env` | `strongroomd` | Token signing keys, read once at boot and removed from the environment |
| `STRONGROOM_LEGACY_HMAC_PEPPER` | `strongroomd` | Pepper for imported `hmac_sha256$v1` records (at least 32 bytes), read once at boot and removed from the environment |
| `STRONGROOM_LEGACY_HMAC_PEPPER_FILE` | `strongroomd` | Reads that pepper from a private file (same permission rules); conflicts with `STRONGROOM_LEGACY_HMAC_PEPPER` |
| `RUST_LOG` | both | Log filter (default `info`); logs go to stderr |

## HTTP API

### Public listener

| Method | Path | Does |
| --- | --- | --- |
| `POST` | `/auth/login` | Verifies a password and issues a session |
| `POST` | `/auth/rotate` | Replaces the current session with a new one, at most once per `min_rotation_interval_seconds`, within `[rotation_limits]` |
| `DELETE` | `/auth/logout` | Revokes the current session's whole token family and clears the cookie (`204`) |
| `GET` | `/me` | Describes the current session; never rotates, sets cookies, writes or takes row locks |
| `POST` | `/accounts/<name>/auth/password` | Changes the session's password and rotates the session onto it (named namespaces only); see [Password change](#password-change) |
| `POST` | `/accounts/<name>/verify` | Confirms a verification link (registering namespaces only); see [Registration](#registration) |
| `POST` | `/accounts/<name>/recovery` | Completes a password recovery (namespaces with a service key); see [Password recovery](#password-recovery) |
| `POST` | `/accounts/<name>/token` | Mints an audience token from the current session (namespaces an audience names); see [Audience tokens](#audience-tokens) |
| `POST` | `/auth/mfa` | Answers a login's MFA challenge with a TOTP or recovery code (with `mfa_key_file` or passkeys); see [Multi-factor authentication](#multi-factor-authentication) |
| `POST` | `/accounts/<name>/auth/mfa/begin`, `.../confirm`, `.../remove` | Enrolls or removes TOTP (with `mfa_key_file`) |
| `POST` | `/accounts/<name>/auth/oidc` | Logs in with an ID token the application obtained (namespaces with `oidc_providers`); see [Federated login](#federated-login-oidc) |
| `POST` | `/accounts/<name>/auth/oidc/<provider>/begin`, `.../complete` | Managed login, for providers with an `authorization_code` table; see [Managed login API](#managed-login-api) |
| `POST` | `/accounts/<name>/oidc/link`, `/accounts/<name>/oidc/unlink` | Links or unlinks a provider identity (namespaces with `oidc_providers`) |
| `POST` | `/accounts/<name>/auth/passkey/...`, `/accounts/<name>/auth/mfa/passkey/...` | Passkey login, second factor and management (namespaces with a `webauthn` table); see [Passkeys](#passkeys-webauthn) |
| `GET` | `/.well-known/jwks.json` | The key set that verifies audience tokens (when `[tokens]` is configured) |

Each session route also answers `OPTIONS` preflights for allowed origins. With named
accounts the paths become `/accounts/<name>/auth/login` and so on, the login
body must not carry `org_id` or `app_id`, and the cookie name gets a `_<name>`
suffix.

- Login body: `{"org_id", "app_id", "identity_kind", "identity", "password"}`;
  unknown fields are refused. Identities are matched with surrounding
  whitespace stripped, and emails lowercased.
- Login answers `{"session_id", "user_id", "expires_at", "identity_verified"}`;
  rotation and `/me` answer `{"session_id", "org_id", "app_id", "user_id",
  "expires_at", "identity_verified"}`. A sign-in that declared a
  [device](#devices) adds `device_id` to all of them. `identity_verified` is `false` only for an
  unverified identity inside its namespace's grace. Login and rotation deliver
  the token **only** in `Set-Cookie`; clients that do not keep cookies read it
  from there and send `Authorization: Bearer <token>`.
- Credentials: an `Authorization` header always wins over the cookie, even when
  it is invalid. Duplicate headers or cookies are refused.
- A response that replaces or clears a cookie also ends that cookie's session:
  a successful login revokes the session of the cookie it replaces (a failed one
  does not), and a logout that authenticates with a bearer token revokes the
  cookie's session too. An invalid or foreign `Authorization` header still
  decides nothing about the cookie.
- Presenting an already-rotated token to rotation or logout is reuse: the whole
  token family is revoked and the answer is `401`. Concurrent rotation of one
  token therefore ends the family — callers must coordinate rotation. `/me`
  never revokes anything.
- A session also ends when the credential it was issued for is revoked (as
  `strongroom-admin replace-password` does), its identity is disabled, or its
  identity is still unverified once the namespace's grace has run out, with no
  call to Strongroom needed.
- `POST` and `DELETE` require exactly one `X-Strongroom-Request: 1` header. It
  marks intent; it is not a secret.
- Errors are `{"error": "<message>"}`: `400` malformed input, `401` invalid
  credentials or session, `403` origin or intent refused, `413` body over
  16 KiB, `422` a new password the policy refuses (with a `reason`), `429`
  rate limited, `503` busy, timed out or the database unreachable, `500`
  internal error.
  API responses carry `Cache-Control: no-store`.

Each login decision is logged once at `info` under the `strongroom::login` target,
with a keyed identity tag instead of the identity, and never a password, token
or cookie. Password changes are logged under `strongroom::password` and recovery
completions under `strongroom::recovery`, with no identity, password or token.

### Service listener

| Method | Path | Does |
| --- | --- | --- |
| `POST` | `/accounts/<name>/service/registrations` | Creates an account with an unverified email identity, or a username where the namespace lists the kind (registering namespaces) |
| `POST` | `/accounts/<name>/service/registrations/cancel` | Deletes a registration whose address was never verified (registering namespaces) |
| `POST` | `/accounts/<name>/service/verifications` | Issues a verification link (registering namespaces) |
| `POST` | `/accounts/<name>/service/recoveries` | Issues a password recovery link |
| `POST` | `/accounts/<name>/service/suspensions` | Suspends a user's account, ending its sessions and links |
| `POST` | `/accounts/<name>/service/reinstatements` | Lifts a suspension |
| `POST` | `/accounts/<name>/service/revocations` | Ends every live session of a user |
| `POST` | `/accounts/<name>/service/closures` | `{user_id}`: closes the account for good and answers `{state: "Disabled", changed, revoked_sessions}`. See [Account control](#account-control) |
| `POST` | `/accounts/<name>/service/usernames` | `{user_id, username}`: gives the user another username and answers `{identity_id, changed}`. `400 invalid_username`, `409 identity_taken`, `409 no_username` (an email-only member), `409 account_inactive`. See [Account control](#account-control) |
| `GET` | `/accounts/<name>/service/sessions?user_id=<uuid>` | Lists a user's live sessions in the namespace: `{sessions: [{session_id, family_id, signed_in_at, rotated_at, expires_at, amr}]}`, newest sign-in first, at most 100. `rotated_at` is `null` until the session rotates. Strongroom keeps no address or user agent; the application marks the member's own by the `session_id` `/me` gives it |
| `POST` | `/accounts/<name>/service/sessions/revocations` | `{user_id, family_id}`: ends one sign-in, every row of its family, and answers `{revoked}`. Delegated grants and personal tokens are left alone, as a logout leaves them |
| `POST` | `/accounts/<name>/service/imports` | Imports an account with a pre-hashed password (importing namespaces) |
| `POST` | `/accounts/<name>/service/imports/password` | Replaces an imported account's password, if it still holds the expected hash (importing namespaces) |
| `GET` | `/accounts/<name>/service/devices?user_id=<uuid>` | Lists a user's active devices in the namespace; see [Devices](#devices) |
| `GET` | `/accounts/<name>/service/passkeys?user_id=<uuid>` | Lists a user's active passkeys and security keys; see [Security keys](#security-keys) |
| `POST` | `/accounts/<name>/service/devices/labels` | `{user_id, device_id, label}`: relabels a device and answers `{changed}` |
| `POST` | `/accounts/<name>/service/devices/revocations` | `{user_id, device_id}`: ends a device, its sessions and the grants issued to it, and answers `{revoked, revoked_sessions, revoked_grants}` |
| `GET` | `/accounts/<name>/service/events` | Reads the namespace's event feed |
| | `/accounts/<name>/service/delegation/...` | [Delegated grants](#delegated-grants) (namespaces with `[accounts.<name>.delegation]`) |

All need the namespace's `X-Strongroom-Service-Key`; see [Registration](#registration).
Errors use the public listener's `{"error": ...}` shape, with `409` and `422`
codes of their own. Each registration, cancellation, verification, recovery,
account control and import decision is logged once at `info` under the
`strongroom::service` target, and
each link confirmation under `strongroom::verify`, without identities,
passwords, keys or tokens.

### Admin listener

| Method | Path | Answers |
| --- | --- | --- |
| `GET` | `/admin/live` | `200` while the process serves |
| `GET` | `/admin/ready`, `/admin/health` | `200` when the database answers at the expected schema version, else `503` |
| `GET` | `/admin/metrics` | Prometheus text: `strongroom_login_total{outcome}`, `strongroom_registration_total{outcome}`, `strongroom_verification_issue_total{outcome}`, `strongroom_registration_cancel_total{outcome}`, `strongroom_verify_total{outcome}`, `strongroom_recovery_issue_total{outcome}`, `strongroom_recovery_total{outcome}`, `strongroom_password_change_total{outcome}`, `strongroom_account_control_total{outcome}`, `strongroom_import_total{outcome}`, `strongroom_delegation_total{outcome}`, `strongroom_audience_tokens_issued_total`, `strongroom_session_busy_total`, `strongroom_rotations_rate_limited_total`, `strongroom_rotations_throttled_total`, `strongroom_connections_refused_total`, `strongroom_request_timeouts_total`, `strongroom_db_breaker_refusals_total`, `strongroom_db_breaker_open` |

## Registration

A namespace with `register = true` lets the application's server create
accounts, issue verification links and follow what happens to its accounts.
Strongroom hashes the password itself (Argon2id) and never sends mail. The
password is optional: see [Registering without a
password](#registering-without-a-password).

```toml
[server]
listen = "127.0.0.1:8080"
service_listen = "127.0.0.1:8082"

[browser]
allowed_origins = ["https://app.example.com"]  # the page that confirms links

[accounts.users]
table = "users"
register = true
org_id = "00000000-0000-7000-8000-000000000001"
app_id = "00000000-0000-7000-8000-000000000002"
service_key_env = "STRONGROOM_USERS_SERVICE_KEY"
```

```sh
# 32 random bytes as `srk1_` + 43 base64url characters
export STRONGROOM_USERS_SERVICE_KEY="srk1_$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')"
```

### Service listener and keys

- The service routes are served only on `server.service_listen`, never on the
  public listener. It is loopback-only unless `service_allow_remote = true`; it
  belongs on a private network next to the application's servers, not behind
  the public proxy.
- Each namespace with `service_key_env` has its own key, read from that
  environment variable once at boot: `srk1_` followed by 43 base64url
  characters (32 random bytes). `strongroomd` refuses to start when the
  variable is unset or malformed, or when two namespaces hold the same key. It
  keeps only the key's SHA-256, zeroizes what it read and removes the variable
  from its environment before starting any thread, so child processes do not
  inherit it. (The operating system may still show the environment the
  process started with, as `/proc/<pid>/environ` does; keep that private.)
- Every request sends `X-Strongroom-Service-Key: <key>`. A missing, duplicate,
  malformed or wrong key answers `401 {"error": "invalid service key"}`,
  compared in constant time. A request carrying `Origin` or any `Sec-Fetch-*`
  header came from a browser and is refused with `403` before the key is read.
- Service routes are `/accounts/<name>/service/...`. Without `register` or
  `import`, a keyed namespace serves its event feed, recovery links and account
  control. Each namespace has its own registration, cancellation,
  verification-issue, recovery-issue, account control, import and feed budgets.
- The SQL functions behind registration, cancellation, links, recovery,
  password change and account control are not executable by `PUBLIC`, like the
  import functions: a serving role that does not own the schema needs
  `GRANT EXECUTE` on them. A role granted recovery also needs `EXECUTE` on
  `recovery_password_decision(uuid, uuid, uuid, text)` and `SELECT` on
  `registration_bindings` for the passwordless receipt lookup.
  That includes the [delegated-grant](#delegated-grants) functions, and in
  particular `revoke_user_delegated_grants`, which suspension, sign-out
  everywhere, recovery, password change and password replacement call: a
  serving role without it cannot run those.
  Such a role also needs `SELECT, INSERT, UPDATE, DELETE` on the tables
  `delegated_clients`, `delegated_codes`, `delegated_grants`,
  `delegated_refresh_tokens`, `delegated_disconnects` and
  `personal_access_tokens` (prune deletes from all six), for example:

  ```sql
  GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA strongroom TO strongroom_serving;
  GRANT SELECT, INSERT, UPDATE, DELETE ON
      strongroom.delegated_clients, strongroom.delegated_codes,
      strongroom.delegated_grants, strongroom.delegated_refresh_tokens,
      strongroom.delegated_disconnects, strongroom.personal_access_tokens
      TO strongroom_serving;
  ```

### `POST /accounts/<name>/service/registrations`

For email registration, the body is `{"external_id", "identity_kind": "email", "identity", "password"}`;
unknown fields are refused. `password` may be omitted or `null`; `""` is a
password, which the policy refuses.

| Answer | When |
| --- | --- |
| `201 {"user_id", "identity_id", "identity_state": "Unverified"}` | Created: a user, an `Active` account in the org, a `Granted` app grant, an unverified email identity, an active password credential (only when a password is given), a receipt and a `Register` event (`meta.credential_id` is `null` without a password), in one transaction |
| `200` with the same body | A replay of the same `external_id` and identity (any spelling the canonical form shares, any password or none): nothing is written, and the password is neither checked against the policy, hashed again nor replaced. `identity_state` is the identity's current state |
| `409 {"error": "binding_conflict"}` | The `external_id` is bound to a different identity |
| `409 {"error": "identity_taken"}` | Another principal holds the identity; concurrent registrations of one identity leave exactly one account |
| `422 {"error": "invalid_password", "reason": "too_short" \| "too_long" \| "invalid"}` | A password was given and the `[passwords]` policy refused it (`invalid`: a NUL character) |
| `400 {"error": "invalid registration request"}` | A malformed `external_id` (1 to 256 bytes, no surrounding spaces or controls), an identity kind the namespace's `register_kinds` does not list, or an address that is not plausibly one |

Receipts live in `registration_bindings`, apart from operator imports:
`strongroom-admin replace-password` does not reach a registered account
through `source` and `external_id`. It reaches one that holds a username by
that name, see [a forgotten username password](#a-forgotten-username-password),
and any registered account by its `external_id` alone, see
[a registered account](#a-registered-account).

`identity_taken` is an enumeration oracle for the caller, and a fast one: it
answers before any hashing. It is meant for the application's server; do not
pass it on to whoever is signing up (answer "check your mail" either way).

#### Registering without a password

Leave `password` out (or send `null`) and the account is created with its
unverified email identity and no password credential. No password logs it
in: a login for its address answers `401 invalid credentials`, grace period or
not, and pays the same dummy password verification as an address nobody holds,
so the hash work does not tell them apart. The database lookup before it is
not identical (the identity is found, then no credential), a difference far
below the hash's cost but not zero. The person sets a first password through
[password recovery](#password-recovery), which needs a verified address:

1. Issue a verification link (`POST .../service/verifications`) and mail it.
2. The person confirms it (`POST /accounts/<name>/verify`).
3. Issue a recovery link (`POST .../service/recoveries`) and mail it. Before
   step 2 this answers `409 identity_unverified`.
4. The person chooses the password (`POST /accounts/<name>/recovery`); the
   `RecoveryComplete` event has `meta.revoked_credential_id: null`. The
   password is bound to the identity and logs in from then on.

**Never mint a recovery token on the strength of a verification answer
alone.** `POST /accounts/<name>/verify` answers a link consumed earlier with
`already_verified`, and a verified address stays verified: an integration that
treats either as fresh proof turns an old verification URL, from a browser
history, a forwarded mail or a log, into the power to set the password. Mail
the recovery link separately to the registered address. Do not return it to
the browser that started registration: even a single-use setup token issued to
that browser does not prove that its user controls the mailbox.

A recovery link sets a first password only for an account a registration
without a password created in that org, through the verified email identity on
its receipt, while it holds no password credential at all. A verified alias is
not a substitute for that address. Any other account without a password (federated, passkey-only,
provisioned by hand) gets `404`, as before: a mailbox must not add a password
beside an identity provider. So does one whose password was revoked. To know
whether the address was confirmed, replay the registration (its
`identity_state`) or read `IdentityVerify` in the event feed.

Such an account is still open to squatting until it is verified: whoever
registers an address they do not own cannot log in, but whatever the
application bound to that `external_id` reaches the mailbox's owner once they
verify and recover. Keep nothing on an unverified registration that the
owner should not inherit, or cancel it instead.

#### Registering a username

A namespace whose `register_kinds` lists `username` also takes
`{"external_id", "identity_kind": "username", "identity", "password"}`: an
account with a name its holder chose and no address at all. Listing only
`username` refuses addresses on the registration endpoint; it does not
restrict imports or change existing identities.

```toml
[accounts.members]
register = true
register_kinds = ["username"]
```

With the Rails client, pass `identity_kind: "username"` to both `register`
and `login`; omitting it still selects email.

- **The name** is 3 to 32 bytes of ASCII lowercase letters, digits, `_` and
  `-`, starting with a letter or digit; anything else answers `400`. It is
  stored and compared as bytes, never folded: lowercase what the person
  typed before registering and before logging in if `Alice` should mean
  `alice`. Imported usernames are not held to this grammar.
- **A password is required.** Omitting it answers `400`: no link could ever
  set a first one.
- **The identity is `Verified` from the start** (`201` says so), since there
  is nothing a link could confirm. It logs in at once, whatever
  `unverified_grace_hours` is, and `identity_verified` is `true`.
- **It cannot be cancelled.** `registrations/cancel` answers
  `409 already_verified`: the name belongs to whoever registered it first.
  Suspend the account instead.
- **There is no self-service recovery.** Recovery links are for verified
  addresses, and this account has none. Someone who forgets the password
  needs another login method already enrolled, such as a passkey, or the
  operator, see [a forgotten username password](#a-forgotten-username-password).
  Say so where people sign up.
- Replay, `binding_conflict`, `identity_taken` and `invalid_password` answer
  as above. `identity_taken` is how the application learns a name is in use,
  and here it has to tell the person.

### `POST /accounts/<name>/service/registrations/cancel`

Body `{"external_id"}`. Withdraws a registration whose address was never
verified, such as one made with somebody else's address: the user, its
account, grant, identity, credential (if it has one), links, sessions and receipt are deleted
in one transaction, and a `RegistrationCancel` event is written; earlier events
are kept. Afterwards the address and the external ID can be registered again.
The application decides when (for example, unverified sign-ups older than a
week).

| Answer | When |
| --- | --- |
| `200 {"status": "cancelled"}` | Deleted |
| `404 {"error": "not found"}` | No registration for this external ID in the namespace |
| `409 {"error": "already_verified"}` | The address was verified: the account is its owner's |
| `409 {"error": "identity_disabled"}` | The identity was disabled; it is left for an operator |
| `503` with `Retry-After` | One of its sessions is being rotated right now; retry |

### `POST /accounts/<name>/service/verifications`

Body `{"user_id"}`. Answers `201 {"token", "expires_at"}`: a link token
(`srv1_` + 43 base64url characters) valid for `verification_ttl_hours`. Issuing
revokes the identity's earlier links. `404 {"error": "not found"}` when the
user has no account in this namespace (or no email identity that can be
verified), `409 {"error": "already_verified"}`, `429` past the per-user budget.
Only the token's digest is stored.

Mail a link to **your own page** with the token in the URL fragment, for
example `https://app.example.com/email/confirm#srv1_...`. A fragment is never
sent in a request, so neither your servers' logs nor a `Referer` header ever
see the token, and mail link scanners that fetch the page verify nothing. The
page shows a button; its click sends the token to Strongroom.

### `POST /accounts/<name>/verify`

On the **public** listener, from the application's page. Body `{"token"}`;
unknown fields are refused. It takes the same browser policy as every public
mutation: exactly one `X-Strongroom-Request: 1` header, and an `Origin`, if
present, listed in `[browser] allowed_origins` (it answers the CORS preflight
for those). It consumes the token once and moves the identity from
`Unverified` to `Verified`, with an `IdentityVerify` event whose actor is the
link.

| Answer | When |
| --- | --- |
| `200 {"status": "verified"}` | Confirmed now |
| `200 {"status": "already_verified"}` | The token was consumed before and the identity is verified (a second click) |
| `400 {"error": "invalid_token", "reason": "invalid"}` | Unknown, revoked, malformed or foreign, or its identity is disabled |
| `400 {"error": "invalid_token", "reason": "expired"}` | Past its expiry |
| `403` | Browser policy |
| `429` / `503` | `[verify_limits]` per client (trusted proxies honoured) or busy |

Nothing but that token and its identity ever changes. The token travels in
the request body only; it is never logged, counted or echoed. The path is
exactly `/accounts/<name>/verify`, so a proxy can route it by exact match.

```js
await fetch("https://auth.example.com/accounts/users/verify", {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-Strongroom-Request": "1" },
  body: JSON.stringify({ token: location.hash.slice(1) }),
});
```

### The unverified-login grace

`unverified_grace_hours` decides what an unverified identity may do: `0` (the
default) refuses its logins and stops its sessions from resolving; `N` admits
it until `N` hours after the identity was created. Login, `/me` and rotation all
apply it; a verified identity is unaffected, and the unscoped routes use `0`.

`register = true` serves registration and needs `service_key_env` and
`server.service_listen`; a configuration that sets it without them is refused.

### `GET /accounts/<name>/service/events?after=<cursor>&limit=<1..500>`

The namespace's account events: every event but the per-request `Issue` and
`Rotate`, which stay in the audit log. Today those are `Provision`, `Register`,
`RegistrationCancel`, `VerificationIssue`, `IdentityVerify`,
`PasswordHashUpgrade`, `PasswordReplace`, `Revoke`, `RecoveryIssue`,
`RecoveryComplete` and `PasswordChange`; a new account event type joins the
feed without a schema change.

```json
{"events": [{"id": "...", "type": "IdentityVerify", "user_id": "...", "identity_id": "...",
             "at": "2026-10-25T12:00:00.123456Z", "meta": {"token_id": "..."}}],
 "next": "AQAAAAAAAAAB...",
 "oldest_at": "2026-07-27T09:00:00.000001Z"}
```

- `limit` defaults to 100. `next` is the opaque cursor after the last event; it
  is `null` for an empty page, in which case keep the cursor you have and ask
  again later.
- `meta` names what the event concerns (`session_id`, `credential_id`,
  `token_id`, `revoked_credential_id`, `expires_at`) and never holds a secret,
  hash or token. A `Revoke` that a recovery or a password change made carries
  `"reason": "recovery"` or `"password_change"`.
- Events are ordered by the transaction that wrote them and returned only once
  every older transaction **on the whole server** has finished, so one that
  commits after a later one is never skipped. A long-running transaction
  anywhere on the server (a report, a stuck session, an idle-in-transaction
  client) therefore holds the feed back until it ends; it never makes it skip.
- `oldest_at` is when the oldest event the feed still holds happened (`null`
  when it holds none). `strongroom-admin prune` deletes events older than
  `events_days` whether or not anyone read them: a consumer whose last event is
  older than `oldest_at` has lost the events in between and should resync.
- A cursor naming a transaction this database has not reached answers
  `409 {"error": "cursor_ahead"}`: the database was restored, failed over to a
  server that never saw it, or copied. Drop the cursor and read from the start.

With `notify_events = true`, each feed event of the namespace also sends
`NOTIFY strongroom_events` with the app ID as its payload, from the writing
transaction, so a process that can `LISTEN` on the database may poll as soon as
something happens. It is a hint only; the feed is the record. It is off by
default because PostgreSQL serializes the commits of every notifying
transaction on the server through one queue lock, which login traffic would
then contend for.

### Disabled identities and their links

Closing an account disables its identities and revokes their outstanding
links. An operator can also disable one identity in SQL: its outstanding
verification and recovery links then stay `Issued`, but confirming or
completing one for a disabled identity is refused, and no new one is issued
for it.

## Password recovery

Any namespace with `service_key_env` lets the application's server issue
recovery links, for imported and registered accounts alike; `register` is not
needed. The application mails the link; the person follows it to the
application's own page, chooses a new password there, and the page sends both
to Strongroom.

### `POST /accounts/<name>/service/recoveries`

Body `{"identity_kind": "email", "identity"}`; unknown fields are refused. The
address is matched as stored (surrounding whitespace stripped, lowercased).

| Answer | When |
| --- | --- |
| `201 {"token", "expires_at", "user_id"}` | A recovery link (`srr1_` + 43 base64url characters) valid for `recovery_ttl_minutes`, with a `RecoveryIssue` event. The identity's earlier unused recovery links are revoked, whichever app issued them |
| `404 {"error": "not found"}` | No identity holds the address in this namespace, or its account is not `Active`, its app grant not `Granted`, the app not `Active`, the identity `Disabled`, its password credential revoked, or it has no password credential and was not registered without one (see [Registering without a password](#registering-without-a-password)). Nothing is written |
| `409 {"error": "identity_unverified"}` | Otherwise usable, but its address was never verified. Nothing is written |
| `400 {"error": "invalid recovery request"}` | Another identity kind, or a value no identity can hold |
| `429 {"error": "recovery issue rate limited"}` with `Retry-After` | `[recovery_issue_limits]`, charged for unknown addresses too |

Only the token's digest is stored.

Links belong to the identity and its user, not to an app: every app of the
same org shares them. Issuing a link for an identity revokes its earlier ones,
and completing one revokes the user's others and ends the user's sessions in
every app of the org. Configured namespaces never share an org, but other apps
of a namespace's org do.

**Only verified addresses recover.** Anybody can register an address they do
not own. Recovering it would hand the mailbox's owner the principal that
registrant prepared, with whatever the application bound to its `external_id`,
so an unverified identity gets `409 identity_unverified` instead of a link.
Cancel that registration (`registrations/cancel`) and let the owner register
afresh; do not mail a verification link in its place, which would let the
owner verify the registrant's principal and then recover it.

`404` tells the caller whether an address has an account. It is meant for the
application's server: **answer your own users the same way either way** ("if
that address has an account, a link is on its way"), and spend the same time
doing it, or the recovery form becomes an account directory.

Mail a link to **your own page** with the token in the URL fragment, for
example `https://app.example.com/password/reset#srr1_...`, for the same reasons
as verification links: a fragment is never sent in a request, so no server log
or `Referer` header sees it, and a mail scanner that fetches the page changes
nothing. Do not put the token in a background job's arguments unencrypted:
issue the link where the mail is built.

### `POST /accounts/<name>/recovery`

On the **public** listener, from that page. Body `{"token", "password"}`;
unknown fields are refused. It takes the same browser policy as every public
mutation (one `X-Strongroom-Request: 1`, an allowed `Origin` if any, CORS
preflights answered for those) and `[recovery_limits]` per client.

The link is looked up first, so an unknown or expired one costs no hash work;
then the new password must pass `[passwords]`. In one transaction Strongroom
then consumes the link, revokes the identity's password credential (for an
account registered without a password that has none, this sets the first
one) and adds an Argon2id one, revokes every live session of the user in the org (in every app,
whatever credential issued it; every family, one `Revoke` event each, in the
feed of the session's app) and revokes the user's other recovery links. A
session being rotated or logged out at that very moment is left to that
request rather than waited on: a rotation's successor inherits its session's
credential, so one issued with the revoked password never authenticates. If
the session uses a credential recovery did not revoke (including another
password, a passkey or a federated credential), its in-flight rotation can
leave a live successor even though the answer is `recovered`.
End such sessions afterwards with sign-out everywhere if that matters. Setting
a [first password](#registering-without-a-password) skips no session: if one
is busy it answers `503` and the link stays unused, so retry.

| Answer | When |
| --- | --- |
| `200 {"status": "recovered"}` | Done, with a `RecoveryComplete` event whose actor is the link |
| `400 {"error": "invalid_token", "reason": "invalid"}` | Unknown, already used (a second click), revoked, malformed or foreign, or its principal is no longer usable or its identity not verified |
| `400 {"error": "invalid_token", "reason": "expired"}` | Past its expiry |
| `422 {"error": "invalid_password", "reason": "too_short" \| "too_long" \| "invalid"}` | `[passwords]` refused it; the link is still unused |
| `403` | Browser policy |
| `429 {"error": "recovery rate limited"}` / `503` | `[recovery_limits]` per client (trusted proxies honoured), or no work slot |

The token and the password travel in the request body only; neither is ever
logged, counted or echoed. The path is exactly `/accounts/<name>/recovery`.

```js
await fetch("https://auth.example.com/accounts/users/recovery", {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-Strongroom-Request": "1" },
  body: JSON.stringify({ token: location.hash.slice(1), password: form.password.value }),
});
```

## Password change

### `POST /accounts/<name>/auth/password`

On the public listener, in every named namespace. The caller authenticates with
its session token exactly as `/me` does (an `Authorization: Bearer` header
wins over the cookie) and sends `{"current_password", "new_password"}`; unknown
fields are refused. Exactly one `X-Strongroom-Request: 1` is required, and the
browser policy applies when an `Origin` is present: the application's server
can call it without one.

In order: the session must be live (`401 {"error": "invalid session"}`); its
identity must be verified (`409 {"error": "identity_unverified"}`: nobody has
proven they own an unverified address, so knowing its password proves
nothing); the session must have been issued with the password a login for its
identity now verifies (`409 {"error": "credential_changed"}`: log in again,
then change it); the new password must pass `[passwords]` (`422`, as for
recovery); the user's `[password_change_limits]` budget is charged (`429
{"error": "password change rate limited"}`); and the current password is
verified at the same cost as a login whatever the stored verifier. A wrong one
answers `401 {"error": "invalid credentials"}`. None of these refusals changes
anything: the session keeps working. A refused new password never verifies the
current one, so it cannot confirm a guess either.

Then, in one transaction: the session's password credential is revoked and an
Argon2id one added; the presented session is rotated onto the new credential
within its own family (its absolute lifetime does not grow); every other live
session family of the user in the org is revoked, in every app, whatever
credential issued it (one `Revoke` event each, in the feed of the session's
app); a `PasswordChange` event names the new credential, the revoked one and
the caller's new session. Recovery links are left alone: they reach only the
mailbox's owner, while a password or a session may be someone else's. A session
being rotated or logged out at that very moment is left to that request, as
for recovery.

The answer is the rotated session, delivered as `/auth/rotate` delivers it:
`200` with `{"session_id", "org_id", "app_id", "user_id", "expires_at",
"identity_verified"}` and the token **only** in `Set-Cookie`. The presented
token is retired like any rotated one: presenting it again is reuse and ends
the family. `503` with `Retry-After` answers a change whose own session was
being rotated or logged out by another request at that very moment; nothing
changed, retry.

## Audience tokens

Some services need to know who is calling without asking Strongroom on every
request: a tile server, a websocket gateway. An audience token is a compact
JWS (`alg: EdDSA`, RFC 8037) asserting that a session was live when it was
minted, for one named audience. The service verifies it offline against
`GET /.well-known/jwks.json`.

### `POST /accounts/<name>/token`

```json
{"audience": "maps"}
```

Authenticated by the session, cookie or bearer, under the same browser policy
as the other session mutations (allowed `Origin`, `X-Strongroom-Request: 1`).
It answers:

```json
{"token": "eyJ…", "token_type": "Bearer", "audience": "maps", "expires_at": "2026-11-07T12:10:00Z"}
```

The token's claims:

| Claim | Value |
| --- | --- |
| `iss` | `tokens.issuer` |
| `aud` | the audience |
| `sub` | the kernel user ID (the `user_id` of `/me`) |
| `ns` | the namespace |
| `org`, `app` | the namespace's org and app |
| `iat`, `nbf` | minting time |
| `exp` | `iat + ttl_seconds`, or the session's expiry if sooner |
| `jti` | 128 random bits, base64url |
| `identity_verified` | as `/me` reports it |

No email, identity, local ID or session secret is included. Tokens are not
stored: a logged-out, revoked or suspended session mints no more, and tokens
already issued end at `exp`, which is why lifetimes are minutes.

- `400 unknown audience` for an audience that does not exist or does not
  accept the namespace, decided before the session is looked up;
  `401 invalid session` otherwise, as for `/me`.
- The route exists only in namespaces an audience names, and only when the
  daemon has keys; without `[tokens]` neither route is served.
- `strongroom_audience_tokens_issued_total` counts minted tokens.

### `GET /.well-known/jwks.json`

The current key, then the previous one during a rotation, as RFC 8037 JWKs
(`kty: OKP`, `crv: Ed25519`, `use: sig`, `alg: EdDSA`) whose `kid` is the
RFC 7638 thumbprint. Public, with `Cache-Control: public, max-age=300`.

To rotate: start the daemon with the new key in `signing_key_env` and the old
one in `previous_key_env`, wait for verifiers to refetch the key set and for
the longest `ttl_seconds` to pass, then drop `previous_key_env`.

## Account control

Every keyed namespace lets the application's server suspend, reinstate and
sign out its users. The body is `{"user_id"}`; unknown fields are refused. A
user belongs to the namespace through its account in the org and its grant in
the app, in any state: anything else is `404 {"error": "not found"}`.

A suspension and a revocation end every live session of the user in the org,
in every app, atomically: a session another request is rotating or logging out
at that very moment refuses the whole operation with `503` and `Retry-After`
(nothing changed; retry) rather than survive it. All three routes share
`[account_control_limits]`.

### `POST /accounts/<name>/service/suspensions`

In one transaction the user's account in the org becomes `Suspended`, every
live session of the user in the org is revoked (one `Revoke` event each,
`{"reason": "suspension"}`), the user's outstanding verification and recovery
links in the org are revoked, and an `AccountSuspend` event is recorded. Until
it is reinstated, no login, session lookup, rotation, recovery or password
change works for the user anywhere in the org.

| Answer | When |
| --- | --- |
| `200 {"state": "Suspended", "changed": true, "revoked_sessions": n}` | Suspended |
| `200 {"state": "Suspended", "changed": false, "revoked_sessions": 0}` | It was suspended already; nothing was written |
| `409 {"error": "account_disabled"}` | The account is `Disabled`, which is final |

### `POST /accounts/<name>/service/reinstatements`

The account becomes `Active` again, with an `AccountReinstate` event. The
sessions and links the suspension revoked stay revoked: the user logs in
afresh. `200 {"state": "Active", "changed": true}`, or `"changed": false` when
it was active already; `409 {"error": "account_disabled"}` as above.

### `POST /accounts/<name>/service/revocations`

Ends every live session of the user in the org, whatever its account's state,
with one `Revoke` event each (`{"reason": "service"}`): "sign out everywhere".
Verification and recovery links are left alone; they reach only the mailbox's
owner. Answers `200 {"revoked_sessions": n}`.


### `POST /accounts/<name>/service/closures`

`{"user_id"}`. The member leaves, for good. In one transaction the account
becomes `Disabled`, the state no suspension or reinstatement applies to; the
user's identities in the org become `Disabled` and the credentials bound to
them `Revoked`; every live session ends (`Revoke`, reason `account_closed`);
outstanding verification and recovery links are revoked; every delegated
grant, pending code and personal token ends (reason `account_closed`); and an
`AccountClose` event is recorded. The answer is `200 {"state": "Disabled",
"changed", "revoked_sessions"}`; closing a closed account changes nothing and
answers `changed: false`. `404` for a user outside the namespace.

Nothing is deleted. The identities keep their values, so a closed member's
username or address stays taken: nobody else can register it and be mistaken
for them. Erasing the value is not something Strongroom does; an application
that must erase it does so in SQL, knowing the name becomes available again.

### `POST /accounts/<name>/service/usernames`

`{"user_id", "username"}`. The username follows the registration rule: 3 to 32
of `a-z`, `0-9`, `_` and `-`, starting with a letter or digit (`400
{"error": "invalid_username"}` otherwise). The account must be `Active`
(`409 account_inactive`) and the user must have a username identity in the org
(`409 no_username`, as an email-only member has none).

The identity keeps its ID and takes the new name, so every session,
credential, grant and token bound to it goes on working: this is a rename, not
a new identity, and it ends nothing. The name left behind is not released: a
`Disabled` identity of the same user holds it, so it is refused to everyone
else (`409 identity_taken`, for a live name and a reserved one alike) and the
member can take it back, which moves the reservation to the name they leave.
One `IdentityChange` event is recorded, with `{"kind": "username"}` and no
name. The answer is `200 {"identity_id", "changed"}`; `changed` is `false`
when it was their name already.

The application's server decides who may ask: Strongroom checks the service
key, not the member's password. Ask for the password first (`/auth/login`
answers it) when a rename should need one.

### `GET /accounts/<name>/service/sessions`

`?user_id=<uuid>` and nothing else. The user's live sessions in the
namespace's org and app, as a lookup would accept them, newest sign-in first,
at most 100: `{"sessions": [{"session_id", "family_id", "signed_in_at",
"rotated_at", "expires_at", "amr"}]}`. A session family is one sign-in:
`family_id` and `signed_in_at` stay the same across rotations, `session_id`
is the current row (the one `/me` names) and `rotated_at` is `null` until the
first rotation. Strongroom keeps no address or user agent for a session; a
sign-in that declared a [device](#devices) also carries its `device_id`.

`POST /accounts/<name>/service/sessions/revocations` with `{"user_id",
"family_id"}` ends that one sign-in, every row of it, with a `Revoke` event
each, and answers `{"revoked"}` (`false` for a family that is not the user's
or is already over). Delegated grants and personal tokens are left alone, as a
logout leaves them. A session being rotated or logged out at that moment
answers `503`: retry.

## Devices

A device is where a member signs in: a phone, a laptop, a CLI. The application
declares it when a session is issued; Strongroom keeps it, links the sign-in
to it and lets the application list a member's devices, relabel one, and sign
one out everywhere at once.

A device is **client-supplied and unauthenticated**. It is a label for a "your
devices" page and a handle for revocation, never a reason to trust a sign-in:
do not skip a second factor because the device is known. A hardware key is a
[passkey](#passkeys-webauthn), not a device.

Declare it by adding `device` to the request that issues the session:

```json
{"identity_kind": "email", "identity": "user@example.com", "password": "...",
 "device": {"id": "9f1c...", "label": "Pixel 9", "kind": "native"}}
```

- `id` is the application's own identifier, 1 to 128 bytes: generate a random
  value per device and keep it there (a long-lived cookie, the keychain). The
  same `id` from the same user in the same app is the same device.
- `label` is what the member reads, 1 to 128 bytes. The first declaration
  names the device; later ones do not rename it.
- `kind` is `browser`, `native`, `cli` or `other`.

The routes that take it are the ones that can answer a session: `/auth/login`,
`/auth/mfa`, `/auth/passkey/finish`, `/auth/mfa/passkey/finish`, `/auth/oidc`
and `/auth/oidc/<provider>/complete`. When a second factor is owed, declare the
device on the request that answers it, not on the password step. A malformed
device is `400 invalid_device` before anything is verified.

The answer then carries `device_id`, and so do `/me`, rotation and the session
list for that sign-in. A rotation, a password change and a recovery keep the
device. `device_id` is `null` in the login answer when Strongroom did not link
the session: the device was revoked, or the user already has 100 active
devices in the app. The member is signed in all the same. Requests that declare
no device answer exactly as before, without the field.

On the service listener:

- `GET /accounts/<name>/service/devices?user_id=<uuid>` answers `{"devices":
  [{"device_id", "external_id", "label", "kind", "created_at", "last_seen_at",
  "sessions", "grants"}]}`: the active devices, most recently seen first, at
  most 100. `sessions` and `grants` count what is live on each.
- `POST .../devices/labels` with `{"user_id", "device_id", "label"}` answers
  `{"changed"}`; `400 invalid_label` for an empty or oversized one.
- `POST .../devices/revocations` with `{"user_id", "device_id"}` ends the
  device in one transaction: every session linked to it (`Revoke` events,
  `"reason": "device"`), every delegated grant issued to it and its pending
  codes (reason `device`), then the device itself (`DeviceRevoked`). It answers
  `{"revoked", "revoked_sessions", "revoked_grants"}`; `revoked` is `false` for
  a device that is not the user's or is revoked already. A session being
  rotated at that moment answers `503`: retry. Revocation is final: the same
  `id` is not linked again while the row is kept (see [`[retention]`](#retention)).

A [delegated grant](#delegated-grants) belongs to a device when its consent
names one: `POST /codes` takes an optional `client_device_id`, a `device_id`
of the consenting member (`400 invalid_device` otherwise). That is the device
the tokens go to, not the browser that approved. With the SDKs' OAuth routes
the consent form names it in an optional `device` field (empty means none), and a device that is
not the member's is a local `invalid_device` error page, never a redirect. `GET /grants` and
`/introspections` then answer `device_id` for it. Personal access tokens are
not tied to devices.

Devices are per user and per app: the same phone in two namespaces is two
devices. `DeviceDeclared` and `DeviceRevoked` appear in the
[event feed](#get-accountsnameserviceeventsaftercursorlimit1500).

## Imports over the service API

A namespace with `import = true` (and `service_key_env`) takes the
[imports](#imported-accounts) `strongroom-admin` makes, over the service
listener: the application's server then needs neither the database URL nor the
command. The namespace supplies `org_id` and `app_id`; a body naming them is
refused. Both routes share `[import_limits]`; neither hashes anything.

### `POST /accounts/<name>/service/imports`

Body `{"source", "external_id", "identity_kind", "identity", "account_state",
"grant_state", "identity_state", "credential_state", "mfa_required",
"password_hash"}`, every field required, under the same rules as
`strongroom-admin provision`: explicit states, no MFA, no unverified identity,
bcrypt at cost 4 to 12 or Argon2id at or above the current policy, the identity
stored canonically.

| Answer | When |
| --- | --- |
| `201 {"user_id", "identity_id", "credential_id"}` | Imported, with a `Provision` event |
| `200` with the same body | A replay of the same import: nothing is written |
| `409 {"error": "binding_conflict"}` | The `source` and `external_id` are bound to a different import |
| `409 {"error": "identity_taken"}` | Another principal holds the identity |
| `400 {"error": "unsupported import policy"}` | `mfa_required`, or an unverified identity |
| `400 {"error": "invalid import request"}` | Anything else malformed: a field, a state, the hash, an unknown key |

### `POST /accounts/<name>/service/imports/password`

Body `{"source", "external_id", "expected_password_hash", "password_hash"}`.
Replaces the password of the account an import bound to `source` and
`external_id`, as `strongroom-admin replace-password` does, but only while its
active credential still holds `expected_password_hash`: the hash the
application imported or last replaced. Once the kernel owns the password (a
login rewrote the bcrypt hash as Argon2id, a recovery or password change
replaced it), the application's hash is older than the kernel's and must not
overwrite it. The comparison is between digests of the hashes, so its timing
says nothing about the stored one.

| Answer | When |
| --- | --- |
| `200 {"status": "replaced", "user_id", "identity_id", "credential_id", "revoked_credential_id"}` | Replaced, with a `PasswordReplace` event; sessions issued with the old credential stop authenticating |
| `200 {"status": "unchanged", ..., "revoked_credential_id": null}` | The active credential already holds `password_hash` (a retry after a lost answer); nothing was written |
| `409 {"error": "credential_changed"}` | The active credential holds neither hash; nothing was written |
| `409 {"error": "no_active_credential"}` | The account has no active password credential |
| `404 {"error": "not found"}` | No import is bound to `source` and `external_id` in the namespace |
| `400 {"error": "invalid import request"}` | A malformed field or hash, or an unknown key |

## Delegated grants

For applications that serve OAuth 2.1 (an MCP server that Claude.ai or Claude
Desktop connects to as a custom connector, say). Strongroom keeps OAuth grants
for the application; the application serves the protocol.

- **The application is the authorization server on the wire**: the discovery
  documents (RFC 9728, RFC 8414), `/oauth/register`, the `/oauth/authorize`
  consent page, `/oauth/token`, redirects, error bodies and CORS.
- **Strongroom is the grant custodian**: registered clients, authorization
  codes, access and refresh tokens and personal access tokens (digests only),
  the binding of each to the member's account, credential, identity, client
  and resource, PKCE verification, refresh-token rotation, code-replay and
  refresh-reuse detection, expiry and terminal revocation, and a private RPC
  answering "is this access token live, for this resource, and for whom?".

The profile: authorization code with PKCE `S256` only, public clients only
(`token_endpoint_auth_method: "none"`), RFC 7591 dynamic registration (open,
budgeted) and operator preregistration, one RFC 8707 resource per grant, and
opaque bearer tokens checked by introspection on every request. A namespace
may also accept [Client ID Metadata Documents](#client-id-metadata-documents):
clients named by the URL of a document they publish, with nothing registered
beforehand.

| Secret | Prefix | Lifetime (default) |
| --- | --- | --- |
| Authorization code | `sra1_` | 5 minutes, one redemption |
| Access token | `srd1_` | 1 hour |
| Refresh token | `srf1_` | 30 days, renewed and replaced on each use |
| Personal access token | `srp1_` | 30 days, renewable by the member |

### `[accounts.<name>.delegation]`

```toml
[accounts.users.delegation]
resources = ["https://rog.usaid.com/mcp"]
dynamic_registration = true
client_id_metadata_documents = false
access_ttl_seconds = 3600
refresh_ttl_days = 30            # sliding: each refresh renews it; spent tokens kept this long
min_refresh_interval_seconds = 60
# max_lifetime_days = 365        # optional absolute cap; unset = none
personal_token_days = 30
max_personal_tokens = 10         # per member
code_ttl_seconds = 300
max_provisional_clients = 200
provisional_idle_hours = 24
max_dynamic_clients = 1000
client_idle_days = 30
revoked_retention_days = 30
```

| Key | Default | Meaning |
| --- | --- | --- |
| `resources` | required | 1 to 16 canonical resource URIs a grant or personal token may name: absolute `https`, lower-case scheme and host, no default port, no userinfo, query or fragment, no trailing slash after the host |
| `dynamic_registration` | `true` | Open RFC 7591 registration through the service API; `false` leaves preregistration only |
| `client_id_metadata_documents` | `false` | Accept a `client_id` that is the `https` URL of a client metadata document, which Strongroom fetches. See [Client ID Metadata Documents](#client-id-metadata-documents) |
| `access_ttl_seconds` | `3600` | Access token lifetime, 60 to 86400 |
| `refresh_ttl_days` | `30` | Refresh window, 1 to 400; each refresh renews it, and spent refresh tokens are kept this long for reuse detection |
| `min_refresh_interval_seconds` | `60` | Shortest interval between two refreshes of one grant, 1 to 3600; a faster one answers `429` |
| `refresh_retry_grace_seconds` | `0` | Retry window, 0 (off) to the refresh window: a refresh token presented again after it was spent is a retry, not reuse, while the pair issued in its place is unused (neither its refresh token spent nor its access token introspected) and the spend is younger than this. The retry gets a new pair without waiting for the minimum interval since the refresh it redoes, and the unused pair it replaces becomes reuse. Retries of one grant are `min_refresh_interval_seconds` apart: a faster one answers `429`. The Matrix Client-Server API requires retries |
| `max_lifetime_days` | none | Absolute cap from consent, 1 to 3650; unset, a grant lives while it is refreshed |
| `personal_token_days` | `30` | Personal access token lifetime, 1 to 365 |
| `max_personal_tokens` | `10` | Active personal tokens per member in the namespace, 1 to 100 |
| `code_ttl_seconds` | `300` | Authorization code lifetime, 30 to 600 |
| `max_provisional_clients` | `200` | Dynamic clients no grant references yet |
| `provisional_idle_hours` | `24` | Idle hours before prune removes a client nothing references |
| `max_dynamic_clients` | `1000` | All dynamic clients until pruned, at least `max_provisional_clients` |
| `client_idle_days` | `30` | Idle days before prune removes a used client nothing references any more |
| `revoked_retention_days` | `30` | Days revoked or lapsed rows and disconnect receipts are kept, at least 1 |

Startup refuses delegation:

- on a `server.service_listen` that is not a loopback address, whatever
  `service_allow_remote` says: Strongroom has no TLS of its own, and these
  routes carry bearer secrets. A remote application reaches a TLS proxy in
  front of the loopback listener;
- without the namespace's `service_key_env`;
- when `floor(refresh_ttl_days × 86400 / min_refresh_interval_seconds) + 1`,
  doubled when `refresh_retry_grace_seconds` admits retries, the most spent
  refresh rows one grant can keep, exceeds 100,000 (30 days at one second is
  refused; the defaults keep 43,201, or 86,402 with retries).

### The private RPC

Every route is under `/accounts/<name>/service/delegation`, on the service
listener, with the namespace's `X-Strongroom-Service-Key` (a browser request
is refused with `403` before the key is read), and exists only for a namespace
with `[accounts.<name>.delegation]` (`404` otherwise). Bodies are JSON;
unknown fields are refused except on `POST /clients`. Answers carry
`Cache-Control: no-store`. This is private JSON, not an RFC wire format: the
application maps it to the public OAuth errors and fails closed on `429` and
`503`.

| Method | Path | Body | Answer |
| --- | --- | --- | --- |
| `POST` | `/clients` | `{name, redirect_uris}` | `201 {client_id, name, redirect_uris}`, always a dynamic client |
| `GET` | `/clients/<client_id>` | | `{client_id, name, redirect_uris, origin}`; `404` when unknown or retired |
| `POST` | `/authorizations/check` | `{client_id, response_type, redirect_uri, resource, code_challenge, code_challenge_method, scope}` | `{redirect_uri, client_name, client_origin}` (the concrete URI), or `400 {"error", "reason", "redirect_uri"?}`; see below |
| `POST` | `/codes` | `{session_token, client_id, redirect_uri, resource, code_challenge, approved_scope, client_device_id?}` | `201 {code, expires_at}`; `client_device_id` ties the grant to one of the member's [devices](#devices) |
| `POST` | `/exchanges` | `{client_id, code, code_verifier, redirect_uri?, resource?}` | `{grant_id, access_token, access_expires_at, refresh_token, refresh_expires_at, resource, scope}` |
| `POST` | `/refreshes` | `{client_id, refresh_token, scope?, resource?}` | as `/exchanges`; `scope` is the access token's |
| `POST` | `/introspections` | `{access_token, resource}` | `{active: true, kind: "grant", grant_id, client_id, user_id, scope, expires_at, identity_verified}`, `{active: true, kind: "personal", token_id, user_id, scope, expires_at, identity_verified}`, or `{active: false}` |
| `GET` | `/grants?user_id=<uuid>[&limit=<1..200>][&cursor=<cursor>]` | | `{grants: [{grant_id, client_id, client_name, client_origin, resource, approved_scope, created_at, last_used_at}], next_cursor}` |
| `POST` | `/revocations` | `{operation_id, user_id, client_id}` | `200 {revoked_grants}` |
| `POST` | `/grants/revocations` | `{user_id, grant_id}` | `200 {revoked}`: the member ends one grant ("sign out this device"), leaving the client's other grants and pending codes. `revoked` is `false` for an unknown grant, another member's, another namespace's or one already over, so a retry is harmless |
| `POST` | `/token-revocations` | `{client_id, token}` | `200 {revoked}`: a client ends its own grant by one of its tokens (RFC 7009), an access token or any refresh token of the grant. `revoked` is `false` for an unknown token, another client's, another namespace's, a personal token or a grant already over, and nothing is written |
| `POST` | `/personal-tokens` | `{session_token, name, resource, scope}` | `201 {token_id, token, expires_at}` |
| `GET` | `/personal-tokens?user_id=<uuid>[&limit=<1..200>][&cursor=<cursor>]` | | `{personal_tokens: [{token_id, name, resource, scope, created_at, expires_at, last_used_at}], next_cursor}` |
| `POST` | `/personal-tokens/renewals` | `{session_token, token_id}` | `{expires_at}` |
| `POST` | `/personal-tokens/rotations` | `{session_token, token_id}` | `{token_id, token, expires_at}`: the replacement's new ID and secret |
| `POST` | `/personal-tokens/revocations` | `{session_token, token_id}` | `204`, idempotent |

Every `resource` field is a string or an array of strings, whichever form the
application collected; an array of one is the same as the string. The routes
that need exactly one (`/authorizations/check`, `/codes`, `/introspections`,
`/personal-tokens`) answer `invalid_request` for none (absent, `null` or `[]`)
and `invalid_target` for several; `/exchanges` and `/refreshes` take none as
"the grant's own resource" and refuse several with `invalid_target`.
`/authorizations/check` says which with a `reason`: `missing_resource`,
`several_resources` or `unlisted_resource`.

`/authorizations/check` validates the client and its redirect URI before
anything else, whatever else the request gets wrong. An unknown, foreign or
retired client (`reason: unknown_client`) or a redirect URI the client did not
register (`redirect_mismatch`) answers without a `redirect_uri`: show an error
page, never redirect. Every other refusal carries `redirect_uri`, the concrete
URI Strongroom matched, and that URI is the only place the application may
send the error back to (with `iss` and the client's `state`).

The two lists are paged, oldest first: at most `limit` rows (default 50, at
most 200), and `next_cursor`, an opaque string, while more remain (`null` on
the last page). Pass it back as `cursor` for the next page; the list is a
keyset over each row's creation time and ID, so rows created in between never
shift a page. Any other query parameter, a repeated one, a non-canonical
`limit` or a cursor this build did not write answers
`400 {"error": "invalid query"}`. `session_token` is the member's own Strongroom session
token (`sr1_...`): the application never supplies a user ID for a consent or a
personal token.

| Status | Body `error` | When |
| --- | --- | --- |
| `400` | `invalid_grant` | An unknown, used, expired, invalidated, foreign or currently denied code or refresh token, a failed PKCE proof or another redirect URI |
| `400` | `invalid_target` | Another resource, several, or one the namespace does not list |
| `400` | `invalid_scope` | A refresh asking for more than the approved scope |
| `400` | `invalid_request` | A malformed body, no `resource` where one is needed, or a disconnect `operation_id` that is not a UUIDv7 within the last 60 minutes |
| `401` | `invalid_client` | A malformed, unknown or retired client, a URL no metadata document was admitted under, or a redirect URI it did not register (`/codes`) |
| `401` | `invalid_session` | A session token that is malformed, not live in the namespace, or whose access is gone |
| `403` | `registration_closed` | `POST /clients` with `dynamic_registration = false` |
| `404` | `not_found` | An unknown client, or a personal token that is not the member's active, unexpired one (renewal, rotation) |
| `409` | `operation_conflict` | A disconnect `operation_id` already recorded for another member or client |
| `409` | `personal_token_limit` | The member holds `max_personal_tokens` already |
| `429` | `client_quota_exceeded`, `refresh_too_soon`, or a rate limit | The provisional or total client budget is full; a refresh inside the minimum interval; an exhausted admission budget. All with `Retry-After` |
| `503` | `server busy` | A lock wait past two seconds, or the database unavailable |

No error carries a token, a secret or whether an account exists. Each decision
is logged once at `info` under the `strongroom::service` target and counted in
`strongroom_delegation_total{outcome}`.

**Codes.** A code is redeemable once, while its binding holds (credential
active, account active, identity admitted, app active and granted, client not
retired, resource still listed); the consenting session may rotate or end in
between. Five failed proofs invalidate it. A second, otherwise valid
redemption of a used code is a replay: the grant it issued is revoked.

**Refreshes.** Each refresh spends the token, issues a successor and a new
access token, and slides the refresh window. Presenting any spent token still
in the history (spent within `refresh_ttl_days`) revokes the whole grant:
clients must serialize their refreshes. The refresh itself deletes its grant's
older history, so the bound holds without the sweeper.

**Disconnect** (`/revocations`) ends every grant of one member for one client
of the namespace, and its pending codes. `operation_id` is a UUIDv7 the
application mints per member click and reuses only for retries of that click:
a retry returns the recorded result and revokes nothing, so it can never end a
connection made in between.

### Client ID Metadata Documents

With `client_id_metadata_documents = true`, a client needs no registration: its
`client_id` is the `https` URL of a JSON document describing it
([draft-ietf-oauth-client-id-metadata-document](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/)),
which is what current MCP clients send when the authorization server's
discovery document says `client_id_metadata_document_supported`. The
application advertises it (`OAuthConfig::with_client_id_metadata_documents` in
the SDK, `client_id_metadata_documents: true` in `strongroom-rails`) and
otherwise does nothing new: it forwards the `client_id` it was given, and
Strongroom fetches the document.

The identifier: `https`, a host and a path; no userinfo, query or fragment; no
`.` or `..` path segment; at most 512 bytes; and already in normal form
(lower-case host, no default port), because it is compared as a string.

The document, at most 5 KiB of JSON: its `client_id` is the URL it was fetched
from, byte for byte; it holds no `client_secret`; and it otherwise meets the
registration profile (`token_endpoint_auth_method: "none"`, one to five
redirect URIs, `authorization_code` and `refresh_token`, `code`). A document
without a `client_name` is labelled by its URL's host.

A document describes its client to every authorization server, so it is read
for what it allows. A client that prefers another method, `private_key_jwt`
for one, is accepted when its `token_endpoint_auth_methods_supported` lists
`none`, and grant types beside `authorization_code` are ignored. It is a
public client here all the same: PKCE, no assertion, and only the two grants
above. ChatGPT's document is one of these.

The fetch, because the URL comes from a stranger:

- `https` only, to public addresses only. Loopback, private, link-local,
  shared, multicast, documentation and reserved ranges are refused, and so are
  the IPv6 forms that carry such an IPv4 address. The check is applied to the
  resolver's answer, so a name cannot resolve to something else when the
  connection is made, and to a literal address in the URL.
- No redirect is followed and no proxy is used. Any answer but `200` with a
  JSON content type fails.
- Three seconds for the whole fetch, and one fetch draws on the
  client-registration budget (`delegation_client_limits`).

A document is fetched at the authorization check, on the first sight of its URL
and again when what was learned goes stale: its `Cache-Control: max-age`,
kept between one minute and one day, five minutes without one. Failed fetches
and invalid documents are never remembered. The token endpoint fetches nothing:
it finds the client the URL was admitted as.

Inside Strongroom such a client is a client like any other, with origin
`metadata_document`: grants, refresh, introspection, disconnects, retirement
and prune treat it as they treat a dynamic one. They count against
`max_provisional_clients` and `max_dynamic_clients` in a count of their own.
Retiring one keeps its URL out until prune forgets the row. A changed document
changes the client's name and redirect URIs at the next fetch; grants already
issued stay.

At `/authorizations/check`, two more local refusals (never redirectable, like
`unknown_client`): `client_metadata_unavailable` when the document could not be
fetched, and `client_metadata_invalid` when it does not describe the client. A
URL in a namespace that does not accept documents, or one the rules refuse, is
an `unknown_client`.

### Personal access tokens

For clients that take a static bearer token instead of OAuth (Claude Code, CI,
scripts). The member creates one from the application's settings with their
own session; it is bound to the same principal, one listed resource and a
scope, and is shown once. Renewal keeps the secret and the ID; rotation, the
answer to a suspected leak, revokes the token at once and issues a replacement
with a new ID. Revocation ends any active token of the member, even one whose
resource is currently removed. Introspection accepts `srp1_` tokens on the
same route.

### What ends a grant

Revocation is terminal: reinstating an account later revives nothing.

| Action | Ends | Reason on the event |
| --- | --- | --- |
| Sign out everywhere (`/service/revocations`) | every grant, pending code and personal token of the member in the org | `sign_out_all` |
| Suspension | the same | `suspension` |
| Closing the account (`/service/closures`) | the same | `account_closed` |
| Completed password recovery | the same | `recovery` |
| Self-service password change | the same | `password_change` |
| Password replacement (CLI and service API) | the same | `password_replace` |
| Disconnect | the member's grants for one client | `member` |
| Token revocation by the client (`/token-revocations`) | the one grant the presented token belongs to, both its tokens | `client` |
| Revoking a [device](#devices) (`/service/devices/revocations`) | the grants issued to that device and its pending codes | `device` |
| Refresh-token reuse, code replay | one grant | `refresh_reuse`, `code_replay` |
| Retiring the client | every grant of the client | `client_retired` |

Each revocation writes one `DelegationRevoke` (or `PersonalTokenRevoke`) event
attributed to that grant's own app, so the [event feed](#get-accountsnameserviceeventsaftercursorlimit1500)
of the app that holds a connection sees it: close the member's open streams on
it, and re-introspect them at least every minute. The other new event types
are `DelegationClientRegister`, `DelegationIssue`, `DelegationRefresh`,
`DelegationClientRetire`, `PersonalTokenIssue`, `PersonalTokenRenew` and
`PersonalTokenRotate`.

Logging out, or the consenting session expiring, ends nothing: a connector is
offline access by design. Disabling an identity, account, app or credential in
SQL, or removing a resource from `resources`, denies access while it lasts;
undoing it restores access. To end access for good, retire the clients or
revoke the grants.

### `strongroom-admin delegation-client`

```sh
strongroom-admin delegation-client add --namespace users --name "Claude Code" \
    --redirect-uri http://127.0.0.1/callback
# registered client_id=0193... origin=preregistered name="Claude Code"
strongroom-admin delegation-client list --namespace users
strongroom-admin delegation-client remove --namespace users 0193...
```

`add` preregisters a client (the consent page may show its name as verified;
the service API only ever registers dynamic clients). `list` shows every client
still retained, with its origin and whether it is retired.

#### Retiring a client

`remove` retires a client of any origin: the retirement commits at once and
denies every request of the client from then on. Its grants are revoked and
its pending codes invalidated by the retirement sweep, which
`strongroom-admin prune` and the daemon's own sweeper run first on every pass,
resuming after any interruption. The row stays until prune can remove it.

## The `strongroom` crate (SDK)

The Rust SDK an application depends on. It never links the kernel, a database
driver or password hashing (CI checks its dependency tree);
`strongroom-core` depends on it, without features, for the shared rules, so
Strongroom and every adapter apply the same code.

| Feature | Default | Gives |
| --- | --- | --- |
| (none) | always | `redirect`, `pkce`, `resource`, `scope`, `secret`: the shared rules |
| `client` | yes | `public::PublicClient`: the public listener, typed (sign-in by password, second factor, passkey or provider; session lookup, rotation, logout, password change, audience tokens; TOTP, passkey and provider enrolment). `client::ServiceClient`: every service route, typed (accounts and their sessions, closures and renames, the event feed, delegated grants, token revocation, personal tokens), over a pluggable `Transport`; `HttpTransport` speaks plain HTTP/1.1 to the loopback service listener |
| `oauth` | yes | `oauth`: discovery documents, RFC 7591 registration, the authorization endpoint (parse, check, decide), authorization transactions with an atomic `consume`, the token endpoint, the revocation endpoint (RFC 7009), bearer protection and its challenges |
| `jwt` | no | `jwt::AudienceVerifier`: offline verification of [audience tokens](#audience-tokens) against `/.well-known/jwks.json`, with a cached key set refreshed (one fetch at a time, at most every 30 seconds, the last good set kept on failure) on an unknown `kid`. The built-in `HttpKeySource` fetches plain HTTP from a loopback host only; for a remote Strongroom supply your own `KeySource` over authenticated HTTPS, or pin the keys |
| `rama` | no | `routes::oauth_router` (the OAuth endpoints, with the consent page left to your `ConsentApp`; discovery, registration, the token endpoint and the revocation endpoint (`/oauth/revoke`) answer any origin and its preflight, so a client running in a browser tab can connect, while the authorization endpoint is never readable across origins) and `routes::BearerAuth` (introspection before your handler, which finds a `Principal`) |

```toml
[dependencies]
strongroom = { version = "0.8", features = ["rama"] }
```

The client takes the namespace and its service key; secrets it hands back
(codes, tokens, links) are `Secret` values that never print:

```rust
use strongroom::client::{ServiceClient, ServiceKey, PersonalTokenRequest, Resources};

let key = ServiceKey::new(std::env::var("STRONGROOM_USERS_SERVICE_KEY")?)?;
let client = ServiceClient::new("http://127.0.0.1:8082", "users", key)?;
let issued = client
    .create_personal_token(&PersonalTokenRequest {
        session_token: &member_session,
        name: "Claude Code",
        resource: Resources(&["https://rog.usaid.com/mcp"]),
        scope: "mcp",
    })
    .await?;
show_once(issued.token.expose());
```

`public::PublicClient` is the same for the [public listener](#public-listener):
what a member does, called by the application's server for them. It reads the
session token from `Set-Cookie` and presents it back as a bearer, so the
application decides where the token lives (its own `HttpOnly` cookie, say):

```rust
use strongroom::public::{IdentityKind, Login, PublicClient, PublicError};

let members = PublicClient::new("http://127.0.0.1:8080", "users")?;
// `visitor`: the member's address, counted by the login limits when this
// server is in Strongroom's `trusted_proxies`.
match members.login(IdentityKind::Username, "ada", &password, Some(visitor)).await? {
    Login::Session { token, issued } => remember(issued.user_id, token.expose()),
    Login::SecondFactor(owed) => ask_for_a_code(owed.challenge),
}
// Later, with the token the member's browser kept:
match members.change_password(&token, &current, &new, Some(visitor)).await {
    // Rotated: the old token is dead, and so is every other session, grant
    // and personal token of the member.
    Ok(rotated) => remember(rotated.session.user_id, rotated.token.expose()),
    Err(PublicError::InvalidCredentials) => say("wrong current password"),
    Err(PublicError::InvalidPassword { reason }) => say(&reason),
    Err(other) => return Err(other.into()),
}
```

It covers the whole public listener in named namespaces:

- Signing in: `login`, `second_factor`, `begin_passkey` and `passkey`,
  `federated_login`, `begin_oidc_login` and `complete_oidc_login`. Each can
  declare the member's [device](#devices): `login_on` for a password, the
  `device` argument of the others.
- The session: `me`, `rotate`, `logout`, `change_password`, `audience_token`.
- Guarded changes, each with an `OidcStepUp` proof: `begin_totp`,
  `confirm_totp`, `remove_totp`; `begin_passkey_step_up`,
  `begin_passkey_registration` (`begin_security_key_registration` for a
  second-factor-only hardware key), `register_passkey`, `remove_passkey`;
  `link_oidc`, `unlink_oidc`.

Seeds, recovery codes and minted tokens come back as `Secret`, which `Debug`
never prints.

The OAuth adapter is framework-neutral: each endpoint is a function that
answers an `HttpAnswer` (status, headers, body; its `Debug` shows neither the
body nor a `Location`), and the authorization endpoint decides between
showing consent, a **local** error page (an unknown client, an unmatched
redirect URI, or any refusal without a validated URI: never a redirect), and
a redirect back with `iss` and `state` to the URI Strongroom validated. Each
resource allows the configured scopes unless `with_resource_scopes` narrows
it (a ceiling, not a default); a request for another resource's scope is
sent back as `invalid_scope`. An omitted or empty scope gets the resource's
default (`with_resource_default_scopes`, or its one allowed scope when it has
exactly one) and is otherwise refused with `invalid_scope`. The approved set is what the transaction keeps and `/codes` receives. The
token endpoint reads `application/x-www-form-urlencoded` bodies only. The
authorization decision:

```rust
use strongroom::oauth::{OAuthConfig, authorize::{self, Decision}};

let config = OAuthConfig::new("https://rog.usaid.com", ["https://rog.usaid.com/mcp".into()], ["mcp".into()])?;
match authorize::authorize(&client, &config, query).await {
    Decision::Consent(request) => { /* keep it in a server-side transaction, render consent */ }
    Decision::Local(error) => { /* render an error page with error.code() */ }
    Decision::Redirect(location) => { /* 302 to location */ }
}
```

Redirect URIs (`strongroom::redirect`, the same rules Strongroom applies at
registration and at `/authorizations/check`): `https` with a host; `http` on
`127.0.0.1`, `[::1]` or `localhost`; or a native app's private-use scheme
(RFC 8252 §7.1), a lower-case reverse domain name with at least one dot and
then `:/path`, never `://` (`com.example.app:/callback`). Never a fragment,
userinfo or a query parameter the response itself sets (`code`, `state`,
`iss`, `error`, ...). Matching is exact, except on loopback (RFC 8252 §7.3): a
registered IP literal matches any port, and so does a `localhost` URI
registered without a port. Whether a private-use scheme belongs to the client
(Matrix wants it to be the reverse of the `client_uri` host) is the
application's to check, with `private_use_domain`. The authorization endpoint
accepts `response_mode=query` (the default) or `fragment`, and every redirect
back, `code` or `error`, follows it; discovery advertises
`response_modes_supported: ["query", "fragment"]`.

Shared conformance vectors (`crates/strongroom/conformance/`, format in its
README) pin the adapter's wire behavior: registration, authorization parsing
and decisions, token parsing and error mapping, introspection outcomes,
redirect URI rules, and a concurrent double consume of one transaction. The
SDK's tests run them, and so will `strongroom-rails`.

## Multi-factor authentication

Set the top-level `mfa_key_file` to a protected regular file containing
exactly 32 random raw bytes (no newline). Use the same key on every daemon.
Back it up separately from PostgreSQL: without it, enrolled TOTP seeds cannot
be decrypted. Do not remove the configuration while members are enrolled.

Under `/accounts/<name>/auth`, authenticated members can `POST /mfa/begin`
to get `secret` (base32) and `otpauth_uri`. `POST /mfa/confirm` with `{"code"}`
activates the seed and returns ten `recovery_codes` once. `POST /mfa/remove`
with `{"password"}` revokes the seed and its recovery codes. Removal does not
end existing sessions: they remain bound to the password credential and
identity that authenticated them. Use sign-out everywhere to end them.

An enrolled member's password login returns `202` with
`{"mfa_required":true,"challenge":"…"}` and no new session cookie. Submit
`{"challenge","code"}` to `POST /auth/mfa` under the same account prefix.
Success returns the ordinary login response and cookie. Challenges expire
after five minutes, are single-use, and die after five bad codes. A separate
per-user budget allows ten failed proofs per five-minute window; the tenth
locks the member out of second factors, for 5 minutes the first time and
doubling with each repeat up to 24 hours. Each lock writes an `MfaLocked`
event (`strikes`, `until`) to the feed, so the application can warn the
member. Repeats are forgiven after a quiet day or a successful proof. TOTP uses
six SHA-1 digits, 30-second steps, and accepts one step of clock skew; used
steps and used recovery codes cannot be replayed. Sessions record `pwd` plus
`otp` or `recovery`; rotation preserves those factors.

## Federated login (OIDC)

Choose who exchanges the authorization code:

| Mode | Providers | Application responsibility |
|---|---|---|
| Managed OIDC | [Google](#managed-google-sign-in), [Microsoft Entra](#managed-microsoft-entra-sign-in), [other OIDC issuers](#managed-oidc-login) | Start login, keep the transaction handle in the browser session, forward the callback |
| Managed OAuth | [GitHub and Discord](#github-and-discord-oauth-login) | Same flow, using provider-specific profile lookup instead of an ID token |
| Application-managed OIDC | Configured OIDC issuers | Exchange the code and submit the ID token and expected nonce |

All modes return a Strongroom session or an MFA challenge. Managed flows
require migration 030 and an HTTPS callback per provider. The daemon can
stay private. See the [shared callback contract](#managed-login-api).

### Application-managed OIDC

By default the application owns the redirect, authorization-code exchange, and the
one-time OAuth state and nonce. Keep the expected nonce server-side; never
copy it from the ID token. Strongroom verifies the ID token and issues the
session, or returns the same MFA challenge as password login.

```toml
[[oidc.providers]]
name = "google"
issuer = "https://accounts.google.com"
audiences = ["YOUR_GOOGLE_CLIENT_ID"]
algorithms = ["RS256"]
clock_skew_seconds = 30
allow_signup = false

[[oidc.providers]]
name = "entra"
issuer_template = "https://login.microsoftonline.com/{tenantid}/v2.0"
allowed_tenants = ["00000000-0000-0000-0000-000000000001"]
audiences = ["YOUR_ENTRA_CLIENT_ID"]
algorithms = ["RS256"]
jwks_uri = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
```

Set `oidc_providers = ["google", "entra"]` in each applicable account table.
Use `jwks_file` instead of `jwks_uri` for offline keys. With an exact issuer
and neither option set, Strongroom uses HTTPS discovery. Key retrieval is
bounded to two seconds and 128 KiB. Cache lifetimes are 60–3600 seconds;
unknown keys can trigger at most one refresh per minute per provider.

Under `/accounts/<name>`, `POST /auth/oidc` accepts
`{"provider","id_token","nonce"}`. Authenticated `POST /oidc/link` takes the
same body and returns `identity_id`; `POST /oidc/unlink` takes that ID and
refuses to remove the last usable credential. Unlink revokes sessions bound
to that credential. Link and unlink require the current `password` when
one exists; passwordless members must use a federated session family less
than ten minutes old. If TOTP is enrolled, also send a fresh `code` (TOTP
or recovery). Rotation does not reset the freshness window.

Never link by email, even when the provider marks it verified. Entra email
claims are not stable ownership proofs (nOAuth); Strongroom uses the tenant
issuer and `tid|oid`. Other providers use the exact issuer and `sub`.

### Managed OIDC login

SR can handle authorization codes for **exact HTTPS issuers** with OIDC
discovery, S256 PKCE and signed ID tokens. For example, to use a Keycloak
realm, add `corp` to the account's `oidc_providers` and configure:

```toml
[[oidc.providers]]
name = "corp"
issuer = "https://id.example.com/realms/team"
audiences = ["strongroom-web"]
algorithms = ["RS256"]
allow_signup = false

[oidc.providers.authorization_code]
client_id = "strongroom-web"
client_secret_file = "/run/secrets/corp_oidc"
redirect_uri = "https://app.example.com/auth/corp/callback"
scopes = ["openid", "profile", "email"]
```

Use a distinct callback route per provider, hardcoding its name in the
handler. Use `corp` in both endpoint paths and Rails helpers. The issuer must match discovery
exactly, including trailing slashes. Request only needed scopes; `openid`
is required. SR uses `client_secret_post` when advertised, otherwise
`client_secret_basic` (the discovery default).

Authorization and token endpoints must use the issuer's origin by default.
For a split-domain provider, pin the full `authorization_endpoint` and/or
`token_endpoint` in the authorization-code table. Discovery must match
each pin exactly. Use canonical HTTPS URLs without query or fragment.
Google's cross-origin token endpoint is pinned automatically. The only
supported issuer template is Microsoft Entra v2. OAuth-only providers
require a different flow.

### GitHub and Discord OAuth login

Register a GitHub OAuth App or a Discord application with its own exact
HTTPS callback. Enable the chosen names in the account's `oidc_providers`.
The existing managed `begin` and `complete` routes and Rails helpers work
unchanged. Use a fixed provider name for each callback.

```toml
[[oidc.providers]]
name = "github"
oauth_profile = "github"
allow_signup = true

[oidc.providers.authorization_code]
client_id = "YOUR_GITHUB_CLIENT_ID"
client_secret_file = "/run/secrets/github_oauth"
redirect_uri = "https://app.example.com/auth/github/callback"
scopes = ["read:user"]

[[oidc.providers]]
name = "discord"
oauth_profile = "discord"
allow_signup = true

[oidc.providers.authorization_code]
client_id = "YOUR_DISCORD_CLIENT_ID"
client_secret_file = "/run/secrets/discord_oauth"
redirect_uri = "https://app.example.com/auth/discord/callback"
scopes = ["identify"]
```

These examples permit first-login signup. Set `allow_signup = false` to
limit login to existing provider identities. SR uses fixed OAuth endpoints,
exchanges the code itself and reads the authenticated user's numeric ID
from GitHub `/user` or Discord `/users/@me`. It does not retain provider
tokens, merge by email, or accept these profiles through the ID-token
login or linking endpoints. An existing password account with the same
email will remain separate.

### Managed Microsoft Entra sign-in

Register a multitenant **Web** application in Microsoft Entra. Register the
exact callback below and save the client secret **value** in an SR-only file.
Use the `entra` provider example above, replacing the audience with the
application (client) ID and `allowed_tenants` with the directory IDs you
trust. Add this table directly after that provider:

```toml
[oidc.providers.authorization_code]
client_id = "YOUR_ENTRA_CLIENT_ID"
client_secret_file = "/run/secrets/entra_oauth"
redirect_uri = "https://app.example.com/auth/entra/callback"
scopes = ["openid", "profile"]
```

Enable `entra` on the account. SR uses Microsoft's fixed `common` discovery, authorize
and token endpoints. The template remains the expected issuer, not a URL
derived from the callback. Managed login requires a nonempty tenant allowlist
and `profile` for the object ID. The signed tenant, issuer, signing key and
object ID are checked before login. Signup remains off unless enabled.

### Managed Google Sign-In

Create a **Web application** OAuth client in Google Cloud, configure the
consent screen and register the exact HTTPS application callback below.
Use its client ID as the sole audience in the Google provider above. Place
the secret alone in a file readable only by the daemon. Immediately after
the Google provider settings, before the next provider, add:

```toml
[oidc.providers.authorization_code]
client_id = "YOUR_GOOGLE_CLIENT_ID"
client_secret_file = "/run/secrets/google_oauth"
redirect_uri = "https://app.example.com/auth/google/callback"
scopes = ["openid", "email", "profile"]
```

Enable `google` on the account as above. Keep `allow_signup = false` for
linked identities only.
The daemon needs outbound HTTPS to Google, not a public callback.

### Managed login API

Replace `users` and `google` with the configured namespace and provider.
These routes use the same request headers as password login.

1. After a CSRF-protected login POST, send `{}` to
   `POST /accounts/users/auth/oidc/google/begin`. Save `transaction` in the
   protected browser session, **not** the URL. Redirect to `authorization_url`.
2. On the app callback, remove the saved handle and POST
   `{"transaction":"…","state":"…","code":"…"}` to
   `/accounts/users/auth/oidc/google/complete`. Forward `error` instead of
   `code` on cancellation. Never accept the handle from query parameters.
3. Handle the normal session (200), MFA challenge (202), or refusal. Restart
   after failure. Transactions expire in five minutes and can only be used
   once. SR checks state, exchanges the code using S256 PKCE, and verifies
   the ID token and nonce or fetches the authenticated OAuth profile.
   SR does not retain provider access or refresh tokens.

Keep callback query strings out of logs. See the [Rails example](gems/strongroom-rails/README.md#managed-google-sign-in).

## Passkeys (WebAuthn)

Enable passkeys for a named account:

```toml
[accounts.users.webauthn]
rp_id = "example.com"
rp_name = "Example"
origins = ["https://app.example.com"]
```

Origins must use HTTPS. For local development only, use `rp_id = "localhost"`
and set `allow_insecure_localhost = true` to allow an HTTP localhost origin.
The app relays the browser ceremony JSON; Strongroom verifies it. A begin
response contains an opaque `ceremony` handle and browser `options` containing
`publicKey`. Relay the options to `navigator.credentials.create` or `.get` and
submit the resulting credential JSON with the handle. The serialized verifier
state stays in PostgreSQL and is never sent to the browser. Ceremonies expire
after at most five minutes.

All paths below are POST under `/accounts/<name>`:

| Path | Request |
| --- | --- |
| `/auth/passkey/begin` | `{}` |
| `/auth/passkey/finish` | `ceremony`, `assertion` |
| `/auth/mfa/passkey/begin` | `challenge` from the password or OIDC login response |
| `/auth/mfa/passkey/finish` | `challenge`, `ceremony`, `assertion` |
| `/auth/passkey/register/begin` | Session and step-up (`password` and `code` as applicable) |
| `/auth/passkey/register/finish` | Session, `ceremony`, `attestation`, `label` |
| `/auth/passkey/remove` | Session, `credential_id`, and step-up |
| `/auth/passkey/step-up/begin` | Session and `{}` |

For credential management, submit the current password if the member has
one. Otherwise the session family must come from a federated or verified
passkey login within the last ten minutes. If any second factor is active,
also submit a fresh `code` (TOTP or recovery), or `ceremony` and `assertion`
from the step-up route. Use the same session for both requests. Registration
begin accepts an optional `display_name`; the user handle remains opaque.

Registration requests a resident key. The passkey registration result does
not expose a verified residency property: the browser's `credProps` signal
is not signed. An explicit `rk: false` makes the credential second-factor
only; an absent hint stays unknown. Primary login still requires a matching
user handle in a valid, user-verified discoverable assertion.

#### Security keys

A hardware key (a YubiKey, say) holds a limited number of resident
credentials. To spare them, send `"second_factor_only": true` to
`/auth/passkey/register/begin`: the options then ask for
`residentKey: "discouraged"` and carry `hints: ["security-key"]`, so the
browser leads with the hardware-key prompt. Both are preferences the browser
or authenticator may ignore (a platform passkey can still answer, and stores
a resident credential); the server records the credential as second-factor only whatever the browser
reports. Such a key
answers the second-factor prompt and step-up, still with user verification
(its PIN), and never signs in alone: it does not count as a way to log in
when another credential is removed.

To accept only known hardware, list the models under the namespace's
`webauthn` table. Every registration there then asks for direct attestation
and is refused unless the authenticator's certificate chains to the listed
root and names the listed AAGUID:

```toml
[[accounts.admin.webauthn.authenticators]]
name = "YubiKey 5 NFC"
aaguid = "2fc0579f-8113-47ea-b116-bb5a8db9202a"
ca_pem = '''
-----BEGIN CERTIFICATE-----
...the manufacturer's attestation root...
-----END CERTIFICATE-----
'''
```

At most 64 models, each AAGUID once; several may share a root. Synced
passkeys cannot register there: they do not attest. The list is checked at
registration only, when the ceremony begins: one begun up to five minutes
before a change to the list still finishes under the old one. Keys enrolled
before it was set keep working and show
`"aaguid": null` (`attested=no` in `strongroom-admin factors list`): revoke
them so their owners enrol again. There is no metadata-service sync: you
maintain the list.

`GET /accounts/<name>/service/passkeys?user_id=<uuid>` answers
`{"passkeys": [...]}` for a "your keys" page: the user's active passkeys and
security keys in the namespace's org, oldest first, at most 64 (the most a
member may hold; a registration past that is refused), each with
`credential_id` (what `/auth/passkey/remove` takes), `label`, `created_at`,
`last_used_at`, `second_factor_only`, `backup_eligible` and `backed_up`
(whether the authenticator may sync the credential, and whether it does),
`aaguid` (the model its attestation proved, else `null`) and `model` (that
model's configured name, `null` once it is no longer listed). A
key is a credential, not a [device](#devices): it roams between them.

Discoverable primary login requires user verification and issues `amr = {hwk}`;
it does not ask for TOTP afterward. A passkey used after password or OIDC
yields `{pwd,hwk}` or `{fed,hwk}`. Failed second-factor assertions spend the
same MFA budget as bad codes. Registration returns `credential_id` and
`recovery_codes`; enrolling a second factor supplies codes only when the user
holds no unused ones.
Recovery codes can still be submitted to `/auth/mfa`. Removing the last
second factor retires its recovery set. Removing a passkey cannot leave the
user without a usable primary credential, and revokes the sessions the passkey
opened or answered the second-factor prompt for, and the login challenges it
started.

## Operator factor recovery

`strongroom-admin factors` recovers a member who lost a second factor or a
login. Each command takes `--namespace NAME --user UUID`; a user without an
account in the namespace's org, or a credential outside it, is refused. Writes
preview and roll back unless `--apply` is given.

```sh
strongroom-admin factors list --namespace users --user 0193...
# user_id=0193... namespace=users
# totp: active credential_id=0193... created=2026-12-08T13:22:54Z
# recovery_codes: 7 unused
# mfa_lock: locked until 2026-12-08T13:27:54Z
# password: active
# passkeys: 1
#   credential_id=0193... state=active label="YubiKey 5C" created=... last_used=... discoverable=yes attested=no
# oidc_links: 1
#   identity_id=0193... credential_id=0193... issuer="https://accounts.google.com" created=...
strongroom-admin factors reset-mfa --namespace users --user 0193... --apply
strongroom-admin factors revoke --namespace users --user 0193... --credential 0193... --apply
```

- `list` reads. It never prints a seed, a recovery-code digest or an OIDC
  subject: only the issuer half of a link. Labels are quoted as stored.
- `reset-mfa` is the lost-phone case. It revokes the active or pending TOTP
  credential and every unused recovery code, invalidates login challenges
  waiting for a code and clears the second-factor lock, with one `MfaReset`
  event. Sessions are kept, as with the member's own `/mfa/remove`. Passkeys
  are left alone and still answer the second-factor prompt; the output says
  how many remain. TOTP and recovery codes belong to the user, not to an org.
  The next TOTP or passkey enrollment issues a fresh recovery set.
- `revoke` revokes one passkey or federated credential, with the effects of the
  member's own removal or unlink: sessions it issued or answered the second
  factor for end (`Revoke` events, `"reason": "operator"`), login challenges it
  started are revoked, a federated identity is tombstoned so the provider
  account can be linked again, and removing the last second factor retires its
  recovery codes. It writes `PasskeyRemoved` or `OidcUnlinked` with
  `last_login` in `meta`.
- Unlike the member path, `revoke` may remove the user's last primary login.
  The output then warns that they cannot sign in. A recovery link cannot help
  such a user: it needs a verified email identity with an active password,
  which would have counted as a remaining login. With OIDC signup allowed, the
  provider account signs up as a new, separate user.

Every event has actor `operator` and appears in the event feed. Refusals exit
non-zero with a message on stderr and nothing on stdout.

## Not implemented

- Device binding. A [device](#devices) is declared by the application, not
  proven: no device key, no proof of possession, no Device Bound Session
  Credentials. Nor are there hardware-key attestation policies, agent
  principals, the device authorization flow (RFC 8628) or `client_credentials`.
- Mail. Strongroom sends none: the application mails the verification and
  recovery links it issues. An application that still owns an imported
  account's password can keep handing new hashes over with
  `strongroom-admin replace-password` or the service API.
- Importing MFA enrollments. Imports with `mfa_required = true` are refused.
- An OAuth2 or OpenID Connect server, and JWT issuance beyond
  [audience tokens](#audience-tokens). Strongroom keeps OAuth grants for the
  application ([delegated grants](#delegated-grants)); the application serves
  the protocol.
- A remote admin API. Orgs and apps are created with SQL; the service API
  imports, registers, suspends and signs out a namespace's accounts, but
  disabling an account or identity for good is done in SQL (which ends its
  sessions too).
- A scheduler beyond retention: the daemon prunes on its own only when
  `prune_interval_minutes` is set; `strongroom-admin prune` is the command.
- Distributed limits. Admission budgets and slots are per process and in
  memory, reset on restart and are not shared: N instances admit N times the
  configured rates.
- Importing unverified identities: `strongroom-admin provision` still refuses
  `identity_state = "Unverified"`; registration is the path that creates them.
- TLS on the client side: terminate HTTPS in front of `strongroomd`. The PostgreSQL
  side does negotiate TLS when the URL asks for it (`sslmode`, `sslrootcert`).

## The strongroomd gem

A platform gem carries `vendor/<platform>/bin/strongroomd`, `strongroom-admin` and a
`manifest.json` with the version, platform and SHA-256 of each. The gem's
`strongroomd` and `strongroom-admin` executables refuse to run a binary that does not
match. To run a binary you built yourself instead, set `STRONGROOM_BINARY` or
`STRONGROOM_ADMIN_BINARY` to its path; it must report exactly the gem's version
(`strongroomd --version`). There is no PATH lookup and no download. The platformless
gem runs only such an explicitly configured binary.

If your lockfile lists only the `ruby` platform, add yours, for example
`bundle lock --add-platform x86_64-linux-gnu`.

The `strongroomd` gem shares its version with the crates (tags `v<version>`);
`strongroom-rails` is released on its own (tags `strongroom-rails-v<version>`).

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked
cargo test --workspace --locked

# Database tests: each creates and drops its own schema.
STRONGROOM_TEST_DATABASE_URL=postgres://... \
  cargo test --workspace --locked -- --ignored --test-threads=1 --skip postgres_login_load_validation

(cd gems/strongroom-rails && bundle install && bundle exec rake test test:package)
(cd gems/strongroomd && bundle install && bundle exec rake test)
```

Point `STRONGROOM_TEST_DATABASE_URL` only at a disposable PostgreSQL 18 database.

## Releasing

CI builds each release's gems and attaches them to its GitHub release. From the
repository root, `rake gems:push_all` pulls both current releases, verifies every
checksum and bundled binary, then pushes `strongroomd` and `strongroom-rails` to
RubyGems; a rerun skips what is already published. `rake gems:fetch` stops after
verification. Each gem directory has the same tasks for one gem and an explicit tag.

## Security

Report vulnerabilities privately; see the
[security policy](https://github.com/seuros/strongroom/blob/master/SECURITY.md).

## License

BSD-3-Clause. See [LICENSE](https://github.com/seuros/strongroom/blob/master/LICENSE).
