# Strongroom

A Postgres-first authentication kernel: a security coprocessor for your
application. Like a T2 or SMC chip beside the main CPU, it holds the secrets and
answers narrow questions. Your application forwards a login and gets back an
opaque session token; it never sees or stores password hashes, and it never
holds session state. Strongroom verifies passwords, stores only digests of session
tokens, and answers whether a token is a live session for a given org and app.

> **Status: pre-production.** Strongroom has not been audited and is not approved
> for production traffic or real credential imports. Defaults and limits are
> provisional. The API, configuration and schema may change between 0.x
> releases.

## What it is, and what it is not

It is:

- `strongroomd`, a daemon serving password login, session rotation, logout and
  session lookup over HTTP;
- `strongroom-admin`, a local operator CLI for schema migrations, retention, importing
  pre-hashed accounts and replacing their password hashes;
- two gems: `strongroomd`, whose platform gems bundle both binaries, and
  `strongroom-rails`, a pure-Ruby Rails adapter (login/logout helpers, a request
  resolver, an optional Warden strategy).

It is not:

- an identity provider: there is no registration, password reset or recovery,
  email confirmation or MFA;
- an OAuth2 or OpenID Connect server, and it issues no JWTs;
- an authorization system: roles and permissions stay in your application;
- a UI.

## Architecture

- **`strongroomd`** serves the public API in plaintext HTTP/1.1 on `server.listen`.
  Put it behind a TLS-terminating reverse proxy on loopback or a private
  network. Health and metrics are served on a second, unauthenticated listener,
  `server.admin_listen` (loopback by default).
- **`strongroom-admin`** runs one operator command against the configured database
  and exits: `migrate`, `provision`, `replace-password` or `prune`. It never opens a
  listener.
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
cost 4 to 12) and below-policy Argon2id hashes are upgraded to current Argon2id
on the next successful login. Every attempt — success, wrong password or unknown
identity — costs about the most expensive verifier class in the stored
inventory, which is re-read at most once a minute, so an already-upgraded
account cannot be recognized by how fast it answers. Session tokens are `sr1_`
followed by 32 random bytes in base64url; the database stores only their
SHA-256 digests, together with the credential, identity and token family they
belong to.

The Rust workspace has four crates: `strongroom-core` (the kernel: configuration,
schema migrations, credentials, sessions), `strongroom-http` (the HTTP adapter,
built on Rama), `strongroomd` (both binaries) and `strongroom` (re-exports
`strongroom-core`).

## Install

- From crates.io: `cargo install strongroomd --locked` installs `strongroomd` and
  `strongroom-admin`.
- From source: `cargo build --release --locked -p strongroomd` (Rust 1.99+).
- With Ruby: `gem "strongroomd"`. Platform gems for `x86_64-linux-gnu`,
  `aarch64-linux-gnu`, `x86_64-linux-musl`, `aarch64-linux-musl`, `arm64-darwin`
  and `x86_64-darwin` bundle both binaries; `bundle exec strongroomd` and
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
   # applied: schema created at version 9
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
   # {"schema_version":9,"status":"ready"}
   ```

7. Sweep retired sessions and old audit events periodically (cron, systemd
   timer). Nothing deletes them on its own:

   ```sh
   strongroom-admin prune
   # expired 0 sessions, deleted 0 sessions and 0 events (limit 10000 per class)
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
  identity or email; a binding that was never provisioned is refused.
- The document follows the import's rules: a regular file with no group or
  other permissions, at most 16 KiB, every key required and unknown keys
  refused. The hash must pass the same checks as an import: bcrypt `$2a$`,
  `$2b$` or `$2y$` at cost 4 to 12, or Argon2id at or above the current policy.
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

A refusal (unknown binding, an account whose credential is not active, an
invalid document or hash) exits non-zero with a message on stderr and nothing
on stdout. `unchanged` compares stored hashes, so a retry right after an
applied replacement is safe. A successful bcrypt login rewrites the stored hash
as Argon2id, though: sending the same bcrypt hash again after the user has
logged in replaces the credential again and ends their sessions. Send one
replacement per password change.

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

Each bound must be at least one second: zero is Postgres' "no limit". Schema
migrations use their own maintenance bounds instead (unbounded statements,
30-second lock waits). The URL decides the transport: `sslmode` and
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
| `events_days` | `90` | Days an audit event is kept |

`strongroom-admin prune [--limit ROWS]` (default 10000 rows per class) applies them:
it records sessions past their expiry as `Expired`, then deletes terminal
sessions and audit events beyond their window. Each statement is bounded by the
limit and skips locked rows, so a sweep never blocks serving traffic. Run it on
a schedule and repeat while it still reports work.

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
/64), the global budget, a body read (16 KiB within 2 seconds), a work slot and
the identity's budget. Nothing queues: a full slot answers `503`, an exhausted
budget `429`, both with `Retry-After`. All values are integers from 1 to 65535.

| Key | Default | Meaning |
| --- | --- | --- |
| `max_body_readers` | `64` | Logins still receiving their bodies |
| `max_in_flight` | `4` | Logins doing database and hash work |
| `client_attempts` / `client_period_seconds` / `client_burst` | `1` / `1` / `10` | Per-client rate and burst |
| `client_keys_per_shard` | `1024` | 16 shards of tracked clients |
| `global_attempts` / `global_period_seconds` / `global_burst` | `20` / `1` / `40` | Router-wide breaker |
| `identity_period_seconds` / `identity_burst` | `10` / `10` | One sustained attempt per period per identity |
| `identity_keys_per_shard` | `256` | 16 shards of tracked identities |

`4 × (global_burst + global rate × identity_period_seconds)` must not exceed
`16 × identity_keys_per_shard`. These budgets are per process and in memory;
see [Not implemented](#not-implemented).

### `[browser]`

| Key | Default | Meaning |
| --- | --- | --- |
| `allowed_origins` | `[]` | Up to 32 exact origins allowed to call with credentials: HTTPS, or HTTP on loopback |

With the default empty list, any request carrying an `Origin` header is refused.

### `[accounts.<name>]`

Optional named namespaces, at most 16. Each one gets its own routes and cookie,
bound to a fixed org and app. Configuring any of them removes the unscoped
routes.

| Key | Default | Meaning |
| --- | --- | --- |
| `table` | required | Your application's table for these accounts; metadata only, never queried |
| `org_id`, `app_id` | required | Existing org and app the namespace is bound to |
| `register` | `false` | Recorded policy only; there is no registration route |

Names match `[a-z][a-z0-9_]*`, at most 32 bytes. Orgs, apps and tables must
all be distinct across namespaces.

### Environment

| Variable | Used by | Meaning |
| --- | --- | --- |
| `STRONGROOM_CONFIG` | both | Configuration file path (default `strongroom.toml`) |
| `STRONGROOM_DATABASE_URL` | both | Overrides `database.url` |
| `STRONGROOM_DATABASE_URL_FILE` | both | Reads `database.url` from a file (same permission rules); conflicts with `STRONGROOM_DATABASE_URL` |
| `STRONGROOM_ADMIN_LISTEN` | `strongroomd` | Overrides `server.admin_listen`; ignored by `strongroom-admin` |
| `RUST_LOG` | both | Log filter (default `info`); logs go to stderr |

## HTTP API

### Public listener

| Method | Path | Does |
| --- | --- | --- |
| `POST` | `/auth/login` | Verifies a password and issues a session |
| `POST` | `/auth/rotate` | Replaces the current session with a new one, at most once per `min_rotation_interval_seconds` |
| `DELETE` | `/auth/logout` | Revokes the current session's whole token family and clears the cookie (`204`) |
| `GET` | `/me` | Describes the current session; never rotates, sets cookies, writes or takes row locks |

Each route also answers `OPTIONS` preflights for allowed origins. With named
accounts the paths become `/accounts/<name>/auth/login` and so on, the login
body must not carry `org_id` or `app_id`, and the cookie name gets a `_<name>`
suffix.

- Login body: `{"org_id", "app_id", "identity_kind", "identity", "password"}`;
  unknown fields are refused. Identities are matched with surrounding
  whitespace stripped, and emails lowercased.
- Login answers `{"session_id", "user_id", "expires_at"}`; rotation and `/me`
  answer `{"session_id", "org_id", "app_id", "user_id", "expires_at"}`. Login
  and rotation deliver the token **only** in `Set-Cookie`; clients that do not
  keep cookies read it from there and send `Authorization: Bearer <token>`.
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
  `strongroom-admin replace-password` does) or its identity is disabled, with no
  call to Strongroom needed.
- `POST` and `DELETE` require exactly one `X-Strongroom-Request: 1` header. It
  marks intent; it is not a secret.
- Errors are `{"error": "<message>"}`: `400` malformed input, `401` invalid
  credentials or session, `403` origin or intent refused, `413` body over
  16 KiB, `429` rate limited, `503` busy or timed out, `500` internal error.
  API responses carry `Cache-Control: no-store`.

Each login decision is logged once at `info` under the `strongroom::login` target,
with a keyed identity tag instead of the identity, and never a password, token
or cookie.

### Admin listener

| Method | Path | Answers |
| --- | --- | --- |
| `GET` | `/admin/live` | `200` while the process serves |
| `GET` | `/admin/ready`, `/admin/health` | `200` when the database answers at the expected schema version, else `503` |
| `GET` | `/admin/metrics` | Prometheus text: `strongroom_login_total{outcome}`, `strongroom_session_busy_total`, `strongroom_rotations_throttled_total`, `strongroom_connections_refused_total`, `strongroom_request_timeouts_total` |

## Not implemented

- Registration and sign-up.
- Password reset or recovery flows, and email confirmation. Strongroom sends no
  mail and has no self-service reset or change; when the application that owns
  an imported account changes its password, an operator or adapter hands the
  new hash over with `strongroom-admin replace-password`.
- MFA. Imports with `mfa_required = true` are refused.
- OAuth2, OpenID Connect, JWTs, SSO.
- A remote admin API. Orgs and apps are created with SQL, accounts are imported
  one at a time with `strongroom-admin provision` (and their password hashes
  replaced with `strongroom-admin replace-password`), and there is no endpoint to
  disable an account or revoke all of a user's sessions. Revoking a credential
  or disabling an identity in SQL does end its sessions.
- A scheduler. `strongroom-admin prune` is a command; the daemon never prunes.
- Distributed limits. Login budgets and slots are per process and in memory,
  reset on restart and are not shared: N instances admit N times the configured
  rates.
- Identity verification at login. An `Unverified` identity can log in; only
  `Disabled` ones are refused. The importer refuses unverified identities
  for that reason.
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
