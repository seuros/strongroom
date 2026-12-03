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

- `strongroomd`, a daemon serving password login, session rotation, logout,
  session lookup and self-service password change over HTTP, plus
  self-service registration, email verification links, password recovery links,
  account suspension and session revocation, imports of pre-hashed accounts
  and an account event feed for the application's server, and short-lived
  audience tokens that let other services verify a live session offline;
- `strongroom-admin`, a local operator CLI for schema migrations, retention, importing
  pre-hashed accounts and replacing their password hashes;
- two gems: `strongroomd`, whose platform gems bundle both binaries, and
  `strongroom-rails`, a pure-Ruby Rails adapter (login/logout helpers, a request
  resolver, an optional Warden strategy).

It is not:

- an identity provider: there is no MFA or social login, and Strongroom sends
  no mail (the application mails the verification and recovery links
  Strongroom issues);
- an OAuth2 or OpenID Connect server: its only JWTs are
  [audience tokens](#audience-tokens), minutes-long assertions of a live
  session, never ID, access-delegation or refresh tokens;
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
built on Rama), `strongroomd` (both binaries) and `strongroom` (re-exports
`strongroom-core`).

## Install

- From crates.io: `cargo install strongroomd --locked` installs `strongroomd` and
  `strongroom-admin`.
- From source: `cargo build --release --locked -p strongroomd` (Rust 1.99+).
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
   # applied: schema created at version 11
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
   # {"schema_version":11,"status":"ready"}
   ```

7. Sweep retired sessions and old audit events periodically (cron, systemd
   timer). Nothing deletes them on its own:

   ```sh
   strongroom-admin prune
   # expired 0 sessions, deleted 0 sessions, 0 verification and recovery links and 0 events (limit 10000 per class)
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

A refusal (unknown binding, an account whose credential is not active, an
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
succeeds.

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
| `passwords` | `min_length` | `12` | Unicode scalar values, at least 8 |
| | `max_bytes` | `1024` | UTF-8 bytes, at most 4096; a NUL character is refused too |

The password policy applies to new passwords (registration, recovery and
password change) only: logins keep accepting existing passwords whatever their
length.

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
| `register` | `false` | Serve registration, verification links and link confirmation; needs `service_key_env` |
| `import` | `false` | Serve imports of pre-hashed accounts and replacements of their passwords; needs `service_key_env` |
| `service_key_env` | none | Environment variable holding the namespace's service key; enables its service routes (the event feed, recovery links and account control) and recovery completion |
| `verification_ttl_hours` | `72` | Lifetime of a verification link, 1 to 720 |
| `recovery_ttl_minutes` | `30` | Lifetime of a recovery link, 5 to 1440 |
| `unverified_grace_hours` | `0` | How long after its creation an unverified identity may log in, 0 to 8760 |
| `notify_events` | `false` | `NOTIFY strongroom_events` for the namespace's feed events; see [the event feed](#get-accountsnameserviceeventsaftercursorlimit1500) |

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
  "expires_at", "identity_verified"}`. `identity_verified` is `false` only for an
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
  rate limited, `503` busy or timed out, `500` internal error.
  API responses carry `Cache-Control: no-store`.

Each login decision is logged once at `info` under the `strongroom::login` target,
with a keyed identity tag instead of the identity, and never a password, token
or cookie. Password changes are logged under `strongroom::password` and recovery
completions under `strongroom::recovery`, with no identity, password or token.

### Service listener

| Method | Path | Does |
| --- | --- | --- |
| `POST` | `/accounts/<name>/service/registrations` | Creates an account with an unverified email identity (registering namespaces) |
| `POST` | `/accounts/<name>/service/registrations/cancel` | Deletes a registration whose address was never verified (registering namespaces) |
| `POST` | `/accounts/<name>/service/verifications` | Issues a verification link (registering namespaces) |
| `POST` | `/accounts/<name>/service/recoveries` | Issues a password recovery link |
| `POST` | `/accounts/<name>/service/suspensions` | Suspends a user's account, ending its sessions and links |
| `POST` | `/accounts/<name>/service/reinstatements` | Lifts a suspension |
| `POST` | `/accounts/<name>/service/revocations` | Ends every live session of a user |
| `POST` | `/accounts/<name>/service/imports` | Imports an account with a pre-hashed password (importing namespaces) |
| `POST` | `/accounts/<name>/service/imports/password` | Replaces an imported account's password, if it still holds the expected hash (importing namespaces) |
| `GET` | `/accounts/<name>/service/events` | Reads the namespace's event feed |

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
| `GET` | `/admin/metrics` | Prometheus text: `strongroom_login_total{outcome}`, `strongroom_registration_total{outcome}`, `strongroom_verification_issue_total{outcome}`, `strongroom_registration_cancel_total{outcome}`, `strongroom_verify_total{outcome}`, `strongroom_recovery_issue_total{outcome}`, `strongroom_recovery_total{outcome}`, `strongroom_password_change_total{outcome}`, `strongroom_account_control_total{outcome}`, `strongroom_import_total{outcome}`, `strongroom_session_busy_total`, `strongroom_rotations_rate_limited_total`, `strongroom_rotations_throttled_total`, `strongroom_connections_refused_total`, `strongroom_request_timeouts_total`, `strongroom_db_breaker_refusals_total`, `strongroom_db_breaker_open` |

## Registration

A namespace with `register = true` lets the application's server create
accounts, issue verification links and follow what happens to its accounts.
Strongroom hashes the password itself (Argon2id) and never sends mail.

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
  `GRANT EXECUTE` on them.

### `POST /accounts/<name>/service/registrations`

Body `{"external_id", "identity_kind": "email", "identity", "password"}`;
unknown fields are refused.

| Answer | When |
| --- | --- |
| `201 {"user_id", "identity_id", "identity_state": "Unverified"}` | Created: a user, an `Active` account in the org, a `Granted` app grant, an unverified email identity, an active password credential, a receipt and a `Register` event, in one transaction |
| `200` with the same body | A replay of the same `external_id` and identity (any spelling the canonical form shares, any password): nothing is written, and the password is neither checked against the policy, hashed again nor replaced. `identity_state` is the identity's current state |
| `409 {"error": "binding_conflict"}` | The `external_id` is bound to a different identity |
| `409 {"error": "identity_taken"}` | Another principal holds the identity; concurrent registrations of one identity leave exactly one account |
| `422 {"error": "invalid_password", "reason": "too_short" \| "too_long" \| "invalid"}` | The `[passwords]` policy refused it (`invalid`: a NUL character) |
| `400 {"error": "invalid registration request"}` | A malformed `external_id` (1 to 256 bytes, no surrounding spaces or controls), another identity kind, or an address that is not plausibly one |

Receipts live in `registration_bindings`, apart from operator imports:
`strongroom-admin replace-password` does not reach registered accounts.

`identity_taken` is an enumeration oracle for the caller, and a fast one: it
answers before any hashing. It is meant for the application's server; do not
pass it on to whoever is signing up (answer "check your mail" either way).

### `POST /accounts/<name>/service/registrations/cancel`

Body `{"external_id"}`. Withdraws a registration whose address was never
verified, such as one made with somebody else's address: the user, its
account, grant, identity, credential, links, sessions and receipt are deleted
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

> **Behaviour change in 0.2.** Before, an `Unverified` identity could log in and
> keep its sessions indefinitely; only `Disabled` ones were refused. With the
> default grace of `0` such identities are now refused until they are verified.
> Imports never created them, but rows written by SQL may exist: verify them
> (`UPDATE identities SET state = 'Verified' ...`) or set a grace before
> upgrading. Also new: `register = true`, recorded policy only in 0.1, now
> serves registration and needs `service_key_env` and `server.service_listen`;
> a 0.1 configuration that sets it without them is refused. Schema version 10
> keeps the 0.1 session entry points (with no grace) so draining 0.1 daemons
> keep answering; start 0.2 daemons after migrating.

### Migrating to schema version 10

Migration 010 adds three columns to `events`, builds the feed's partial index
and adds a trigger, all in the migration's one transaction. Building the index
scans the whole table (about `events_days` of login and rotation events) and
blocks inserts into it until the migration commits, so logins wait (or time
out with `503`) for that long. The migration waits at most 3 seconds for each
table lock and otherwise fails, rolled back, rather than queue every login
behind it: run it at a quiet time and retry if it reports `lock_not_available`.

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
- The feed starts with schema version 10: earlier audit events are not in it.

Migration 011 rebuilds the feed's index, `events_feed_idx`, while it holds an
exclusive lock on `events`: logins and every other event writer wait (or time
out with `503`) until it commits. Run it at a quiet time, and retry it if it
reports `lock_not_available`.

With `notify_events = true`, each feed event of the namespace also sends
`NOTIFY strongroom_events` with the app ID as its payload, from the writing
transaction, so a process that can `LISTEN` on the database may poll as soon as
something happens. It is a hint only; the feed is the record. It is off by
default because PostgreSQL serializes the commits of every notifying
transaction on the server through one queue lock, which login traffic would
then contend for.

### Disabled identities and their links

Strongroom has no operation that disables an identity: an operator does it in
SQL. Its outstanding verification and recovery links therefore stay `Issued`,
but confirming or completing one for a disabled identity is refused, and no new
one is issued for it.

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
| `404 {"error": "not found"}` | No identity holds the address in this namespace, or its account is not `Active`, its app grant not `Granted`, the app not `Active`, the identity `Disabled`, or its password credential revoked. Nothing is written |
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

> **Behaviour change in 0.4.** Before, an unverified identity got a link, and
> completing it verified the identity. Links issued that way before schema
> version 12 now answer `invalid_token` (`invalid`).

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
then consumes the link, revokes the identity's password credential and adds an
Argon2id one, revokes every live session of the user in the org (in every app,
whatever credential issued it; every family, one `Revoke` event each, in the
feed of the session's app) and revokes the user's other recovery links. A
session being rotated or logged out at that very moment is left to that
request rather than waited on: a rotation's successor inherits its session's
credential, so one issued with the revoked password never authenticates.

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

## Not implemented

- Mail. Strongroom sends none: the application mails the verification and
  recovery links it issues. An application that still owns an imported
  account's password can keep handing new hashes over with
  `strongroom-admin replace-password` or the service API.
- MFA. Imports with `mfa_required = true` are refused.
- OAuth2, OpenID Connect, SSO, and JWTs beyond [audience tokens](#audience-tokens).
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
