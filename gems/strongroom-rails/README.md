# strongroom-rails — login and registration adapter

Rails adapter for [Strongroom](https://github.com/seuros/strongroom), a
security coprocessor for your apps: one authentication server for all of them,
backed by PostgreSQL ("the kernel" below). Rails never stores password hashes or session state. Registration and recovery links go through the
kernel's service API from your server; second factors, federated login and
passkeys are the kernel's, relayed by explicit helpers. Mail and automatic
routes are deliberately absent, and the only JWTs are the kernel's own
audience tokens.

> **Status: 0.x.** The API may change between 0.x releases. Strongroom has not
> had an independent security audit.

Requires Ruby **4.0+** and Rails **8.1+** (currently Rails 8.x).

## What ships

- [x] Namespace-bound login, canonical session lookup, explicit rotation and logout.
- [x] HTTPS transport (HTTP only on literal loopback/localhost), no redirects,
  environment proxies or automatic retries. Per-I/O timeouts, a monotonic
  whole-call `deadline:` (default 15 s; every socket read, headers included, is
  clamped to the remaining budget) and a 64 KiB response bound.
- [x] Optional keep-alive and per-request memoization (see below).
- [x] Strict token/cookie/metadata parsing. Login confirms `/me` audience and metadata
  before returning an authenticated session; a session issued but not confirmed
  is revoked before the error is raised. Expiry is compared at microsecond
  precision (strongroomd reports nanoseconds at login, PostgreSQL stores microseconds).
  Raw tokens are not JSON, YAML or Marshal payloads.
- [x] Explicit Rails helpers, Secure/HttpOnly/SameSite=Lax encrypted cookies,
  mandatory mutation intent (Rails CSRF on `ActionController::Base`, the
  `X-Strongroom-Request` marker plus Origin policy on `ActionController::API`),
  strict HTTP verbs and no-store responses varying on Cookie/Authorization.
- [x] Request-level resolver and an optional Warden strategy.
- [x] Trusted subject resolution into an allowlisted local model/table, followed by
  an application-supplied active/confirmed/MFA/cohort eligibility check.
- [x] Registration, verification links and the account event feed through the
  kernel's service listener, with the namespace's service key (see
  [Registration](#registration)). Sessions report `identity_verified`.
- [x] Self-service password change and password recovery links (see
  [Password change and recovery](#password-change-and-recovery)).
- [x] `Strongroom::Delegation`: OAuth 2.1 for MCP connectors and personal access
  tokens, with Strongroom keeping the grants (see
  [Delegated grants](#delegated-grants-oauth-for-mcp)).
- [x] TOTP enrollment with recovery codes, OIDC login and linking, passkey login,
  second factor and registration, and the step-up proofs that guard them (see
  [Second factors, federated login and passkeys](#second-factors-federated-login-and-passkeys)).

It never finds users by email, creates local accounts, dynamically constantizes
table names, overrides `current_user`, installs routes on its own (the
delegation routes helper is an explicit call) or falls back to legacy
authentication after a denial/timeout.

## Wiring an application

```ruby
gem "strongroom-rails", require: "strongroom/rails"
```

The kernel must be configured for the corresponding named accounts
(`[accounts.<name>]`, see the [configuration reference](https://github.com/seuros/strongroom#accountsname)).
Configure existing Strongroom org/app IDs, not Rails IDs.
Use separate namespaces/bindings for users and admins; naming a namespace
`admin` does not implement MFA or authorize an admin migration.

```ruby
Rails.application.config.to_prepare do
  client = Strongroom::Client.new(
    endpoint: ENV.fetch("STRONGROOM_ENDPOINT"), issuer: "https://auth.example.com", namespace: "users",
    org_id: ENV.fetch("STRONGROOM_USERS_ORG_ID"), app_id: ENV.fetch("STRONGROOM_USERS_APP_ID")
  )

  users = Strongroom::Rails::Account.new(
    client: client, table: "users", model: -> { User },
    # Your store must uniquely bind issuer + namespace + org + app + kernel
    # user_id to a pre-existing local record. Missing binding returns nil.
    resolve: ->(subject) { YourTrustedBindingStore.lookup(subject)&.record },
    # Implement this explicitly: active, confirmed, password-only, enrolled
    # in the migrated cohort, and authoritative credential/account state.
    eligible: ->(record) { YourLoginCohortPolicy.allowed?(record) },
    register: false
  )

  Rails.application.config.x.strongroom_accounts = Strongroom::Rails::Registry.new(users)
end
```

`issuer:` is the stable identity your bindings are keyed by; it is never derived
from `endpoint:` (the network address), so moving strongroomd to another host or port
does not orphan existing bindings. Use an absolute URI (`https://...` or `urn:...`)
and never change it once bindings exist. A custom `transport:` must report the
same `endpoint` as the client.

`YourTrustedBindingStore` and `YourLoginCohortPolicy` are intentional placeholders,
not supplied models or a default policy. The resolver receives a frozen,
secret-free `Strongroom::Subject` with `issuer`, `namespace`, `org_id`, `app_id`,
`user_id`; it receives no email, password, local ID or bearer token.
Binding creation/import needs a trusted, collision-rejecting workflow and a
database uniqueness constraint. Never use a browser-supplied local ID or email
as linking authority. Resolver exceptions become service failures, not fallback.
Eligibility must return exactly `true` to authorize a record.

The Railtie verifies this at boot (after `to_prepare` blocks run, and again on
every code reload): a missing or wrong-typed `config.x.strongroom_accounts`, or an
app without `ActionDispatch::Cookies` middleware, stops the boot with a specific
`Strongroom::ConfigurationError` instead of failing on the first request. Account
and registry errors name the offending setting. Processes that never
authenticate (for example an asset build without credentials) can opt out with
`config.strongroom.verify_on_boot = false`.

Add additional `Account` objects to the registry for other approved namespaces.
At most 16 are supported; names, tables and same-issuer audiences must be distinct.
Pass a model class or a lambda returning one, never class names from
parameters/configuration. A lambda is checked against `table:` when first called.
`register` defaults false; `register: true` needs a client configured with
`service_endpoint:` and `service_key:` and enables `register_account` and
`issue_verification` on the account; `issue_recovery`, `events`, `suspend`,
`reinstate` and `revoke_sessions` need only the service key, and
`import_account` and `replace_imported_password` a namespace with
`import = true`. The gem still installs no route.

Controllers opt in explicitly and keep their own frontend response contract:

```ruby
class Authentication::SessionsController < ApplicationController
  include Strongroom::Rails::Authentication
  protect_from_forgery with: :exception
  rate_limit to: 10, within: 3.minutes, by: -> { request.remote_ip }, only: :create

  rescue_from Strongroom::Unauthorized do
    head :unauthorized
  end
  rescue_from Strongroom::Unavailable, Strongroom::ProtocolError do
    head :service_unavailable
  end
  rescue_from Strongroom::RateLimited do |error|
    response.set_header("Retry-After", error.retry_after.to_s) if error.retry_after
    head(error.is_a?(Strongroom::Busy) ? :service_unavailable : :too_many_requests)
  end

  def create # POST; preserve your approved route/serializer.
    user = strongroom_login(namespace: :users, identity_kind: "email",
                        identity: params.require(:email), password: params.require(:password))
    render json: {id: user.id}
  end

  def show # GET; checks canonical session and local eligibility every time.
    user = strongroom_current_account(namespace: :users)
    user ? render(json: {id: user.id}) : head(:unauthorized)
  end

  def destroy # DELETE; verified CSRF required, including absent/invalid credentials.
    strongroom_logout(namespace: :users)
    head :no_content
  end
end
```

**Add your own per-IP rate limit before `strongroom_login`.** Rails is strongroomd's
only client, so every login reaches strongroomd from the Rails server's address:
strongroomd's global and per-identity budgets cannot tell one abusive client from
all your users, and a single client can drain the global budget (locking
everyone out) or spray many identities. Rails 8's `rate_limit` (above) refuses
excess attempts before any upstream call. Behind a load balancer, configure
`config.action_dispatch.trusted_proxies` so `request.remote_ip` is the client,
and use a cache store shared by all app instances (the limiter's counters live
in `cache_store`). Keep the limit on every action that calls `strongroom_login`.

`strongroom_rotate(namespace: :users)` is an explicit POST helper returning the
validated local record and replacing the encrypted cookie. GET lookup never
calls rotation or writes/deletes an authentication cookie.

### Mutation intent: `ActionController::Base` vs `ActionController::API`

On controllers with Rails forgery protection (`ActionController::Base`), login,
rotation and logout require a verified Rails CSRF token; the helpers refuse
mutations if protection is disabled or unverified, even with the intent header.

`ActionController::API` has no forgery protection, so the concern applies the
same policy strongroomd enforces instead:

- exactly one `X-Strongroom-Request: 1` header (the kernel's intent marker; HTML
  forms cannot set it, and cross-origin `fetch` must pass a CORS preflight);
- if `Origin` is present it must equal the app's own origin (`request.base_url`)
  or be listed with `strongroom_trust_origins`; `null` and unlisted origins are refused;
- browser requests carrying Fetch Metadata (`Sec-Fetch-Site`) without `Origin`
  are refused. Requests with neither header (server-to-server) need only the marker.

```ruby
class Api::SessionsController < ActionController::API
  include Strongroom::Rails::Authentication
  strongroom_trust_origins "https://dashboard.example.com", "https://admin.example.com"
end
```

Trusted origins are exact canonical origins (HTTPS; HTTP only on loopback), no
wildcards. An API-mode app must also provide:

- `config.middleware.use ActionDispatch::Cookies` (absent by default in
  `api_only` apps); the helpers read and write the encrypted cookie through
  `request.cookie_jar`, so `ActionController::Cookies` is optional;
- a CORS policy that allows `X-Strongroom-Request` with `credentials: true` only for
  those same origins, and never reflects arbitrary origins;
- frontends that send `credentials: "include"` and the header on every mutation;
- HTTPS and a cookie scope that fits the deployment (Secure, SameSite=Lax:
  same-site subdomains work, cross-site frontends do not).

Refusals raise `ActionController::InvalidAuthenticityToken` (422) on both paths;
on Rails versions that deprecate it, `ActionController::InvalidCrossOriginRequest`
(also 422). `Strongroom::Rails::Authentication::MUTATION_REFUSED` names the one in use.
The Railtie maps `Strongroom::InvalidRequest` to 400, `Unauthorized` to 401,
`RateLimited` to 429 and `Busy`/`ProtocolError`/`Unavailable` to 503 for
controllers that do not `rescue_from` them.

### Request resolver and Warden

`Strongroom::Rails::Resolver.new(request)` accepts an `ActionDispatch::Request`,
a `Rack::Request` or a Rack env and answers narrow questions with the same
precedence as the helpers (any `Authorization` header suppresses the cookie):

```ruby
resolver = Strongroom::Rails::Resolver.new(request)
resolver.subject(:users)  # Strongroom::Subject or nil (canonical, no local binding)
resolver.account(:users)  # eligible local record or nil
```

Service failures raise; they never become `nil`. If Warden is loaded when the
app finishes booting, the gem registers `Strongroom::Rails::WardenStrategy` as
`:strongroom` (or `require "strongroom/rails/warden_strategy"` explicitly). Map Warden
scopes to namespaces in the registry:

```ruby
Strongroom::Rails::Registry.new(users, admins, warden_scopes: {user: :users, admin: :admin})

warden.authenticate(:strongroom, :jwt, scope: :user)
```

Unmapped scopes fall back to a namespace of the same name. The strategy is only
`valid?` when the credential selected by precedence is a Strongroom token, so a
request still carrying a legacy `Bearer <JWT>` falls through to the next
strategy. A Strongroom credential that is refused halts the chain (`fail!`): there
is no fallback to another strategy after a Strongroom denial or outage. The
strategy never stores the user in the Rack session (`store?` is false), so every
request is checked against strongroomd and local eligibility. If you keep
`warden-jwt_auth`, remove migrated routes from its `dispatch_requests`, or it
will mint a JWT for a user Warden authenticated through Strongroom.

Browser cookie names are `strongroom_users`, `strongroom_admin`, etc. They contain a
Rails-encrypted token, never a local user ID or a JWT. Secure is always enabled:
serve the Rails app over HTTPS, including in browser development. The upstream
cookie base defaults to `__Host-strongroom_session`, the kernel's default
`[cookies] name`; set `cookie_base:` to the kernel's configured name when it
differs. Upstream Set-Cookie attributes are never relayed.

For lookups and rotation, if Authorization is present it must be a canonical
Strongroom Bearer token; invalid, empty or coalesced headers suppress cookie
fallback. This does **not** accept legacy application JWTs. Every valid credential
is checked against the configured namespace endpoint/audience; the registry
never selects a realm from JWT claims.

No successful browser cookie is issued until remote authentication, audience
verification, trusted mapping and local eligibility all succeed. Mapping failures
after issuance revoke the new session upstream on a best-effort basis; the
original error (for example the 401 for an ineligible user) is always the one
raised, and a session that could not be revoked was never delivered and expires
at its TTL. No automatic retry is safe after an ambiguous login/rotation outcome.

Logout revokes every Strongroom credential the request carries: the Bearer token
and the cookie's token, even when the Authorization header is foreign (a SPA
still sending `Bearer <JWT>`). It never reports success for a credential it did
not revoke: an upstream failure keeps the cookie and raises, and a request
whose only credential is a foreign Authorization header gets `Unauthorized`.
A request with no credentials at all is an idempotent no-op.

strongroomd answers 403 when its intent/Origin policy refuses the Rails server
itself; that is a deployment misconfiguration, so it raises `ProtocolError`
(503), never `Unauthorized`.

### Connection reuse and per-request memoization

Within one request, session lookup and local resolution run once per namespace:
the helpers, `Resolver` and the Warden strategy share a memo stored in the Rack
env. `strongroom_login`, `strongroom_rotate` and `strongroom_logout` clear it, so a lookup
after a mutation in the same request sees the new state. Nothing is cached
across requests.

By default every call opens and closes its own connection. To reuse TLS
connections, pass a keep-alive transport:

```ruby
transport = Strongroom::NetHTTPTransport.new(endpoint: ENV.fetch("STRONGROOM_ENDPOINT"), keep_alive: true)
Strongroom::Client.new(endpoint: ENV.fetch("STRONGROOM_ENDPOINT"), issuer: "https://auth.example.com",
                   namespace: "users", org_id: ..., app_id: ..., transport: transport)
```

Each in-flight call checks out its own connection (threads and fibers never share
one); up to `max_idle:` (default 4) idle connections are kept and dropped after
`keep_alive_timeout:` (default 2 s) of idleness. A connection that failed, timed
out or was cut short is never reused. Retries stay disabled: a request that was
sent on a connection the server then dropped raises `Unavailable`. Pools are
per process; a forked child never touches its parent's sockets. Call
`transport.close` to drop idle connections at shutdown.

## Registration

The kernel serves registration on its service listener (`server.service_listen`,
loopback or a private network), authenticated by the namespace's service key.
Give the client both; the key never appears in `inspect`, `pp` or YAML:

```ruby
client = Strongroom::Client.new(
  endpoint: ENV.fetch("STRONGROOM_ENDPOINT"), issuer: "https://auth.example.com", namespace: "users",
  org_id: ENV.fetch("STRONGROOM_USERS_ORG_ID"), app_id: ENV.fetch("STRONGROOM_USERS_APP_ID"),
  service_endpoint: ENV.fetch("STRONGROOM_SERVICE_ENDPOINT"), service_key: ENV.fetch("STRONGROOM_USERS_SERVICE_KEY")
)
users = Strongroom::Rails::Account.new(client: client, table: "users", model: -> { User }, register: true,
  resolve: ..., eligible: ...)

registration = users.register_account(external_id: user.id.to_s, identity: params[:email],
  password: params[:password])
registration.created   # false for a replay of the same external_id and address
VerificationMailer.with(user: user).confirm.deliver_later   # the user, never the token
```

`password:` may be left out: the account is created with no password, and no
password logs it in until the person sets a first one through a recovery link
(`issue_recovery`), which the kernel issues only once the address is verified.
So mail the verification link first, then the recovery link (a separate mail:
never issue a recovery link just because a verification answered
`verified` or `already_verified`). An explicit
`password: nil` raises `Strongroom::InvalidRequest`, so a missing form field
never registers an account without a password by accident. See the kernel's
[Registering without a password](../../README.md#registering-without-a-password).

Issue the link where the mail is built, so the token never becomes a job
argument (ActiveJob stores and logs those):

```ruby
class VerificationMailer < ApplicationMailer
  def confirm
    user = params.fetch(:user)
    link = Rails.configuration.x.strongroom_accounts.fetch(:users)
      .issue_verification(user_id: user.strongroom_user_id)
    # The token goes in the fragment of a link to your own page: browsers never
    # send a fragment, so neither your logs nor a Referer header see it.
    @url = "https://app.example.com/email/confirm##{link.token.reveal}"
    mail(to: user.email, subject: "Confirm your address")
  end
end
```

If the token must travel through a job, pass it only in an argument your own
`ActiveJob::Serializers::ObjectSerializer` encrypts (with
`ActiveSupport::MessageEncryptor`), or call `deliver_now` from the request.
Never pass the URL or `link.token.reveal` to `deliver_later`.

The page at `/email/confirm` shows a button; its click posts the fragment to
the kernel's public listener (the gem does not proxy it). List the page's origin
in the kernel's `[browser] allowed_origins`:

```js
await fetch(`${STRONGROOM_ORIGIN}/accounts/users/verify`, {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-Strongroom-Request": "1" },
  body: JSON.stringify({ token: location.hash.slice(1) }),
}); // 200 {"status": "verified" | "already_verified"}, 400 {"error": "invalid_token", "reason": ...}
```

A mail scanner that fetches the link only fetches your page: nothing it sends
verifies the address.

- `register` (on the client; `register_account` on an account) creates the
  account with an unverified email identity. Replaying the same `external_id`
  and address returns the original receipt and changes nothing, before any
  password check. It raises `Strongroom::BindingConflict` (the external ID is
  bound to another address), `Strongroom::IdentityTaken` (another account holds
  the address) or `Strongroom::InvalidPassword` with `reason` `too_short`,
  `too_long` or `invalid`. `IdentityTaken` tells your server an address has an
  account: do not tell the person signing up.
- `cancel_registration(external_id:)` deletes a registration whose address was
  never verified (a squatted address, a stale sign-up); the address and the
  external ID are free again. It raises `Strongroom::AlreadyVerified`,
  `Strongroom::IdentityDisabled`, `Strongroom::NotFound`, or `Strongroom::Busy`
  while one of its sessions is mid-rotation (retry).
- `issue_verification(user_id:)` returns a `Strongroom::Verification` whose
  `token` is redacted everywhere and is never a session credential. Earlier
  links stop working. It raises `Strongroom::AlreadyVerified` or
  `Strongroom::NotFound`.
- `events(after: nil, limit: 100)` returns a `Strongroom::EventPage` of
  `Strongroom::Event`s (`Provision`, `Register`, `RegistrationCancel`,
  `VerificationIssue`, `IdentityVerify`, `PasswordHashUpgrade`,
  `PasswordReplace`, `Revoke`, `RecoveryIssue`, `RecoveryComplete`,
  `PasswordChange`, `AccountSuspend`, `AccountReinstate`); keep `page.next`
  and pass it as `after:`.
  `next` is `nil` for an empty page: ask again later with the cursor you have.
  `page.oldest_at` is the oldest event the kernel still holds; if your last
  event is older, retention pruned events you never read. `Strongroom::CursorAhead`
  means the kernel's database is behind your cursor (restored or failed over):
  drop the cursor and read from the start.
- `Strongroom::Session#identity_verified` is `false` only for an unverified
  identity inside the namespace's `unverified_grace_hours`; with the default of
  `0` an unverified identity cannot log in at all.

Service-key refusals raise `Strongroom::ProtocolError` (a deployment error, not
a user's), rate limits `Strongroom::RateLimited`/`Busy` with `retry_after`. The
Railtie maps `Conflict`s to 409, `InvalidPassword` to 422 and `NotFound` to 404.

## Account control and imports

On the client of any keyed namespace:

- `suspend(user_id:)` suspends the user's account in the namespace's org: every
  session it holds there ends, its verification and recovery links stop
  working, and nothing authenticates until `reinstate(user_id:)`, which leaves
  those sessions and links ended. Both return a `Strongroom::AccountChange`
  (`state`, `changed`: false for a repeat, `revoked_sessions`).
- `passkeys(user_id:)` lists the member's active passkeys and security keys
  (`Strongroom::Passkey`: `credential_id`, `label`, `created_at`,
  `last_used_at`, `second_factor_only`, `backup_eligible`, `backed_up`, and
  `aaguid` with `model` for a key whose model was attested).
- `devices(user_id:)` lists the member's active devices (`Strongroom::Device`:
  `device_id`, `external_id`, `label`, `kind`, `last_seen_at`, live `sessions`
  and `grants`), `rename_device(user_id:, device_id:, label:)` relabels one and
  `revoke_device(user_id:, device_id:)` ends one with its sessions and the
  grants issued to it (`Strongroom::DeviceRevocation`). A device exists once a
  sign-in declared it: pass `device: {id:, label:, kind:}` to `login` (or
  `strongroom_login` and the other sign-in helpers), with `kind` one of
  `browser`, `native`, `cli`, `other` and `id` a random value you keep on the
  device. Strongroom does not authenticate it: a device is a label for listing
  and revocation, never a reason to skip a second factor.
- `revoke_sessions(user_id:)` ends every live session of the user in the org
  ("sign out everywhere") and returns how many ended.
- All three raise `Strongroom::NotFound` for a user outside the namespace,
  `Strongroom::AccountDisabled` (suspension and reinstatement) for a disabled
  account, and `Strongroom::Busy` while one of the user's sessions is being
  rotated or logged out: retry, nothing changed.
- `sessions(user_id:)` lists the user's live sessions in the namespace, newest
  sign-in first, at most 100, as `Strongroom::LiveSession`s (`session_id`,
  `family_id`, `signed_in_at`, `rotated_at`: nil until the first rotation,
  `expires_at`, `amr`). Mark the member's own by its `session_id`.
  `revoke_session(user_id:, family_id:)` ends that one sign-in and answers
  whether anything ended; delegated grants and personal tokens are left alone,
  as a logout leaves them.
- `change_username(user_id:, username:)` gives the user another username and
  returns a `Strongroom::UsernameChange` (`identity_id`, `changed`). Sessions,
  grants and tokens go on working, and the name left behind stays reserved for
  them. Raises `Strongroom::InvalidRequest` (`reason` `invalid_username`),
  `IdentityTaken`, `NoUsername` (an email-only member) or `AccountInactive`.
  Strongroom checks the service key, not the member's password: ask for it
  first when a rename should need one.
- `close_account(user_id:)` closes the account for good and returns a
  `Strongroom::AccountClosure` (`changed`, `revoked_sessions`): identities are
  disabled and stay reserved, credentials revoked, and every session, link,
  delegated grant and personal token ends. Nothing reinstates a closed account.

With `import = true` on the namespace:

- `import_account(source:, external_id:, identity:, password_hash:,
  account_state:, grant_state:, identity_state:, credential_state:,
  mfa_required:)` imports an account with a pre-hashed password, as
  `strongroom-admin provision` does, and returns a `Strongroom::Import`
  (`user_id`, `identity_id`, `credential_id`, `created`: false for a replay).
  Every state is explicit. It raises `Strongroom::BindingConflict`,
  `Strongroom::IdentityTaken` or `Strongroom::InvalidRequest`.
- `replace_imported_password(source:, external_id:, expected_password_hash:,
  password_hash:)` replaces that account's password only while it still holds
  `expected_password_hash`, and returns a `Strongroom::PasswordReplacement`
  (`status` `"replaced"` or `"unchanged"`). Once the kernel owns the password
  (a login upgraded the hash, a recovery or password change replaced it), it
  raises `Strongroom::CredentialChanged` and changes nothing: stop sending
  hashes for that account.

## Password change and recovery

### Changing a password

A signed-in user changes their password through your controller; the helper
verifies mutation intent like the others, sends the request's session to the
kernel and replaces the encrypted cookie with the session the kernel rotated
onto the new password. The user stays signed in; every other session of theirs
in the org ends, in every app.

```ruby
def update # POST; verified CSRF required.
  user = strongroom_change_password(namespace: :users,
    current_password: params.require(:current_password), new_password: params.require(:new_password))
  render json: {id: user.id}
end
```

A wrong current password raises `Strongroom::Unauthorized` (401) and changes
nothing: the session keeps working. A refused new password raises
`Strongroom::InvalidPassword` with `reason` `too_short`, `too_long` or
`invalid` (422), before the current password is even checked. An unverified
identity raises `Strongroom::IdentityUnverified` (409): nobody has proven they
own the address, so its password proves nothing; have the user confirm it
first. A session issued with a password the identity no longer logs in with
raises `Strongroom::CredentialChanged` (409): sign in again. The kernel's
per-user budget raises `Strongroom::RateLimited` (429). Add your own per-IP
`rate_limit` too, as for logins. Recovery links the user asked for keep
working after a change. `client.change_password(token:, current_password:,
new_password:)` (or `account.change_password`) is the same call without the
cookie: it returns the rotated `Strongroom::IssuedSession`, confirmed through
`/me` like a rotation. If that confirmation fails after the kernel made the
change, the rotated session is logged out before `ProtocolError` is raised:
the new password is set, and the user signs in with it.

### Recovering a password

Any namespace whose client has `service_endpoint:` and `service_key:` can
issue recovery links, for imported and registered accounts alike; `register:`
is not needed. Ask for a link where the mail is built, never in the request
that asked for it, and never hand the token to a job:

```ruby
class RecoveriesController < ApplicationController
  rate_limit to: 5, within: 10.minutes, by: -> { request.remote_ip }, only: :create

  def create # POST; the same answer whether or not the address has an account.
    RecoveryMailer.with(email: params.require(:email)).reset.deliver_later # the address, never a token
    head :accepted
  end
end

class RecoveryMailer < ApplicationMailer
  def reset
    users = Rails.configuration.x.strongroom_accounts.fetch(:users)
    link = users.issue_recovery(identity: params.fetch(:email))
    # The fragment of a link to your own page: browsers never send it, so
    # neither your logs nor a Referer header see the token.
    @url = "https://app.example.com/password/reset##{link.token.reveal}"
    mail(to: params.fetch(:email), subject: "Choose a new password")
  rescue Strongroom::NotFound
    # No usable account holds the address: without `mail`, nothing is sent.
  rescue Strongroom::IdentityUnverified
    # Registered, never verified: cancel that registration instead (see below).
  end
end
```

`issue_recovery(identity:)` returns a `Strongroom::Recovery` (`token`, a
`Strongroom::RecoveryToken` redacted everywhere and never a session credential;
`expires_at`, by default 30 minutes away; `user_id`). Earlier links of that
address stop working. It raises `Strongroom::NotFound` when no usable account
holds the address in the namespace, and `Strongroom::IdentityUnverified` when
the address was registered but never verified: answer your users the same way
in every case, or the form tells anyone which addresses have accounts. If the token must
travel through a job after all, only in an argument your own
`ActiveJob::Serializers::ObjectSerializer` encrypts.

The page at `/password/reset` asks for the new password and posts it with the
fragment to the kernel's public listener (list the page's origin in its
`[browser] allowed_origins`; the gem does not proxy it):

```js
const reply = await fetch(`${STRONGROOM_ORIGIN}/accounts/users/recovery`, {
  method: "POST",
  headers: { "Content-Type": "application/json", "X-Strongroom-Request": "1" },
  body: JSON.stringify({ token: location.hash.slice(1), password: form.password.value }),
}); // 200 {"status": "recovered"}; 422 {"error": "invalid_password", "reason": ...} keeps the link
    // usable; 400 {"error": "invalid_token", "reason": "invalid" | "expired"}; 503: retry
```

A completed recovery sets the new password and ends every session of the user
in the org (in every app) and their other recovery links. Send the person to
your sign-in page afterwards. A second use of the link answers
`invalid_token`. Links belong to the address across every app of the org.

Only verified addresses recover: anybody can register an address, and its
owner would inherit the account whoever registered it prepared (your records
for that `external_id`). On `Strongroom::IdentityUnverified`, cancel that
registration and let the owner register afresh; do not send a verification
link instead, which would let the owner verify that account and recover it.

## Second factors, federated login and passkeys

The kernel owns TOTP, OIDC verification and WebAuthn; the gem relays them.
Enable each in the daemon first (`mfa_key_file`, `[[oidc.providers]]` plus the
account's `oidc_providers`, `[accounts.<name>.webauthn]`; see the
[kernel README](https://github.com/seuros/strongroom#multi-factor-authentication)).
A feature the kernel does not serve for the namespace answers `404`, which the
gem raises as `Strongroom::ProtocolError`.

Every helper below is a POST that checks mutation intent like
`strongroom_login`. The login helpers publish the session cookie as
`strongroom_login` does (including the local model and eligibility check).
The member helpers act on the request's session (Authorization header or
cookie, as rotation does) and raise `Strongroom::Unauthorized` without one.
Each helper has a `Strongroom::Client` method of the same name without the
`strongroom_` prefix that takes `token:` instead of reading the request.

### Managed Google Sign-In

Enable [managed Google login](../../README.md#managed-google-sign-in) in SR.
The same helpers work for [other OIDC issuers](../../README.md#managed-oidc-login),
[Microsoft Entra](../../README.md#managed-microsoft-entra-sign-in) and
[GitHub and Discord](../../README.md#github-and-discord-oauth-login).
Use separate callback routes and a fixed provider name for each.
Use an encrypted or server-side Rails session with `SameSite=Lax`. Start
with a CSRF-protected `button_to` POST, not a link. Filter `code` and `state`
in Rails and proxy logs. The callback reads only the provider query and
the handle saved by the start action. Starting again replaces that handle.

```ruby
# config/routes.rb
post "/auth/google", to: "google#create"
get "/auth/google/callback", to: "google#callback"

# app/controllers/google_controller.rb
class GoogleController < ApplicationController
  include Strongroom::Rails::Authentication

  def create
    url = strongroom_begin_oidc_login(namespace: :users, provider: "google")
    redirect_to url, allow_other_host: true, status: :see_other
  end

  def callback
    result = strongroom_complete_oidc_login(namespace: :users, provider: "google")
    if result.is_a?(Strongroom::Client::MfaRequired)
      session[:mfa_challenge] = result.challenge
      redirect_to "/session/mfa"
    else
      redirect_to "/"
    end
  rescue Strongroom::Unauthorized
    redirect_to "/login", alert: "Google sign-in was cancelled or expired."
  end
end
```

Use `data: { turbo: false }` on the login form for a full browser redirect.
The Ruby client exposes `begin_oidc_login(provider:)` and
`complete_oidc_login(provider:, transaction:, state:, code: nil, error: nil)`
if you manage the browser session yourself.

### MFA at login

`strongroom_login` and `strongroom_federated_login` return a
`Strongroom::Client::MfaRequired` instead of a record when the account holds a
second factor; no session exists yet. Keep its challenge server-side and
answer it with a code or a passkey (below):

```ruby
def create # POST /session
  result = strongroom_login(namespace: :users, identity: params.require(:email), password: params.require(:password))
  if result.is_a?(Strongroom::Client::MfaRequired)
    session[:mfa_challenge] = result.challenge # the encrypted Rails session, never the page
    return render json: {mfa_required: true}, status: :accepted
  end
  render json: {id: result.id}
end

def verify # POST /session/mfa: a TOTP or recovery code
  user = strongroom_submit_mfa(namespace: :users, challenge: session[:mfa_challenge], code: params.require(:code))
  session.delete(:mfa_challenge)
  render json: {id: user.id}
end
```

Challenges last five minutes and die after five bad codes; a wrong code raises
`Strongroom::Unauthorized`.

### TOTP enrollment

```ruby
def begin_mfa # POST: show the URI as a QR code, the secret for manual entry
  enrollment = strongroom_begin_mfa(namespace: :users)
  render json: {otpauth_uri: enrollment.otpauth_uri, secret: enrollment.secret}
end

def confirm_mfa # POST: a code from the authenticator activates it
  codes = strongroom_confirm_mfa(namespace: :users, code: params.require(:code))
  render json: {recovery_codes: codes.to_a} # shown once; empty if unused codes already exist
end

def remove_mfa # POST, with a step-up proof (below)
  strongroom_remove_mfa(namespace: :users, password: params[:password], code: params[:code])
  head :no_content
end
```

Beginning again replaces a pending seed; an active one raises
`Strongroom::MfaEnrolled` (409). A wrong confirmation code raises
`Strongroom::InvalidRequest` (400). `Strongroom::MfaEnrollment` (`secret`,
`otpauth_uri`), `Strongroom::RecoveryCodes` (Enumerable, `to_a`) and
`Strongroom::PasskeyRegistration` are redacted in `inspect` and YAML and raise
`TypeError` from `as_json`, `to_json` and Marshal: render the fields you mean
to show, never the object, and keep them out of logs, caches and jobs.
Removing TOTP leaves existing sessions alone.

### Federated login (OIDC)

For application-managed OIDC, your app owns the redirect, the code exchange, `state`
and the nonce; keep the expected nonce server-side, never copy it from the ID
token. The kernel verifies the ID token:

```ruby
user = strongroom_federated_login(namespace: :users, provider: "google",
  id_token: tokens.fetch("id_token"), nonce: session.delete(:oidc_nonce))
# a record, or MfaRequired as with strongroom_login

identity_id = strongroom_link_oidc(namespace: :users, provider: "google", id_token: id_token, nonce: nonce,
  password: params[:password], code: params[:code]) # a step-up proof
strongroom_unlink_oidc(namespace: :users, identity_id: identity_id, password: params[:password])
```

Linking never goes by email. Unlinking ends the sessions that identity opened
and is refused (`Strongroom::Unauthorized`) when it is the member's last way to
log in. The Railtie filters `id_token` parameters from logs.

### Passkeys

Every `begin` helper returns a frozen Hash, `{"ceremony" => "sr1_…", "options"
=> {"publicKey" => {…}}}`. Send both to the browser. The browser hands
`options.publicKey` to WebAuthn and posts the resulting credential back with
the `ceremony` handle; the kernel keeps the verifier state and checks the
answer. Ceremonies are single-use and expire within five minutes.

```js
// Login (the same shape for the MFA factor and for step-up).
const begin = await post("/passkey/login/begin");
const credential = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(begin.options.publicKey),
});
await post("/passkey/login", { ceremony: begin.ceremony, assertion: credential.toJSON() });

// Registration (a signed-in member).
const reg = await post("/passkeys/begin", { password, display_name: "Ada" });
const created = await navigator.credentials.create({
  publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(reg.options.publicKey),
});
await post("/passkeys", { ceremony: reg.ceremony, attestation: created.toJSON(), label: "Laptop" });
```

(`post` sends JSON with your CSRF token or the `X-Strongroom-Request` marker.)
Use a base64url polyfill where `parse*OptionsFromJSON` and `toJSON` are
missing; the kernel expects the WebAuthn JSON encoding they produce.

```ruby
def passkey_login_begin = render(json: strongroom_begin_passkey_login(namespace: :users))

def passkey_login # publishes the session cookie; a passkey login never asks for MFA
  user = strongroom_finish_passkey_login(namespace: :users, ceremony: params.require(:ceremony),
    assertion: params.require(:assertion))
  render json: {id: user.id}
end

def passkey_factor_begin # answers the MfaRequired of a password or OIDC login
  render json: strongroom_begin_passkey_factor(namespace: :users, challenge: session[:mfa_challenge])
end

def passkey_factor # publishes the session cookie
  user = strongroom_finish_passkey_factor(namespace: :users, challenge: session.delete(:mfa_challenge),
    ceremony: params.require(:ceremony), assertion: params.require(:assertion))
  render json: {id: user.id}
end

def passkey_register_begin # needs a step-up proof
  render json: strongroom_begin_passkey_registration(namespace: :users, display_name: params[:display_name],
    password: params[:password], code: params[:code], ceremony: params[:ceremony], assertion: params[:assertion])
end

def passkey_register
  registered = strongroom_finish_passkey_registration(namespace: :users, ceremony: params.require(:ceremony),
    attestation: params.require(:attestation), label: params.require(:label))
  render json: {credential_id: registered.credential_id, recovery_codes: registered.recovery_codes.to_a}
end

def passkey_remove # needs a step-up proof
  strongroom_remove_passkey(namespace: :users, credential_id: params.require(:credential_id),
    password: params[:password], code: params[:code], ceremony: params[:ceremony], assertion: params[:assertion])
  head :no_content
end
```

`assertion` and `attestation` may be `ActionController::Parameters`; the
helpers relay them as plain JSON to the kernel, which verifies them (nothing
is assigned to a model, so no `permit` is needed). `label` and `display_name`
are at most 128 bytes, not blank, with no control characters. Registration
returns recovery codes only when the member holds no unused ones. For a
hardware key, pass `second_factor_only: true` to
`strongroom_begin_passkey_registration`: the key is asked for a non-resident
credential where it supports one, sparing its slots, and it answers the
second factor and step-up but never signs in alone. A member holds at most
64 active passkeys. Removing a
passkey ends the sessions it opened or completed MFA for, and is refused when it
would leave no way to log in.

### Step-up proofs

Guarded changes (`strongroom_link_oidc`, `strongroom_unlink_oidc`,
`strongroom_begin_passkey_registration`, `strongroom_remove_passkey`,
`strongroom_remove_mfa`) take the same optional proof keywords; absent ones
are not sent:

- `password:`, the member's current password, whenever they have one. A
  member without one needs a session family from a federated or passkey login
  under ten minutes old.
- When a second factor is active, also `code:` (TOTP or recovery code) or a
  passkey: `ceremony:` and `assertion:` together, from
  `strongroom_begin_passkey_step_up(namespace:)` answered in the browser like
  a login. Make the step-up and the guarded change with the same session.

A wrong or missing proof raises `Strongroom::Unauthorized`; a failed second
factor also spends the member's MFA budget like a bad login code, and a
second factor is spent even when the guarded change is then refused. Half a
passkey proof raises `Strongroom::InvalidRequest` before anything is sent.

## Audience tokens

When the daemon has `[tokens]` configured, it signs short-lived tokens that
let another service verify a session offline against
`/.well-known/jwks.json`. Your server holds the session, so it asks for them:

```ruby
minted = client.audience_token(token: session_token, audience: "maps")
render json: {token: minted.reveal, expires_at: minted.expires_at}
```

- An audience the kernel does not serve for this namespace raises
  `Strongroom::InvalidRequest`; an ended session raises `Strongroom::Unauthorized`.
- The token never outlives the session, and nothing is stored: a logged-out
  session mints no more.
- `Strongroom::AudienceToken` is redacted in `inspect`, YAML and JSON; only
  `reveal` returns the bearer value.

## Delegated grants (OAuth for MCP)

For an application that serves OAuth 2.1 to MCP clients (Claude.ai and Claude
Desktop as custom connectors) and personal access tokens to static clients
(Claude Code, CI). The application is the authorization server on the wire;
Strongroom keeps the clients, codes, tokens and grants (digests only), checks
PKCE, rotates refresh tokens, detects replay and reuse, and answers
introspection. See the kernel README's
[Delegated grants](https://github.com/seuros/strongroom#delegated-grants) for
the `[accounts.<name>.delegation]` configuration (it needs a loopback service
listener) and the private RPC.

The profile is the Rust SDK's (`crates/strongroom`): authorization code with
PKCE `S256` only, public clients only (`token_endpoint_auth_method: "none"`,
stated explicitly), RFC 7591 registration, one RFC 8707 resource per grant,
opaque bearer tokens introspected on every request. Both adapters pass the
same conformance vectors (`crates/strongroom/conformance`).

### Wiring

The delegation namespace is an ordinary account namespace with a service key;
register it in `config.x.strongroom_accounts` as usual (consent and settings
read the member's session from its cookie), then add the adapter:

```ruby
# config/initializers/strongroom.rb
Rails.application.config.to_prepare do
  client = Strongroom::Client.new(
    endpoint: ENV.fetch("STRONGROOM_ENDPOINT"), issuer: "https://auth.app.example", namespace: "users",
    org_id: ENV.fetch("STRONGROOM_USERS_ORG_ID"), app_id: ENV.fetch("STRONGROOM_USERS_APP_ID"),
    service_endpoint: ENV.fetch("STRONGROOM_SERVICE_ENDPOINT"),   # loopback, or a local TLS tunnel end
    service_key: ENV.fetch("STRONGROOM_USERS_SERVICE_KEY")
  )
  # ... Strongroom::Rails::Account / Registry for "users", as above ...

  config = Strongroom::Delegation::Config.new(
    issuer: "https://app.example",                 # never derived from a request
    resources: ["https://app.example/mcp"],        # the first is the default resource
    scopes_supported: %w[mcp mcp:write],
    resource_scopes: {"https://app.example/mcp" => %w[mcp mcp:write]},   # a ceiling
    resource_default_scopes: {"https://app.example/mcp" => %w[mcp]}      # what an omitted scope means
  )
  Rails.application.config.x.strongroom_delegation = Strongroom::Delegation::Adapter.new(
    config: config, client: client,
    # Server-side, shared by every process, atomic: see "Transaction stores"
    # (Rails.cache on Solid Cache is refused unless wrapped).
    store: Strongroom::Delegation::RedisStore.new(Redis.new(url: ENV.fetch("REDIS_URL")))
  )
end

# Optional (config/application.rb): introspect /mcp requests before the router.
# An optimization only; the boundary is strongroom_protect on the controller.
config.middleware.use Strongroom::Delegation::BearerAuth,
  resource: "https://app.example/mcp", scope: "mcp", path: "/mcp"
```

```ruby
# config/routes.rb
strongroom_delegation controller: "oauth_authorizations"
```

That mounts, as Rack endpoints answering `Cache-Control: no-store`. They are
what a client calls by itself, with no cookie and no credential a browser
adds, so each answers `Access-Control-Allow-Origin: *` and a preflight
(`OPTIONS`: its method, `content-type` and `mcp-protocol-version`, cached ten
minutes): an MCP client running in a browser tab can discover, register,
exchange its code and revoke. The authorization endpoint is a navigation
carrying the member's cookies and is never readable across origins.

| Route | Answers |
| --- | --- |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata (`S256`, `none`, both grant types, `code`, `response_modes_supported`: `query` and `fragment`, `revocation_endpoint`, `authorization_response_iss_parameter_supported`) |
| `GET /.well-known/oauth-protected-resource/<resource path>` | RFC 9728 metadata: `resource`, `authorization_servers`, `scopes_supported`, `bearer_methods_supported`; when several resources share the path, the one whose origin (scheme, host and port) is the request's, else `404` |
| `POST /oauth/register` | RFC 7591 validation (explicit `none`, grant and response type subsets, 1 to 5 redirect URIs under the shared rules), then a dynamic client in Strongroom |
| `POST /oauth/token` | `application/x-www-form-urlencoded` only (optional `charset=utf-8`); `invalid_request`, `invalid_client`, `invalid_grant`, `invalid_target`, `invalid_scope`, `unsupported_grant_type` kept distinct; Strongroom's `429`/`503` become `503 temporarily_unavailable` with `Retry-After`; nothing reveals account state |
| `POST /oauth/revoke` | RFC 7009, `application/x-www-form-urlencoded` only: `client_id` and `token` (an access token or any refresh token of the grant) end the grant. `200` with an empty body whether or not anything ended, so nobody learns whether a token exists; only a request Strongroom could not decide answers `503` with `Retry-After` |
| `GET`, `POST /oauth/authorize` | your controller's `new` and `create`. `response_mode=query` (the default) or `fragment` decides where every redirect back, `code` or `error`, puts its parameters; any other value is `invalid_request` |

### The consent page

```ruby
class OauthAuthorizationsController < ApplicationController
  include Strongroom::Delegation::Rails::Authorization

  def new = strongroom_authorize
  def create = strongroom_decide

  private

  def strongroom_consent(transaction)
    @transaction = transaction   # transaction.request: client_name, redirect_host, resource, scope, preregistered?
    render :consent
  end

  def strongroom_authorization_error(code)   # optional; never a redirect
    render :oauth_error, status: (code == "temporarily_unavailable") ? 503 : 400, locals: {code: code}
  end

  def strongroom_login_required   # a valid request, nobody logged in: log in, then come back
    redirect_to login_path(return_to: request.fullpath)
  end
end
```

```erb
<%# client_name is an unverified label unless the client is preregistered: escape it, show the host %>
<p><%= @transaction.request.client_name %> (<%= @transaction.request.redirect_host %>)
   <%= "(unverified)" unless @transaction.request.preregistered? %> asks for <%= @transaction.request.scope %>.</p>
<%= form_with url: "/oauth/authorize", method: :post do %>
  <%= hidden_field_tag :transaction, @transaction.id %>
  <button name="decision" value="approve">Allow</button>
  <button name="decision" value="deny">Deny</button>
<% end %>
```

- `strongroom_authorize` refuses repeated parameters, requires
  `response_type=code`, explicit `S256` with a 43-character challenge and at
  most one `resource` (an omitted one is the first configured), applies the
  resource's scope ceiling and default, and asks Strongroom's
  `/authorizations/check` before anything is shown. It redirects only to a URI
  Strongroom validated (the approval's, or a refusal carrying `redirect_uri`),
  never to the submitted one; anything else is your error page
  (`missing_client`, `missing_redirect_uri`, `unknown_client`,
  `redirect_mismatch`, `invalid_request`, `temporarily_unavailable`,
  `no_browser_session`, `transaction_invalid`, `login_required`,
  `invalid_device` for a `device` that is not the member's). Every
  redirect carries `iss` (the configured issuer) and `state` only when the
  client sent exactly one. No CORS headers are added.
- The validated request is an authorization transaction in the adapter's
  store, server-side; the Rails session holds only an opaque browser nonce.
  The transaction is bound to that nonce **and** to the logged-in member's
  Strongroom user ID, both checked when it is consumed. `strongroom_login` and
  `strongroom_logout` drop the nonce, so a consent page left open while the
  browser switches from member A to member B can never issue a code for B;
  rotating the session (the same member) keeps it. If your application logs
  members in or out another way, delete
  `session[Strongroom::Rails::Authentication::DELEGATION_BINDING_KEY]` there too.
- `strongroom_decide` reads only `transaction`, `decision` and an optional
  `device` (each once) from a form body, needs Rails CSRF (it refuses with
  forgery protection off), the transaction's own browser and member, consumes
  the transaction, and calls `/codes` with the member's own session token and
  the transaction's fields, never the POST's. `device` is the `device_id` of
  the member's device the tokens go to (a `<select>` of `devices(user_id:)`,
  say; an empty value means none): Strongroom refuses one that is not theirs, and revoking it ends the
  grant. The `302` is written without `redirect_to`, so Rails does
  not log the code-bearing `Location`; the Railtie also filters a parameter
  named exactly `code`.

### Transaction stores

A store keeps `put(transaction)` and an **atomic** `consume(id, binding)`: of
any number of concurrent consumers, in every process, at most one gets the
transaction; another binding gets nothing and leaves it in place. It declares
so with `atomic_consume?` answering `true`, and `Adapter` refuses a store that
does not. Every process serving `/oauth/authorize` must share it (not a
per-process memory store in a multi-process server).

| Store | Atomic because |
| --- | --- |
| `RedisStore.new(redis)` | **recommended** for multi-process apps: its own Redis client or ConnectionPool; `SET NX EX`, then `GETDEL` hands the entry to exactly one caller and is final when it answers (Redis 6.2+ or Valkey) |
| `CacheStore.new(Rails.cache)` | read, check the binding, then delete; only the caller whose delete answered exactly `true` (or `1`) wins, never Ruby truthiness. Accepted only for backends whose delete was verified (activesupport 8.1.4 source) to report this caller's removal and to be final when it answers, by exact class: `ActiveSupport::Cache::MemoryStore` (one process), `RedisCacheStore` (`UNLINK == 1`) |
| `CacheStore.new(cache, atomic_delete: ->(name) { ... })` | any other cache, when your callable answers `true` or `1` only for the caller that durably removed `name` |
| `MemoryStore.new` | a mutex; one process only (tests, single-process apps) |

**FileStore** is refused by default: on macOS (APFS), concurrent deletes of
one file can each report success, so a consent could be consumed twice.

**Solid Cache** is refused by default: it runs on ActiveRecord and joins any
database transaction open around the request, so its delete can answer `true`,
a code be issued, the transaction roll back and the consent come back to be
consumed again. Use `RedisStore`, or wrap its delete so it refuses inside any
transaction (`Strongroom::Delegation::TransactionOpen`, nothing deleted; the
consent page answers `temporarily_unavailable` and the consent stays pending):

```ruby
cache = Rails.cache   # SolidCache::Store
Strongroom::Delegation::CacheStore.new(cache,
  atomic_delete: Strongroom::Delegation::CacheStore.outside_transactions(->(name) { cache.delete(name) }))
```

**Memcached** (`MemCacheStore`) is refused by default too: its answer is
Dalli's `delete`, not verified here. Pass `atomic_delete:` only if you have
checked your client.

Anything else (an ActiveRecord table consumed with `DELETE ... RETURNING`, or
`delete_all` counting exactly 1) implements the three methods itself.

`Strongroom::Delegation::StoreCheck` replays the shared transaction scenarios
(`crates/strongroom/conformance/transactions.json`: 16 concurrent consumers of
one transaction, another browser, expiry) against any store, so check the real
backend before relying on it, e.g. in a console on a staging host:

```ruby
vectors = JSON.parse(File.read("transactions.json"))
Strongroom::Delegation::StoreCheck.run(vectors) { Strongroom::Delegation::CacheStore.new(Rails.cache) }
# => [] when every scenario held; otherwise one line per failed step
```

The gem's suite runs it against the memory, file and explicit-`atomic_delete`
cache stores and a Redis with real `SET NX`/`GETDEL` semantics; with
`STRONGROOM_TEST_REDIS_URL=redis://127.0.0.1:6379/15` and the `redis` gem
available it also runs against that server, for `RedisStore` and
`RedisCacheStore`.

### The protected resource

**The boundary is the routed action.** Guard every protected controller with
`strongroom_protect`: a `before_action` that requires a live bearer token for
the action the router actually matched, whatever spelling of the path got
there (`//mcp`, `/mcp/`, `/%6Dcp`, `/x/../mcp`, another route to the same
action):

```ruby
class McpController < ActionController::API
  include Strongroom::Delegation::Rails::Protected
  strongroom_protect resource: "https://app.example/mcp", scope: "mcp"   # only:/except: pass through

  def call_tool
    return unless strongroom_require_scope!("mcp:write")   # 403 with the challenge otherwise
    member = strongroom_principal.user_id
    # ...
  end
end
```

It reads one `Authorization: Bearer` header, introspects it with the
**configured** resource (never the request's host), and keeps a
`Strongroom::Delegation::Principal` (`kind` `:grant` or `:personal`,
`user_id`, `grant_id` and `client_id` or `token_id`, `scope`, `expires_at`,
`identity_verified`) in `env["strongroom.delegation.principal"]`
(`strongroom_principal`). No token: `401` with
`WWW-Authenticate: Bearer resource_metadata="…"`; a refused one: `401` with
`error="invalid_token"`; without `scope:`, `403 insufficient_scope` with the
needed `scope`; Strongroom unavailable: `503`, never a pass. Under Warden or
Devise the `401` stays this challenge (it marks the failure custom, so their
failure app does not replace it).

`BearerAuth`, the Rack middleware, does the same before the router and is an
optimization (it rejects early, and the guard reuses its principal instead of
introspecting twice). With `path:` it matches the prefix after normalizing the
path at least as far as Rails' router does (duplicate and trailing slashes,
percent-encoding, dot segments), but a prefix is not a route: never rely on it
alone.

Close open MCP streams of a grant on its `DelegationRevoke` event, and of a
personal token on `PersonalTokenRevoke`, from the [event feed](#registration);
register a stream before its final introspection and re-introspect it at
least every 60 seconds.

### Connected apps and personal tokens

```ruby
class ConnectionsController < ApplicationController
  include Strongroom::Delegation::Rails::Settings

  def index = @page = strongroom_connected_apps(limit: 20, cursor: params[:cursor])
  def destroy = strongroom_disconnect_app(client_id: params.require(:client_id))
end
```

| Helper | Does |
| --- | --- |
| `strongroom_connected_apps(limit:, cursor:)` | one page of the member's live grants (`GrantPage`, `next_cursor` for the next) |
| `strongroom_disconnect_app(client_id:)` | ends the member's grants for that client; mints one UUIDv7 `operation_id` per call and retries a lost or busy answer with the same one |
| `strongroom_revoke_grant(grant_id:)` | ends one grant ("sign out this device"), by a `grant_id` the page listed, leaving the client's other grants; whether a live grant ended, so a retry is harmless |
| `strongroom_personal_tokens(limit:, cursor:)` | one page of the member's tokens (never their secrets) |
| `strongroom_create_personal_token(name:, scope: "", resource: nil)` | a token for `resource` (default: the first configured) within its scope ceiling; `token.reveal` once |
| `strongroom_renew_personal_token(token_id:)` | the new expiry; the secret and ID stay |
| `strongroom_rotate_personal_token(token_id:)` | a replacement with a new ID; the old secret stops at once |
| `strongroom_revoke_personal_token(token_id:)` | idempotent |

The member is always the request's own Strongroom session (never a user ID
from params); mutations need a POST, PATCH or DELETE and the same verified
intent as the login helpers.

### The service client

Every delegation and personal-token route is also a `Strongroom::Client`
method, for jobs and custom endpoints: `register_client`, `delegation_client`,
`check_authorization`, `issue_code`, `exchange`, `refresh`, `introspect`,
`grants`, `disconnect`, `revoke_grant`, `revoke_token`, `create_personal_token`, `personal_tokens`,
`renew_personal_token`, `rotate_personal_token`, `revoke_personal_token`.
`resource:` takes a string or an array (sent as the wire's string for one).
Answers are checked field for field; codes and tokens come back as
`Strongroom::Delegation::Secret`, redacted in `inspect`, YAML and JSON, never
Marshal. Refusals raise by their documented code: `InvalidGrant`,
`InvalidTarget` (with `reason`), `InvalidScope`, `InvalidRequest` (with
`reason`), `InvalidClient`, `InvalidSession`, `RegistrationClosed`, `NotFound`,
`OperationConflict`, `PersonalTokenLimit`, `ClientQuotaExceeded` and
`RefreshTooSoon` (with `retry_after`), `RateLimited`, `Busy`; a refused service
key or an undocumented answer is `ProtocolError`. Never retry an `exchange`
whose answer was lost: a second one is a replay and ends the grant. The same
holds for a `refresh` (a reuse), unless the namespace sets
`refresh_retry_grace_seconds`: the spent refresh token may then be presented
again while the pair issued in its place is unused, one retry per
`min_refresh_interval_seconds`. Clients must serialize their refreshes.

## Running the daemon

This gem is only the client: it ships no binary and needs none to install. The
daemon comes separately, and the two meet over HTTP:

- The [`strongroomd`](https://rubygems.org/gems/strongroomd) gem: platform gems
  bundle `strongroomd` and `strongroom-admin`, checked against a SHA-256 manifest
  before they run.

  ```ruby
  gem "strongroomd"
  ```

  ```sh
  bundle exec strongroom-admin migrate
  bundle exec strongroomd
  ```

- A GitHub release: the platform gems attached to each `v<version>` release.
- A source build: `cargo build --release --locked -p strongroomd` at the repository root.

The two gems are versioned separately.

## Security / rollout boundaries

- Keep direct backend access restricted and TLS/service networking trusted.
  Local eligibility checks do not synchronize kernel account state or revoke
  all remote sessions. Disablement and MFA enablement still need authoritative
  credential/state updates and invalidation; password changes and recoveries
  through the kernel revoke its sessions themselves.
- Imports remain an existing, confirmed, password-only cohort; registration
  creates unverified accounts the kernel refuses until they are verified (or
  until a configured grace runs out). Real admins and MFA-required accounts
  remain on their explicitly selected legacy owner. Do not use failure fallback
  or mislabel MFA state.
- Define old-cookie/JWT retirement and canonical-session-bound compatibility
  before cutting an existing application over. This gem does not preserve existing JWT/frontend
  contracts automatically or share Rails signing secrets with Strongroom.
- No process-wide principal cache is used. Resolver/eligibility callbacks must
  query fresh authoritative state; do not cache past disablement/MFA changes.
- Tokens have explicit `reveal`, redacted inspection/JSON and no Marshal support.
  Ruby/parser/network/framework copies cannot be reliably erased. Do not log
  headers, cookie jars, passwords, transport bodies or explicit token strings.
  The Railtie adds parameter filters; separately audit proxy/middleware/APM logs.
- Mail delivery, bulk mapping orchestration, remote admin operations,
  deployment SLOs and production approval are not shipped.

## Local checks (no installs, network or database required)

Tests use `padded_cell` 0.6.1 with Minitest 6.1 or newer. With compatible gems already installed:

```sh
rake test
# With a resolved bundle:
bundle exec rake test
# Direct runner, e.g. to choose a seed:
bundle exec ruby -Ilib:test -S padded_cell -j 2 --timeout 30 --seed 1981
```

The Rake task uses two workers, fork-per-test isolation and a 30-second timeout.
`test/conformance_test.rb` reads the shared delegation vectors from
`../../crates/strongroom/conformance` (override with
`STRONGROOM_CONFORMANCE_DIR`) and refuses any `version` but 1.
Timing data under `tmp/padded_cell/` is ignored by Git.

Tests use a mock upstream protocol and real in-memory Rails/Rack requests with
synthetic local records (Base and API controllers, Warden). The transport is
tested against real loopback servers: plain HTTP, a self-signed TLS certificate
generated per test, trickled responses, oversized bodies, redirects, ignored
environment proxies, keep-alive reuse and fork safety. Boot validation is tested
by booting fresh Rails processes. They do not prove the Rust scoped SQL,
actual PostgreSQL bindings or an existing application's routes or cutover.
The separate Rust/PostgreSQL regressions do not exercise this gem.

Package locally:

```sh
rake gem:build   # pkg/strongroom-rails-<version>.gem
rake gems:push   # pull the strongroom-rails-v<version> GitHub release, verify it, push to RubyGems
```

## Packaged consumer check

```sh
rake test:package
```

Builds and verifies a fresh `.gem`, installs it only in an owned temporary gem
home, and resolves a separate consumer bundle with `bundle lock --local`.
Runs the ordinary suite plus an installed-entry-point check using `padded_cell`.

The runner's working directory is the temporary consumer, not this checkout:
`padded_cell` normally adds the current project's `lib/` to its load path. An
explicit assertion checks that client and Rails code came from the installed
archive, not the source tree. No dependency downloads or global installs.
Temporary package, bundle, timing files and gem home are removed afterward.

## Real backend check

The opt-in harness is `integration/run.rb`; ordinary `rake test` does not load it.
It needs the development-only `pg` gem and an explicitly supplied **disposable**
PostgreSQL 18+ database. No database URL is inferred from the app or production
environment.

Build both real binaries first (`cargo build --release --locked -p strongroomd` at the
repository root). From this gem directory, with disposable PostgreSQL running:

```sh
STRONGROOM_TEST_DATABASE_URL="$DISPOSABLE_DATABASE_URL" rake test:integration
```

`STRONGROOM_TEST_BIN_DIR` can override the default repository `target/release`
directory; it may also name the RubyGems launchers of an installed `strongroomd` platform gem
(`$(ruby -e 'print Gem.bindir')`). The harness:

- Migrates a unique schema with the actual `strongroom-admin migrate`, then starts
  the actual public binary on loopback with a private config, the kernel's default
  `__Host-` cookie and a free admin port, and waits for `/admin/ready`. If the
  daemon exits, the failure carries its stderr (database URL redacted).
- Seeds only synthetic org/app bindings, then uses the actual admin CLI to
  provision three distinct, confirmed password-only principals, two of them with
  the same email in different namespaces.
  The `admin` fixture is a realm-isolation test, not real admin/MFA migration.
- Installs a fresh package in a temporary consumer bundle, then uses its real
  Net::HTTP client for login, audience isolation, rotation, reuse detection,
  wrong passwords, the identity rate limit and canonical logout. Login and `/me`
  must report the same stored microsecond expiry, which only a nanosecond host
  clock (Linux) can contradict.
- Exercises the Rails helpers through in-memory Rack/HTTPS requests, encrypted
  cookies, CSRF and a full-scope trusted mapping into synthetic local records.
  It does not validate a real ActiveRecord binding store, browser TLS or an existing application.
- Registers an account through the service listener with a key minted for the
  run, proves replay idempotency and the typed refusals, that the account
  cannot log in before its link is confirmed and that a `GET` of the link does
  nothing, then confirms it by `POST` on the public listener and logs in with
  `identity_verified` true, reads the event feed, and cancels a squatted
  registration so the address can be registered again.
- Changes a registered account's password: a wrong current password and a weak
  new one change nothing, the session that asked continues on the new
  password, its other session and the old password stop working. Recovers a
  registered account (refused weak password, one-time link, every session
  ended, the new password logs in), an address that was never verified (the
  recovery verifies it) and an imported bcrypt account.
- Checks the database for the imports, the verified registrations, the bcrypt
  upgrades, the rotations and no live sessions, and the daemon's
  `/admin/metrics` for the exact login, registration, verification, recovery
  and password change outcomes.
- Bounds subprocesses and kills/reaps its owned process groups, drops its schema
  and removes temporary files on completion or handled failure/interruption.
  The caller remains responsible for stopping the supplied PostgreSQL server.

Offline consumer checks are not a successful real-backend lifecycle; this
harness is the end-to-end gate.
