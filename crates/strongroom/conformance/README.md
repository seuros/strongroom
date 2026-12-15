# Conformance vectors

Wire cases every Strongroom OAuth adapter must pass identically: the Rust SDK
(`crates/strongroom/tests/conformance.rs`) runs them today, `strongroom-rails`
runs the same files. A case scripts **Strongroom's** answer where the adapter
would call the service API, so a runner needs no database and no daemon: it
checks only what the adapter does with the request and the answer.

Every file is a JSON object with `"version": 1`. A runner must refuse any other
version. Names (`"name"`) are for failure messages only.

## `redirect_uris.json`

The shared redirect URI rules.

- `registration[]`: `{ "uri": string, "valid": bool }`. Whether the URI may be
  registered: `https` with a host; `http` on `127.0.0.1` or `[::1]`;
  `http://localhost`; a native app's private-use scheme (RFC 8252 §7.1): a
  lower-case reverse domain name (at least two dot-separated labels of `a-z`,
  `0-9` and `-`, the first starting with a letter, no label starting or ending
  with `-`) then `:/` and a path, never `://`; no fragment, no userinfo, at most 512 bytes, visible
  ASCII only, and no query parameter named (case-insensitively, after
  percent-decoding) `code`, `state`, `iss`, `error`, `error_description` or
  `error_uri`.
- `matching[]`: `{ "registered": string, "requested": string, "matches": bool }`.
  Exact string comparison, except that a registered loopback IP literal
  (`127.0.0.1`, `[::1]`), or a `localhost` URI registered without a port,
  matches the same URI on any port (RFC 8252 §7.3). `requested` must itself be
  registrable.

## `registration.json`

RFC 7591 request validation (before anything reaches Strongroom).

- `cases[]`: `{ "name", "body": any JSON, "expect" }`, where `expect` is either
  `{ "client_name": string, "redirect_uris": [string] }` (accepted, with the
  name to register: a missing `client_name` becomes the first redirect URI's
  host) or `{ "error": "invalid_client_metadata" | "invalid_redirect_uri" }`
  (status 400).

## `metadata_documents.json`

Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document):
which client identifiers are document URLs, and what a fetched document must
say. Every adapter runs `client_ids`. Fetching and judging a document is
Strongroom's own business, so `documents` is run by whatever holds those
rules: the Rust SDK, which Strongroom itself uses. An adapter that never sees
a document only checks the list is there.

- `client_ids[]`: `{ "client_id": string, "valid": bool }`. Whether the string
  is a URL-form client identifier: `https` with a host and a path; no
  userinfo, fragment or query; no `.` or `..` path segment, however it is
  percent-encoded; at most 512 bytes of visible ASCII; and already in normal
  form (lower-case scheme and host, no default or empty port), because it is
  compared as a string.
- `documents[]`: `{ "name", "client_id": string, "body": any JSON, "expect" }`.
  The body fetched from `client_id`. `expect` is either
  `{ "client_name": string, "redirect_uris": [string] }` (accepted: a missing
  `client_name` becomes the identifier's host) or `{ "error" }`, one of
  `not_json` (not a JSON object), `client_id_mismatch` (`client_id` missing or
  not the URL byte for byte), `shared_secret` (`client_secret` or
  `client_secret_expires_at` present), `profile` (anything `registration.json`
  would refuse, with two allowances: another `token_endpoint_auth_method` is
  accepted when `token_endpoint_auth_methods_supported` lists `none`, and
  grant types beside `authorization_code` are ignored) and `too_large` (over
  5120 bytes; no vector, a runner checks it with its own padding).

## `authorization.json`

`GET /oauth/authorize`: parsing, Strongroom's check, and the decision.

- `config`: `{ "issuer", "resources": [string], "scopes_supported": [string],
  "resource_scopes"?: { resource: [scope] },
  "resource_default_scopes"?: { resource: [scope] } }`. The first resource is the
  default for a request that omits `resource`. A resource without an entry in
  `resource_scopes` allows every supported scope; one with an entry allows
  exactly those (a ceiling, never a default). A request whose scope is not a
  subset of its resource's is sent back as `invalid_scope`. An omitted or
  empty scope gets the resource's default: its entry in the optional
  `"resource_default_scopes": { resource: [scope] }`, or, without one, its
  allowed set when that holds exactly one scope; with neither, it is sent
  back as `invalid_scope`. The approved set is what the transaction stores
  and `/codes` receives.
- `cases[]`: `{ "name", "query": string, "check", "check_request"?, "expect" }`.
  - `query` is the raw query string, as the browser sent it. Its
    `response_mode` is `query` (the default) or `fragment`; any other value,
    or a repeated one, is `invalid_request`, sent back in the query.
  - `check` is Strongroom's answer to `POST .../delegation/authorizations/check`:
    `{ "status": int, "body": object }`, or `null` when the adapter must not
    call Strongroom at all (the request has no trustworthy client or
    redirect URI). A refusal body is `{ "error", "reason", "redirect_uri"? }`:
    Strongroom checks the client and its redirect URI before anything else,
    and includes `redirect_uri` (the concrete URI it matched) exactly when the
    refusal may be sent back.
  - `check_request`, when present, is the exact JSON body the adapter must
    send to that route (one `resource` is a string).
  - `expect` is exactly one of:
    - `{ "consent": { "client_id", "redirect_uri", "resource", "code_challenge",
      "scope", "state": string|null, "client_name", "client_origin",
      "response_mode": "query"|"fragment" } }`: show
      the consent page; keep this as the authorization transaction.
    - `{ "local_error": code }`: show an error page, never redirect. Codes:
      `missing_client`, `missing_redirect_uri`, `unknown_client`,
      `redirect_mismatch`, `invalid_request` (a refusal without a validated
      `redirect_uri`, whatever its reason), `temporarily_unavailable`.
    - `{ "redirect": { "to": string, "params": object, "mode"?: "fragment" } }`:
      a `302` whose `Location` is `to` (always a URI Strongroom returned: the
      approval's or the refusal's `redirect_uri`, never the submitted one),
      then `?` (or `&` when `to` already has a query), or `#` when `mode` is
      `fragment`,
      then exactly these parameters, compared as a set after
      form-decoding: `error`, `state` (only when the client sent exactly one)
      and `iss` (the configured issuer, always).

Rules the vectors pin down: a repeated `client_id` or `redirect_uri` is local;
any other repeated parameter is `invalid_request`, sent back only once
Strongroom has vouched for the client and the redirect URI (an approval, or a
refusal carrying `redirect_uri`). A problem the adapter found itself wins over
Strongroom's reason. Several resources together with an unknown client or an
unmatched redirect URI stay local.

## `token.json`

`POST /oauth/token`.

- `parse[]`: `{ "name", "form": string, "expect" }`. `form` is the raw
  `application/x-www-form-urlencoded` body. `expect` is either
  `{ "error": { "status": int, "error": string } }` or the parsed request:
  `{ "grant_type": "authorization_code", "client_id", "code", "code_verifier",
  "redirect_uri": string|null, "resources": [string] }` or
  `{ "grant_type": "refresh_token", "client_id", "refresh_token",
  "scope": string|null, "resources": [string] }`. Only `resource` may repeat.
- `mapping[]`: `{ "name", "strongroom": { "status", "body", "retry_after"? },
  "oauth": { "status", "body", "retry_after"? } }`. The token error the adapter
  answers for that Strongroom answer: `body` exactly, `Retry-After` (seconds)
  when given, and always `Cache-Control: no-store`.
- `success`: `{ "now": RFC 3339, "strongroom": { "status", "body" },
  "oauth": { "status", "headers": object, "body": object } }`. `expires_in`
  counts from `now` to `access_expires_at`.

## `introspection.json`

The protected resource.

- `resource`: the resource the application protects (from its own
  configuration; never from the request).
- `cases[]`: `{ "name", "authorization": [string], "required_scope": string|null,
  "strongroom", "expect" }`.
  - `authorization` lists the request's `Authorization` header values (none,
    one or several).
  - `strongroom` is the answer to `POST .../delegation/introspections`, or
    `null` when the adapter must not call it.
  - `expect` is `{ "status": 200, "principal": { "kind": "grant"|"personal",
    "user_id", "scope" } }` (the request proceeds with this principal), or
    `{ "status": int, "www_authenticate"?: string }` (the exact challenge when
    given). A `503` from Strongroom must fail closed.

## `transactions.json`

The authorization transaction store.

- `scenarios[]`: `{ "name", "put": [{ "id", "browser_session", "ttl_seconds" }],
  "steps": [{ "consume": { "id", "browser_session" }, "concurrent": int,
  "expect_winners": int }] }`. Each step starts `concurrent` consumers at once;
  exactly `expect_winners` of them may get the transaction. A consumer with
  another browser session gets nothing and leaves it in place; an expired one
  is never handed out.
