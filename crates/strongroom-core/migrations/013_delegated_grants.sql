-- Delegated grants: OAuth custody for the application, which serves the
-- protocol on the wire while Strongroom keeps the registered clients,
-- authorization codes, grants with their access and refresh tokens, and
-- personal access tokens, as digests only. See the design document,
-- "delegated grants".
--
-- One lock order, on every path; no path upgrades a lock it holds:
--   1. the `users` row: FOR SHARE on request paths, FOR UPDATE on
--      account-wide actions, disconnects and personal token creation;
--   2. the per-app quota advisory lock, on registration only;
--   3. the `delegated_clients` row: FOR SHARE on request paths, FOR UPDATE
--      only to retire it and in prune;
--   4. `delegated_grants` rows;
--   5. the `delegated_codes` row, then the `delegated_refresh_tokens` row.
-- Rows reached through another row are found by an unlocked lookup first,
-- then locked in this order, then read again: a link that changed in between
-- answers `retry` and the caller redoes it once, in a fresh transaction.
--
-- Every time check reads clock_timestamp() after the locks. The account-wide
-- functions (suspension, sign-out everywhere, recovery, password change and
-- replacement) keep their existing lock order and nonblocking session sweeps
-- and run the delegation sweep after them, with no exception handler: a
-- failed sweep aborts the whole action.
--
-- Event types are not constrained: the feed index and the NOTIFY trigger
-- leave out only `Issue` and `Rotate` since 011, so the new types below reach
-- the feed and the wake-up with no rebuild.

-- Children name their client by (client_id, app_id, org_id) and their app by
-- (app_id, org_id): a code or grant cannot point at another namespace's.
ALTER TABLE {{schema}}.apps ADD CONSTRAINT apps_id_org_key UNIQUE (id, org_id);

CREATE TABLE {{schema}}.delegated_clients (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL,
    app_id uuid NOT NULL,
    origin text NOT NULL CHECK (origin IN ('dynamic', 'preregistered')),
    -- Operator removal; terminal.
    retired_at timestamptz,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    redirect_uris text[] NOT NULL CHECK (cardinality(redirect_uris) BETWEEN 1 AND 5),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_activity_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT delegated_clients_namespace_key UNIQUE (id, app_id, org_id),
    CONSTRAINT delegated_clients_app_fkey FOREIGN KEY (app_id, org_id)
        REFERENCES {{schema}}.apps (id, org_id)
);
CREATE INDEX delegated_clients_quota_idx
    ON {{schema}}.delegated_clients (app_id, origin, last_activity_at);
CREATE INDEX delegated_clients_retired_idx
    ON {{schema}}.delegated_clients (retired_at) WHERE retired_at IS NOT NULL;

-- The member's references cascade with the user (a cancelled registration):
-- nothing of a deleted principal can be redeemed, refreshed or introspected.
CREATE TABLE {{schema}}.delegated_codes (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    client_id uuid NOT NULL,
    org_id uuid NOT NULL,
    app_id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES {{schema}}.users (id) ON DELETE CASCADE,
    credential_id uuid NOT NULL,
    identity_id uuid NOT NULL,
    -- Audit, no foreign key: sessions are pruned.
    session_id uuid NOT NULL,
    session_family_id uuid NOT NULL,
    resource text NOT NULL CHECK (octet_length(resource) BETWEEN 1 AND 512),
    -- The concrete URI the authorization used.
    redirect_uri text NOT NULL CHECK (octet_length(redirect_uri) BETWEEN 1 AND 512),
    code_challenge text NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    approved_scope text NOT NULL CHECK (octet_length(approved_scope) <= 1024),
    consented_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    failed_attempts smallint NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    consumed_at timestamptz,
    issued_grant_id uuid,
    invalidated_at timestamptz,
    CHECK ((consumed_at IS NULL) = (issued_grant_id IS NULL)),
    CHECK (consumed_at IS NULL OR invalidated_at IS NULL),
    CHECK (failed_attempts < 5 OR invalidated_at IS NOT NULL),
    CONSTRAINT delegated_codes_client_fkey FOREIGN KEY (client_id, app_id, org_id)
        REFERENCES {{schema}}.delegated_clients (id, app_id, org_id)
);
CREATE INDEX delegated_codes_pending_idx ON {{schema}}.delegated_codes (user_id, org_id)
    WHERE consumed_at IS NULL AND invalidated_at IS NULL;
CREATE INDEX delegated_codes_client_idx ON {{schema}}.delegated_codes (client_id);
CREATE INDEX delegated_codes_grant_idx ON {{schema}}.delegated_codes (issued_grant_id)
    WHERE issued_grant_id IS NOT NULL;
CREATE INDEX delegated_codes_expiry_idx ON {{schema}}.delegated_codes (expires_at);

CREATE TABLE {{schema}}.delegated_grants (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    client_id uuid NOT NULL,
    org_id uuid NOT NULL,
    app_id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES {{schema}}.users (id) ON DELETE CASCADE,
    credential_id uuid NOT NULL,
    identity_id uuid NOT NULL,
    -- The consenting session, for audit.
    session_id uuid NOT NULL,
    session_family_id uuid NOT NULL,
    resource text NOT NULL CHECK (octet_length(resource) BETWEEN 1 AND 512),
    approved_scope text NOT NULL CHECK (octet_length(approved_scope) <= 1024),
    access_scope text NOT NULL CHECK (octet_length(access_scope) <= 1024),
    state text NOT NULL CHECK (state IN ('Granted', 'Revoked')),
    revoked_at timestamptz,
    revoke_reason text CHECK (revoke_reason IN (
        'member', 'sign_out_all', 'suspension', 'recovery', 'password_change',
        'password_replace', 'refresh_reuse', 'code_replay', 'client_retired')),
    access_digest bytea NOT NULL UNIQUE CHECK (octet_length(access_digest) = 32),
    access_expires_at timestamptz NOT NULL,
    refresh_expires_at timestamptz NOT NULL,
    consented_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz,
    CHECK ((state = 'Revoked') = (revoked_at IS NOT NULL)),
    CHECK ((state = 'Revoked') = (revoke_reason IS NOT NULL)),
    CHECK (access_expires_at <= absolute_expires_at
           AND refresh_expires_at <= absolute_expires_at),
    CONSTRAINT delegated_grants_client_fkey FOREIGN KEY (client_id, app_id, org_id)
        REFERENCES {{schema}}.delegated_clients (id, app_id, org_id)
);
-- Serves the account-wide sweep (by its user/org prefix) and the paged
-- listings (member, namespace, then the keyset order).
CREATE INDEX delegated_grants_live_idx
    ON {{schema}}.delegated_grants (user_id, org_id, app_id, created_at, id)
    WHERE state = 'Granted';
CREATE INDEX delegated_grants_client_idx ON {{schema}}.delegated_grants (client_id);

-- Disconnect receipts, keyed by the route's namespace and the adapter's
-- operation ID (a UUIDv7 whose time bounds its retries).
CREATE TABLE {{schema}}.delegated_disconnects (
    org_id uuid NOT NULL,
    app_id uuid NOT NULL,
    operation_id uuid NOT NULL,
    user_id uuid NOT NULL,
    -- No foreign key: the client may be pruned first.
    client_id uuid NOT NULL,
    revoked_grants integer NOT NULL CHECK (revoked_grants >= 0),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT delegated_disconnects_pkey PRIMARY KEY (org_id, app_id, operation_id)
);
CREATE INDEX delegated_disconnects_at_idx ON {{schema}}.delegated_disconnects (at);

CREATE TABLE {{schema}}.personal_access_tokens (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL,
    app_id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES {{schema}}.users (id) ON DELETE CASCADE,
    credential_id uuid NOT NULL,
    identity_id uuid NOT NULL,
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 80),
    resource text NOT NULL CHECK (octet_length(resource) BETWEEN 1 AND 512),
    scope text NOT NULL CHECK (octet_length(scope) <= 1024),
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    state text NOT NULL CHECK (state IN ('Active', 'Revoked')),
    revoked_at timestamptz,
    revoke_reason text CHECK (revoke_reason IN (
        'member', 'rotated', 'sign_out_all', 'suspension', 'recovery', 'password_change',
        'password_replace')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    CHECK ((state = 'Revoked') = (revoked_at IS NOT NULL)),
    CHECK ((state = 'Revoked') = (revoke_reason IS NOT NULL)),
    CONSTRAINT personal_access_tokens_app_fkey FOREIGN KEY (app_id, org_id)
        REFERENCES {{schema}}.apps (id, org_id)
);
CREATE INDEX personal_access_tokens_live_idx
    ON {{schema}}.personal_access_tokens (user_id, org_id, app_id, created_at, id)
    WHERE state = 'Active';

-- One row per retained refresh token: the unspent one, and those spent within
-- the namespace's refresh_ttl_days (the refresh itself deletes older ones).
CREATE TABLE {{schema}}.delegated_refresh_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    grant_id uuid NOT NULL REFERENCES {{schema}}.delegated_grants (id) ON DELETE CASCADE,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    spent_at timestamptz
);
CREATE UNIQUE INDEX delegated_refresh_tokens_unspent_idx
    ON {{schema}}.delegated_refresh_tokens (grant_id) WHERE spent_at IS NULL;
CREATE INDEX delegated_refresh_tokens_spent_idx
    ON {{schema}}.delegated_refresh_tokens (grant_id, spent_at) WHERE spent_at IS NOT NULL;
CREATE INDEX delegated_refresh_tokens_spent_at_idx
    ON {{schema}}.delegated_refresh_tokens (spent_at) WHERE spent_at IS NOT NULL;

-- `session_context`'s joins and predicate, also naming the credential,
-- identity and family the session is bound to. A plain read: `/codes` and
-- personal token requests re-validate the session with it after locking the
-- user, never by locking the session row.
CREATE FUNCTION {{schema}}.delegation_session_binding(
    p_token_digest bytea,
    p_grace bigint
)
RETURNS TABLE (
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    state text,
    expires_at timestamptz,
    identity_verified boolean,
    credential_id uuid,
    identity_id uuid,
    family_id uuid
)
LANGUAGE SQL
VOLATILE
AS $$
SELECT s.id, s.org_id, s.app_id, s.user_id, s.state, s.expires_at, i.state = 'Verified',
       s.credential_id, s.identity_id, s.family_id
FROM {{schema}}.sessions s
JOIN {{schema}}.accounts a ON a.user_id = s.user_id AND a.org_id = s.org_id
JOIN {{schema}}.apps app ON app.id = s.app_id AND app.org_id = s.org_id
JOIN {{schema}}.app_grants ag ON ag.user_id = s.user_id AND ag.app_id = s.app_id
JOIN {{schema}}.credentials c ON c.id = s.credential_id AND c.user_id = s.user_id
JOIN {{schema}}.identities i
  ON i.id = s.identity_id AND i.user_id = s.user_id AND i.org_id = s.org_id
WHERE s.token_digest = p_token_digest AND octet_length(p_token_digest) = 32
  AND s.state = 'Issued' AND s.expires_at > clock_timestamp()
  AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
  AND c.state = 'Active'
  AND {{schema}}.identity_admitted(i.state, i.created_at, p_grace)
$$;

-- The session's member, locked in the global order, then the session read
-- again: no row when the session is not live in the namespace before or after
-- the wait. FOR SHARE on request paths; FOR UPDATE to create personal tokens.
CREATE FUNCTION {{schema}}.delegation_session_holder(
    p_org uuid, p_app uuid, p_token_digest bytea, p_grace bigint, p_exclusive boolean
)
RETURNS TABLE (
    user_id uuid, session_id uuid, credential_id uuid, identity_id uuid, family_id uuid
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder_user uuid;
    holder_session uuid;
BEGIN
    SELECT b.user_id, b.session_id INTO holder_user, holder_session
    FROM {{schema}}.delegation_session_binding(p_token_digest, p_grace) b
    WHERE b.org_id = p_org AND b.app_id = p_app;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF p_exclusive THEN
        PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR UPDATE OF u;
    ELSE
        PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR SHARE OF u;
    END IF;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    RETURN QUERY
    SELECT b.user_id, b.session_id, b.credential_id, b.identity_id, b.family_id
    FROM {{schema}}.delegation_session_binding(p_token_digest, p_grace) b
    WHERE b.org_id = p_org AND b.app_id = p_app
      AND b.session_id = holder_session AND b.user_id = holder_user;
END
$$;

-- Principal predicate P: the joins of session_context on the bound IDs,
-- scoped to the route's org and app. A plain read.
CREATE FUNCTION {{schema}}.delegation_principal(
    p_org uuid, p_app uuid, p_user uuid, p_credential uuid, p_identity uuid, p_grace bigint
)
RETURNS boolean
LANGUAGE SQL
VOLATILE
AS $$
SELECT EXISTS (
    SELECT 1
    FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = p_org
    JOIN {{schema}}.app_grants ag ON ag.user_id = p_user AND ag.app_id = p_app
    JOIN {{schema}}.credentials c ON c.id = p_credential AND c.user_id = p_user
    JOIN {{schema}}.identities i
      ON i.id = p_identity AND i.user_id = p_user AND i.org_id = p_org
    WHERE a.user_id = p_user AND a.org_id = p_org
      AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
      AND c.state = 'Active'
      AND {{schema}}.identity_admitted(i.state, i.created_at, p_grace))
$$;

-- Registers a client. A dynamic one counts against the app's budgets under
-- the per-app quota lock: provisional ones (no grant references them, any
-- state, still retained) and all dynamic ones, retired or not until pruned.
-- Preregistered clients count against neither.
CREATE FUNCTION {{schema}}.register_delegated_client(
    p_org uuid, p_app uuid, p_origin text, p_name text, p_redirect_uris text[],
    p_max_provisional integer, p_max_dynamic integer
)
RETURNS TABLE (outcome text, client_id uuid)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    provisional bigint;
    dynamic bigint;
    new_client uuid;
BEGIN
    IF p_origin IS NULL OR p_origin NOT IN ('dynamic', 'preregistered')
        OR p_max_provisional IS NULL OR p_max_provisional < 1
        OR p_max_dynamic IS NULL OR p_max_dynamic < p_max_provisional THEN
        RAISE EXCEPTION USING ERRCODE = 'P1020', MESSAGE = 'invalid client registration';
    END IF;
    PERFORM 1 FROM {{schema}}.apps a WHERE a.id = p_app AND a.org_id = p_org;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1020', MESSAGE = 'invalid client registration scope';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(
        'strongroom:delegation-quota:' || p_app::text, 0));
    IF p_origin = 'dynamic' THEN
        SELECT count(*) INTO dynamic FROM {{schema}}.delegated_clients c
        WHERE c.app_id = p_app AND c.org_id = p_org AND c.origin = 'dynamic';
        SELECT count(*) INTO provisional FROM {{schema}}.delegated_clients c
        WHERE c.app_id = p_app AND c.org_id = p_org AND c.origin = 'dynamic'
          AND NOT EXISTS (SELECT 1 FROM {{schema}}.delegated_grants g WHERE g.client_id = c.id);
        IF provisional >= p_max_provisional THEN
            RETURN QUERY SELECT 'provisional_full'::text, NULL::uuid;
            RETURN;
        END IF;
        IF dynamic >= p_max_dynamic THEN
            RETURN QUERY SELECT 'dynamic_full'::text, NULL::uuid;
            RETURN;
        END IF;
    END IF;
    INSERT INTO {{schema}}.delegated_clients (org_id, app_id, origin, name, redirect_uris)
    VALUES (p_org, p_app, p_origin, p_name, p_redirect_uris)
    RETURNING id INTO new_client;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, meta)
    VALUES (p_org, p_app, CASE p_origin WHEN 'dynamic' THEN 'service' ELSE 'operator' END,
            'client', new_client, 'DelegationClientRegister', clock_timestamp(),
            jsonb_build_object('client_id', new_client, 'origin', p_origin));
    RETURN QUERY SELECT 'registered'::text, new_client;
END
$$;

-- Issues an authorization code for the member whose session token is
-- presented. The caller matched the redirect URI against the client's
-- (immutable) registration and checked the resource and scope.
CREATE FUNCTION {{schema}}.issue_delegation_code(
    p_org uuid, p_app uuid, p_session_digest bytea, p_grace bigint, p_client uuid,
    p_redirect_uri text, p_resource text, p_challenge text, p_scope text, p_code_digest bytea,
    p_code_ttl_seconds bigint, p_max_lifetime_seconds bigint
)
RETURNS TABLE (outcome text, user_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder record;
    client {{schema}}.delegated_clients%ROWTYPE;
    now_at timestamptz;
    absolute timestamptz;
    expiry timestamptz;
BEGIN
    IF octet_length(p_session_digest) <> 32 OR octet_length(p_code_digest) <> 32
        OR p_code_ttl_seconds NOT BETWEEN 1 AND 3600
        OR p_max_lifetime_seconds < 86400
        OR p_challenge IS NULL OR p_challenge !~ '^[A-Za-z0-9_-]{43}$' THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid delegation code request';
    END IF;
    SELECT h.* INTO holder
    FROM {{schema}}.delegation_session_holder(p_org, p_app, p_session_digest, p_grace, false) h;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'session_invalid'::text, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    SELECT c.* INTO client FROM {{schema}}.delegated_clients c
    WHERE c.id = p_client AND c.app_id = p_app AND c.org_id = p_org
    FOR SHARE OF c;
    IF NOT FOUND OR client.retired_at IS NOT NULL THEN
        RETURN QUERY SELECT 'client_invalid'::text, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    now_at := clock_timestamp();
    absolute := CASE WHEN p_max_lifetime_seconds IS NULL THEN 'infinity'::timestamptz
                     ELSE now_at + make_interval(secs => p_max_lifetime_seconds) END;
    expiry := least(now_at + make_interval(secs => p_code_ttl_seconds), absolute);
    INSERT INTO {{schema}}.delegated_codes
        (digest, client_id, org_id, app_id, user_id, credential_id, identity_id, session_id,
         session_family_id, resource, redirect_uri, code_challenge, approved_scope,
         consented_at, absolute_expires_at, expires_at)
    VALUES (p_code_digest, client.id, p_org, p_app, holder.user_id, holder.credential_id,
            holder.identity_id, holder.session_id, holder.family_id, p_resource,
            p_redirect_uri, p_challenge, p_scope, now_at, absolute, expiry);
    RETURN QUERY SELECT 'issued'::text, holder.user_id, expiry;
END
$$;

-- Ends one grant if it is still `Granted`, with one event attributed to its
-- own org and app. Callers hold its lock and decide whether it may end.
CREATE FUNCTION {{schema}}.revoke_delegated_grant(
    p_grant uuid, p_reason text, p_actor_type text, p_actor uuid
)
RETURNS boolean
LANGUAGE SQL
VOLATILE
AS $$
WITH revoked AS (
    UPDATE {{schema}}.delegated_grants g
    SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = p_reason
    WHERE g.id = p_grant AND g.state = 'Granted'
    RETURNING g.id, g.org_id, g.app_id, g.client_id, g.user_id, g.identity_id
), logged AS (
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    SELECT r.org_id, r.app_id, p_actor_type, p_actor, 'grant', r.id, 'DelegationRevoke',
           clock_timestamp(), r.user_id, r.identity_id,
           jsonb_build_object('grant_id', r.id, 'client_id', r.client_id, 'user_id', r.user_id,
                              'reason', p_reason)
    FROM revoked r
)
SELECT EXISTS (SELECT 1 FROM revoked)
$$;

-- Redeems a code, scoped to the route's org and app. Branches, in order:
-- 1 unknown: invalid_grant; 2 consumed: a replay by an otherwise valid request
-- revokes the issued grant (when still Granted and within its lifetime) and
-- answers `replay`, anything else invalid_grant; 3 invalidated or expired:
-- invalid_grant; 4 another client: invalid_grant; 5 a failed proof or another
-- redirect URI: `failed_attempt`, counted, invalidated at five; 6 another or
-- several resources: invalid_target; 7 predicate B or the absolute lifetime
-- fails: invalid_grant, nothing changes (the denial is reversible); 8 issued.
-- `p_challenge` is the S256 challenge derived from the verifier, NULL when
-- the verifier is malformed. `retry`: the code's link changed between the
-- unlocked lookup and the locks; roll back and redo once.
CREATE FUNCTION {{schema}}.exchange_delegation_code(
    p_org uuid, p_app uuid, p_code_digest bytea, p_client uuid, p_challenge text,
    p_redirect_uri text, p_requested_resources text[], p_resources text[], p_grace bigint,
    p_access_digest bytea, p_refresh_digest bytea, p_access_ttl_seconds bigint,
    p_refresh_ttl_seconds bigint
)
RETURNS TABLE (
    outcome text, grant_id uuid, user_id uuid, client_id uuid, resource text, scope text,
    access_expires_at timestamptz, refresh_expires_at timestamptz
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found_user uuid;
    found_client uuid;
    found_grant uuid;
    issued {{schema}}.delegated_grants%ROWTYPE;
    presented {{schema}}.delegated_codes%ROWTYPE;
    now_at timestamptz;
    proven boolean;
    targeted boolean;
    new_grant uuid;
    access_expiry timestamptz;
    refresh_expiry timestamptz;
BEGIN
    IF octet_length(p_code_digest) <> 32 OR octet_length(p_access_digest) <> 32
        OR octet_length(p_refresh_digest) <> 32 OR p_access_digest = p_refresh_digest
        OR p_requested_resources IS NULL OR p_resources IS NULL
        OR p_access_ttl_seconds NOT BETWEEN 60 AND 86400
        OR p_refresh_ttl_seconds NOT BETWEEN 86400 AND 34560000 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid delegation exchange';
    END IF;
    SELECT c.user_id, c.client_id, c.issued_grant_id INTO found_user, found_client, found_grant
    FROM {{schema}}.delegated_codes c
    WHERE c.digest = p_code_digest AND c.org_id = p_org AND c.app_id = p_app;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = found_user FOR SHARE OF u;
    PERFORM 1 FROM {{schema}}.delegated_clients c WHERE c.id = found_client FOR SHARE OF c;
    IF found_grant IS NOT NULL THEN
        SELECT g.* INTO issued FROM {{schema}}.delegated_grants g
        WHERE g.id = found_grant FOR UPDATE OF g;
    END IF;
    SELECT c.* INTO presented FROM {{schema}}.delegated_codes c
    WHERE c.digest = p_code_digest AND c.org_id = p_org AND c.app_id = p_app
    FOR UPDATE OF c;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    IF presented.issued_grant_id IS DISTINCT FROM found_grant THEN
        RETURN QUERY SELECT 'retry'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    now_at := clock_timestamp();
    -- Compared as digests: the time a byte comparison takes then says nothing
    -- about the stored challenge.
    proven := p_challenge IS NOT NULL
              AND sha256(convert_to(p_challenge, 'UTF8')) = sha256(convert_to(presented.code_challenge, 'UTF8'))
              AND (p_redirect_uri IS NULL OR p_redirect_uri = presented.redirect_uri);
    targeted := cardinality(p_requested_resources) = 0
                OR (cardinality(p_requested_resources) = 1
                    AND p_requested_resources[1] = presented.resource);

    -- 2. Consumed, whatever its expiry, while the row is retained.
    IF presented.consumed_at IS NOT NULL THEN
        IF p_client = presented.client_id AND proven AND targeted THEN
            -- A pruned grant (issued.id NULL) makes the replay a no-op.
            IF issued.id IS NOT NULL AND issued.state = 'Granted'
                AND issued.absolute_expires_at > now_at THEN
                PERFORM {{schema}}.revoke_delegated_grant(issued.id, 'code_replay', 'system', NULL);
            END IF;
            RETURN QUERY SELECT 'replay'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                                NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
            RETURN;
        END IF;
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    -- 3. Invalidated or expired; 4. not the code's own client.
    IF presented.invalidated_at IS NOT NULL OR presented.expires_at <= now_at
        OR presented.failed_attempts >= 5
        OR p_client IS DISTINCT FROM presented.client_id THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    -- 5. The proof or the redirect URI fails: counted; five invalidate.
    IF NOT proven THEN
        UPDATE {{schema}}.delegated_codes c
        SET failed_attempts = c.failed_attempts + 1,
            invalidated_at = CASE WHEN c.failed_attempts + 1 >= 5 THEN now_at END
        WHERE c.digest = presented.digest;
        RETURN QUERY SELECT 'failed_attempt'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    -- 6. Another or several resources: the client and its proof were valid.
    IF NOT targeted THEN
        RETURN QUERY SELECT 'invalid_target'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    -- 7. Predicate B and the absolute lifetime: a reversible denial changes
    -- nothing, so the code stays redeemable until it expires.
    IF presented.absolute_expires_at <= now_at
        OR NOT (presented.resource = ANY (p_resources))
        OR NOT EXISTS (
            SELECT 1 FROM {{schema}}.delegated_clients c
            WHERE c.id = presented.client_id AND c.app_id = p_app AND c.org_id = p_org
              AND c.retired_at IS NULL)
        OR NOT {{schema}}.delegation_principal(p_org, p_app, presented.user_id,
                                               presented.credential_id, presented.identity_id,
                                               p_grace) THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz;
        RETURN;
    END IF;
    -- 8. Issued. The client row is not written: it is provisional exactly
    -- while no grant references it.
    access_expiry := least(now_at + make_interval(secs => p_access_ttl_seconds),
                           presented.absolute_expires_at);
    refresh_expiry := least(now_at + make_interval(secs => p_refresh_ttl_seconds),
                            presented.absolute_expires_at);
    INSERT INTO {{schema}}.delegated_grants
        (client_id, org_id, app_id, user_id, credential_id, identity_id, session_id,
         session_family_id, resource, approved_scope, access_scope, state, access_digest,
         access_expires_at, refresh_expires_at, consented_at, absolute_expires_at, created_at)
    VALUES (presented.client_id, p_org, p_app, presented.user_id, presented.credential_id,
            presented.identity_id, presented.session_id, presented.session_family_id,
            presented.resource, presented.approved_scope, presented.approved_scope, 'Granted',
            p_access_digest, access_expiry, refresh_expiry, presented.consented_at,
            presented.absolute_expires_at, now_at)
    RETURNING id INTO new_grant;
    INSERT INTO {{schema}}.delegated_refresh_tokens (digest, grant_id, issued_at)
    VALUES (p_refresh_digest, new_grant, now_at);
    UPDATE {{schema}}.delegated_codes c SET consumed_at = now_at, issued_grant_id = new_grant
    WHERE c.digest = presented.digest;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    VALUES (p_org, p_app, 'user', presented.user_id, 'grant', new_grant, 'DelegationIssue',
            now_at, presented.user_id, presented.identity_id,
            jsonb_build_object('grant_id', new_grant, 'client_id', presented.client_id,
                               'user_id', presented.user_id,
                               'identity_id', presented.identity_id,
                               'session_family_id', presented.session_family_id,
                               'resource', presented.resource,
                               'approved_scope', presented.approved_scope));
    RETURN QUERY SELECT 'issued'::text, new_grant, presented.user_id, presented.client_id,
                        presented.resource, presented.approved_scope, access_expiry,
                        refresh_expiry;
END
$$;

-- Rotates a grant's refresh token, scoped to the route's org and app. Steps:
-- 1 unknown: invalid_grant; 2 locks; 3 another client: invalid_grant;
-- 4 another or several resources: invalid_target; 5 a spent (retained)
-- token revokes its grant when still Granted and within its lifetime
-- (`reuse`), else invalid_grant; 6 the refresh predicate fails:
-- invalid_grant; 6b inside the minimum interval since the previous
-- refresh: `too_soon`; 7 a scope wider than approved: invalid_scope;
-- 6c+8 the spent rows older than the refresh window are deleted, the token
-- spent, its successor inserted and the access token replaced.
CREATE FUNCTION {{schema}}.refresh_delegated_grant(
    p_org uuid, p_app uuid, p_refresh_digest bytea, p_client uuid, p_scope text,
    p_requested_resources text[], p_resources text[], p_grace bigint, p_access_digest bytea,
    p_successor_digest bytea, p_access_ttl_seconds bigint, p_refresh_ttl_seconds bigint,
    p_min_interval_seconds bigint
)
RETURNS TABLE (
    outcome text, grant_id uuid, user_id uuid, client_id uuid, resource text, scope text,
    access_expires_at timestamptz, refresh_expires_at timestamptz,
    retry_after double precision
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found_grant uuid;
    found_user uuid;
    found_client uuid;
    held {{schema}}.delegated_grants%ROWTYPE;
    presented {{schema}}.delegated_refresh_tokens%ROWTYPE;
    now_at timestamptz;
    wait double precision;
    granted_scope text;
    access_expiry timestamptz;
    refresh_expiry timestamptz;
BEGIN
    IF octet_length(p_refresh_digest) <> 32 OR octet_length(p_access_digest) <> 32
        OR octet_length(p_successor_digest) <> 32 OR p_access_digest = p_successor_digest
        OR p_successor_digest = p_refresh_digest
        OR p_requested_resources IS NULL OR p_resources IS NULL
        OR p_access_ttl_seconds NOT BETWEEN 60 AND 86400
        OR p_refresh_ttl_seconds NOT BETWEEN 86400 AND 34560000
        OR p_min_interval_seconds NOT BETWEEN 1 AND 3600 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid delegation refresh';
    END IF;
    -- 1. Unlocked lookup within the namespace.
    SELECT t.grant_id, g.user_id, g.client_id INTO found_grant, found_user, found_client
    FROM {{schema}}.delegated_refresh_tokens t
    JOIN {{schema}}.delegated_grants g ON g.id = t.grant_id
    WHERE t.digest = p_refresh_digest AND g.org_id = p_org AND g.app_id = p_app;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 2. Locks in the global order, then the token read again.
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = found_user FOR SHARE OF u;
    PERFORM 1 FROM {{schema}}.delegated_clients c WHERE c.id = found_client FOR SHARE OF c;
    SELECT g.* INTO held FROM {{schema}}.delegated_grants g
    WHERE g.id = found_grant FOR UPDATE OF g;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    SELECT t.* INTO presented FROM {{schema}}.delegated_refresh_tokens t
    WHERE t.digest = p_refresh_digest FOR UPDATE OF t;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    IF presented.grant_id <> held.id THEN
        RETURN QUERY SELECT 'retry'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    now_at := clock_timestamp();
    -- 3. Another client cannot affect the grant.
    IF p_client IS DISTINCT FROM held.client_id THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 4. Another or several resources.
    IF NOT (cardinality(p_requested_resources) = 0
            OR (cardinality(p_requested_resources) = 1
                AND p_requested_resources[1] = held.resource)) THEN
        RETURN QUERY SELECT 'invalid_target'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 5. A spent token: any retained ancestor is a theft signal.
    IF presented.spent_at IS NOT NULL THEN
        IF held.state = 'Granted' AND held.absolute_expires_at > now_at THEN
            PERFORM {{schema}}.revoke_delegated_grant(held.id, 'refresh_reuse', 'system', NULL);
            RETURN QUERY SELECT 'reuse'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                                NULL::text, NULL::timestamptz, NULL::timestamptz,
                                NULL::double precision;
            RETURN;
        END IF;
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 6. The refresh predicate, B included.
    IF held.state <> 'Granted' OR held.refresh_expires_at <= now_at
        OR held.absolute_expires_at <= now_at
        OR NOT (held.resource = ANY (p_resources))
        OR NOT EXISTS (
            SELECT 1 FROM {{schema}}.delegated_clients c
            WHERE c.id = held.client_id AND c.app_id = p_app AND c.org_id = p_org
              AND c.retired_at IS NULL)
        OR NOT {{schema}}.delegation_principal(p_org, p_app, held.user_id, held.credential_id,
                                               held.identity_id, p_grace) THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 6b. The unspent token was issued by the previous refresh exactly when
    -- the grant has a spent one (only a refresh spends).
    IF EXISTS (SELECT 1 FROM {{schema}}.delegated_refresh_tokens t
               WHERE t.grant_id = held.id AND t.spent_at IS NOT NULL) THEN
        wait := extract(epoch FROM presented.issued_at
                        + make_interval(secs => p_min_interval_seconds) - now_at);
        IF wait > 0 THEN
            RETURN QUERY SELECT 'too_soon'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                                NULL::text, NULL::timestamptz, NULL::timestamptz, wait;
            RETURN;
        END IF;
    END IF;
    -- 7. Equal or narrower than approved; omitted means approved.
    granted_scope := coalesce(p_scope, held.approved_scope);
    IF NOT (string_to_array(granted_scope, ' ') <@ string_to_array(held.approved_scope, ' ')) THEN
        RETURN QUERY SELECT 'invalid_scope'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 6c. Bounded history, under the grant lock, whether or not anything prunes.
    DELETE FROM {{schema}}.delegated_refresh_tokens t
    WHERE t.grant_id = held.id AND t.spent_at IS NOT NULL
      AND t.spent_at < now_at - make_interval(secs => p_refresh_ttl_seconds);
    -- 8. Rotate.
    UPDATE {{schema}}.delegated_refresh_tokens t SET spent_at = now_at
    WHERE t.digest = presented.digest;
    INSERT INTO {{schema}}.delegated_refresh_tokens (digest, grant_id, issued_at)
    VALUES (p_successor_digest, held.id, now_at);
    access_expiry := least(now_at + make_interval(secs => p_access_ttl_seconds),
                           held.absolute_expires_at);
    refresh_expiry := least(now_at + make_interval(secs => p_refresh_ttl_seconds),
                            held.absolute_expires_at);
    UPDATE {{schema}}.delegated_grants g
    SET access_digest = p_access_digest, access_scope = granted_scope,
        access_expires_at = access_expiry, refresh_expires_at = refresh_expiry
    WHERE g.id = held.id;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
         identity_id, meta)
    VALUES (held.org_id, held.app_id, 'client', 'grant', held.id, 'DelegationRefresh', now_at,
            held.user_id, held.identity_id,
            jsonb_build_object('grant_id', held.id, 'client_id', held.client_id)
            || CASE WHEN granted_scope IS DISTINCT FROM held.approved_scope
                    THEN jsonb_build_object('access_scope', granted_scope)
                    ELSE '{}'::jsonb END);
    RETURN QUERY SELECT 'refreshed'::text, held.id, held.user_id, held.client_id, held.resource,
                        granted_scope, access_expiry, refresh_expiry, NULL::double precision;
END
$$;

-- Is this access token live, for this resource, and for whom? No row means
-- inactive, and nothing is written for an inactive token. `last_used_at` is
-- written at most every five minutes, skipping a grant another transaction
-- holds: introspection never waits.
CREATE FUNCTION {{schema}}.introspect_delegated_access(
    p_org uuid, p_app uuid, p_access_digest bytea, p_resource text, p_resources text[],
    p_grace bigint
)
RETURNS TABLE (
    grant_id uuid, client_id uuid, user_id uuid, scope text, expires_at timestamptz,
    identity_verified boolean
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    live record;
BEGIN
    IF octet_length(p_access_digest) <> 32 THEN
        RETURN;
    END IF;
    SELECT g.id, g.client_id AS client, g.user_id AS member, g.access_scope,
           g.access_expires_at, i.state = 'Verified' AS verified, g.last_used_at AS used
    INTO live
    FROM {{schema}}.delegated_grants g
    JOIN {{schema}}.delegated_clients c
      ON c.id = g.client_id AND c.app_id = g.app_id AND c.org_id = g.org_id
    JOIN {{schema}}.accounts a ON a.user_id = g.user_id AND a.org_id = g.org_id
    JOIN {{schema}}.apps app ON app.id = g.app_id AND app.org_id = g.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = g.user_id AND ag.app_id = g.app_id
    JOIN {{schema}}.credentials cr ON cr.id = g.credential_id AND cr.user_id = g.user_id
    JOIN {{schema}}.identities i
      ON i.id = g.identity_id AND i.user_id = g.user_id AND i.org_id = g.org_id
    WHERE g.access_digest = p_access_digest AND g.org_id = p_org AND g.app_id = p_app
      AND g.state = 'Granted' AND g.access_expires_at > clock_timestamp()
      AND g.absolute_expires_at > clock_timestamp()
      AND g.resource = p_resource AND g.resource = ANY (p_resources)
      AND c.retired_at IS NULL
      AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
      AND cr.state = 'Active'
      AND {{schema}}.identity_admitted(i.state, i.created_at, p_grace);
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF live.used IS NULL OR live.used < clock_timestamp() - interval '5 minutes' THEN
        UPDATE {{schema}}.delegated_grants g SET last_used_at = clock_timestamp()
        WHERE g.id = (SELECT x.id FROM {{schema}}.delegated_grants x
                      WHERE x.id = live.id
                        AND (x.last_used_at IS NULL
                             OR x.last_used_at < clock_timestamp() - interval '5 minutes')
                      FOR UPDATE OF x SKIP LOCKED);
    END IF;
    RETURN QUERY SELECT live.id, live.client, live.member, live.access_scope,
                        live.access_expires_at, live.verified;
END
$$;

-- Disconnect: the member ends every Granted grant of theirs for one client of
-- the route's namespace, and its pending codes, under the user's exclusive
-- lock. `p_operation` is the adapter's UUIDv7 for the member's click: a retry
-- with it returns the recorded result and sweeps nothing; another member or
-- client under it is `conflict`. Outside 60 minutes in the past to one minute
-- in the future, or not a v7: `invalid_operation`, nothing written. The
-- window is a constant: receipts are kept at least a day, so every request
-- still accepted has its receipt.
CREATE FUNCTION {{schema}}.disconnect_delegated_client(
    p_org uuid, p_app uuid, p_user uuid, p_client uuid, p_operation uuid
)
RETURNS TABLE (outcome text, revoked_grants integer)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    receipt {{schema}}.delegated_disconnects%ROWTYPE;
    revoked_count integer := 0;
BEGIN
    IF p_operation IS NULL OR uuid_extract_version(p_operation) IS DISTINCT FROM 7
        OR uuid_extract_timestamp(p_operation) < clock_timestamp() - interval '60 minutes'
        OR uuid_extract_timestamp(p_operation) > clock_timestamp() + interval '1 minute' THEN
        RETURN QUERY SELECT 'invalid_operation'::text, 0;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    INSERT INTO {{schema}}.delegated_disconnects
        (org_id, app_id, operation_id, user_id, client_id, revoked_grants)
    VALUES (p_org, p_app, p_operation, p_user, p_client, 0)
    ON CONFLICT ON CONSTRAINT delegated_disconnects_pkey DO NOTHING;
    IF NOT FOUND THEN
        SELECT d.* INTO receipt FROM {{schema}}.delegated_disconnects d
        WHERE d.org_id = p_org AND d.app_id = p_app AND d.operation_id = p_operation;
        IF receipt.user_id = p_user AND receipt.client_id = p_client THEN
            RETURN QUERY SELECT 'recorded'::text, receipt.revoked_grants;
        ELSE
            RETURN QUERY SELECT 'conflict'::text, 0;
        END IF;
        RETURN;
    END IF;
    -- A foreign or unknown client changes nothing and gets the same answer.
    PERFORM 1 FROM {{schema}}.delegated_clients c
    WHERE c.id = p_client AND c.app_id = p_app AND c.org_id = p_org
    FOR SHARE OF c;
    IF FOUND THEN
        WITH locked AS (
            SELECT g.id FROM {{schema}}.delegated_grants g
            WHERE g.client_id = p_client AND g.user_id = p_user AND g.org_id = p_org
              AND g.app_id = p_app AND g.state = 'Granted'
            ORDER BY g.id
            FOR UPDATE OF g
        ), revoked AS (
            UPDATE {{schema}}.delegated_grants g
            SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = 'member'
            FROM locked WHERE g.id = locked.id AND g.state = 'Granted'
            RETURNING g.id, g.org_id, g.app_id, g.client_id, g.user_id, g.identity_id
        ), logged AS (
            INSERT INTO {{schema}}.events
                (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
                 user_id, identity_id, meta)
            SELECT r.org_id, r.app_id, 'user', r.user_id, 'grant', r.id, 'DelegationRevoke',
                   clock_timestamp(), r.user_id, r.identity_id,
                   jsonb_build_object('grant_id', r.id, 'client_id', r.client_id,
                                      'user_id', r.user_id, 'reason', 'member',
                                      'operation_id', p_operation)
            FROM revoked r
        )
        SELECT count(*) INTO revoked_count FROM revoked;
        UPDATE {{schema}}.delegated_codes c SET invalidated_at = clock_timestamp()
        WHERE c.client_id = p_client AND c.user_id = p_user AND c.org_id = p_org
          AND c.app_id = p_app AND c.consumed_at IS NULL AND c.invalidated_at IS NULL;
        UPDATE {{schema}}.delegated_disconnects d SET revoked_grants = revoked_count
        WHERE d.org_id = p_org AND d.app_id = p_app AND d.operation_id = p_operation;
    END IF;
    RETURN QUERY SELECT 'disconnected'::text, revoked_count;
END
$$;

-- The account-wide sweep, run only inside suspend_account,
-- revoke_user_sessions, complete_recovery, change_password and
-- replace_provisioned_password, on their success path, after their own locks
-- (the user row FOR UPDATE among them): every Granted, unexpired grant of the
-- user in the org (all apps), every pending code, and every Active personal
-- token, each update guarded, with one event per changed grant or token
-- attributed to that row's own org and app. Returns the grants it ended.
CREATE FUNCTION {{schema}}.revoke_user_delegated_grants(p_org uuid, p_user uuid, p_reason text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    actor text;
    revoked_count bigint;
BEGIN
    actor := CASE p_reason
        WHEN 'sign_out_all' THEN 'service'
        WHEN 'suspension' THEN 'service'
        WHEN 'recovery' THEN 'link'
        WHEN 'password_change' THEN 'user'
        WHEN 'password_replace' THEN 'provisioner'
    END;
    IF actor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P1022', MESSAGE = 'invalid account-wide revocation';
    END IF;
    WITH locked AS (
        SELECT g.id FROM {{schema}}.delegated_grants g
        WHERE g.user_id = p_user AND g.org_id = p_org AND g.state = 'Granted'
          AND least(greatest(g.access_expires_at, g.refresh_expires_at), g.absolute_expires_at)
              > clock_timestamp()
        ORDER BY g.id
        FOR UPDATE OF g
    ), revoked AS (
        UPDATE {{schema}}.delegated_grants g
        SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = p_reason
        FROM locked WHERE g.id = locked.id AND g.state = 'Granted'
        RETURNING g.id, g.org_id, g.app_id, g.client_id, g.user_id, g.identity_id
    ), logged AS (
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
             user_id, identity_id, meta)
        SELECT r.org_id, r.app_id, actor, CASE WHEN actor = 'user' THEN p_user END, 'grant', r.id,
               'DelegationRevoke', clock_timestamp(), r.user_id, r.identity_id,
               jsonb_build_object('grant_id', r.id, 'client_id', r.client_id,
                                  'user_id', r.user_id, 'reason', p_reason)
        FROM revoked r
    )
    SELECT count(*) INTO revoked_count FROM revoked;
    UPDATE {{schema}}.delegated_codes c SET invalidated_at = clock_timestamp()
    WHERE c.user_id = p_user AND c.org_id = p_org
      AND c.consumed_at IS NULL AND c.invalidated_at IS NULL;
    WITH locked AS (
        SELECT t.id FROM {{schema}}.personal_access_tokens t
        WHERE t.user_id = p_user AND t.org_id = p_org AND t.state = 'Active'
        ORDER BY t.id
        FOR UPDATE OF t
    ), revoked AS (
        UPDATE {{schema}}.personal_access_tokens t
        SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = p_reason
        FROM locked WHERE t.id = locked.id AND t.state = 'Active'
        RETURNING t.id, t.org_id, t.app_id, t.user_id, t.identity_id
    )
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    SELECT r.org_id, r.app_id, actor, CASE WHEN actor = 'user' THEN p_user END,
           'personal_token', r.id, 'PersonalTokenRevoke', clock_timestamp(), r.user_id,
           r.identity_id,
           jsonb_build_object('token_id', r.id, 'user_id', r.user_id, 'reason', p_reason)
    FROM revoked r;
    RETURN revoked_count;
END
$$;

-- The operator retires a client of the namespace: `retired_at` is set and
-- committed alone, so every predicate denies the client at once; the
-- retirement sweep then ends its grants and pending codes.
CREATE FUNCTION {{schema}}.retire_delegated_client(p_org uuid, p_app uuid, p_client uuid)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    target {{schema}}.delegated_clients%ROWTYPE;
BEGIN
    SELECT c.* INTO target FROM {{schema}}.delegated_clients c
    WHERE c.id = p_client AND c.app_id = p_app AND c.org_id = p_org
    FOR UPDATE OF c;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text;
        RETURN;
    END IF;
    IF target.retired_at IS NOT NULL THEN
        RETURN QUERY SELECT 'already_retired'::text;
        RETURN;
    END IF;
    UPDATE {{schema}}.delegated_clients c SET retired_at = clock_timestamp()
    WHERE c.id = target.id;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, meta)
    VALUES (target.org_id, target.app_id, 'operator', 'client', target.id,
            'DelegationClientRetire', clock_timestamp(),
            jsonb_build_object('client_id', target.id, 'origin', target.origin));
    RETURN QUERY SELECT 'retired'::text;
END
$$;

-- One step of the retirement sweep, in its own transaction: a Granted grant
-- of a retired client, locked in the request-path order (user, client, grant)
-- and checked again under the locks. Whether it changed a row.
CREATE FUNCTION {{schema}}.sweep_retired_grant(p_grant uuid)
RETURNS boolean
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found_user uuid;
    found_client uuid;
    retired timestamptz;
BEGIN
    SELECT g.user_id, g.client_id INTO found_user, found_client
    FROM {{schema}}.delegated_grants g WHERE g.id = p_grant;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = found_user FOR SHARE OF u;
    SELECT c.retired_at INTO retired FROM {{schema}}.delegated_clients c
    WHERE c.id = found_client FOR SHARE OF c;
    PERFORM 1 FROM {{schema}}.delegated_grants g WHERE g.id = p_grant FOR UPDATE OF g;
    IF NOT FOUND OR retired IS NULL THEN
        RETURN false;
    END IF;
    RETURN {{schema}}.revoke_delegated_grant(p_grant, 'client_retired', 'operator', NULL);
END
$$;

-- The same for a pending code of a retired client (one retired before its
-- first exchange has codes and no grant).
CREATE FUNCTION {{schema}}.sweep_retired_code(p_digest bytea)
RETURNS boolean
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found_user uuid;
    found_client uuid;
    retired timestamptz;
BEGIN
    SELECT c.user_id, c.client_id INTO found_user, found_client
    FROM {{schema}}.delegated_codes c WHERE c.digest = p_digest;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = found_user FOR SHARE OF u;
    SELECT c.retired_at INTO retired FROM {{schema}}.delegated_clients c
    WHERE c.id = found_client FOR SHARE OF c;
    PERFORM 1 FROM {{schema}}.delegated_codes c WHERE c.digest = p_digest FOR UPDATE OF c;
    IF NOT FOUND OR retired IS NULL THEN
        RETURN false;
    END IF;
    UPDATE {{schema}}.delegated_codes c SET invalidated_at = clock_timestamp()
    WHERE c.digest = p_digest AND c.consumed_at IS NULL AND c.invalidated_at IS NULL;
    RETURN FOUND;
END
$$;

-- Creates a personal access token for the member whose session token is
-- presented, under the user's exclusive lock: the member's active, unexpired
-- tokens in the namespace are counted against `p_max_tokens` first.
CREATE FUNCTION {{schema}}.create_personal_token(
    p_org uuid, p_app uuid, p_session_digest bytea, p_grace bigint, p_name text,
    p_resource text, p_scope text, p_digest bytea, p_ttl_seconds bigint, p_max_tokens integer
)
RETURNS TABLE (outcome text, token_id uuid, user_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder record;
    held bigint;
    new_token uuid;
    expiry timestamptz;
BEGIN
    IF octet_length(p_session_digest) <> 32 OR octet_length(p_digest) <> 32
        OR p_ttl_seconds NOT BETWEEN 86400 AND 31536000 OR p_max_tokens NOT BETWEEN 1 AND 1000 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid personal token request';
    END IF;
    SELECT h.* INTO holder
    FROM {{schema}}.delegation_session_holder(p_org, p_app, p_session_digest, p_grace, true) h;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'session_invalid'::text, NULL::uuid, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    SELECT count(*) INTO held FROM {{schema}}.personal_access_tokens t
    WHERE t.user_id = holder.user_id AND t.org_id = p_org AND t.app_id = p_app
      AND t.state = 'Active' AND t.expires_at > clock_timestamp();
    IF held >= p_max_tokens THEN
        RETURN QUERY SELECT 'limit'::text, NULL::uuid, holder.user_id, NULL::timestamptz;
        RETURN;
    END IF;
    expiry := clock_timestamp() + make_interval(secs => p_ttl_seconds);
    INSERT INTO {{schema}}.personal_access_tokens
        (org_id, app_id, user_id, credential_id, identity_id, name, resource, scope, digest,
         state, expires_at)
    VALUES (p_org, p_app, holder.user_id, holder.credential_id, holder.identity_id, p_name,
            p_resource, p_scope, p_digest, 'Active', expiry)
    RETURNING id INTO new_token;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    VALUES (p_org, p_app, 'user', holder.user_id, 'personal_token', new_token,
            'PersonalTokenIssue', clock_timestamp(), holder.user_id, holder.identity_id,
            jsonb_build_object('token_id', new_token, 'user_id', holder.user_id,
                               'resource', p_resource, 'scope', p_scope));
    RETURN QUERY SELECT 'issued'::text, new_token, holder.user_id, expiry;
END
$$;

-- Predicate T for a locked personal token row.
CREATE FUNCTION {{schema}}.personal_token_live(
    p_token {{schema}}.personal_access_tokens, p_resources text[], p_grace bigint
)
RETURNS boolean
LANGUAGE SQL
VOLATILE
AS $$
SELECT p_token.state = 'Active' AND p_token.expires_at > clock_timestamp()
       AND p_token.resource = ANY (p_resources)
       AND {{schema}}.delegation_principal(p_token.org_id, p_token.app_id, p_token.user_id,
                                           p_token.credential_id, p_token.identity_id, p_grace)
$$;

-- Renews or rotates one of the presenting member's tokens in the namespace,
-- which must satisfy T: `p_digest` NULL renews (same secret and ID, a fresh
-- expiry); otherwise it rotates (the token revoked as `rotated`, a
-- replacement with a new ID, the same name, resource and scope, and the new
-- digest). `not_found` changes nothing.
CREATE FUNCTION {{schema}}.extend_personal_token(
    p_org uuid, p_app uuid, p_session_digest bytea, p_grace bigint, p_token uuid,
    p_resources text[], p_digest bytea, p_ttl_seconds bigint
)
RETURNS TABLE (outcome text, token_id uuid, user_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder record;
    target {{schema}}.personal_access_tokens%ROWTYPE;
    expiry timestamptz;
    new_token uuid;
BEGIN
    IF octet_length(p_session_digest) <> 32 OR octet_length(p_digest) <> 32
        OR p_ttl_seconds NOT BETWEEN 86400 AND 31536000 OR p_resources IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid personal token request';
    END IF;
    SELECT h.* INTO holder
    FROM {{schema}}.delegation_session_holder(p_org, p_app, p_session_digest, p_grace, false) h;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'session_invalid'::text, NULL::uuid, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    SELECT t.* INTO target FROM {{schema}}.personal_access_tokens t
    WHERE t.id = p_token AND t.user_id = holder.user_id AND t.org_id = p_org
      AND t.app_id = p_app
    FOR UPDATE OF t;
    IF NOT FOUND OR NOT {{schema}}.personal_token_live(target, p_resources, p_grace) THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    expiry := clock_timestamp() + make_interval(secs => p_ttl_seconds);
    IF p_digest IS NULL THEN
        UPDATE {{schema}}.personal_access_tokens t SET expires_at = expiry
        WHERE t.id = target.id;
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
             user_id, identity_id, meta)
        VALUES (target.org_id, target.app_id, 'user', target.user_id, 'personal_token',
                target.id, 'PersonalTokenRenew', clock_timestamp(), target.user_id,
                target.identity_id,
                jsonb_build_object('token_id', target.id, 'user_id', target.user_id,
                                   'resource', target.resource, 'scope', target.scope));
        RETURN QUERY SELECT 'renewed'::text, target.id, target.user_id, expiry;
        RETURN;
    END IF;
    UPDATE {{schema}}.personal_access_tokens t
    SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = 'rotated'
    WHERE t.id = target.id;
    INSERT INTO {{schema}}.personal_access_tokens
        (org_id, app_id, user_id, credential_id, identity_id, name, resource, scope, digest,
         state, expires_at)
    VALUES (target.org_id, target.app_id, target.user_id, target.credential_id,
            target.identity_id, target.name, target.resource, target.scope, p_digest, 'Active',
            expiry)
    RETURNING id INTO new_token;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    VALUES (target.org_id, target.app_id, 'user', target.user_id, 'personal_token', target.id,
            'PersonalTokenRevoke', clock_timestamp(), target.user_id, target.identity_id,
            jsonb_build_object('token_id', target.id, 'user_id', target.user_id,
                               'reason', 'rotated', 'replaced_by', new_token)),
           (target.org_id, target.app_id, 'user', target.user_id, 'personal_token', new_token,
            'PersonalTokenRotate', clock_timestamp(), target.user_id, target.identity_id,
            jsonb_build_object('token_id', new_token, 'user_id', target.user_id,
                               'resource', target.resource, 'scope', target.scope,
                               'replaces', target.id));
    RETURN QUERY SELECT 'rotated'::text, new_token, target.user_id, expiry;
END
$$;

-- Revokes one Active token of the presenting member in the namespace, even
-- one currently denied (its resource removed): a leaked token cannot come
-- back when the denial is undone. Idempotent: `not_active` changes nothing.
CREATE FUNCTION {{schema}}.revoke_personal_token(
    p_org uuid, p_app uuid, p_session_digest bytea, p_grace bigint, p_token uuid
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder record;
    target {{schema}}.personal_access_tokens%ROWTYPE;
BEGIN
    IF octet_length(p_session_digest) <> 32 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid personal token request';
    END IF;
    SELECT h.* INTO holder
    FROM {{schema}}.delegation_session_holder(p_org, p_app, p_session_digest, p_grace, false) h;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'session_invalid'::text;
        RETURN;
    END IF;
    SELECT t.* INTO target FROM {{schema}}.personal_access_tokens t
    WHERE t.id = p_token AND t.user_id = holder.user_id AND t.org_id = p_org
      AND t.app_id = p_app
    FOR UPDATE OF t;
    IF NOT FOUND OR target.state <> 'Active' THEN
        RETURN QUERY SELECT 'not_active'::text;
        RETURN;
    END IF;
    UPDATE {{schema}}.personal_access_tokens t
    SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = 'member'
    WHERE t.id = target.id;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    VALUES (target.org_id, target.app_id, 'user', target.user_id, 'personal_token', target.id,
            'PersonalTokenRevoke', clock_timestamp(), target.user_id, target.identity_id,
            jsonb_build_object('token_id', target.id, 'user_id', target.user_id,
                               'reason', 'member'));
    RETURN QUERY SELECT 'revoked'::text;
END
$$;

-- Introspection of a personal access token: T and the expected resource. No
-- row means inactive; `last_used_at` as for grants.
CREATE FUNCTION {{schema}}.introspect_personal_token(
    p_org uuid, p_app uuid, p_digest bytea, p_resource text, p_resources text[], p_grace bigint
)
RETURNS TABLE (
    token_id uuid, user_id uuid, scope text, expires_at timestamptz, identity_verified boolean
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    live record;
BEGIN
    IF octet_length(p_digest) <> 32 THEN
        RETURN;
    END IF;
    SELECT t.id, t.user_id AS member, t.scope AS granted, t.expires_at AS expiry,
           i.state = 'Verified' AS verified, t.last_used_at AS used
    INTO live
    FROM {{schema}}.personal_access_tokens t
    JOIN {{schema}}.accounts a ON a.user_id = t.user_id AND a.org_id = t.org_id
    JOIN {{schema}}.apps app ON app.id = t.app_id AND app.org_id = t.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = t.user_id AND ag.app_id = t.app_id
    JOIN {{schema}}.credentials cr ON cr.id = t.credential_id AND cr.user_id = t.user_id
    JOIN {{schema}}.identities i
      ON i.id = t.identity_id AND i.user_id = t.user_id AND i.org_id = t.org_id
    WHERE t.digest = p_digest AND t.org_id = p_org AND t.app_id = p_app
      AND t.state = 'Active' AND t.expires_at > clock_timestamp()
      AND t.resource = p_resource AND t.resource = ANY (p_resources)
      AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
      AND cr.state = 'Active'
      AND {{schema}}.identity_admitted(i.state, i.created_at, p_grace);
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF live.used IS NULL OR live.used < clock_timestamp() - interval '5 minutes' THEN
        UPDATE {{schema}}.personal_access_tokens t SET last_used_at = clock_timestamp()
        WHERE t.id = (SELECT x.id FROM {{schema}}.personal_access_tokens x
                      WHERE x.id = live.id
                        AND (x.last_used_at IS NULL
                             OR x.last_used_at < clock_timestamp() - interval '5 minutes')
                      FOR UPDATE OF x SKIP LOCKED);
    END IF;
    RETURN QUERY SELECT live.id, live.member, live.granted, live.expiry, live.verified;
END
$$;

-- The account-wide actions, 012's and 011's active bodies, unchanged but for
-- the delegation sweep on their success path, after every lock they already
-- take. Same signatures and outcomes; CREATE OR REPLACE keeps their grants.

-- 012's suspension; the user's grants, pending codes and personal tokens end
-- with reason `suspension`.
CREATE OR REPLACE FUNCTION {{schema}}.suspend_account(p_org uuid, p_app uuid, p_user uuid)
RETURNS TABLE (outcome text, revoked_sessions bigint)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    member {{schema}}.accounts%ROWTYPE;
    revoked_count bigint;
BEGIN
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    SELECT a.* INTO member FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = p_user AND a.org_id = p_org
    FOR UPDATE OF a;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    IF member.state = 'Disabled' THEN
        RETURN QUERY SELECT 'account_disabled'::text, 0::bigint;
        RETURN;
    END IF;
    IF member.state = 'Suspended' THEN
        RETURN QUERY SELECT 'already_suspended'::text, 0::bigint;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.sessions s
    WHERE s.user_id = p_user AND s.org_id = p_org
      AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
    FOR UPDATE OF s NOWAIT;

    UPDATE {{schema}}.accounts a SET state = 'Suspended', updated_at = clock_timestamp()
    WHERE a.user_id = p_user AND a.org_id = p_org;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id)
    VALUES (p_org, p_app, 'service', 'user', p_user, 'AccountSuspend', p_user);
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE t.user_id = p_user AND t.org_id = p_org AND t.state = 'Issued';
    WITH revoked AS (
        UPDATE {{schema}}.sessions s SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE s.user_id = p_user AND s.org_id = p_org
          AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
        RETURNING s.id, s.org_id, s.app_id, s.identity_id
    ), logged AS (
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
             identity_id, meta)
        SELECT r.org_id, r.app_id, 'service', 'session', r.id, 'Revoke', clock_timestamp(),
               p_user, r.identity_id, '{"reason":"suspension"}'::jsonb
        FROM revoked r
    )
    SELECT count(*) INTO revoked_count FROM revoked;
    PERFORM {{schema}}.revoke_user_delegated_grants(p_org, p_user, 'suspension');
    RETURN QUERY SELECT 'suspended'::text, revoked_count;
END
$$;

-- 012's sign-out everywhere; delegated reason `sign_out_all`.
CREATE OR REPLACE FUNCTION {{schema}}.revoke_user_sessions(p_org uuid, p_app uuid, p_user uuid)
RETURNS TABLE (outcome text, revoked_sessions bigint)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    revoked_count bigint;
BEGIN
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = p_user AND a.org_id = p_org
    FOR SHARE OF a;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.sessions s
    WHERE s.user_id = p_user AND s.org_id = p_org
      AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
    FOR UPDATE OF s NOWAIT;
    WITH revoked AS (
        UPDATE {{schema}}.sessions s SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE s.user_id = p_user AND s.org_id = p_org
          AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
        RETURNING s.id, s.org_id, s.app_id, s.identity_id
    ), logged AS (
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
             identity_id, meta)
        SELECT r.org_id, r.app_id, 'service', 'session', r.id, 'Revoke', clock_timestamp(),
               p_user, r.identity_id, '{"reason":"service"}'::jsonb
        FROM revoked r
    )
    SELECT count(*) INTO revoked_count FROM revoked;
    PERFORM {{schema}}.revoke_user_delegated_grants(p_org, p_user, 'sign_out_all');
    RETURN QUERY SELECT 'revoked'::text, revoked_count;
END
$$;

-- 012's conditional replacement; delegated reason `password_replace`, on
-- `replaced` only. The five-argument form delegates here unchanged.
CREATE OR REPLACE FUNCTION {{schema}}.replace_provisioned_password(
    p_org uuid, p_app uuid, p_source text, p_external text, p_hash text, p_expected text
)
RETURNS TABLE (
    outcome text, user_id uuid, identity_id uuid, credential_id uuid, revoked_credential_id uuid
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    receipt {{schema}}.provisioning_bindings%ROWTYPE;
    current_credential uuid;
    current_hash text;
    new_credential uuid;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(
        jsonb_build_array('strongroom:provision:v1', p_org, p_app, p_source, p_external)::text, 0));
    SELECT b.* INTO receipt FROM {{schema}}.provisioning_bindings b
        WHERE b.org_id = p_org AND b.app_id = p_app
          AND b.source = p_source AND b.external_id = p_external FOR SHARE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1003', MESSAGE = 'unknown provisioning binding';
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = receipt.user_id FOR UPDATE OF u;
    SELECT c.id, c.secret_hash INTO current_credential, current_hash
    FROM {{schema}}.credentials c
    WHERE c.user_id = receipt.user_id AND c.identity_id = receipt.identity_id
      AND c.kind = 'password' AND c.state = 'Active'
    FOR UPDATE OF c;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1004', MESSAGE = 'no active password credential';
    END IF;
    IF current_hash = p_hash THEN
        RETURN QUERY SELECT 'unchanged'::text, receipt.user_id, receipt.identity_id,
                            current_credential, NULL::uuid;
        RETURN;
    END IF;
    IF p_expected IS NOT NULL
        AND sha256(convert_to(current_hash, 'UTF8')) <> sha256(convert_to(p_expected, 'UTF8')) THEN
        RETURN QUERY SELECT 'credential_changed'::text, receipt.user_id, receipt.identity_id,
                            current_credential, NULL::uuid;
        RETURN;
    END IF;
    UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE c.id = current_credential;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
        VALUES (receipt.user_id, receipt.identity_id, 'password', 'Active', p_hash)
        RETURNING id INTO new_credential;
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE t.user_id = receipt.user_id AND t.kind = 'recovery' AND t.state = 'Issued';
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, meta,
         user_id, identity_id)
        VALUES (p_org, p_app, 'provisioner', 'credential', new_credential, 'PasswordReplace',
                jsonb_build_object('revoked_credential_id', current_credential),
                receipt.user_id, receipt.identity_id);
    PERFORM {{schema}}.revoke_user_delegated_grants(p_org, receipt.user_id, 'password_replace');
    RETURN QUERY SELECT 'replaced'::text, receipt.user_id, receipt.identity_id, new_credential,
                        current_credential;
END
$$;

-- 012's recovery completion; delegated reason `recovery`.
CREATE OR REPLACE FUNCTION {{schema}}.complete_recovery(
    p_org uuid, p_app uuid, p_digest bytea, p_hash text
)
RETURNS TABLE (outcome text, user_id uuid, identity_id uuid, credential_id uuid)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder_id uuid;
    holder_user uuid;
    holder {{schema}}.identities%ROWTYPE;
    presented {{schema}}.tokens%ROWTYPE;
    replaced {{schema}}.credentials%ROWTYPE;
    permitted boolean;
    new_credential uuid;
BEGIN
    IF p_hash IS NULL OR left(p_hash, 10) <> '$argon2id$' THEN
        RAISE EXCEPTION USING ERRCODE = 'P1012', MESSAGE = 'invalid replacement hash';
    END IF;
    IF octet_length(p_digest) <> 32 THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    SELECT t.identity_id, t.user_id INTO holder_id, holder_user FROM {{schema}}.tokens t
    WHERE t.token_digest = p_digest AND t.kind = 'recovery'
      AND t.org_id = p_org AND t.app_id = p_app;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    SELECT i.* INTO holder FROM {{schema}}.identities i
    WHERE i.id = holder_id AND i.user_id = holder_user AND i.org_id = p_org
    FOR UPDATE OF i;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    SELECT t.* INTO presented FROM {{schema}}.tokens t
    WHERE t.token_digest = p_digest AND t.identity_id = holder.id AND t.kind = 'recovery'
    FOR UPDATE OF t;
    IF NOT FOUND OR presented.state <> 'Issued' OR holder.state <> 'Verified' THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    IF presented.expires_at <= clock_timestamp() THEN
        RETURN QUERY SELECT 'expired'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    SELECT a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
    INTO permitted
    FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = holder_user AND a.org_id = p_org
    FOR SHARE OF a, app, ag;
    IF NOT FOUND OR NOT permitted THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    SELECT c.* INTO replaced FROM {{schema}}.credentials c
    WHERE c.id = {{schema}}.password_credential(holder_user, holder.id)
    FOR UPDATE OF c;
    IF NOT FOUND OR replaced.state <> 'Active' THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;

    UPDATE {{schema}}.tokens t
    SET state = 'Consumed', consumed_at = clock_timestamp(), updated_at = clock_timestamp()
    WHERE t.id = presented.id;
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE t.user_id = holder_user AND t.kind = 'recovery' AND t.state = 'Issued';
    UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE c.id = replaced.id;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
    VALUES (holder_user, replaced.identity_id, 'password', 'Active', p_hash)
    RETURNING id INTO new_credential;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id,
         meta)
    VALUES (p_org, p_app, 'link', 'credential', new_credential, 'RecoveryComplete', holder_user,
            holder.id,
            jsonb_build_object('token_id', presented.id, 'revoked_credential_id', replaced.id));
    WITH locked AS (
        SELECT s.id FROM {{schema}}.sessions s
        WHERE s.user_id = holder_user AND s.org_id = p_org
          AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
        FOR UPDATE OF s SKIP LOCKED
    ), revoked AS (
        UPDATE {{schema}}.sessions s SET state = 'Revoked', updated_at = clock_timestamp()
        FROM locked WHERE s.id = locked.id
        RETURNING s.id, s.org_id, s.app_id, s.identity_id
    )
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
         identity_id, meta)
    SELECT r.org_id, r.app_id, 'link', 'session', r.id, 'Revoke', clock_timestamp(),
           holder_user, r.identity_id, '{"reason":"recovery"}'::jsonb
    FROM revoked r;
    PERFORM {{schema}}.revoke_user_delegated_grants(p_org, holder_user, 'recovery');
    RETURN QUERY SELECT 'recovered'::text, holder_user, holder.id, new_credential;
END
$$;

-- 011's password change; delegated reason `password_change`.
CREATE OR REPLACE FUNCTION {{schema}}.change_password(
    p_token_digest bytea,
    p_successor_digest bytea,
    p_org uuid,
    p_app uuid,
    p_credential uuid,
    p_hash text,
    p_ttl_seconds bigint,
    p_max_lifetime_seconds bigint,
    p_unverified_grace_seconds bigint
)
RETURNS TABLE (
    outcome text,
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    expires_at timestamptz,
    identity_verified boolean,
    credential_id uuid
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder_user uuid;
    holder_identity uuid;
    holder {{schema}}.identities%ROWTYPE;
    presented {{schema}}.sessions%ROWTYPE;
    replaced {{schema}}.credentials%ROWTYPE;
    permitted boolean;
    new_credential uuid;
    successor_id uuid;
    successor_expiry timestamptz;
BEGIN
    IF p_hash IS NULL OR left(p_hash, 10) <> '$argon2id$' THEN
        RAISE EXCEPTION USING ERRCODE = 'P1012', MESSAGE = 'invalid replacement hash';
    END IF;
    IF octet_length(p_token_digest) <> 32
        OR octet_length(p_successor_digest) <> 32
        OR p_successor_digest = p_token_digest
        OR p_ttl_seconds NOT BETWEEN 1 AND 34560000
        OR p_max_lifetime_seconds NOT BETWEEN p_ttl_seconds AND 34560000
        OR p_unverified_grace_seconds NOT BETWEEN 0 AND 31536000 THEN
        RETURN;
    END IF;
    SELECT s.user_id, s.identity_id INTO holder_user, holder_identity FROM {{schema}}.sessions s
    WHERE s.token_digest = p_token_digest AND s.org_id = p_org AND s.app_id = p_app
      AND s.state = 'Issued';
    IF NOT FOUND THEN
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT i.* INTO holder FROM {{schema}}.identities i
    WHERE i.id = holder_identity AND i.user_id = holder_user AND i.org_id = p_org
    FOR UPDATE OF i;
    IF NOT FOUND
        OR NOT {{schema}}.identity_admitted(holder.state, holder.created_at,
                                            p_unverified_grace_seconds) THEN
        RETURN;
    END IF;
    IF holder.state = 'Unverified' THEN
        RETURN QUERY SELECT 'identity_unverified'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::uuid, NULL::timestamptz, NULL::boolean, NULL::uuid;
        RETURN;
    END IF;
    SELECT a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
    INTO permitted
    FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = holder_user AND a.org_id = p_org
    FOR SHARE OF a, app, ag;
    IF NOT FOUND OR NOT permitted THEN
        RETURN;
    END IF;
    -- The credential the password was verified against: a concurrent change,
    -- recovery or replacement revoked it, and this session with it.
    SELECT c.* INTO replaced FROM {{schema}}.credentials c
    WHERE c.id = p_credential AND c.user_id = holder_user AND c.kind = 'password'
    FOR UPDATE OF c;
    IF NOT FOUND OR replaced.state <> 'Active' THEN
        RETURN;
    END IF;
    IF replaced.id IS DISTINCT FROM {{schema}}.password_credential(holder_user, holder.id) THEN
        RETURN QUERY SELECT 'credential_changed'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::uuid, NULL::timestamptz, NULL::boolean, NULL::uuid;
        RETURN;
    END IF;
    -- The presented session is the caller's own: only its own concurrent
    -- rotation or logout holds it, and that answers lock_not_available.
    SELECT s.* INTO presented FROM {{schema}}.sessions s
    WHERE s.token_digest = p_token_digest
    FOR UPDATE OF s NOWAIT;
    IF NOT FOUND OR presented.state <> 'Issued' OR presented.expires_at <= clock_timestamp()
        OR presented.org_id <> p_org OR presented.app_id <> p_app
        OR presented.credential_id IS DISTINCT FROM p_credential THEN
        RETURN;
    END IF;
    successor_expiry := LEAST(
        clock_timestamp() + make_interval(secs => p_ttl_seconds),
        presented.root_issued_at + make_interval(secs => p_max_lifetime_seconds)
    );
    IF successor_expiry <= clock_timestamp() THEN
        RETURN;
    END IF;

    UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE c.id = replaced.id;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
    VALUES (holder_user, replaced.identity_id, 'password', 'Active', p_hash)
    RETURNING id INTO new_credential;
    UPDATE {{schema}}.sessions s SET state = 'Rotated', updated_at = clock_timestamp()
    WHERE s.id = presented.id;
    INSERT INTO {{schema}}.sessions
        (user_id, org_id, app_id, state, token_digest, credential_id, identity_id,
         family_id, root_issued_at, issued_at, expires_at, created_at, updated_at)
    VALUES (presented.user_id, presented.org_id, presented.app_id, 'Issued',
            p_successor_digest, new_credential, presented.identity_id,
            presented.family_id, presented.root_issued_at, clock_timestamp(),
            successor_expiry, clock_timestamp(), clock_timestamp())
    RETURNING id, {{schema}}.sessions.expires_at INTO successor_id, successor_expiry;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    VALUES (presented.org_id, presented.app_id, 'user', presented.user_id, 'session',
            successor_id, 'Rotate', clock_timestamp());
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, user_id,
         identity_id, meta)
    VALUES (p_org, p_app, 'user', holder_user, 'credential', new_credential, 'PasswordChange',
            holder_user, holder.id,
            jsonb_build_object('revoked_credential_id', replaced.id, 'session_id', successor_id));
    WITH locked AS (
        SELECT s.id FROM {{schema}}.sessions s
        WHERE s.user_id = holder_user AND s.org_id = p_org
          AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
          AND s.family_id IS DISTINCT FROM presented.family_id
        FOR UPDATE OF s SKIP LOCKED
    ), revoked AS (
        UPDATE {{schema}}.sessions s SET state = 'Revoked', updated_at = clock_timestamp()
        FROM locked WHERE s.id = locked.id
        RETURNING s.id, s.org_id, s.app_id, s.identity_id
    )
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    SELECT r.org_id, r.app_id, 'user', holder_user, 'session', r.id, 'Revoke',
           clock_timestamp(), holder_user, r.identity_id, '{"reason":"password_change"}'::jsonb
    FROM revoked r;
    PERFORM {{schema}}.revoke_user_delegated_grants(p_org, holder_user, 'password_change');
    RETURN QUERY SELECT 'changed'::text, successor_id, p_org, p_app, holder_user,
                        successor_expiry, holder.state = 'Verified', new_credential;
END
$$;

-- None of these is executable by PUBLIC. Grant EXECUTE on the new functions,
-- and the new tables' privileges, to a serving role that does not own the
-- schema: the account-wide functions now call revoke_user_delegated_grants.
REVOKE ALL ON FUNCTION {{schema}}.delegation_session_binding(bytea, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.delegation_session_holder(uuid, uuid, bytea, bigint, boolean)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.delegation_principal(uuid, uuid, uuid, uuid, uuid, bigint)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.register_delegated_client(
    uuid, uuid, text, text, text[], integer, integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.issue_delegation_code(
    uuid, uuid, bytea, bigint, uuid, text, text, text, text, bytea, bigint, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.revoke_delegated_grant(uuid, text, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.exchange_delegation_code(
    uuid, uuid, bytea, uuid, text, text, text[], text[], bigint, bytea, bytea, bigint, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.refresh_delegated_grant(
    uuid, uuid, bytea, uuid, text, text[], text[], bigint, bytea, bytea, bigint, bigint, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.introspect_delegated_access(
    uuid, uuid, bytea, text, text[], bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.disconnect_delegated_client(uuid, uuid, uuid, uuid, uuid)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.revoke_user_delegated_grants(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.retire_delegated_client(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.sweep_retired_grant(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.sweep_retired_code(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.create_personal_token(
    uuid, uuid, bytea, bigint, text, text, text, bytea, bigint, integer
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.personal_token_live(
    {{schema}}.personal_access_tokens, text[], bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.extend_personal_token(
    uuid, uuid, bytea, bigint, uuid, text[], bytea, bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.revoke_personal_token(uuid, uuid, bytea, bigint, uuid)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.introspect_personal_token(
    uuid, uuid, bytea, text, text[], bigint
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.suspend_account(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.revoke_user_sessions(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.replace_provisioned_password(
    uuid, uuid, text, text, text, text
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.complete_recovery(uuid, uuid, bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.change_password(
    bytea, bytea, uuid, uuid, uuid, text, bigint, bigint, bigint
) FROM PUBLIC;
