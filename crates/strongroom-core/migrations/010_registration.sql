-- Self-service registration, email verification links, the unverified-login
-- grace policy and the event feed.
--
-- Deploy with 0.2 binaries. session_context(bytea) and the five-argument
-- rotate_session stay as strict wrappers (an unverified identity never
-- authenticates through them) so 0.1 daemons still draining keep answering;
-- a later migration drops them.

-- Verification links live in `tokens`, which has existed since version 1 with
-- no writer. Refuse to reshape rows that no Strongroom version created.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM {{schema}}.tokens) THEN
        RAISE EXCEPTION USING ERRCODE = 'P1010',
            MESSAGE = 'tokens holds rows no Strongroom version wrote: inspect and empty it first';
    END IF;
END
$$;

-- Only a digest is ever stored. `recovery` is reserved: nothing issues it yet.
ALTER TABLE {{schema}}.tokens
    DROP COLUMN secret_hash,
    ADD COLUMN identity_id uuid NOT NULL,
    ADD COLUMN token_digest bytea NOT NULL,
    ADD COLUMN consumed_at timestamptz,
    ALTER COLUMN expires_at SET NOT NULL,
    ADD CONSTRAINT tokens_kind_check CHECK (kind IN ('verification', 'recovery')),
    ADD CONSTRAINT tokens_state_check CHECK (state IN ('Issued', 'Consumed', 'Revoked')),
    ADD CONSTRAINT tokens_token_digest_size CHECK (octet_length(token_digest) = 32),
    ADD CONSTRAINT tokens_consumed_when_consumed
        CHECK ((state = 'Consumed') = (consumed_at IS NOT NULL)),
    ADD CONSTRAINT tokens_identity_user_fkey FOREIGN KEY (identity_id, user_id)
        REFERENCES {{schema}}.identities (id, user_id) ON DELETE CASCADE;
CREATE UNIQUE INDEX tokens_token_digest_idx ON {{schema}}.tokens (token_digest);
CREATE INDEX tokens_issued_idx ON {{schema}}.tokens (identity_id, kind) WHERE state = 'Issued';
CREATE INDEX tokens_expiry_idx ON {{schema}}.tokens (expires_at);

-- Registration receipts, keyed by the application's own external ID. Kept
-- apart from provisioning receipts: those are operator imports keyed by an
-- operator-chosen source, whose digest covers the hash, and the only accounts
-- `strongroom-admin replace-password` may reach. RESTRICT, as there.
CREATE TABLE {{schema}}.registration_bindings (
    org_id uuid NOT NULL REFERENCES {{schema}}.orgs(id) ON DELETE RESTRICT,
    app_id uuid NOT NULL REFERENCES {{schema}}.apps(id) ON DELETE RESTRICT,
    external_id text NOT NULL CHECK (octet_length(external_id) BETWEEN 1 AND 256),
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE RESTRICT,
    identity_id uuid NOT NULL REFERENCES {{schema}}.identities(id) ON DELETE RESTRICT,
    credential_id uuid NOT NULL REFERENCES {{schema}}.credentials(id) ON DELETE RESTRICT,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, app_id, external_id)
);

-- The feed orders events by the transaction that wrote them and only reads
-- transactions older than the oldest still running, so one that started first
-- and commits last is never skipped. The default is attached after the column
-- exists: a volatile default on ADD COLUMN would rewrite the table. Older
-- events keep NULL and stay out of the feed.
ALTER TABLE {{schema}}.events
    ADD COLUMN xact_id xid8,
    ADD COLUMN user_id uuid,
    ADD COLUMN identity_id uuid;
ALTER TABLE {{schema}}.events ALTER COLUMN xact_id SET DEFAULT pg_current_xact_id();
-- Keep this type list identical to the feed query's and the trigger's.
CREATE INDEX events_feed_idx ON {{schema}}.events (app_id, xact_id, id)
    WHERE xact_id IS NOT NULL
      AND event_type IN ('Provision', 'Register', 'RegistrationCancel', 'VerificationIssue',
                         'IdentityVerify', 'PasswordHashUpgrade', 'PasswordReplace', 'Revoke');

-- A wake-up hint for LISTEN strongroom_events, sent at commit by the writing
-- transaction, for the apps the connection opted in (`notify_events`, passed
-- as the `strongroom.notify_apps` setting). NOTIFY serializes the commits of
-- notifying transactions across the whole server, so it stays opt-in. The
-- payload is the app ID: the database has no namespace names.
CREATE FUNCTION {{schema}}.notify_event()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM pg_notify('strongroom_events', NEW.app_id::text);
    RETURN NULL;
END
$$;
CREATE TRIGGER events_notify AFTER INSERT ON {{schema}}.events
FOR EACH ROW
WHEN (NEW.app_id IS NOT NULL AND NEW.xact_id IS NOT NULL
      AND NEW.event_type IN ('Provision', 'Register', 'RegistrationCancel', 'VerificationIssue',
                             'IdentityVerify', 'PasswordHashUpgrade', 'PasswordReplace', 'Revoke')
      AND NEW.app_id::text = ANY (string_to_array(
          coalesce(current_setting('strongroom.notify_apps', true), ''), ',')))
EXECUTE FUNCTION {{schema}}.notify_event();

-- Whether an identity may authenticate: verified, or unverified within the
-- namespace's grace counted from its creation. Disabled never. Login, session
-- reads and rotation all ask this one question.
CREATE FUNCTION {{schema}}.identity_admitted(
    p_state text, p_created_at timestamptz, p_grace_seconds bigint
)
RETURNS boolean
LANGUAGE SQL
VOLATILE
AS $$
SELECT coalesce(p_state = 'Verified'
    OR (p_state = 'Unverified' AND p_grace_seconds > 0
        AND p_created_at + make_interval(secs => p_grace_seconds) > clock_timestamp()), false)
$$;

CREATE FUNCTION {{schema}}.session_context(
    p_token_digest bytea,
    p_unverified_grace_seconds bigint
)
RETURNS TABLE (
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    state text,
    expires_at timestamptz,
    identity_verified boolean
)
LANGUAGE SQL
VOLATILE
AS $$
SELECT s.id, s.org_id, s.app_id, s.user_id, s.state, s.expires_at, i.state = 'Verified'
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
  AND {{schema}}.identity_admitted(i.state, i.created_at, p_unverified_grace_seconds)
$$;

-- The 0.1 entry point, for binaries still draining: no grace.
CREATE OR REPLACE FUNCTION {{schema}}.session_context(
    p_token_digest bytea
)
RETURNS TABLE (
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    state text,
    expires_at timestamptz
)
LANGUAGE SQL
VOLATILE
AS $$
SELECT ctx.session_id, ctx.org_id, ctx.app_id, ctx.user_id, ctx.state, ctx.expires_at
FROM {{schema}}.session_context(p_token_digest, 0) ctx
$$;

-- Migration 008's rotation, with the grace rule and the identity's state in
-- its answer. See 008 for the lock order and the reuse rule.
CREATE FUNCTION {{schema}}.rotate_session(
    p_token_digest bytea,
    p_successor_digest bytea,
    p_ttl_seconds bigint,
    p_max_lifetime_seconds bigint,
    p_min_interval_seconds bigint,
    p_unverified_grace_seconds bigint
)
RETURNS TABLE (
    outcome text,
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    expires_at timestamptz,
    retry_after double precision,
    identity_verified boolean
)
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
    presented {{schema}}.sessions%ROWTYPE;
    permitted boolean;
    verified boolean;
    successor_expiry timestamptz;
    successor_id uuid;
    wait double precision;
BEGIN
    IF octet_length(p_token_digest) <> 32
        OR octet_length(p_successor_digest) <> 32
        OR p_successor_digest = p_token_digest
        OR p_ttl_seconds NOT BETWEEN 1 AND 34560000
        OR p_max_lifetime_seconds NOT BETWEEN p_ttl_seconds AND 34560000
        OR p_min_interval_seconds NOT BETWEEN 0 AND 34560000
        OR p_unverified_grace_seconds NOT BETWEEN 0 AND 31536000 THEN
        RETURN;
    END IF;
    SELECT * INTO presented
    FROM {{schema}}.sessions s
    WHERE s.token_digest = p_token_digest
    FOR UPDATE OF s;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF presented.state = 'Rotated' THEN
        PERFORM {{schema}}.revoke_session_family(presented.family_id);
        RETURN;
    END IF;
    IF presented.state <> 'Issued' OR presented.expires_at <= clock_timestamp() THEN
        RETURN;
    END IF;
    SELECT a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
           AND c.state = 'Active'
           AND {{schema}}.identity_admitted(i.state, i.created_at, p_unverified_grace_seconds),
           i.state = 'Verified'
    INTO permitted, verified
    FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = presented.app_id AND app.org_id = presented.org_id
    JOIN {{schema}}.app_grants ag
      ON ag.user_id = presented.user_id AND ag.app_id = presented.app_id
    JOIN {{schema}}.credentials c
      ON c.id = presented.credential_id AND c.user_id = presented.user_id
    JOIN {{schema}}.identities i
      ON i.id = presented.identity_id AND i.user_id = presented.user_id
     AND i.org_id = presented.org_id
    WHERE a.user_id = presented.user_id AND a.org_id = presented.org_id
    FOR SHARE OF a, app, ag;
    IF NOT FOUND OR NOT permitted THEN
        RETURN;
    END IF;
    successor_expiry := LEAST(
        clock_timestamp() + make_interval(secs => p_ttl_seconds),
        presented.root_issued_at + make_interval(secs => p_max_lifetime_seconds)
    );
    IF successor_expiry <= clock_timestamp() THEN
        RETURN;
    END IF;
    wait := extract(epoch FROM
        presented.issued_at + make_interval(secs => p_min_interval_seconds)
        - clock_timestamp());
    IF wait > 0 THEN
        RETURN QUERY SELECT 'too_soon'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::uuid, NULL::timestamptz, wait, NULL::boolean;
        RETURN;
    END IF;
    UPDATE {{schema}}.sessions s
    SET state = 'Rotated', updated_at = clock_timestamp()
    WHERE s.id = presented.id AND s.state = 'Issued';
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO {{schema}}.sessions
        (user_id, org_id, app_id, state, token_digest, credential_id, identity_id,
         family_id, root_issued_at, issued_at, expires_at, created_at, updated_at)
    VALUES (presented.user_id, presented.org_id, presented.app_id, 'Issued',
            p_successor_digest, presented.credential_id, presented.identity_id,
            presented.family_id, presented.root_issued_at, clock_timestamp(),
            successor_expiry, clock_timestamp(), clock_timestamp())
    RETURNING id, {{schema}}.sessions.expires_at INTO successor_id, successor_expiry;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    VALUES (presented.org_id, presented.app_id, 'user', presented.user_id, 'session',
            successor_id, 'Rotate', clock_timestamp());
    RETURN QUERY SELECT 'rotated'::text, successor_id, presented.org_id, presented.app_id,
                        presented.user_id, successor_expiry, NULL::double precision, verified;
END;
$$;

-- The 0.1 entry point, for binaries still draining: no grace.
CREATE OR REPLACE FUNCTION {{schema}}.rotate_session(
    p_token_digest bytea,
    p_successor_digest bytea,
    p_ttl_seconds bigint,
    p_max_lifetime_seconds bigint,
    p_min_interval_seconds bigint
)
RETURNS TABLE (
    outcome text,
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    expires_at timestamptz,
    retry_after double precision
)
LANGUAGE SQL
VOLATILE
AS $$
SELECT r.outcome, r.session_id, r.org_id, r.app_id, r.user_id, r.expires_at, r.retry_after
FROM {{schema}}.rotate_session(p_token_digest, p_successor_digest, p_ttl_seconds,
                               p_max_lifetime_seconds, p_min_interval_seconds, 0) r
$$;

-- Feed events name their user and identity at write time: sessions and
-- credentials they concern may be pruned or replaced later.
CREATE OR REPLACE FUNCTION {{schema}}.revoke_session_family(p_family_id uuid)
RETURNS boolean
LANGUAGE SQL
VOLATILE
AS $$
WITH revoked AS (
    UPDATE {{schema}}.sessions
    SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE family_id = p_family_id AND state IN ('Issued', 'Rotated')
    RETURNING id, org_id, app_id, user_id, identity_id
), logged AS (
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Revoke', clock_timestamp(),
           user_id, identity_id
    FROM revoked
)
SELECT EXISTS (SELECT 1 FROM revoked)
$$;

-- Migration 006's import, naming the principal on its event.
CREATE OR REPLACE FUNCTION {{schema}}.provision_password_identity(
    p_org uuid, p_app uuid, p_source text, p_external text,
    p_kind text, p_value text, p_account text, p_grant text,
    p_identity text, p_credential text, p_hash text, p_digest bytea
)
RETURNS TABLE (user_id uuid, identity_id uuid, credential_id uuid, created boolean)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    receipt {{schema}}.provisioning_bindings%ROWTYPE;
    new_user uuid;
    new_identity uuid;
    new_credential uuid;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(
        jsonb_build_array('strongroom:provision:v1', p_org, p_app, p_source, p_external)::text, 0));
    PERFORM 1 FROM {{schema}}.apps a
        WHERE a.id = p_app AND a.org_id = p_org FOR SHARE OF a;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1001', MESSAGE = 'invalid provisioning scope';
    END IF;
    SELECT b.* INTO receipt FROM {{schema}}.provisioning_bindings b
        WHERE b.org_id = p_org AND b.app_id = p_app
          AND b.source = p_source AND b.external_id = p_external FOR UPDATE;
    IF FOUND THEN
        IF receipt.request_digest IS DISTINCT FROM p_digest THEN
            RAISE EXCEPTION USING ERRCODE = 'P1002', MESSAGE = 'provisioning binding conflict';
        END IF;
        RETURN QUERY SELECT receipt.user_id, receipt.identity_id, receipt.credential_id, false;
        RETURN;
    END IF;
    INSERT INTO {{schema}}.users DEFAULT VALUES RETURNING id INTO new_user;
    INSERT INTO {{schema}}.accounts (user_id, org_id, state)
        VALUES (new_user, p_org, p_account);
    INSERT INTO {{schema}}.app_grants (user_id, app_id, state)
        VALUES (new_user, p_app, p_grant);
    INSERT INTO {{schema}}.identities (org_id, user_id, kind, value, state)
        VALUES (p_org, new_user, p_kind, p_value, p_identity) RETURNING id INTO new_identity;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
        VALUES (new_user, new_identity, 'password', p_credential, p_hash)
        RETURNING id INTO new_credential;
    INSERT INTO {{schema}}.provisioning_bindings
        (org_id, app_id, source, external_id, user_id, identity_id, credential_id, request_digest)
        VALUES (p_org, p_app, p_source, p_external, new_user, new_identity, new_credential, p_digest);
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id,
         meta)
        VALUES (p_org, p_app, 'provisioner', 'user', new_user, 'Provision', new_user, new_identity,
                jsonb_build_object('credential_id', new_credential));
    RETURN QUERY SELECT new_user, new_identity, new_credential, true;
END
$$;

-- Migration 009's replacement, naming the principal on its event.
CREATE OR REPLACE FUNCTION {{schema}}.replace_provisioned_password(
    p_org uuid, p_app uuid, p_source text, p_external text, p_hash text
)
RETURNS TABLE (user_id uuid, identity_id uuid, credential_id uuid, revoked_credential_id uuid)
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
        RETURN QUERY SELECT receipt.user_id, receipt.identity_id, current_credential, NULL::uuid;
        RETURN;
    END IF;
    UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE c.id = current_credential;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
        VALUES (receipt.user_id, receipt.identity_id, 'password', 'Active', p_hash)
        RETURNING id INTO new_credential;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, meta,
         user_id, identity_id)
        VALUES (p_org, p_app, 'provisioner', 'credential', new_credential, 'PasswordReplace',
                jsonb_build_object('revoked_credential_id', current_credential),
                receipt.user_id, receipt.identity_id);
    RETURN QUERY SELECT receipt.user_id, receipt.identity_id, new_credential, current_credential;
END
$$;

-- Both stay owner operations; CREATE OR REPLACE keeps their grants, this says so.
REVOKE ALL ON FUNCTION {{schema}}.provision_password_identity(
    uuid, uuid, text, text, text, text, text, text, text, text, text, bytea
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.replace_provisioned_password(uuid, uuid, text, text, text)
    FROM PUBLIC;

-- Self-service registration from the service listener. The digest covers the
-- identity, never the password: a replay with the same identity returns the
-- receipt and writes nothing, whatever password it carries. A concurrent
-- registration of the same identity under another external ID loses on the
-- identity's unique index and rolls back whole.
CREATE FUNCTION {{schema}}.register_password_identity(
    p_org uuid, p_app uuid, p_external text, p_kind text, p_value text, p_hash text,
    p_digest bytea
)
RETURNS TABLE (user_id uuid, identity_id uuid, identity_state text, created boolean)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    receipt {{schema}}.registration_bindings%ROWTYPE;
    new_user uuid;
    new_identity uuid;
    new_credential uuid;
BEGIN
    -- Serialize retries of one external ID, then read in a fresh statement.
    PERFORM pg_advisory_xact_lock(hashtextextended(
        jsonb_build_array('strongroom:register:v1', p_org, p_app, p_external)::text, 0));
    PERFORM 1 FROM {{schema}}.apps a
        WHERE a.id = p_app AND a.org_id = p_org FOR SHARE OF a;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1001', MESSAGE = 'invalid registration scope';
    END IF;
    SELECT b.* INTO receipt FROM {{schema}}.registration_bindings b
        WHERE b.org_id = p_org AND b.app_id = p_app AND b.external_id = p_external;
    IF FOUND THEN
        IF receipt.request_digest IS DISTINCT FROM p_digest THEN
            RAISE EXCEPTION USING ERRCODE = 'P1005', MESSAGE = 'registration binding conflict';
        END IF;
        RETURN QUERY SELECT receipt.user_id, receipt.identity_id, i.state, false
            FROM {{schema}}.identities i WHERE i.id = receipt.identity_id;
        RETURN;
    END IF;
    INSERT INTO {{schema}}.users DEFAULT VALUES RETURNING id INTO new_user;
    INSERT INTO {{schema}}.accounts (user_id, org_id, state) VALUES (new_user, p_org, 'Active');
    INSERT INTO {{schema}}.app_grants (user_id, app_id, state)
        VALUES (new_user, p_app, 'Granted');
    INSERT INTO {{schema}}.identities (org_id, user_id, kind, value, state)
        VALUES (p_org, new_user, p_kind, p_value, 'Unverified') RETURNING id INTO new_identity;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
        VALUES (new_user, new_identity, 'password', 'Active', p_hash)
        RETURNING id INTO new_credential;
    INSERT INTO {{schema}}.registration_bindings
        (org_id, app_id, external_id, user_id, identity_id, credential_id, request_digest)
        VALUES (p_org, p_app, p_external, new_user, new_identity, new_credential, p_digest);
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id,
         meta)
        VALUES (p_org, p_app, 'service', 'user', new_user, 'Register', new_user, new_identity,
                jsonb_build_object('credential_id', new_credential));
    RETURN QUERY SELECT new_user, new_identity, 'Unverified'::text, true;
END
$$;

-- A new link for a user's email identity in one namespace, revoking its earlier
-- unconsumed links. Locks in login's order: the user row alone, then (in a
-- fresh statement) the identity, then tokens. Locking the identity first would
-- deadlock against a login that holds the user and waits for the identity,
-- because inserting the token takes a key-share lock on the user.
CREATE FUNCTION {{schema}}.issue_verification_token(
    p_org uuid, p_app uuid, p_user uuid, p_digest bytea, p_ttl_seconds bigint
)
RETURNS TABLE (outcome text, token_id uuid, identity_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    target {{schema}}.identities%ROWTYPE;
    new_token uuid;
    expiry timestamptz;
BEGIN
    IF octet_length(p_digest) <> 32 OR p_ttl_seconds NOT BETWEEN 1 AND 2592000 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1006', MESSAGE = 'invalid verification request';
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    -- Membership is the account in the org and the grant in the app, in any
    -- state: verifying an address grants nothing a login would not re-check.
    SELECT i.* INTO target
    FROM {{schema}}.identities i
    JOIN {{schema}}.accounts a ON a.user_id = i.user_id AND a.org_id = i.org_id
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = i.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = i.user_id AND ag.app_id = app.id
    WHERE i.user_id = p_user AND i.org_id = p_org AND i.kind = 'email'
      AND i.state <> 'Disabled'
    ORDER BY (i.state = 'Unverified') DESC, i.created_at, i.id
    LIMIT 1
    FOR UPDATE OF i;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    IF target.state = 'Verified' THEN
        RETURN QUERY SELECT 'already_verified'::text, NULL::uuid, target.id, NULL::timestamptz;
        RETURN;
    END IF;
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE t.identity_id = target.id AND t.kind = 'verification' AND t.state = 'Issued';
    expiry := clock_timestamp() + make_interval(secs => p_ttl_seconds);
    INSERT INTO {{schema}}.tokens
        (user_id, org_id, app_id, identity_id, kind, state, token_digest, expires_at)
    VALUES (p_user, p_org, p_app, target.id, 'verification', 'Issued', p_digest, expiry)
    RETURNING id INTO new_token;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id,
         meta)
    VALUES (p_org, p_app, 'service', 'token', new_token, 'VerificationIssue', p_user, target.id,
            jsonb_build_object('expires_at', expiry));
    RETURN QUERY SELECT 'issued'::text, new_token, target.id, expiry;
END
$$;

-- Confirming a link: consume it once, verify its identity. The same lock order
-- as issuing: the user, then the identity, then the token. A link already
-- consumed whose identity is verified answers `already_verified`, so a person
-- who confirms twice is told the truth. Anything refused changes nothing.
CREATE FUNCTION {{schema}}.consume_verification_token(
    p_org uuid, p_app uuid, p_digest bytea
)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder_id uuid;
    holder_user uuid;
    holder {{schema}}.identities%ROWTYPE;
    presented {{schema}}.tokens%ROWTYPE;
BEGIN
    IF octet_length(p_digest) <> 32 THEN
        RETURN QUERY SELECT 'invalid'::text;
        RETURN;
    END IF;
    SELECT t.identity_id, t.user_id INTO holder_id, holder_user FROM {{schema}}.tokens t
    WHERE t.token_digest = p_digest AND t.kind = 'verification'
      AND t.org_id = p_org AND t.app_id = p_app;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid'::text;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR UPDATE OF u;
    -- Fresh statements after each wait: a concurrent issue's revocation, or a
    -- cancelled registration, is visible from here on.
    SELECT i.* INTO holder FROM {{schema}}.identities i
    WHERE i.id = holder_id AND i.user_id = holder_user FOR UPDATE OF i;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid'::text;
        RETURN;
    END IF;
    SELECT t.* INTO presented FROM {{schema}}.tokens t
    WHERE t.token_digest = p_digest AND t.identity_id = holder.id FOR UPDATE OF t;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid'::text;
        RETURN;
    END IF;
    IF presented.state = 'Consumed' THEN
        RETURN QUERY SELECT CASE WHEN holder.state = 'Verified'
                                 THEN 'already_verified' ELSE 'invalid' END::text;
        RETURN;
    END IF;
    IF presented.state <> 'Issued' OR holder.state = 'Disabled' THEN
        RETURN QUERY SELECT 'invalid'::text;
        RETURN;
    END IF;
    IF presented.expires_at <= clock_timestamp() THEN
        RETURN QUERY SELECT 'expired'::text;
        RETURN;
    END IF;
    UPDATE {{schema}}.tokens t
    SET state = 'Consumed', consumed_at = clock_timestamp(), updated_at = clock_timestamp()
    WHERE t.id = presented.id;
    IF holder.state = 'Unverified' THEN
        UPDATE {{schema}}.identities i SET state = 'Verified', updated_at = clock_timestamp()
        WHERE i.id = holder.id;
        -- The actor is the link: whoever presented it, not a logged-in user.
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, subject_type, subject_id, event_type,
             user_id, identity_id)
        VALUES (presented.org_id, presented.app_id, 'link', 'token', presented.id,
                'IdentityVerify', holder.user_id, holder.id);
    END IF;
    RETURN QUERY SELECT 'verified'::text;
END
$$;

-- The application withdraws a registration whose address was never verified,
-- such as a squatted one: the principal it created goes, with its identity,
-- credential, links, sessions and receipt; the events stay. Lock order is the
-- registration's key, then the user, then the identity, as everywhere else. A
-- rotation in flight holds a session row and is about to want the user row:
-- the NOWAIT check refuses (lock_not_available, retryable) instead of waiting
-- into a deadlock.
CREATE FUNCTION {{schema}}.cancel_registration(p_org uuid, p_app uuid, p_external text)
RETURNS TABLE (outcome text, user_id uuid, identity_id uuid)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    receipt {{schema}}.registration_bindings%ROWTYPE;
    holder_state text;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(
        jsonb_build_array('strongroom:register:v1', p_org, p_app, p_external)::text, 0));
    SELECT b.* INTO receipt FROM {{schema}}.registration_bindings b
        WHERE b.org_id = p_org AND b.app_id = p_app AND b.external_id = p_external;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = receipt.user_id FOR UPDATE OF u;
    SELECT i.state INTO holder_state FROM {{schema}}.identities i
        WHERE i.id = receipt.identity_id FOR UPDATE OF i;
    IF holder_state = 'Verified' THEN
        RETURN QUERY SELECT 'already_verified'::text, receipt.user_id, receipt.identity_id;
        RETURN;
    END IF;
    IF holder_state IS DISTINCT FROM 'Unverified' THEN
        RETURN QUERY SELECT 'identity_disabled'::text, receipt.user_id, receipt.identity_id;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.sessions s WHERE s.user_id = receipt.user_id
        FOR UPDATE OF s NOWAIT;
    DELETE FROM {{schema}}.registration_bindings b
        WHERE b.org_id = p_org AND b.app_id = p_app AND b.external_id = p_external;
    DELETE FROM {{schema}}.users u WHERE u.id = receipt.user_id;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id)
        VALUES (p_org, p_app, 'service', 'user', receipt.user_id, 'RegistrationCancel',
                receipt.user_id, receipt.identity_id);
    RETURN QUERY SELECT 'cancelled'::text, receipt.user_id, receipt.identity_id;
END
$$;

-- Like the import and the replacement, these change principals for the service
-- listener alone. Grant EXECUTE to a serving role that does not own the schema.
REVOKE ALL ON FUNCTION {{schema}}.register_password_identity(
    uuid, uuid, text, text, text, text, bytea
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.issue_verification_token(uuid, uuid, uuid, bytea, bigint)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.consume_verification_token(uuid, uuid, bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.cancel_registration(uuid, uuid, text) FROM PUBLIC;
