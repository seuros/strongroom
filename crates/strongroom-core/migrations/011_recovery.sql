-- Password recovery links and self-service password change.
--
-- Lock order, as everywhere since 010: the user row alone, then (in a fresh
-- statement) the identity, then shared locks on its account, app and grant,
-- then the credential, then tokens and sessions. Sessions other than the one
-- presented are never waited on: a rotation in flight holds its session row
-- and is about to want a key-share lock on the user row. They are locked SKIP
-- LOCKED and only the rows locked are revoked; a skipped row is one a rotation
-- or a logout is changing right now, and the successor a rotation issues
-- inherits the session's credential, so one issued with the credential the
-- same transaction revokes never authenticates.

-- The feed carries every event but the per-request session noise, so a new
-- account event type needs no index rebuild. Keep this predicate identical to
-- the feed query's and the trigger's. This one rebuild scans events and holds
-- an exclusive lock on the table until the migration commits.
DROP INDEX {{schema}}.events_feed_idx;
CREATE INDEX events_feed_idx ON {{schema}}.events (app_id, xact_id, id)
    WHERE xact_id IS NOT NULL AND event_type NOT IN ('Issue', 'Rotate');
DROP TRIGGER events_notify ON {{schema}}.events;
CREATE TRIGGER events_notify AFTER INSERT ON {{schema}}.events
FOR EACH ROW
WHEN (NEW.app_id IS NOT NULL AND NEW.xact_id IS NOT NULL
      AND NEW.event_type NOT IN ('Issue', 'Rotate')
      AND NEW.app_id::text = ANY (string_to_array(
          coalesce(current_setting('strongroom.notify_apps', true), ''), ',')))
EXECUTE FUNCTION {{schema}}.notify_event();

-- The password credential a login for this identity verifies: one bound to the
-- identity overrides an account-wide one, even when every bound one is revoked.
-- The same selection as login_snapshot and login_context. A plain read, like
-- identity_admitted, so it stays executable by the roles that call its users.
CREATE FUNCTION {{schema}}.password_credential(p_user uuid, p_identity uuid)
RETURNS uuid
LANGUAGE SQL
STABLE
AS $$
SELECT candidate.id
FROM {{schema}}.credentials candidate
WHERE candidate.user_id = p_user AND candidate.kind = 'password'
  AND (candidate.identity_id = p_identity OR candidate.identity_id IS NULL)
ORDER BY (candidate.identity_id IS NOT NULL) DESC,
         (candidate.state = 'Active') DESC,
         candidate.updated_at DESC, candidate.id DESC
LIMIT 1
$$;

-- A recovery link for an identity of the namespace, found by its canonical
-- value: an active account, an active app, a granted app grant, an identity
-- that is not disabled (an unverified one is fine: completing the recovery
-- proves the mailbox) and an active password credential. Issuing revokes the
-- identity's earlier unconsumed recovery links. Anything else is `not_found`,
-- with nothing written: the application answers its own users uniformly.
CREATE FUNCTION {{schema}}.issue_recovery_token(
    p_org uuid, p_app uuid, p_kind text, p_value text, p_digest bytea, p_ttl_seconds bigint
)
RETURNS TABLE (outcome text, token_id uuid, user_id uuid, identity_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder_user uuid;
    target {{schema}}.identities%ROWTYPE;
    permitted boolean;
    new_token uuid;
    expiry timestamptz;
BEGIN
    IF octet_length(p_digest) <> 32 OR p_ttl_seconds NOT BETWEEN 60 AND 86400 THEN
        RAISE EXCEPTION USING ERRCODE = 'P1011', MESSAGE = 'invalid recovery request';
    END IF;
    SELECT i.user_id INTO holder_user FROM {{schema}}.identities i
    WHERE i.org_id = p_org AND i.kind = p_kind AND i.value = p_value;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::timestamptz;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR UPDATE OF u;
    -- Fresh statements after the wait: a cancelled registration, a disabled
    -- identity or a replaced credential is visible from here on.
    SELECT i.* INTO target FROM {{schema}}.identities i
    WHERE i.org_id = p_org AND i.kind = p_kind AND i.value = p_value
      AND i.user_id = holder_user
    FOR UPDATE OF i;
    IF NOT FOUND OR target.state = 'Disabled' THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::timestamptz;
        RETURN;
    END IF;
    -- Shared locks hold the account, grant, app and credential as they are
    -- until the link is committed.
    SELECT a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
           AND c.state = 'Active'
    INTO permitted
    FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    JOIN {{schema}}.credentials c
      ON c.id = {{schema}}.password_credential(holder_user, target.id)
    WHERE a.user_id = holder_user AND a.org_id = p_org
    FOR SHARE OF a, app, ag, c;
    IF NOT FOUND OR NOT permitted THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::timestamptz;
        RETURN;
    END IF;
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE t.identity_id = target.id AND t.kind = 'recovery' AND t.state = 'Issued';
    expiry := clock_timestamp() + make_interval(secs => p_ttl_seconds);
    INSERT INTO {{schema}}.tokens
        (user_id, org_id, app_id, identity_id, kind, state, token_digest, expires_at)
    VALUES (holder_user, p_org, p_app, target.id, 'recovery', 'Issued', p_digest, expiry)
    RETURNING id INTO new_token;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id,
         meta)
    VALUES (p_org, p_app, 'service', 'token', new_token, 'RecoveryIssue', holder_user, target.id,
            jsonb_build_object('expires_at', expiry));
    RETURN QUERY SELECT 'issued'::text, new_token, holder_user, target.id, expiry;
END
$$;

-- Completing a recovery: consume the link once and replace the password with
-- `p_hash`, which the kernel hashed from the new password. The identity's
-- password credential is revoked (ending every session issued with it), every
-- live session of the user in the org, in any of its apps and whatever
-- credential issued it, is revoked with an event each, the user's other
-- recovery links are revoked, and an unverified identity is verified: the link
-- proved the mailbox. Anything refused changes nothing.
CREATE FUNCTION {{schema}}.complete_recovery(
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
    IF NOT FOUND OR presented.state <> 'Issued' OR holder.state = 'Disabled' THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    IF presented.expires_at <= clock_timestamp() THEN
        RETURN QUERY SELECT 'expired'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    -- Shared locks block a suspension, revocation or deletion until this commits.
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
    IF holder.state = 'Unverified' THEN
        UPDATE {{schema}}.identities i SET state = 'Verified', updated_at = clock_timestamp()
        WHERE i.id = holder.id;
        UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE t.identity_id = holder.id AND t.kind = 'verification' AND t.state = 'Issued';
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, subject_type, subject_id, event_type,
             user_id, identity_id)
        VALUES (p_org, p_app, 'link', 'token', presented.id, 'IdentityVerify',
                holder_user, holder.id);
    END IF;
    UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE c.id = replaced.id;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
    VALUES (holder_user, replaced.identity_id, 'password', 'Active', p_hash)
    RETURNING id INTO new_credential;
    -- The actor is the link: whoever presented it, not a logged-in user.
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
    RETURN QUERY SELECT 'recovered'::text, holder_user, holder.id, new_credential;
END
$$;

-- Self-service password change by the holder of a live session, who proved
-- `p_credential`'s password (the one the session was issued with) before this
-- runs. In one transaction: that credential is revoked and a new one holds
-- `p_hash`; the presented session is rotated onto the new credential in its
-- own family, under rotation's absolute-lifetime rule; every other live
-- session family of the user in the org, in any of its apps, is revoked with
-- an event each. Recovery links are left alone: they reach only the mailbox's
-- owner, while a password or a session may be someone else's.
--
-- An unverified identity has no proven owner, so proving its password proves
-- nothing: `identity_unverified`. A session issued with a credential other
-- than the one a login for its identity now verifies: `credential_changed`.
-- No row means the session or its access is no longer valid. Refusals write
-- nothing.
CREATE FUNCTION {{schema}}.change_password(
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
    RETURN QUERY SELECT 'changed'::text, successor_id, p_org, p_app, holder_user,
                        successor_expiry, holder.state = 'Verified', new_credential;
END
$$;

-- Migration 010's replacement, which also revokes the user's recovery links
-- now that they exist, as every other path that sets a password does.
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
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE t.user_id = receipt.user_id AND t.kind = 'recovery' AND t.state = 'Issued';
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, meta,
         user_id, identity_id)
        VALUES (p_org, p_app, 'provisioner', 'credential', new_credential, 'PasswordReplace',
                jsonb_build_object('revoked_credential_id', current_credential),
                receipt.user_id, receipt.identity_id);
    RETURN QUERY SELECT receipt.user_id, receipt.identity_id, new_credential, current_credential;
END
$$;

-- Like 010's, these change principals and are not executable by PUBLIC;
-- CREATE OR REPLACE keeps the replacement's grants, this says so. Grant
-- EXECUTE to a serving role that does not own the schema.
REVOKE ALL ON FUNCTION {{schema}}.replace_provisioned_password(uuid, uuid, text, text, text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.issue_recovery_token(uuid, uuid, text, text, bytea, bigint)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.complete_recovery(uuid, uuid, bytea, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.change_password(
    bytea, bytea, uuid, uuid, uuid, text, bigint, bigint, bigint
) FROM PUBLIC;
