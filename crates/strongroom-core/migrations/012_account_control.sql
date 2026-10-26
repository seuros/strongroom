-- Account control for the application's server, password replacement that
-- refuses to overwrite a password the kernel took over, and recovery limited
-- to verified identities.
--
-- Lock order, as everywhere since 010: the user row alone, then (in a fresh
-- statement) the account, then tokens and sessions. Unlike recovery, which
-- revokes the credential sessions are bound to, suspension and revocation have
-- nothing permanent behind them: a session a rotation or logout is changing
-- right now would survive them, so every live session is locked NOWAIT and
-- one that is busy refuses the whole operation (lock_not_available, retry).
-- A rotation holds its session row and waits for the user row this holds, so
-- waiting for it instead would deadlock.

-- Suspends the user's account in the org: no login, session, rotation or
-- recovery works until it is reinstated, every live session of the user in
-- the org (in any of its apps) is revoked with an event each, and the user's
-- outstanding verification and recovery links in the org are revoked, so none
-- comes back to life on reinstatement. Membership is the account in the org
-- and the grant in the app, in any state. A disabled account is final.
CREATE FUNCTION {{schema}}.suspend_account(p_org uuid, p_app uuid, p_user uuid)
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
    RETURN QUERY SELECT 'suspended'::text, revoked_count;
END
$$;

-- Lifts a suspension. Nothing else changes: every session and link was
-- revoked when the account was suspended, so the user logs in afresh.
CREATE FUNCTION {{schema}}.reinstate_account(p_org uuid, p_app uuid, p_user uuid)
RETURNS TABLE (outcome text)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    member {{schema}}.accounts%ROWTYPE;
BEGIN
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text;
        RETURN;
    END IF;
    SELECT a.* INTO member FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = p_user AND a.org_id = p_org
    FOR UPDATE OF a;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text;
        RETURN;
    END IF;
    IF member.state = 'Disabled' THEN
        RETURN QUERY SELECT 'account_disabled'::text;
        RETURN;
    END IF;
    IF member.state = 'Active' THEN
        RETURN QUERY SELECT 'already_active'::text;
        RETURN;
    END IF;
    UPDATE {{schema}}.accounts a SET state = 'Active', updated_at = clock_timestamp()
    WHERE a.user_id = p_user AND a.org_id = p_org;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id)
    VALUES (p_org, p_app, 'service', 'user', p_user, 'AccountReinstate', p_user);
    RETURN QUERY SELECT 'reinstated'::text;
END
$$;

-- Ends every live session of the user in the org, in any of its apps, with an
-- event each, whatever state the account is in. Links are left alone: they
-- reach only the mailbox's owner.
CREATE FUNCTION {{schema}}.revoke_user_sessions(p_org uuid, p_app uuid, p_user uuid)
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
    RETURN QUERY SELECT 'revoked'::text, revoked_count;
END
$$;

-- Migration 011's replacement with an optional compare-and-swap: given
-- `p_expected`, the hash the caller believes is current, a credential holding
-- anything else (a login upgraded it, a recovery or password change replaced
-- it) answers `credential_changed` and is left alone. The kernel owns that
-- password now; an older hash from the application must not overwrite it.
-- Hashes are compared by digest, so the comparison's time says nothing about
-- the stored hash. Writing the hash that is already current is `unchanged`,
-- which makes a retry after a lost answer harmless.
CREATE FUNCTION {{schema}}.replace_provisioned_password(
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
    RETURN QUERY SELECT 'replaced'::text, receipt.user_id, receipt.identity_id, new_credential,
                        current_credential;
END
$$;

-- The unconditional five-argument form, kept for 0.3 daemons still draining.
CREATE OR REPLACE FUNCTION {{schema}}.replace_provisioned_password(
    p_org uuid, p_app uuid, p_source text, p_external text, p_hash text
)
RETURNS TABLE (user_id uuid, identity_id uuid, credential_id uuid, revoked_credential_id uuid)
LANGUAGE SQL VOLATILE
AS $$
SELECT r.user_id, r.identity_id, r.credential_id, r.revoked_credential_id
FROM {{schema}}.replace_provisioned_password(p_org, p_app, p_source, p_external, p_hash, NULL) r
$$;

-- Migration 011's issuing, refusing unverified identities. Completing a
-- recovery for one handed its mailbox's owner the principal whoever registered
-- the address had prepared, verified. An unverified identity now answers
-- `unverified` with nothing written: the application cancels that registration
-- and lets the owner register afresh.
CREATE OR REPLACE FUNCTION {{schema}}.issue_recovery_token(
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
    SELECT i.* INTO target FROM {{schema}}.identities i
    WHERE i.org_id = p_org AND i.kind = p_kind AND i.value = p_value
      AND i.user_id = holder_user
    FOR UPDATE OF i;
    IF NOT FOUND OR target.state = 'Disabled' THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::timestamptz;
        RETURN;
    END IF;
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
    IF target.state = 'Unverified' THEN
        RETURN QUERY SELECT 'unverified'::text, NULL::uuid, holder_user, target.id,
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

-- Migration 011's completion for verified identities only: a link issued
-- before this version for an unverified one is `invalid`, as is any link
-- whose identity is no longer verified.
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
    RETURN QUERY SELECT 'recovered'::text, holder_user, holder.id, new_credential;
END
$$;

-- These change principals for the service listener alone; CREATE OR REPLACE
-- keeps the replaced functions' grants, this says so. Grant EXECUTE to a
-- serving role that does not own the schema.
REVOKE ALL ON FUNCTION {{schema}}.suspend_account(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.reinstate_account(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.revoke_user_sessions(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.replace_provisioned_password(
    uuid, uuid, text, text, text, text
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.replace_provisioned_password(uuid, uuid, text, text, text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.issue_recovery_token(uuid, uuid, text, text, bytea, bigint)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.complete_recovery(uuid, uuid, bytea, text) FROM PUBLIC;
