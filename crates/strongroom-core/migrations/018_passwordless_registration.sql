-- Registration without a password, and recovery as the way to a first one.
--
-- A registration may now omit the password: the principal gets its unverified
-- email identity and no password credential, and its receipt no credential.
-- Login finds no credential for the identity and refuses exactly as it refuses
-- an unknown one. The person sets a first password through a recovery link,
-- which still needs a verified identity: verify the address first.
--
-- A first password is set only through the identity on the passwordless
-- registration receipt, while the principal holds no password credential
-- at all, in any state, bound to any identity. Any other
-- principal without a password (federated, passkey-only, or made by hand) is
-- refused as before: a mailbox must not add a password beside an identity
-- provider. So is a principal whose password was revoked, or that has one
-- bound to another identity.

ALTER TABLE {{schema}}.registration_bindings ALTER COLUMN credential_id DROP NOT NULL;
COMMENT ON COLUMN {{schema}}.registration_bindings.credential_id IS
    'Password credential the registration created; NULL for a registration without a password.';
CREATE INDEX registration_passwordless_identity_idx ON {{schema}}.registration_bindings
    (identity_id, user_id, org_id) WHERE credential_id IS NULL;

-- Migration 010's registration; a NULL hash creates no credential. The digest
-- still covers the identity only, so a replay returns the receipt and writes
-- nothing whether or not it carries a password.
CREATE OR REPLACE FUNCTION {{schema}}.register_password_identity(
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
    IF p_hash IS NOT NULL THEN
        INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
            VALUES (new_user, new_identity, 'password', 'Active', p_hash)
            RETURNING id INTO new_credential;
    END IF;
    INSERT INTO {{schema}}.registration_bindings
        (org_id, app_id, external_id, user_id, identity_id, credential_id, request_digest)
        VALUES (p_org, p_app, p_external, new_user, new_identity, new_credential, p_digest);
    -- `credential_id` is null when no password was given.
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id,
         meta)
        VALUES (p_org, p_app, 'service', 'user', new_user, 'Register', new_user, new_identity,
                jsonb_build_object('credential_id', new_credential));
    RETURN QUERY SELECT new_user, new_identity, 'Unverified'::text, true;
END
$$;

-- The one recovery decision over facts the caller has locked: the user row,
-- then (if any) the password credential password_credential selects, whose
-- state is `p_selected_state` (NULL when it selects none). An active one is
-- replaced. A principal with none at all, of any state on any identity, gets
-- a first one only through the identity on its passwordless receipt in the org.
-- Everything else is refused. The caller holds the user row, so no
-- credential is added and no receipt cancelled while it decides.
CREATE FUNCTION {{schema}}.recovery_password_decision(
    p_user uuid, p_org uuid, p_identity uuid, p_selected_state text
)
RETURNS text
LANGUAGE SQL
STABLE
AS $$
SELECT CASE
    WHEN p_selected_state = 'Active' THEN 'replace_active'
    WHEN p_selected_state IS NOT NULL THEN 'refuse'
    WHEN EXISTS (
        SELECT 1 FROM {{schema}}.credentials c
        WHERE c.user_id = p_user AND c.kind = 'password') THEN 'refuse'
    WHEN EXISTS (
        SELECT 1 FROM {{schema}}.registration_bindings b
        WHERE b.identity_id = p_identity AND b.user_id = p_user AND b.org_id = p_org
          AND b.credential_id IS NULL)
        THEN 'set_first'
    ELSE 'refuse'
END
$$;

-- Migration 012's issuing; a passwordless registrant with no password
-- credential at all gets a link too. The account, app and grant are share-locked before the
-- credential, as in 012; the user row, locked first, keeps any credential
-- from being added until the link commits.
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
    current_state text;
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
    INTO permitted
    FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = holder_user AND a.org_id = p_org
    FOR SHARE OF a, app, ag;
    IF NOT FOUND OR NOT permitted THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::timestamptz;
        RETURN;
    END IF;
    SELECT c.state INTO current_state FROM {{schema}}.credentials c
    WHERE c.id = {{schema}}.password_credential(holder_user, target.id)
    FOR SHARE OF c;
    IF {{schema}}.recovery_password_decision(holder_user, p_org, target.id, current_state) = 'refuse' THEN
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

-- Migration 013's completion; for a passwordless registrant with no password
-- credential at all it adds the first one, bound to the identity, and revokes
-- none (`revoked_credential_id` is null on its event). Sessions, other links
-- and delegated grants end exactly as before, except that a first password
-- never skips a session: such a principal has no way to have one, so any it
-- has is locked NOWAIT (lock_not_available, retryable, the link unused)
-- rather than left to a rotation in flight.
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
    decision text;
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
    decision := {{schema}}.recovery_password_decision(holder_user, p_org, holder.id, replaced.state);
    IF decision = 'refuse' THEN
        RETURN QUERY SELECT 'invalid'::text, NULL::uuid, NULL::uuid, NULL::uuid;
        RETURN;
    END IF;
    -- Locks it takes itself are not skipped by the sweep below.
    IF decision = 'set_first' THEN
        PERFORM 1 FROM {{schema}}.sessions s
        WHERE s.user_id = holder_user AND s.org_id = p_org
          AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
        FOR UPDATE OF s NOWAIT;
    END IF;

    UPDATE {{schema}}.tokens t
    SET state = 'Consumed', consumed_at = clock_timestamp(), updated_at = clock_timestamp()
    WHERE t.id = presented.id;
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE t.user_id = holder_user AND t.kind = 'recovery' AND t.state = 'Issued';
    IF decision = 'replace_active' THEN
        UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE c.id = replaced.id;
    END IF;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
    VALUES (holder_user, CASE WHEN decision = 'set_first' THEN holder.id
                              ELSE replaced.identity_id END,
            'password', 'Active', p_hash)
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

-- CREATE OR REPLACE keeps their grants; this says so. The decision is new
-- and private like its callers.
REVOKE ALL ON FUNCTION {{schema}}.recovery_password_decision(uuid, uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.register_password_identity(
    uuid, uuid, text, text, text, text, bytea
) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.issue_recovery_token(uuid, uuid, text, text, bytea, bigint)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.complete_recovery(uuid, uuid, bytea, text) FROM PUBLIC;

-- Both entry points are SECURITY INVOKER. Preserve existing callers across
-- the upgrade without making the helper public or granting table privileges.
DO $$
DECLARE
    caller name;
BEGIN
    FOR caller IN
        SELECT DISTINCT r.rolname
        FROM pg_catalog.pg_proc p
        CROSS JOIN LATERAL pg_catalog.aclexplode(
            COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
        JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
        WHERE p.oid IN (
            '{{schema}}.issue_recovery_token(uuid,uuid,text,text,bytea,bigint)'::regprocedure,
            '{{schema}}.complete_recovery(uuid,uuid,bytea,text)'::regprocedure)
          AND a.privilege_type = 'EXECUTE'
    LOOP
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION {{schema}}.recovery_password_decision(uuid,uuid,uuid,text) TO %I',
            caller);
    END LOOP;
END
$$;
