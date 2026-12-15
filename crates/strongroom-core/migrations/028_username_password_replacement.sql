-- An operator replaces the password of the member holding a username.
--
-- A username account has no address a recovery link could go to, and one that
-- registered itself has no provisioning binding for
-- replace_provisioned_password to find. Until now a forgotten password ended
-- such an account. The operator names the member by the username they sign in
-- with, the one locator such an account has.
--
-- Only a live username is a locator: the `Disabled` row a rename leaves behind
-- reserves a former name and never selects anyone. Everything after the lookup
-- is replace_provisioned_password's: the same outcomes, the same event, the
-- same recovery-link and delegated sweeps. P1023: no member of the app holds
-- the username.
CREATE FUNCTION {{schema}}.replace_username_password(
    p_org uuid, p_app uuid, p_username text, p_hash text, p_expected text
)
RETURNS TABLE (
    outcome text, user_id uuid, identity_id uuid, credential_id uuid, revoked_credential_id uuid
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder_user uuid;
    holder_identity uuid;
    current_credential uuid;
    current_hash text;
    new_credential uuid;
BEGIN
    -- Whose row to lock. Read without a lock, then again under the user's.
    SELECT i.user_id INTO holder_user FROM {{schema}}.identities i
    WHERE i.org_id = p_org AND i.kind = 'username' AND i.value = p_username
      AND i.state <> 'Disabled';
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1023', MESSAGE = 'unknown username';
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR UPDATE OF u;
    -- A rename holds the user row: under it the name is theirs or it is not.
    SELECT i.id INTO holder_identity FROM {{schema}}.identities i
    WHERE i.org_id = p_org AND i.kind = 'username' AND i.value = p_username
      AND i.state <> 'Disabled' AND i.user_id = holder_user
    FOR UPDATE OF i;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1023', MESSAGE = 'unknown username';
    END IF;
    PERFORM 1 FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = holder_user AND a.org_id = p_org
    FOR SHARE OF a, app, ag;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1023', MESSAGE = 'unknown username';
    END IF;
    SELECT c.id, c.secret_hash INTO current_credential, current_hash
    FROM {{schema}}.credentials c
    WHERE c.user_id = holder_user AND c.identity_id = holder_identity
      AND c.kind = 'password' AND c.state = 'Active'
    FOR UPDATE OF c;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1004', MESSAGE = 'no active password credential';
    END IF;
    IF current_hash = p_hash THEN
        RETURN QUERY SELECT 'unchanged'::text, holder_user, holder_identity,
                            current_credential, NULL::uuid;
        RETURN;
    END IF;
    IF p_expected IS NOT NULL
        AND sha256(convert_to(current_hash, 'UTF8')) <> sha256(convert_to(p_expected, 'UTF8')) THEN
        RETURN QUERY SELECT 'credential_changed'::text, holder_user, holder_identity,
                            current_credential, NULL::uuid;
        RETURN;
    END IF;
    UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE c.id = current_credential;
    INSERT INTO {{schema}}.credentials (user_id, identity_id, kind, state, secret_hash)
        VALUES (holder_user, holder_identity, 'password', 'Active', p_hash)
        RETURNING id INTO new_credential;
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE t.user_id = holder_user AND t.kind = 'recovery' AND t.state = 'Issued';
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, meta,
         user_id, identity_id)
        VALUES (p_org, p_app, 'provisioner', 'credential', new_credential, 'PasswordReplace',
                jsonb_build_object('revoked_credential_id', current_credential),
                holder_user, holder_identity);
    PERFORM {{schema}}.revoke_user_delegated_grants(p_org, holder_user, 'password_replace');
    RETURN QUERY SELECT 'replaced'::text, holder_user, holder_identity, new_credential,
                        current_credential;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.replace_username_password(uuid, uuid, text, text, text)
    FROM PUBLIC;
