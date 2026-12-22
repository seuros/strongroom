-- An operator replaces the password of an account found through its registration.
--
-- An account created through the service API's registrations has neither a
-- provisioning binding for replace_provisioned_password to find nor, when it
-- signs in by email, a username for replace_username_password. Email-only
-- members, and the administrators of an application, had no operator reset at
-- all. The operator names the account by the external_id the application
-- registered it under, the one locator such an account always has.
--
-- The registration binding records the user and the identity it created.
-- Everything after the lookup is replace_username_password's: the same
-- outcomes, the same event, the same recovery-link and delegated sweeps.
-- P1024: no registration binds the external_id in the app, or the account no
-- longer belongs to the org and the app.
CREATE FUNCTION {{schema}}.replace_registered_password(
    p_org uuid, p_app uuid, p_external_id text, p_hash text, p_expected text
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
    SELECT b.user_id INTO holder_user FROM {{schema}}.registration_bindings b
    WHERE b.org_id = p_org AND b.app_id = p_app AND b.external_id = p_external_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1024', MESSAGE = 'unknown registration';
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = holder_user FOR UPDATE OF u;
    -- Under the user row the binding and the identity it records are settled.
    SELECT i.id INTO holder_identity
    FROM {{schema}}.registration_bindings b
    JOIN {{schema}}.identities i ON i.id = b.identity_id AND i.user_id = b.user_id
    WHERE b.org_id = p_org AND b.app_id = p_app AND b.external_id = p_external_id
      AND b.user_id = holder_user
    FOR UPDATE OF i;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1024', MESSAGE = 'unknown registration';
    END IF;
    PERFORM 1 FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = holder_user AND a.org_id = p_org
    FOR SHARE OF a, app, ag;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1024', MESSAGE = 'unknown registration';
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

REVOKE ALL ON FUNCTION {{schema}}.replace_registered_password(uuid, uuid, text, text, text)
    FROM PUBLIC;
