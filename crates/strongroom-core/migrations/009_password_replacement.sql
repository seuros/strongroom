-- Trusted replacement of an imported principal's password, found through its
-- provisioning receipt alone. The receipt is left as is: replaying the original
-- import still returns it without writing, so its revoked credential stays revoked.
-- Sessions need no write of their own: each one is bound to the credential that
-- issued it, and every read and rotation requires that credential to be Active.
CREATE FUNCTION {{schema}}.replace_provisioned_password(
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
    -- The import's own key: a replacement waits for an in-flight import of the
    -- same binding instead of reporting it unknown.
    PERFORM pg_advisory_xact_lock(hashtextextended(
        jsonb_build_array('strongroom:provision:v1', p_org, p_app, p_source, p_external)::text, 0));
    SELECT b.* INTO receipt FROM {{schema}}.provisioning_bindings b
        WHERE b.org_id = p_org AND b.app_id = p_app
          AND b.source = p_source AND b.external_id = p_external FOR SHARE OF b;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1003', MESSAGE = 'unknown provisioning binding';
    END IF;
    -- Login's order: the user row in its own statement, then the credential in a
    -- fresh snapshot. Locking the credential first deadlocks against a login that
    -- holds the user, since inserting the new credential needs a key-share on it.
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
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, meta)
        VALUES (p_org, p_app, 'provisioner', 'credential', new_credential, 'PasswordReplace',
                jsonb_build_object('revoked_credential_id', current_credential));
    RETURN QUERY SELECT receipt.user_id, receipt.identity_id, new_credential, current_credential;
END
$$;

-- Like the import, this needs the schema owner. Do not grant it to PUBLIC.
REVOKE ALL ON FUNCTION {{schema}}.replace_provisioned_password(uuid, uuid, text, text, text)
    FROM PUBLIC;
