-- Create-only trusted import receipts. RESTRICT deliberately prevents deleting
-- a principal/credential behind a receipt and resurrecting it by replay.
CREATE TABLE {{schema}}.provisioning_bindings (
    org_id uuid NOT NULL REFERENCES {{schema}}.orgs(id) ON DELETE RESTRICT,
    app_id uuid NOT NULL REFERENCES {{schema}}.apps(id) ON DELETE RESTRICT,
    source text NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 64),
    external_id text NOT NULL CHECK (octet_length(external_id) BETWEEN 1 AND 256),
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE RESTRICT,
    identity_id uuid NOT NULL REFERENCES {{schema}}.identities(id) ON DELETE RESTRICT,
    credential_id uuid NOT NULL REFERENCES {{schema}}.credentials(id) ON DELETE RESTRICT,
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (org_id, app_id, source, external_id)
);

-- This is a database-owner operation, not an authentication endpoint. The
-- application validates bounded hash formats/policy before invoking it.
CREATE FUNCTION {{schema}}.provision_password_identity(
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
    -- Serialize exact binding retries, then use a fresh READ COMMITTED statement.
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
        -- Never overwrite current states/hashes, even if login upgraded the hash.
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
        (org_id, app_id, actor_type, subject_type, subject_id, event_type)
        VALUES (p_org, p_app, 'provisioner', 'user', new_user, 'Provision');
    RETURN QUERY SELECT new_user, new_identity, new_credential, true;
END
$$;

-- The CLI/core operation needs the schema owner. Do not grant the helper to PUBLIC.
REVOKE ALL ON FUNCTION {{schema}}.provision_password_identity(
    uuid, uuid, text, text, text, text, text, text, text, text, text, bytea
) FROM PUBLIC;
