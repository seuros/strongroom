-- Registration under a username, for namespaces that opt in.
--
-- A username is a name its holder chose: there is no address to send a link
-- to, so nothing can verify it and nothing needs to. Its identity is created
-- `Verified`, as provisioning creates them. Created `Unverified` it would stop
-- logging in when the namespace's grace ends, with no way to ever leave that
-- state.
--
-- A username is registered with a password or not at all: recovery sets a
-- first password only for a verified email identity, so a username without
-- one could never log in.
--
-- Every other kind is registered exactly as before.

-- Migration 018's registration; a `username` identity is `Verified` and needs
-- a hash.
CREATE OR REPLACE FUNCTION {{schema}}.register_password_identity(
    p_org uuid, p_app uuid, p_external text, p_kind text, p_value text, p_hash text,
    p_digest bytea
)
RETURNS TABLE (user_id uuid, identity_id uuid, identity_state text, created boolean)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    receipt {{schema}}.registration_bindings%ROWTYPE;
    initial_state text := CASE WHEN p_kind = 'username' THEN 'Verified' ELSE 'Unverified' END;
    new_user uuid;
    new_identity uuid;
    new_credential uuid;
BEGIN
    IF p_kind = 'username' AND (NULLIF(p_hash, '') IS NULL OR p_value IS NULL OR
            p_value COLLATE "C" !~ '^[a-z0-9][a-z0-9_-]{2,31}$') THEN
        RAISE EXCEPTION USING ERRCODE = 'P1013',
            MESSAGE = 'invalid username registration';
    END IF;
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
        VALUES (p_org, new_user, p_kind, p_value, initial_state) RETURNING id INTO new_identity;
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
    RETURN QUERY SELECT new_user, new_identity, initial_state, true;
END
$$;

-- CREATE OR REPLACE keeps its grants; this says so.
REVOKE ALL ON FUNCTION {{schema}}.register_password_identity(
    uuid, uuid, text, text, text, text, bytea
) FROM PUBLIC;
