ALTER TABLE {{schema}}.credentials
    ADD COLUMN passkey jsonb,
    ADD COLUMN webauthn_id bytea,
    ADD COLUMN sign_count bigint,
    ADD COLUMN backup_eligible boolean,
    ADD COLUMN backup_state boolean,
    ADD COLUMN aaguid uuid,
    ADD COLUMN label text,
    ADD COLUMN discoverable boolean,
    ADD COLUMN last_used_at timestamptz,
    ADD CONSTRAINT credentials_webauthn_check CHECK (
        CASE WHEN kind = 'webauthn' THEN
            identity_id IS NOT NULL AND secret_hash = ''
            AND passkey IS NOT NULL AND jsonb_typeof(passkey) = 'object'
            AND webauthn_id IS NOT NULL AND octet_length(webauthn_id) BETWEEN 1 AND 1023
            AND sign_count IS NOT NULL AND sign_count BETWEEN 0 AND 4294967295
            AND backup_eligible IS NOT NULL AND backup_state IS NOT NULL
            AND (NOT backup_state OR backup_eligible)
            AND label IS NOT NULL AND octet_length(label) BETWEEN 1 AND 128
        ELSE num_nonnulls(passkey, webauthn_id, sign_count, backup_eligible,
                          backup_state, aaguid, label, last_used_at, discoverable) = 0 END
    );
COMMENT ON COLUMN {{schema}}.credentials.discoverable IS
    'Unsigned browser residency hint; false excludes primary login, NULL means unknown.';

CREATE UNIQUE INDEX credentials_webauthn_id_idx
    ON {{schema}}.credentials (webauthn_id) WHERE kind = 'webauthn';

ALTER TABLE {{schema}}.sessions DROP CONSTRAINT sessions_amr_check,
    ADD CONSTRAINT sessions_amr_check CHECK (
        amr IN (ARRAY['pwd'], ARRAY['pwd', 'otp'], ARRAY['pwd', 'recovery'],
                ARRAY['fed'], ARRAY['fed', 'otp'], ARRAY['fed', 'recovery'],
                ARRAY['hwk'], ARRAY['pwd', 'hwk'], ARRAY['fed', 'hwk'])
    );

ALTER TABLE {{schema}}.tokens
    ALTER COLUMN user_id DROP NOT NULL,
    ALTER COLUMN identity_id DROP NOT NULL,
    DROP CONSTRAINT tokens_kind_check,
    ADD COLUMN ceremony_state jsonb,
    ADD COLUMN parent_challenge_id uuid REFERENCES {{schema}}.tokens(id) ON DELETE CASCADE,
    ADD COLUMN step_up_session_id uuid REFERENCES {{schema}}.sessions(id) ON DELETE CASCADE,
    ADD CONSTRAINT tokens_kind_check CHECK (kind IN (
        'verification', 'recovery', 'mfa_challenge', 'oidc_replay',
        'webauthn_registration', 'webauthn_authentication'
    )),
    ADD CONSTRAINT tokens_ceremony_check CHECK (
        CASE WHEN kind IN ('webauthn_registration', 'webauthn_authentication') THEN
            (state = 'Issued') = (ceremony_state IS NOT NULL)
            AND (user_id IS NULL) = (identity_id IS NULL)
            AND (kind <> 'webauthn_registration' OR user_id IS NOT NULL)
        ELSE ceremony_state IS NULL AND user_id IS NOT NULL AND identity_id IS NOT NULL END
    );

ALTER TABLE {{schema}}.tokens ADD CONSTRAINT tokens_parent_challenge_check CHECK (
    num_nonnulls(parent_challenge_id, step_up_session_id) =
      CASE WHEN kind = 'webauthn_authentication' AND user_id IS NOT NULL THEN 1 ELSE 0 END
);

CREATE UNIQUE INDEX tokens_step_up_session_idx ON {{schema}}.tokens (step_up_session_id)
    WHERE step_up_session_id IS NOT NULL;
COMMENT ON COLUMN {{schema}}.tokens.step_up_session_id IS
    'Session that requested this single-use passkey step-up ceremony.';

CREATE INDEX tokens_parent_challenge_idx ON {{schema}}.tokens (parent_challenge_id)
    WHERE parent_challenge_id IS NOT NULL;
CREATE INDEX tokens_webauthn_expiry_idx ON {{schema}}.tokens (app_id, expires_at)
    WHERE kind IN ('webauthn_registration', 'webauthn_authentication');
COMMENT ON COLUMN {{schema}}.tokens.parent_challenge_id IS
    'Exact MFA challenge that a bound WebAuthn assertion may redeem.';

COMMENT ON COLUMN {{schema}}.credentials.passkey IS
    'Library-serialized WebAuthn public credential; never an authenticator private key.';
COMMENT ON COLUMN {{schema}}.credentials.webauthn_id IS
    'Globally unique authenticator credential identifier, retained after revocation.';
COMMENT ON COLUMN {{schema}}.tokens.ceremony_state IS
    'Server-side WebAuthn verification state. Never sent to a client; erased when consumed.';

CREATE FUNCTION {{schema}}.erase_closed_ceremony() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.ceremony_state := NULL;
    RETURN NEW;
END;
$$;

CREATE TRIGGER tokens_erase_closed_ceremony BEFORE UPDATE OF state ON {{schema}}.tokens
FOR EACH ROW WHEN (NEW.state <> 'Issued' AND NEW.ceremony_state IS NOT NULL)
EXECUTE FUNCTION {{schema}}.erase_closed_ceremony();

CREATE FUNCTION {{schema}}.has_other_login(member uuid, organization uuid, excluded uuid)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM {{schema}}.identities i JOIN {{schema}}.credentials c
          ON c.user_id = i.user_id AND (c.identity_id = i.id OR
              (c.kind = 'password' AND c.identity_id IS NULL))
        WHERE i.user_id = member AND i.org_id = organization AND i.state = 'Verified'
          AND c.id <> excluded AND c.state = 'Active'
          AND ((c.kind = 'webauthn' AND c.discoverable IS DISTINCT FROM false)
               OR (i.kind = 'oidc' AND c.kind = 'federated')
               OR (i.kind NOT IN ('oidc', 'webauthn') AND c.kind = 'password'))
    )
$$;
COMMENT ON FUNCTION {{schema}}.has_other_login(uuid, uuid, uuid) IS
    'Whether a verified alternative primary credential remains; caller serializes changes on the user.';
