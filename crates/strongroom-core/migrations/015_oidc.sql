ALTER TABLE {{schema}}.credentials
    ADD CONSTRAINT credentials_federated_check CHECK (
        kind <> 'federated' OR (identity_id IS NOT NULL AND secret_hash = '')
    );

CREATE UNIQUE INDEX credentials_active_federated_identity_idx
    ON {{schema}}.credentials (identity_id)
    WHERE kind = 'federated' AND state = 'Active';

ALTER TABLE {{schema}}.sessions
    DROP CONSTRAINT sessions_amr_check,
    ADD CONSTRAINT sessions_amr_check CHECK (
        amr IN (ARRAY['pwd'], ARRAY['pwd', 'otp'], ARRAY['pwd', 'recovery'],
                ARRAY['fed'], ARRAY['fed', 'otp'], ARRAY['fed', 'recovery'])
    );

ALTER TABLE {{schema}}.tokens
    RENAME COLUMN mfa_password_id TO mfa_credential_id;

ALTER TABLE {{schema}}.tokens
    DROP CONSTRAINT tokens_kind_check,
    ADD CONSTRAINT tokens_kind_check CHECK (
        kind IN ('verification', 'recovery', 'mfa_challenge', 'oidc_replay')
    ),
    ADD CONSTRAINT tokens_oidc_replay_consumed CHECK (
        kind <> 'oidc_replay' OR state = 'Consumed'
    );

COMMENT ON COLUMN {{schema}}.credentials.secret_hash IS
    'Password or recovery digest; empty placeholder for TOTP and federated credentials.';
COMMENT ON COLUMN {{schema}}.tokens.mfa_credential_id IS
    'Primary credential proved before the MFA challenge, whether password or federated.';
COMMENT ON COLUMN {{schema}}.tokens.token_digest IS
    'Digest of a bearer secret or an OIDC nonce redemption; never a raw token.';
