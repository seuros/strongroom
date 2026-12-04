-- Password credentials keep their existing NOT NULL hash contract. TOTP
-- credentials use an empty placeholder and store only an AEAD envelope.
ALTER TABLE {{schema}}.credentials
    DROP CONSTRAINT credentials_state_check,
    ADD COLUMN encrypted_secret bytea,
    ADD COLUMN last_used_step bigint,
    ADD CONSTRAINT credentials_state_check CHECK (state IN ('Active', 'Pending', 'Revoked')),
    ADD CONSTRAINT credentials_pending_check CHECK (state <> 'Pending' OR kind = 'totp'),
    ADD CONSTRAINT credentials_mfa_secret_check CHECK (
        CASE WHEN kind = 'totp' THEN
            secret_hash = '' AND encrypted_secret IS NOT NULL
            AND octet_length(encrypted_secret) = 48
            AND (last_used_step IS NULL OR last_used_step >= 0)
            AND (state <> 'Active' OR last_used_step IS NOT NULL)
        ELSE encrypted_secret IS NULL AND last_used_step IS NULL END
    );

CREATE TABLE {{schema}}.mfa_login_locks (
    user_id uuid PRIMARY KEY REFERENCES {{schema}}.users(id) ON DELETE CASCADE,
    failures integer NOT NULL CHECK (failures BETWEEN 1 AND 10),
    expires_at timestamptz NOT NULL,
    strikes integer NOT NULL DEFAULT 0 CHECK (strikes >= 0)
);

COMMENT ON TABLE {{schema}}.mfa_login_locks IS
    'Second-factor failure budget per user, separate from the password budget.';
COMMENT ON COLUMN {{schema}}.mfa_login_locks.failures IS
    'Failures in the current window; 10 locks the user until expires_at.';
COMMENT ON COLUMN {{schema}}.mfa_login_locks.expires_at IS
    'End of the 5-minute window, or of the lock once failures = 10.';
COMMENT ON COLUMN {{schema}}.mfa_login_locks.strikes IS
    'Locks so far; lock n lasts 5 min * 2^(n-1), capped at 24 h. Reset by a successful proof or 24 h idle.';

CREATE UNIQUE INDEX credentials_current_totp_idx ON {{schema}}.credentials (user_id)
    WHERE kind = 'totp' AND state IN ('Pending', 'Active');

-- Existing sessions and other password issuance paths retain the default.
ALTER TABLE {{schema}}.sessions
    ADD COLUMN amr text[] NOT NULL DEFAULT ARRAY['pwd']::text[],
    ADD CONSTRAINT sessions_amr_check CHECK (
        amr IN (ARRAY['pwd'], ARRAY['pwd', 'otp'], ARRAY['pwd', 'recovery'])
    );

ALTER TABLE {{schema}}.tokens
    DROP CONSTRAINT tokens_kind_check,
    ADD COLUMN mfa_password_id uuid REFERENCES {{schema}}.credentials(id) ON DELETE CASCADE,
    ADD COLUMN mfa_failures smallint NOT NULL DEFAULT 0,
    ADD CONSTRAINT tokens_kind_check CHECK (kind IN ('verification', 'recovery', 'mfa_challenge')),
    ADD CONSTRAINT tokens_mfa_check CHECK (
        (kind = 'mfa_challenge') = (mfa_password_id IS NOT NULL)
        AND mfa_failures BETWEEN 0 AND 5
        AND (kind = 'mfa_challenge' OR mfa_failures = 0)
        AND (state <> 'Issued' OR mfa_failures < 5)
    );

-- Rotation holds the predecessor lock and marks it Rotated before inserting
-- its successor. New session families have no rotated predecessor.
CREATE INDEX sessions_rotated_family_idx ON {{schema}}.sessions (family_id, issued_at DESC, id DESC)
    WHERE state = 'Rotated';

CREATE FUNCTION {{schema}}.inherit_session_amr() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    factors text[];
BEGIN
    SELECT s.amr INTO factors FROM {{schema}}.sessions s
    WHERE s.family_id = NEW.family_id AND s.user_id = NEW.user_id
      AND s.org_id = NEW.org_id AND s.app_id = NEW.app_id
      AND s.credential_id = NEW.credential_id AND s.identity_id = NEW.identity_id
      AND s.state = 'Rotated'
    ORDER BY s.issued_at DESC, s.id DESC LIMIT 1;
    IF FOUND THEN
        NEW.amr := factors;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER sessions_inherit_amr BEFORE INSERT ON {{schema}}.sessions
FOR EACH ROW WHEN (NEW.family_id IS NOT NULL AND NEW.family_id <> NEW.id)
EXECUTE FUNCTION {{schema}}.inherit_session_amr();
