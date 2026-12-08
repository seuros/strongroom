ALTER TABLE {{schema}}.sessions ADD COLUMN factor_credential_id uuid;
COMMENT ON COLUMN {{schema}}.sessions.factor_credential_id IS
    'Credential that answered the second-factor prompt (TOTP or passkey); revoking it ends the session. NULL before 0.11 and for recovery codes.';

CREATE INDEX sessions_factor_credential_idx ON {{schema}}.sessions (factor_credential_id)
    WHERE factor_credential_id IS NOT NULL;

CREATE OR REPLACE FUNCTION {{schema}}.inherit_session_amr() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    factors text[];
    factor uuid;
BEGIN
    SELECT s.amr, s.factor_credential_id INTO factors, factor FROM {{schema}}.sessions s
    WHERE s.family_id = NEW.family_id AND s.user_id = NEW.user_id
      AND s.org_id = NEW.org_id AND s.app_id = NEW.app_id
      AND s.credential_id = NEW.credential_id AND s.identity_id = NEW.identity_id
      AND s.state = 'Rotated'
    ORDER BY s.issued_at DESC, s.id DESC LIMIT 1;
    IF FOUND THEN
        NEW.amr := factors;
        NEW.factor_credential_id := factor;
    END IF;
    RETURN NEW;
END;
$$;
COMMENT ON FUNCTION {{schema}}.inherit_session_amr() IS
    'Copies amr and factor_credential_id from the rotated predecessor onto its successor.';
