-- A password slot may retain revoked history, but never two active passwords.
-- NULL means account-wide; it is a single scope, not an escape from uniqueness.
CREATE UNIQUE INDEX credentials_active_password_scope_idx
ON {{schema}}.credentials (user_id, identity_id) NULLS NOT DISTINCT
WHERE kind = 'password' AND state = 'Active';

-- Never bind a credential to another user's identity, or promote an
-- identity-bound password into an account-wide password on identity deletion.
ALTER TABLE {{schema}}.identities
    ADD CONSTRAINT identities_id_user_unique UNIQUE (id, user_id);
ALTER TABLE {{schema}}.credentials
    DROP CONSTRAINT credentials_identity_id_fkey,
    ADD CONSTRAINT credentials_identity_user_fkey
        FOREIGN KEY (identity_id, user_id) REFERENCES {{schema}}.identities (id, user_id)
        ON DELETE CASCADE;

-- The credential ID is part of the locked context so upgrades target exactly
-- the credential that was verified, never all of a user's password rows.
DROP FUNCTION {{schema}}.login_context(uuid, uuid, text, text);
CREATE FUNCTION {{schema}}.login_context(
    p_org_id uuid,
    p_app_id uuid,
    p_identity_kind text,
    p_identity_value text
)
RETURNS TABLE (
    user_id uuid,
    account_state text,
    app_grant_state text,
    identity_state text,
    credential_state text,
    credential_hash text,
    app_state text,
    credential_id uuid
)
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
    locked_user_id uuid;
BEGIN
-- Serialize scope selection with credential inserts' user FK key-share locks.
-- A VOLATILE function's next statement takes a fresh READ COMMITTED snapshot:
-- selecting a credential in the same statement as this lock would miss a bound
-- scope inserted by the transaction we just waited for.
SELECT u.id INTO locked_user_id
FROM {{schema}}.identities i
JOIN {{schema}}.users u ON u.id = i.user_id
WHERE i.org_id = p_org_id AND i.kind = p_identity_kind AND i.value = p_identity_value
FOR UPDATE OF u;
IF NOT FOUND THEN
    RETURN;
END IF;

RETURN QUERY
SELECT u.id, a.state, ag.state, i.state, c.state, c.secret_hash, app.state, c.id
FROM {{schema}}.identities i
JOIN {{schema}}.users u ON u.id = i.user_id
JOIN {{schema}}.accounts a ON a.user_id = u.id AND a.org_id = i.org_id
JOIN {{schema}}.apps app ON app.id = p_app_id AND app.org_id = i.org_id
JOIN {{schema}}.app_grants ag ON ag.user_id = u.id AND ag.app_id = app.id
JOIN LATERAL (
    SELECT candidate.id
    FROM {{schema}}.credentials candidate
    WHERE candidate.user_id = u.id AND candidate.kind = 'password'
      AND (candidate.identity_id = i.id OR candidate.identity_id IS NULL)
    -- A bound scope overrides the account-wide scope, even if every bound
    -- credential is revoked. Within that scope prefer its unique active row.
    ORDER BY (candidate.identity_id IS NOT NULL) DESC,
             (candidate.state = 'Active') DESC,
             candidate.updated_at DESC, candidate.id DESC
    LIMIT 1
) chosen ON true
JOIN {{schema}}.credentials c
  ON c.id = chosen.id AND c.user_id = u.id AND c.kind = 'password'
 AND (c.identity_id = i.id OR c.identity_id IS NULL)
WHERE i.org_id = p_org_id AND i.kind = p_identity_kind AND i.value = p_identity_value
  AND u.id = locked_user_id
FOR UPDATE OF i, u, a, app, ag, c;
END;
$$;
