-- Keep credential selection exclusive, without serializing different users
-- through an exclusive app lock during password work. SHARE blocks app-state
-- updates and deletion; KEY SHARE would not block a non-key state update.
CREATE OR REPLACE FUNCTION {{schema}}.login_context(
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
-- Keep this statement separate: the following credential selection must take a
-- fresh READ COMMITTED snapshot after any wait on the user's scope lock.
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
FOR UPDATE OF i, u, a, ag, c
FOR SHARE OF app;
END;
$$;
