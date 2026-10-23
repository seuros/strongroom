-- PostgreSQL 18 supplies uuidv7() natively. Retire extension-dependent defaults
-- on legacy deployments without changing existing identifiers.
ALTER TABLE {{schema}}.orgs ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE {{schema}}.users ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE {{schema}}.apps ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE {{schema}}.identities ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE {{schema}}.credentials ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE {{schema}}.sessions ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE {{schema}}.tokens ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE {{schema}}.events ALTER COLUMN id SET DEFAULT uuidv7();

-- Session reads and rotations must honor current access, not only the access
-- that existed at login. Keep the stored session state for lifecycle inspection.
CREATE OR REPLACE FUNCTION {{schema}}.session_context(
    p_session_id uuid
)
RETURNS TABLE (
    org_id uuid,
    app_id uuid,
    user_id uuid,
    state text,
    expires_at timestamptz
)
LANGUAGE SQL
VOLATILE
AS $$
SELECT s.org_id, s.app_id, s.user_id, s.state, s.expires_at
FROM {{schema}}.sessions s
JOIN {{schema}}.accounts a ON a.user_id = s.user_id AND a.org_id = s.org_id
JOIN {{schema}}.apps app ON app.id = s.app_id AND app.org_id = s.org_id
JOIN {{schema}}.app_grants ag ON ag.user_id = s.user_id AND ag.app_id = s.app_id
WHERE s.id = p_session_id
  AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
FOR SHARE OF s, a, app, ag
$$;

CREATE OR REPLACE FUNCTION {{schema}}.rotate_session(
    p_session_id uuid,
    p_ttl_seconds bigint
)
RETURNS TABLE (
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    expires_at timestamptz
)
LANGUAGE SQL
VOLATILE
AS $$
WITH authorized AS MATERIALIZED (
    SELECT s.id
    FROM {{schema}}.sessions s
    JOIN {{schema}}.accounts a ON a.user_id = s.user_id AND a.org_id = s.org_id
    JOIN {{schema}}.apps app ON app.id = s.app_id AND app.org_id = s.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = s.user_id AND ag.app_id = s.app_id
    WHERE s.id = p_session_id AND s.state = 'Issued'
      AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
      AND p_ttl_seconds BETWEEN 1 AND 34560000
    -- Lock the session exclusively before checking it again below. Shared
    -- access-row locks serialize this operation with suspension/revocation.
    FOR UPDATE OF s FOR SHARE OF a, app, ag
),
updated AS (
    UPDATE {{schema}}.sessions s
    SET state = 'Rotated', updated_at = clock_timestamp()
    FROM authorized
    -- Use wall-clock time after lock acquisition, not transaction-start now().
    WHERE s.id = authorized.id AND s.state = 'Issued'
      AND s.expires_at > clock_timestamp()
    RETURNING s.org_id, s.app_id, s.user_id
),
inserted AS (
    INSERT INTO {{schema}}.sessions
        (user_id, org_id, app_id, state, issued_at, expires_at, created_at, updated_at)
    SELECT
        user_id, org_id, app_id, 'Issued', clock_timestamp(),
        clock_timestamp() + (p_ttl_seconds * interval '1 second'),
        clock_timestamp(), clock_timestamp()
    FROM updated
    RETURNING id, org_id, app_id, user_id, expires_at
),
event_insert AS (
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Rotate', clock_timestamp()
    FROM inserted
)
SELECT id AS session_id, org_id, app_id, user_id, expires_at
FROM inserted
$$;
