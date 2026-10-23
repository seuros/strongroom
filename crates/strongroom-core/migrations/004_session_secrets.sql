-- Deploy only with token-aware core/HTTP code. This revokes UUID-only sessions.
-- Drain UUID-bearer daemons first. The migrator must execute the whole file
-- and its ledger entry in one transaction.
ALTER TABLE {{schema}}.sessions ADD COLUMN token_digest bytea;

-- UUID-only sessions cannot be upgraded into secret-bearing credentials.
-- Preserve history and require reauthentication, never derive a secret.
WITH retired AS (
    UPDATE {{schema}}.sessions
    SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE state IN ('Issued', 'Rotated')
    RETURNING id, org_id, app_id
)
INSERT INTO {{schema}}.events
    (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, meta)
SELECT org_id, app_id, 'system', 'session', id, 'Revoke', clock_timestamp(),
       '{"reason":"session_secret_migration"}'::jsonb
FROM retired;

ALTER TABLE {{schema}}.sessions
    ADD CONSTRAINT sessions_token_digest_size
        CHECK (token_digest IS NULL OR octet_length(token_digest) = 32),
    ADD CONSTRAINT sessions_issued_requires_token
        CHECK (state <> 'Issued' OR token_digest IS NOT NULL);

-- Retain digests on retired rows too: rotation must not reuse an old secret.
CREATE UNIQUE INDEX sessions_token_digest_idx
ON {{schema}}.sessions (token_digest)
WHERE token_digest IS NOT NULL;

DROP FUNCTION {{schema}}.session_context(uuid);
DROP FUNCTION {{schema}}.rotate_session(uuid, bigint);

CREATE FUNCTION {{schema}}.session_context(
    p_token_digest bytea
)
RETURNS TABLE (
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    state text,
    expires_at timestamptz
)
LANGUAGE SQL
VOLATILE
AS $$
WITH authorized AS MATERIALIZED (
    SELECT s.id, s.org_id, s.app_id, s.user_id, s.state, s.expires_at
    FROM {{schema}}.sessions s
    JOIN {{schema}}.accounts a ON a.user_id = s.user_id AND a.org_id = s.org_id
    JOIN {{schema}}.apps app ON app.id = s.app_id AND app.org_id = s.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = s.user_id AND ag.app_id = s.app_id
    WHERE s.token_digest = p_token_digest AND octet_length(p_token_digest) = 32
      AND s.state = 'Issued'
      AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
    FOR SHARE OF s, a, app, ag
)
-- Check wall-clock expiry after the session/access locks have been acquired.
SELECT id AS session_id, org_id, app_id, user_id, state, expires_at
FROM authorized
WHERE expires_at > clock_timestamp()
$$;

CREATE FUNCTION {{schema}}.rotate_session(
    p_token_digest bytea,
    p_successor_digest bytea,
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
    WHERE s.token_digest = p_token_digest AND s.state = 'Issued'
      AND octet_length(p_token_digest) = 32
      AND octet_length(p_successor_digest) = 32
      AND p_successor_digest <> p_token_digest
      AND p_ttl_seconds BETWEEN 1 AND 34560000
      AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
    FOR UPDATE OF s FOR SHARE OF a, app, ag
), updated AS (
    UPDATE {{schema}}.sessions s
    SET state = 'Rotated', updated_at = clock_timestamp()
    FROM authorized
    WHERE s.id = authorized.id AND s.token_digest = p_token_digest
      AND s.state = 'Issued' AND s.expires_at > clock_timestamp()
    RETURNING s.org_id, s.app_id, s.user_id
), inserted AS (
    INSERT INTO {{schema}}.sessions
        (user_id, org_id, app_id, state, token_digest,
         issued_at, expires_at, created_at, updated_at)
    SELECT user_id, org_id, app_id, 'Issued', p_successor_digest,
           clock_timestamp(), clock_timestamp() + (p_ttl_seconds * interval '1 second'),
           clock_timestamp(), clock_timestamp()
    FROM updated
    RETURNING id, org_id, app_id, user_id, expires_at
), logged AS (
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Rotate', clock_timestamp()
    FROM inserted
)
SELECT id AS session_id, org_id, app_id, user_id, expires_at
FROM inserted
$$;

CREATE FUNCTION {{schema}}.revoke_session(
    p_token_digest bytea
)
RETURNS boolean
LANGUAGE SQL
VOLATILE
AS $$
WITH revoked AS (
    UPDATE {{schema}}.sessions
    SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE token_digest = p_token_digest AND octet_length(p_token_digest) = 32
      AND state IN ('Issued', 'Rotated')
    RETURNING id, org_id, app_id, user_id
), logged AS (
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Revoke', clock_timestamp()
    FROM revoked
)
SELECT EXISTS (SELECT 1 FROM revoked)
$$;
