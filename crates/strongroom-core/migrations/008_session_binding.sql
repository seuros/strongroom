-- Sessions now record what authenticated them (credential, identity) and the
-- token family they belong to, which carries an absolute lifetime. Reads check
-- all of it without taking row locks; only rotation and revocation lock.
--
-- Deploy only with code that records the binding. A session issued before it
-- cannot be checked against a credential, so this revokes the live ones: drain
-- the old binaries first and expect reauthentication.
ALTER TABLE {{schema}}.sessions
    ADD COLUMN credential_id uuid,
    ADD COLUMN identity_id uuid,
    ADD COLUMN family_id uuid,
    ADD COLUMN root_issued_at timestamptz;

-- Attach the volatile defaults after the columns exist: adding a column with a
-- volatile default would rewrite the whole table under an exclusive lock.
ALTER TABLE {{schema}}.sessions
    ALTER COLUMN family_id SET DEFAULT uuidv7(),
    ALTER COLUMN root_issued_at SET DEFAULT clock_timestamp();

WITH retired AS (
    UPDATE {{schema}}.sessions
    SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE state IN ('Issued', 'Rotated')
    RETURNING id, org_id, app_id
)
INSERT INTO {{schema}}.events
    (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, meta)
SELECT org_id, app_id, 'system', 'session', id, 'Revoke', clock_timestamp(),
       '{"reason":"session_binding_migration"}'::jsonb
FROM retired;

-- An issued session must name the credential and identity that authenticated it
-- and the family whose root sets its absolute lifetime.
ALTER TABLE {{schema}}.sessions
    ADD CONSTRAINT sessions_issued_requires_binding
        CHECK (state <> 'Issued' OR (credential_id IS NOT NULL AND identity_id IS NOT NULL
            AND family_id IS NOT NULL AND root_issued_at IS NOT NULL));

-- Family revocation, the expiry sweep and retention deletes each get an index,
-- so none of them degrades into a sequential scan as the table grows.
CREATE INDEX sessions_family_live_idx ON {{schema}}.sessions (family_id)
    WHERE state IN ('Issued', 'Rotated');
CREATE INDEX sessions_live_expiry_idx ON {{schema}}.sessions (expires_at)
    WHERE state IN ('Issued', 'Rotated');
CREATE INDEX sessions_retired_idx ON {{schema}}.sessions (updated_at)
    WHERE state IN ('Revoked', 'Expired');
CREATE INDEX events_at_idx ON {{schema}}.events (at);

-- Refusal work is sized from the most expensive stored bcrypt cost, re-read
-- periodically; this index answers that from one entry instead of a seq scan.
-- Its expression and predicate must stay identical to BCRYPT_INVENTORY_SQL.
CREATE INDEX credentials_bcrypt_cost_idx
    ON {{schema}}.credentials (((substring(secret_hash from 5 for 2))::int) DESC)
    WHERE kind = 'password' AND state = 'Active'
      AND secret_hash ~ '^\$2[aby]\$[0-9]{2}\$';

-- Login reports the identity it resolved, so the session it issues can be bound
-- to it. Credential selection stays byte-for-byte the same in both functions.
DROP FUNCTION {{schema}}.login_snapshot(uuid, uuid, text, text);
CREATE FUNCTION {{schema}}.login_snapshot(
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
    credential_id uuid,
    identity_id uuid
)
LANGUAGE SQL
STABLE
AS $$
SELECT u.id, a.state, ag.state, i.state, c.state, c.secret_hash, app.state, c.id, i.id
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
$$;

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
    credential_id uuid,
    identity_id uuid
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
SELECT u.id, a.state, ag.state, i.state, c.state, c.secret_hash, app.state, c.id, i.id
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
FOR UPDATE OF u, c
FOR SHARE OF i, a, ag, app;
END;
$$;

-- Ending a token family: every live member of it, with one audit event each.
-- Used by logout and by reuse detection, which both already hold the presented
-- session row FOR UPDATE.
CREATE FUNCTION {{schema}}.revoke_session_family(p_family_id uuid)
RETURNS boolean
LANGUAGE SQL
VOLATILE
AS $$
WITH revoked AS (
    UPDATE {{schema}}.sessions
    SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE family_id = p_family_id AND state IN ('Issued', 'Rotated')
    RETURNING id, org_id, app_id, user_id
), logged AS (
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    SELECT org_id, app_id, 'user', user_id, 'session', id, 'Revoke', clock_timestamp()
    FROM revoked
)
SELECT EXISTS (SELECT 1 FROM revoked)
$$;

-- Authentication is a plain read: no row is locked, so concurrent reads never
-- queue behind each other on the shared app row (which `FOR SHARE` turned into
-- a MultiXact). Every state is read at statement time under READ COMMITTED, so
-- a committed suspension, revocation or expiry is visible to the next read; a
-- change that has not committed yet is simply not in effect.
CREATE OR REPLACE FUNCTION {{schema}}.session_context(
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
SELECT s.id, s.org_id, s.app_id, s.user_id, s.state, s.expires_at
FROM {{schema}}.sessions s
JOIN {{schema}}.accounts a ON a.user_id = s.user_id AND a.org_id = s.org_id
JOIN {{schema}}.apps app ON app.id = s.app_id AND app.org_id = s.org_id
JOIN {{schema}}.app_grants ag ON ag.user_id = s.user_id AND ag.app_id = s.app_id
JOIN {{schema}}.credentials c ON c.id = s.credential_id AND c.user_id = s.user_id
JOIN {{schema}}.identities i
  ON i.id = s.identity_id AND i.user_id = s.user_id AND i.org_id = s.org_id
WHERE s.token_digest = p_token_digest AND octet_length(p_token_digest) = 32
  AND s.state = 'Issued' AND s.expires_at > clock_timestamp()
  AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
  AND c.state = 'Active' AND i.state <> 'Disabled'
$$;

-- Logout ends the whole family, not just the presented row: a token that has
-- already been rotated must not be able to report success while its live
-- successor keeps authenticating.
CREATE OR REPLACE FUNCTION {{schema}}.revoke_session(
    p_token_digest bytea
)
RETURNS boolean
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
    family uuid;
BEGIN
    IF octet_length(p_token_digest) <> 32 THEN
        RETURN false;
    END IF;
    SELECT s.family_id INTO family
    FROM {{schema}}.sessions s
    WHERE s.token_digest = p_token_digest
    FOR UPDATE OF s;
    IF NOT FOUND OR family IS NULL THEN
        RETURN false;
    END IF;
    RETURN {{schema}}.revoke_session_family(family);
END;
$$;

-- Rotation keeps the family and its root: the successor expires at the earlier
-- of now + ttl and root + max_lifetime, so a stolen token cannot be rotated
-- forever. Presenting an already-rotated token is reuse of a retired
-- credential: it ends the family instead of issuing anything. A rotation within
-- the minimum interval is refused as `too_soon` with the remaining wait, so
-- repeat calls cannot grow the table one row (and one event) at a time.
DROP FUNCTION {{schema}}.rotate_session(bytea, bytea, bigint);
CREATE FUNCTION {{schema}}.rotate_session(
    p_token_digest bytea,
    p_successor_digest bytea,
    p_ttl_seconds bigint,
    p_max_lifetime_seconds bigint,
    p_min_interval_seconds bigint
)
RETURNS TABLE (
    outcome text,
    session_id uuid,
    org_id uuid,
    app_id uuid,
    user_id uuid,
    expires_at timestamptz,
    retry_after double precision
)
LANGUAGE plpgsql
VOLATILE
AS $$
DECLARE
    presented {{schema}}.sessions%ROWTYPE;
    permitted boolean;
    successor_expiry timestamptz;
    successor_id uuid;
    wait double precision;
BEGIN
    IF octet_length(p_token_digest) <> 32
        OR octet_length(p_successor_digest) <> 32
        OR p_successor_digest = p_token_digest
        OR p_ttl_seconds NOT BETWEEN 1 AND 34560000
        OR p_max_lifetime_seconds NOT BETWEEN p_ttl_seconds AND 34560000
        OR p_min_interval_seconds NOT BETWEEN 0 AND 34560000 THEN
        RETURN;
    END IF;
    -- Lock the presented session alone. READ COMMITTED re-reads the row after
    -- any wait, so what follows sees its committed state, not a pre-wait one.
    SELECT * INTO presented
    FROM {{schema}}.sessions s
    WHERE s.token_digest = p_token_digest
    FOR UPDATE OF s;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF presented.state = 'Rotated' THEN
        PERFORM {{schema}}.revoke_session_family(presented.family_id);
        RETURN;
    END IF;
    IF presented.state <> 'Issued' OR presented.expires_at <= clock_timestamp() THEN
        RETURN;
    END IF;
    -- Access rows are locked FOR SHARE, which blocks a concurrent state change
    -- or deletion until this rotation commits. The credential and identity are
    -- read without locks on purpose: login holds the credential FOR UPDATE
    -- while hashing, and waiting for it here (while holding the session row)
    -- would invert that order and deadlock. A successor issued in that window
    -- authenticates nothing, because every read re-checks both.
    SELECT a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
           AND c.state = 'Active' AND i.state <> 'Disabled'
    INTO permitted
    FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = presented.app_id AND app.org_id = presented.org_id
    JOIN {{schema}}.app_grants ag
      ON ag.user_id = presented.user_id AND ag.app_id = presented.app_id
    JOIN {{schema}}.credentials c
      ON c.id = presented.credential_id AND c.user_id = presented.user_id
    JOIN {{schema}}.identities i
      ON i.id = presented.identity_id AND i.user_id = presented.user_id
     AND i.org_id = presented.org_id
    WHERE a.user_id = presented.user_id AND a.org_id = presented.org_id
    FOR SHARE OF a, app, ag;
    IF NOT FOUND OR NOT permitted THEN
        RETURN;
    END IF;
    successor_expiry := LEAST(
        clock_timestamp() + make_interval(secs => p_ttl_seconds),
        presented.root_issued_at + make_interval(secs => p_max_lifetime_seconds)
    );
    -- The family reached its absolute lifetime: reauthentication only.
    IF successor_expiry <= clock_timestamp() THEN
        RETURN;
    END IF;
    wait := extract(epoch FROM
        presented.issued_at + make_interval(secs => p_min_interval_seconds)
        - clock_timestamp());
    IF wait > 0 THEN
        RETURN QUERY SELECT 'too_soon'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::uuid, NULL::timestamptz, wait;
        RETURN;
    END IF;
    UPDATE {{schema}}.sessions s
    SET state = 'Rotated', updated_at = clock_timestamp()
    WHERE s.id = presented.id AND s.state = 'Issued';
    IF NOT FOUND THEN
        RETURN;
    END IF;
    INSERT INTO {{schema}}.sessions
        (user_id, org_id, app_id, state, token_digest, credential_id, identity_id,
         family_id, root_issued_at, issued_at, expires_at, created_at, updated_at)
    VALUES (presented.user_id, presented.org_id, presented.app_id, 'Issued',
            p_successor_digest, presented.credential_id, presented.identity_id,
            presented.family_id, presented.root_issued_at, clock_timestamp(),
            successor_expiry, clock_timestamp(), clock_timestamp())
    RETURNING id, {{schema}}.sessions.expires_at INTO successor_id, successor_expiry;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    VALUES (presented.org_id, presented.app_id, 'user', presented.user_id, 'session',
            successor_id, 'Rotate', clock_timestamp());
    RETURN QUERY SELECT 'rotated'::text, successor_id, presented.org_id, presented.app_id,
                        presented.user_id, successor_expiry, NULL::double precision;
END;
$$;
