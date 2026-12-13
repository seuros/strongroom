-- "Where am I signed in", and "sign that one out": the application's server
-- lists a member's live sessions in its namespace and ends one of them.
--
-- A session family is one sign-in: the row a login issued and every row
-- rotation put in its place. Strongroom keeps no address or user agent for a
-- session, so a family is described by when it was opened, when it was last
-- rotated (if ever), how it authenticated and when it expires. The application marks
-- the member's own by its `session_id`, which `/me` gives it.

-- The live sessions of a user in the namespace's org and app, newest sign-in
-- first, at most 100. Live is `session_context`'s predicate: a session that a
-- lookup would refuse is not listed.
CREATE FUNCTION {{schema}}.list_user_sessions(
    p_org uuid, p_app uuid, p_user uuid, p_grace bigint
)
RETURNS TABLE (
    session_id uuid, family_id uuid, signed_in_at timestamptz, rotated_at timestamptz,
    expires_at timestamptz, amr text[]
)
LANGUAGE SQL VOLATILE
AS $$
SELECT s.id, s.family_id, s.root_issued_at,
       -- A login stamps the row at its transaction's start and the family a
       -- moment later: only a rotation puts the row after the family.
       CASE WHEN s.issued_at > s.root_issued_at THEN s.issued_at END,
       s.expires_at, s.amr
FROM {{schema}}.sessions s
JOIN {{schema}}.accounts a ON a.user_id = s.user_id AND a.org_id = s.org_id
JOIN {{schema}}.apps app ON app.id = s.app_id AND app.org_id = s.org_id
JOIN {{schema}}.app_grants ag ON ag.user_id = s.user_id AND ag.app_id = s.app_id
JOIN {{schema}}.credentials c ON c.id = s.credential_id AND c.user_id = s.user_id
JOIN {{schema}}.identities i
  ON i.id = s.identity_id AND i.user_id = s.user_id AND i.org_id = s.org_id
WHERE s.user_id = p_user AND s.org_id = p_org AND s.app_id = p_app
  AND s.state = 'Issued' AND s.expires_at > clock_timestamp()
  AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
  AND c.state = 'Active'
  AND {{schema}}.identity_admitted(i.state, i.created_at, p_grace)
ORDER BY s.root_issued_at DESC, s.id DESC
LIMIT 100
$$;

-- Ends one session family of a user in the namespace's org and app, with a
-- `Revoke` event per row, under the locks `revoke_user_sessions` takes: a
-- session another request is rotating or logging out at that moment refuses
-- the operation with `lock_not_available`, so the family never survives it.
-- Delegated grants and personal tokens are left alone, as a logout leaves
-- them. An unknown or foreign family ends nothing: `revoked` with a count of
-- zero.
CREATE FUNCTION {{schema}}.revoke_session_family(
    p_org uuid, p_app uuid, p_user uuid, p_family uuid
)
RETURNS TABLE (outcome text, revoked_sessions bigint)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    revoked_count bigint;
BEGIN
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = p_user AND a.org_id = p_org
    FOR SHARE OF a;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.sessions s
    WHERE s.user_id = p_user AND s.org_id = p_org AND s.app_id = p_app
      AND s.family_id = p_family
      AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
    FOR UPDATE OF s NOWAIT;
    WITH revoked AS (
        UPDATE {{schema}}.sessions s SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE s.user_id = p_user AND s.org_id = p_org AND s.app_id = p_app
          AND s.family_id = p_family
          AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
        RETURNING s.id, s.org_id, s.app_id, s.identity_id
    ), logged AS (
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
             identity_id, meta)
        SELECT r.org_id, r.app_id, 'service', 'session', r.id, 'Revoke', clock_timestamp(),
               p_user, r.identity_id, '{"reason":"service"}'::jsonb
        FROM revoked r
    )
    SELECT count(*) INTO revoked_count FROM revoked;
    RETURN QUERY SELECT 'revoked'::text, revoked_count;
END
$$;
