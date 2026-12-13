-- Closing an account: the member leaves, for good.
--
-- A closed account is `Disabled`, the state that was already final (no
-- suspension or reinstatement applies to it) and that until now only an
-- operator could set, in SQL. Closing also disables every identity the user
-- has in the org and revokes the credentials bound to them, so nothing can
-- authenticate as the member again.
--
-- The rows stay. An identity keeps its value, which keeps `identities_unique_value`
-- holding it: a closed member's username or address cannot be registered by
-- someone else and mistaken for them. Erasing the value itself is a separate
-- decision this migration does not make.

ALTER TABLE {{schema}}.delegated_grants
    DROP CONSTRAINT delegated_grants_revoke_reason_check,
    ADD CONSTRAINT delegated_grants_revoke_reason_check CHECK (revoke_reason IN (
        'member', 'sign_out_all', 'suspension', 'recovery', 'password_change',
        'password_replace', 'refresh_reuse', 'code_replay', 'client_retired', 'client',
        'account_closed'));
ALTER TABLE {{schema}}.personal_access_tokens
    DROP CONSTRAINT personal_access_tokens_revoke_reason_check,
    ADD CONSTRAINT personal_access_tokens_revoke_reason_check CHECK (revoke_reason IN (
        'member', 'rotated', 'sign_out_all', 'suspension', 'recovery', 'password_change',
        'password_replace', 'account_closed'));

-- 013's account-wide sweep, with the reason a closure gives.
CREATE OR REPLACE FUNCTION {{schema}}.revoke_user_delegated_grants(p_org uuid, p_user uuid, p_reason text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    actor text;
    revoked_count bigint;
BEGIN
    actor := CASE p_reason
        WHEN 'sign_out_all' THEN 'service'
        WHEN 'suspension' THEN 'service'
        WHEN 'account_closed' THEN 'service'
        WHEN 'recovery' THEN 'link'
        WHEN 'password_change' THEN 'user'
        WHEN 'password_replace' THEN 'provisioner'
    END;
    IF actor IS NULL THEN
        RAISE EXCEPTION USING ERRCODE = 'P1022', MESSAGE = 'invalid account-wide revocation';
    END IF;
    WITH locked AS (
        SELECT g.id FROM {{schema}}.delegated_grants g
        WHERE g.user_id = p_user AND g.org_id = p_org AND g.state = 'Granted'
          AND least(greatest(g.access_expires_at, g.refresh_expires_at), g.absolute_expires_at)
              > clock_timestamp()
        ORDER BY g.id
        FOR UPDATE OF g
    ), revoked AS (
        UPDATE {{schema}}.delegated_grants g
        SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = p_reason
        FROM locked WHERE g.id = locked.id AND g.state = 'Granted'
        RETURNING g.id, g.org_id, g.app_id, g.client_id, g.user_id, g.identity_id
    ), logged AS (
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
             user_id, identity_id, meta)
        SELECT r.org_id, r.app_id, actor, CASE WHEN actor = 'user' THEN p_user END, 'grant', r.id,
               'DelegationRevoke', clock_timestamp(), r.user_id, r.identity_id,
               jsonb_build_object('grant_id', r.id, 'client_id', r.client_id,
                                  'user_id', r.user_id, 'reason', p_reason)
        FROM revoked r
    )
    SELECT count(*) INTO revoked_count FROM revoked;
    UPDATE {{schema}}.delegated_codes c SET invalidated_at = clock_timestamp()
    WHERE c.user_id = p_user AND c.org_id = p_org
      AND c.consumed_at IS NULL AND c.invalidated_at IS NULL;
    WITH locked AS (
        SELECT t.id FROM {{schema}}.personal_access_tokens t
        WHERE t.user_id = p_user AND t.org_id = p_org AND t.state = 'Active'
        ORDER BY t.id
        FOR UPDATE OF t
    ), revoked AS (
        UPDATE {{schema}}.personal_access_tokens t
        SET state = 'Revoked', revoked_at = clock_timestamp(), revoke_reason = p_reason
        FROM locked WHERE t.id = locked.id AND t.state = 'Active'
        RETURNING t.id, t.org_id, t.app_id, t.user_id, t.identity_id
    )
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
         user_id, identity_id, meta)
    SELECT r.org_id, r.app_id, actor, CASE WHEN actor = 'user' THEN p_user END,
           'personal_token', r.id, 'PersonalTokenRevoke', clock_timestamp(), r.user_id,
           r.identity_id,
           jsonb_build_object('token_id', r.id, 'user_id', r.user_id, 'reason', p_reason)
    FROM revoked r;
    RETURN revoked_count;
END
$$;

-- Closes the account of a user in the namespace's org, under the locks a
-- suspension takes. In one transaction: the account becomes `Disabled`, the
-- user's identities in the org `Disabled`, the credentials bound to those
-- identities `Revoked`; every live session of the user in the org ends, with
-- a `Revoke` event each; outstanding links are revoked; every delegated
-- grant, pending code and personal token ends (reason `account_closed`); an
-- `AccountClose` event is recorded. Outcomes: `closed`, `already_closed`
-- (the account was `Disabled`: nothing changes), `not_found`.
CREATE FUNCTION {{schema}}.close_account(p_org uuid, p_app uuid, p_user uuid)
RETURNS TABLE (outcome text, revoked_sessions bigint)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    member {{schema}}.accounts%ROWTYPE;
    revoked_count bigint;
BEGIN
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    SELECT a.* INTO member FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = p_user AND a.org_id = p_org
    FOR UPDATE OF a;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, 0::bigint;
        RETURN;
    END IF;
    IF member.state = 'Disabled' THEN
        RETURN QUERY SELECT 'already_closed'::text, 0::bigint;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.sessions s
    WHERE s.user_id = p_user AND s.org_id = p_org
      AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
    FOR UPDATE OF s NOWAIT;

    UPDATE {{schema}}.accounts a SET state = 'Disabled', updated_at = clock_timestamp()
    WHERE a.user_id = p_user AND a.org_id = p_org;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id)
    VALUES (p_org, p_app, 'service', 'user', p_user, 'AccountClose', p_user);
    UPDATE {{schema}}.credentials c SET state = 'Revoked', updated_at = clock_timestamp()
    FROM {{schema}}.identities i
    WHERE i.user_id = p_user AND i.org_id = p_org
      AND c.identity_id = i.id AND c.user_id = p_user AND c.state = 'Active';
    UPDATE {{schema}}.identities i SET state = 'Disabled', updated_at = clock_timestamp()
    WHERE i.user_id = p_user AND i.org_id = p_org AND i.state <> 'Disabled';
    UPDATE {{schema}}.tokens t SET state = 'Revoked', updated_at = clock_timestamp()
    WHERE t.user_id = p_user AND t.org_id = p_org AND t.state = 'Issued';
    WITH revoked AS (
        UPDATE {{schema}}.sessions s SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE s.user_id = p_user AND s.org_id = p_org
          AND s.state IN ('Issued', 'Rotated') AND s.expires_at > clock_timestamp()
        RETURNING s.id, s.org_id, s.app_id, s.identity_id
    ), logged AS (
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
             identity_id, meta)
        SELECT r.org_id, r.app_id, 'service', 'session', r.id, 'Revoke', clock_timestamp(),
               p_user, r.identity_id, '{"reason":"account_closed"}'::jsonb
        FROM revoked r
    )
    SELECT count(*) INTO revoked_count FROM revoked;
    PERFORM {{schema}}.revoke_user_delegated_grants(p_org, p_user, 'account_closed');
    RETURN QUERY SELECT 'closed'::text, revoked_count;
END
$$;
