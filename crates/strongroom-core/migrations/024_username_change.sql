-- A member changes their username.
--
-- The identity row keeps its ID and takes the new value, so every session,
-- credential, grant and token bound to it goes on working: a rename is not a
-- new identity. The name left behind is not released. A `Disabled` identity
-- row holds it for the same user, and `identities_unique_value` then refuses
-- it to everyone else: nobody can take a member's former name and be mistaken
-- for them. The member can take it back, which moves the reservation to the
-- name they leave.

-- Outcomes: `changed`; `unchanged` (it is their name already); `not_found`
-- (no such user in the namespace); `account_inactive` (suspended or closed);
-- `no_username` (the user has no live username identity in the org, as an
-- email-only member); `identity_taken` (another user holds the name, live or
-- reserved); `invalid_username`.
CREATE FUNCTION {{schema}}.change_username(p_org uuid, p_app uuid, p_user uuid, p_value text)
RETURNS TABLE (outcome text, identity_id uuid)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    member {{schema}}.accounts%ROWTYPE;
    current {{schema}}.identities%ROWTYPE;
    holder {{schema}}.identities%ROWTYPE;
BEGIN
    IF p_value IS NULL OR p_value COLLATE "C" !~ '^[a-z0-9][a-z0-9_-]{2,31}$' THEN
        RETURN QUERY SELECT 'invalid_username'::text, NULL::uuid;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid;
        RETURN;
    END IF;
    SELECT a.* INTO member FROM {{schema}}.accounts a
    JOIN {{schema}}.apps app ON app.id = p_app AND app.org_id = a.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = a.user_id AND ag.app_id = app.id
    WHERE a.user_id = p_user AND a.org_id = p_org
    FOR SHARE OF a;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'not_found'::text, NULL::uuid;
        RETURN;
    END IF;
    IF member.state <> 'Active' THEN
        RETURN QUERY SELECT 'account_inactive'::text, NULL::uuid;
        RETURN;
    END IF;
    SELECT i.* INTO current FROM {{schema}}.identities i
    WHERE i.user_id = p_user AND i.org_id = p_org AND i.kind = 'username'
      AND i.state <> 'Disabled'
    FOR UPDATE OF i;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'no_username'::text, NULL::uuid;
        RETURN;
    END IF;
    IF current.value = p_value THEN
        RETURN QUERY SELECT 'unchanged'::text, current.id;
        RETURN;
    END IF;
    SELECT i.* INTO holder FROM {{schema}}.identities i
    WHERE i.org_id = p_org AND i.kind = 'username' AND i.value = p_value
    FOR UPDATE OF i;
    IF FOUND THEN
        IF holder.user_id <> p_user THEN
            RETURN QUERY SELECT 'identity_taken'::text, NULL::uuid;
            RETURN;
        END IF;
        -- Their own former name: the reservation moves to the name they leave.
        -- A reservation never had a session, credential or grant of its own.
        DELETE FROM {{schema}}.identities i WHERE i.id = holder.id;
    END IF;
    BEGIN
        UPDATE {{schema}}.identities i SET value = p_value, updated_at = clock_timestamp()
        WHERE i.id = current.id;
    EXCEPTION WHEN unique_violation THEN
        -- Someone registered the name between the lookup and the update.
        RETURN QUERY SELECT 'identity_taken'::text, NULL::uuid;
        RETURN;
    END;
    INSERT INTO {{schema}}.identities (org_id, user_id, kind, value, state)
    VALUES (p_org, p_user, 'username', current.value, 'Disabled');
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, user_id, identity_id,
         meta)
    VALUES (p_org, p_app, 'service', 'identity', current.id, 'IdentityChange', p_user,
            current.id, '{"kind":"username"}'::jsonb);
    RETURN QUERY SELECT 'changed'::text, current.id;
END
$$;
