-- The member ends one grant: "sign out this device" on the application's
-- account page. A disconnect ends every grant of a client; an application
-- that keeps one grant per device (the Matrix device model) needs to end one
-- without the others, and a client registered once may hold several.
--
-- Under the disconnect's locks: the user row exclusively, then the client,
-- then the grant. Idempotent without a receipt: the answer is whether a
-- `Granted` grant ended, and a retry finds it already over. An unknown grant,
-- another member's or another namespace's answers `false` and writes nothing.
-- Pending codes are left alone: a code is no grant yet, and ending the client
-- is a disconnect.
CREATE FUNCTION {{schema}}.revoke_member_grant(
    p_org uuid, p_app uuid, p_user uuid, p_grant uuid
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found_client uuid;
    held {{schema}}.delegated_grants%ROWTYPE;
BEGIN
    IF p_user IS NULL OR p_grant IS NULL THEN
        RETURN false;
    END IF;
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- The grant's client cannot change, so an unlocked read names it.
    SELECT g.client_id INTO found_client FROM {{schema}}.delegated_grants g
    WHERE g.id = p_grant AND g.user_id = p_user AND g.org_id = p_org AND g.app_id = p_app;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM 1 FROM {{schema}}.delegated_clients c WHERE c.id = found_client FOR SHARE OF c;
    SELECT g.* INTO held FROM {{schema}}.delegated_grants g
    WHERE g.id = p_grant FOR UPDATE OF g;
    IF NOT FOUND OR held.state <> 'Granted' THEN
        RETURN false;
    END IF;
    RETURN {{schema}}.revoke_delegated_grant(held.id, 'member', 'user', p_user);
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.revoke_member_grant(uuid, uuid, uuid, uuid) FROM PUBLIC;
