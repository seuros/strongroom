-- RFC 7009: a client ends its own grant by presenting one of the grant's
-- tokens. Until now only the member (disconnect), the operator (retiring the
-- client) or an account-wide action could end a grant; a client that logs its
-- user out had to leave a live refresh token behind.
--
-- Revocation ends the whole grant, never one token of it: the access token
-- and the refresh token are two halves of one authorization, and RFC 7009
-- lets a server end both when either is presented.

ALTER TABLE {{schema}}.delegated_grants
    DROP CONSTRAINT delegated_grants_revoke_reason_check,
    ADD CONSTRAINT delegated_grants_revoke_reason_check CHECK (revoke_reason IN (
        'member', 'sign_out_all', 'suspension', 'recovery', 'password_change',
        'password_replace', 'refresh_reuse', 'code_replay', 'client_retired', 'client'));

-- Ends the grant `p_digest` belongs to, when the route's namespace holds it
-- and `p_client` is the client it was issued to. `p_refresh` says which kind
-- of token the digest is of: the current access token, or any refresh token
-- of the grant, spent ones included (a client may hold an older one than the
-- newest, and possession of either proves the grant is its own).
--
-- `true` only when a `Granted` grant ended. Everything else is `false` and
-- writes nothing: an unknown token, another namespace's, another client's, a
-- grant already over. The caller answers all of them alike, so the route
-- cannot be used to learn whether a token exists or whose it is.
CREATE FUNCTION {{schema}}.revoke_delegated_token(
    p_org uuid, p_app uuid, p_client uuid, p_digest bytea, p_refresh boolean
)
RETURNS boolean
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found_grant uuid;
    found_user uuid;
    found_client uuid;
    held {{schema}}.delegated_grants%ROWTYPE;
BEGIN
    IF octet_length(p_digest) <> 32 OR p_client IS NULL OR p_refresh IS NULL THEN
        RETURN false;
    END IF;
    -- 1. Unlocked lookup within the namespace.
    IF p_refresh THEN
        SELECT g.id, g.user_id, g.client_id INTO found_grant, found_user, found_client
        FROM {{schema}}.delegated_refresh_tokens t
        JOIN {{schema}}.delegated_grants g ON g.id = t.grant_id
        WHERE t.digest = p_digest AND g.org_id = p_org AND g.app_id = p_app;
    ELSE
        SELECT g.id, g.user_id, g.client_id INTO found_grant, found_user, found_client
        FROM {{schema}}.delegated_grants g
        WHERE g.access_digest = p_digest AND g.org_id = p_org AND g.app_id = p_app;
    END IF;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- 2. Locks in the global order, as a refresh takes them.
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = found_user FOR SHARE OF u;
    PERFORM 1 FROM {{schema}}.delegated_clients c WHERE c.id = found_client FOR SHARE OF c;
    SELECT g.* INTO held FROM {{schema}}.delegated_grants g
    WHERE g.id = found_grant FOR UPDATE OF g;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    -- 3. The token read again: a refresh that won the lock replaced the
    -- access token, and the one presented is no longer the grant's.
    IF p_refresh THEN
        PERFORM 1 FROM {{schema}}.delegated_refresh_tokens t
        WHERE t.digest = p_digest AND t.grant_id = held.id;
        IF NOT FOUND THEN
            RETURN false;
        END IF;
    ELSIF held.access_digest <> p_digest THEN
        RETURN false;
    END IF;
    -- 4. Another client cannot end the grant.
    IF p_client IS DISTINCT FROM held.client_id THEN
        RETURN false;
    END IF;
    RETURN {{schema}}.revoke_delegated_grant(held.id, 'client', 'client', held.client_id);
END
$$;
