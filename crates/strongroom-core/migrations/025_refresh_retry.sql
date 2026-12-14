-- Refresh retry: a client whose refresh response was lost may present the
-- refresh token it just spent again, and get a new pair, while the pair it
-- never received is still unused. RFC 6749 leaves this open; the Matrix
-- Client-Server API makes it a MUST ("the old refresh token remains valid
-- until the new access token or refresh token is used").
--
-- Reuse detection stays: the retry is admitted only for the immediate
-- predecessor of the grant's unspent token, only while neither half of the
-- pair issued in its place has been used, and only within the namespace's
-- `refresh_retry_grace_seconds` of the original spend (zero, the default,
-- turns retries off). The pair a retry replaces is spent with no successor:
-- presenting it later is reuse and ends the grant, so a stolen token racing
-- the client still ends in a revoked grant once both have shown up.
--
-- A retry adds a row to the history like any refresh, so retries of one grant
-- are held to the minimum interval between themselves: the first follows the
-- refresh it redoes at once, the next waits. The history a grant can retain is
-- then twice what refreshes alone leave, which the configuration checks.

-- The token a refresh issued in place of this one; NULL while unspent, for
-- rows spent before this migration, and for a pair a retry replaced.
ALTER TABLE {{schema}}.delegated_refresh_tokens
    ADD COLUMN successor_digest bytea CHECK (octet_length(successor_digest) = 32);

-- First introspection of the current access token; NULL until it is used.
-- Every refresh resets it with the access token it issues.
ALTER TABLE {{schema}}.delegated_grants ADD COLUMN access_used_at timestamptz;

-- The grant's last admitted retry; NULL until one happens.
ALTER TABLE {{schema}}.delegated_grants ADD COLUMN retried_at timestamptz;

-- The refresh state machine of 013 with step 5 admitting a retry:
-- 5r. a spent token is a retry when `p_retry_grace_seconds` > 0, the grant is
--     Granted, the token's successor is the grant's unspent token, the access
--     token issued with it was never introspected, and the token was spent
--     less than the grace ago. A retry is not held to 6b's interval since
--     the refresh it redoes, only to the same interval since the grant's
--     previous retry (`too_soon`, nothing changed), so retries add at most
--     as many rows as refreshes do. It then passes 6, 7 and 6c like any
--     refresh, and at 8 spends the unused successor with no successor of its
--     own, points the presented token at the new one and keeps its original
--     spend time, so retries cannot extend the window.
-- Any other spent token is reuse, as before.
CREATE FUNCTION {{schema}}.refresh_delegated_grant(
    p_org uuid, p_app uuid, p_refresh_digest bytea, p_client uuid, p_scope text,
    p_requested_resources text[], p_resources text[], p_grace bigint, p_access_digest bytea,
    p_successor_digest bytea, p_access_ttl_seconds bigint, p_refresh_ttl_seconds bigint,
    p_min_interval_seconds bigint, p_retry_grace_seconds bigint
)
RETURNS TABLE (
    outcome text, grant_id uuid, user_id uuid, client_id uuid, resource text, scope text,
    access_expires_at timestamptz, refresh_expires_at timestamptz,
    retry_after double precision
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found_grant uuid;
    found_user uuid;
    found_client uuid;
    held {{schema}}.delegated_grants%ROWTYPE;
    presented {{schema}}.delegated_refresh_tokens%ROWTYPE;
    now_at timestamptz;
    wait double precision;
    retrying boolean := false;
    granted_scope text;
    access_expiry timestamptz;
    refresh_expiry timestamptz;
BEGIN
    IF octet_length(p_refresh_digest) <> 32 OR octet_length(p_access_digest) <> 32
        OR octet_length(p_successor_digest) <> 32 OR p_access_digest = p_successor_digest
        OR p_successor_digest = p_refresh_digest
        OR p_requested_resources IS NULL OR p_resources IS NULL
        OR p_access_ttl_seconds NOT BETWEEN 60 AND 86400
        OR p_refresh_ttl_seconds NOT BETWEEN 86400 AND 34560000
        OR p_min_interval_seconds NOT BETWEEN 1 AND 3600
        OR p_retry_grace_seconds IS NULL
        OR p_retry_grace_seconds NOT BETWEEN 0 AND p_refresh_ttl_seconds THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid delegation refresh';
    END IF;
    -- 1. Unlocked lookup within the namespace.
    SELECT t.grant_id, g.user_id, g.client_id INTO found_grant, found_user, found_client
    FROM {{schema}}.delegated_refresh_tokens t
    JOIN {{schema}}.delegated_grants g ON g.id = t.grant_id
    WHERE t.digest = p_refresh_digest AND g.org_id = p_org AND g.app_id = p_app;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 2. Locks in the global order, then the token read again.
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = found_user FOR SHARE OF u;
    PERFORM 1 FROM {{schema}}.delegated_clients c WHERE c.id = found_client FOR SHARE OF c;
    SELECT g.* INTO held FROM {{schema}}.delegated_grants g
    WHERE g.id = found_grant FOR UPDATE OF g;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    SELECT t.* INTO presented FROM {{schema}}.delegated_refresh_tokens t
    WHERE t.digest = p_refresh_digest FOR UPDATE OF t;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    IF presented.grant_id <> held.id THEN
        RETURN QUERY SELECT 'retry'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    now_at := clock_timestamp();
    -- 3. Another client cannot affect the grant.
    IF p_client IS DISTINCT FROM held.client_id THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 4. Another or several resources.
    IF NOT (cardinality(p_requested_resources) = 0
            OR (cardinality(p_requested_resources) = 1
                AND p_requested_resources[1] = held.resource)) THEN
        RETURN QUERY SELECT 'invalid_target'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                            NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 5. A spent token: a retry (5r), or a theft signal.
    IF presented.spent_at IS NOT NULL THEN
        retrying := p_retry_grace_seconds > 0
            AND held.state = 'Granted'
            AND held.access_used_at IS NULL
            AND presented.successor_digest IS NOT NULL
            AND presented.spent_at + make_interval(secs => p_retry_grace_seconds) > now_at
            AND EXISTS (SELECT 1 FROM {{schema}}.delegated_refresh_tokens t
                        WHERE t.digest = presented.successor_digest
                          AND t.grant_id = held.id AND t.spent_at IS NULL);
        IF NOT retrying THEN
            IF held.state = 'Granted' AND held.absolute_expires_at > now_at THEN
                PERFORM {{schema}}.revoke_delegated_grant(held.id, 'refresh_reuse', 'system',
                                                          NULL);
                RETURN QUERY SELECT 'reuse'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                                    NULL::text, NULL::text, NULL::timestamptz,
                                    NULL::timestamptz, NULL::double precision;
                RETURN;
            END IF;
            RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid,
                                NULL::text, NULL::text, NULL::timestamptz, NULL::timestamptz,
                                NULL::double precision;
            RETURN;
        END IF;
    END IF;
    -- 6. The refresh predicate, B included.
    IF held.state <> 'Granted' OR held.refresh_expires_at <= now_at
        OR held.absolute_expires_at <= now_at
        OR NOT (held.resource = ANY (p_resources))
        OR NOT EXISTS (
            SELECT 1 FROM {{schema}}.delegated_clients c
            WHERE c.id = held.client_id AND c.app_id = p_app AND c.org_id = p_org
              AND c.retired_at IS NULL)
        OR NOT {{schema}}.delegation_principal(p_org, p_app, held.user_id, held.credential_id,
                                               held.identity_id, p_grace) THEN
        RETURN QUERY SELECT 'invalid_grant'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 6b. The unspent token was issued by the previous refresh exactly when
    -- the grant has a spent one (only a refresh spends). A retry redoes that
    -- refresh: it is held to the interval since the grant's previous retry.
    IF retrying THEN
        wait := extract(epoch FROM held.retried_at
                        + make_interval(secs => p_min_interval_seconds) - now_at);
    ELSIF EXISTS (SELECT 1 FROM {{schema}}.delegated_refresh_tokens t
                  WHERE t.grant_id = held.id AND t.spent_at IS NOT NULL) THEN
        wait := extract(epoch FROM presented.issued_at
                        + make_interval(secs => p_min_interval_seconds) - now_at);
    END IF;
    IF wait > 0 THEN
        RETURN QUERY SELECT 'too_soon'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz, wait;
        RETURN;
    END IF;
    -- 7. Equal or narrower than approved; omitted means approved.
    granted_scope := coalesce(p_scope, held.approved_scope);
    IF NOT (string_to_array(granted_scope, ' ') <@ string_to_array(held.approved_scope, ' ')) THEN
        RETURN QUERY SELECT 'invalid_scope'::text, NULL::uuid, NULL::uuid, NULL::uuid, NULL::text,
                            NULL::text, NULL::timestamptz, NULL::timestamptz,
                            NULL::double precision;
        RETURN;
    END IF;
    -- 6c. Bounded history, under the grant lock, whether or not anything prunes.
    DELETE FROM {{schema}}.delegated_refresh_tokens t
    WHERE t.grant_id = held.id AND t.spent_at IS NOT NULL
      AND t.spent_at < now_at - make_interval(secs => p_refresh_ttl_seconds);
    -- 8. Rotate. A retry spends the pair it replaces, never to be redeemed.
    IF retrying THEN
        UPDATE {{schema}}.delegated_refresh_tokens t SET spent_at = now_at
        WHERE t.digest = presented.successor_digest;
        UPDATE {{schema}}.delegated_refresh_tokens t SET successor_digest = p_successor_digest
        WHERE t.digest = presented.digest;
    ELSE
        UPDATE {{schema}}.delegated_refresh_tokens t
        SET spent_at = now_at, successor_digest = p_successor_digest
        WHERE t.digest = presented.digest;
    END IF;
    INSERT INTO {{schema}}.delegated_refresh_tokens (digest, grant_id, issued_at)
    VALUES (p_successor_digest, held.id, now_at);
    access_expiry := least(now_at + make_interval(secs => p_access_ttl_seconds),
                           held.absolute_expires_at);
    refresh_expiry := least(now_at + make_interval(secs => p_refresh_ttl_seconds),
                            held.absolute_expires_at);
    UPDATE {{schema}}.delegated_grants g
    SET access_digest = p_access_digest, access_scope = granted_scope,
        access_expires_at = access_expiry, refresh_expires_at = refresh_expiry,
        access_used_at = NULL,
        retried_at = CASE WHEN retrying THEN now_at ELSE g.retried_at END
    WHERE g.id = held.id;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
         identity_id, meta)
    VALUES (held.org_id, held.app_id, 'client', 'grant', held.id, 'DelegationRefresh', now_at,
            held.user_id, held.identity_id,
            jsonb_build_object('grant_id', held.id, 'client_id', held.client_id)
            || CASE WHEN granted_scope IS DISTINCT FROM held.approved_scope
                    THEN jsonb_build_object('access_scope', granted_scope)
                    ELSE '{}'::jsonb END
            || CASE WHEN retrying THEN jsonb_build_object('retry', true)
                    ELSE '{}'::jsonb END);
    RETURN QUERY SELECT 'refreshed'::text, held.id, held.user_id, held.client_id, held.resource,
                        granted_scope, access_expiry, refresh_expiry, NULL::double precision;
END
$$;

-- Draining binaries keep calling the 13-argument form: retries off.
CREATE OR REPLACE FUNCTION {{schema}}.refresh_delegated_grant(
    p_org uuid, p_app uuid, p_refresh_digest bytea, p_client uuid, p_scope text,
    p_requested_resources text[], p_resources text[], p_grace bigint, p_access_digest bytea,
    p_successor_digest bytea, p_access_ttl_seconds bigint, p_refresh_ttl_seconds bigint,
    p_min_interval_seconds bigint
)
RETURNS TABLE (
    outcome text, grant_id uuid, user_id uuid, client_id uuid, resource text, scope text,
    access_expires_at timestamptz, refresh_expires_at timestamptz,
    retry_after double precision
)
LANGUAGE SQL VOLATILE
AS $$
SELECT * FROM {{schema}}.refresh_delegated_grant(
    p_org, p_app, p_refresh_digest, p_client, p_scope, p_requested_resources, p_resources,
    p_grace, p_access_digest, p_successor_digest, p_access_ttl_seconds, p_refresh_ttl_seconds,
    p_min_interval_seconds, 0)
$$;

-- 013's introspection, also stamping the first use of the access token: the
-- end of its pair's retry window. The stamp names the digest it saw, so a
-- refresh committing in between is never stamped for a token nobody used;
-- like `last_used_at` it skips a grant another transaction holds, and so
-- never waits (a refresh holding it is replacing the token anyway).
CREATE OR REPLACE FUNCTION {{schema}}.introspect_delegated_access(
    p_org uuid, p_app uuid, p_access_digest bytea, p_resource text, p_resources text[],
    p_grace bigint
)
RETURNS TABLE (
    grant_id uuid, client_id uuid, user_id uuid, scope text, expires_at timestamptz,
    identity_verified boolean
)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    live record;
BEGIN
    IF octet_length(p_access_digest) <> 32 THEN
        RETURN;
    END IF;
    SELECT g.id, g.client_id AS client, g.user_id AS member, g.access_scope,
           g.access_expires_at, i.state = 'Verified' AS verified, g.last_used_at AS used,
           g.access_used_at AS first_used
    INTO live
    FROM {{schema}}.delegated_grants g
    JOIN {{schema}}.delegated_clients c
      ON c.id = g.client_id AND c.app_id = g.app_id AND c.org_id = g.org_id
    JOIN {{schema}}.accounts a ON a.user_id = g.user_id AND a.org_id = g.org_id
    JOIN {{schema}}.apps app ON app.id = g.app_id AND app.org_id = g.org_id
    JOIN {{schema}}.app_grants ag ON ag.user_id = g.user_id AND ag.app_id = g.app_id
    JOIN {{schema}}.credentials cr ON cr.id = g.credential_id AND cr.user_id = g.user_id
    JOIN {{schema}}.identities i
      ON i.id = g.identity_id AND i.user_id = g.user_id AND i.org_id = g.org_id
    WHERE g.access_digest = p_access_digest AND g.org_id = p_org AND g.app_id = p_app
      AND g.state = 'Granted' AND g.access_expires_at > clock_timestamp()
      AND g.absolute_expires_at > clock_timestamp()
      AND g.resource = p_resource AND g.resource = ANY (p_resources)
      AND c.retired_at IS NULL
      AND a.state = 'Active' AND app.state = 'Active' AND ag.state = 'Granted'
      AND cr.state = 'Active'
      AND {{schema}}.identity_admitted(i.state, i.created_at, p_grace);
    IF NOT FOUND THEN
        RETURN;
    END IF;
    IF live.first_used IS NULL OR live.used IS NULL
        OR live.used < clock_timestamp() - interval '5 minutes' THEN
        UPDATE {{schema}}.delegated_grants g
        SET last_used_at = CASE
                WHEN g.last_used_at IS NULL
                     OR g.last_used_at < clock_timestamp() - interval '5 minutes'
                THEN clock_timestamp() ELSE g.last_used_at END,
            access_used_at = coalesce(g.access_used_at, clock_timestamp())
        WHERE g.id = (SELECT x.id FROM {{schema}}.delegated_grants x
                      WHERE x.id = live.id AND x.access_digest = p_access_digest
                      FOR UPDATE OF x SKIP LOCKED);
    END IF;
    RETURN QUERY SELECT live.id, live.client, live.member, live.access_scope,
                        live.access_expires_at, live.verified;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.refresh_delegated_grant(
    uuid, uuid, bytea, uuid, text, text[], text[], bigint, bytea, bytea, bigint, bigint, bigint,
    bigint) FROM PUBLIC;
