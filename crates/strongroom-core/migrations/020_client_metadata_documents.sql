-- Clients identified by the URL of a metadata document they publish
-- (draft-ietf-oauth-client-id-metadata-document).
--
-- Such a client is an ordinary client row with a third origin and the URL
-- beside it. Everything downstream (codes, grants, refresh, introspection)
-- keeps naming clients by their UUID; only the door translates a URL into
-- one. The URL is unique in its app while the row is retained, retired or
-- not: an operator who retires a document's client keeps it out until prune
-- forgets it.

ALTER TABLE {{schema}}.delegated_clients
    DROP CONSTRAINT delegated_clients_origin_check,
    ADD CONSTRAINT delegated_clients_origin_check
        CHECK (origin IN ('dynamic', 'preregistered', 'metadata_document')),
    ADD COLUMN metadata_url text CHECK (length(metadata_url) BETWEEN 9 AND 512),
    ADD CONSTRAINT delegated_clients_metadata_origin_check
        CHECK ((origin = 'metadata_document') = (metadata_url IS NOT NULL));

CREATE UNIQUE INDEX delegated_clients_metadata_url_key
    ON {{schema}}.delegated_clients (app_id, metadata_url)
    WHERE metadata_url IS NOT NULL;

-- Admits the client a metadata document describes: the row its URL already
-- has, brought up to date when the document changed, or a new one.
--
-- New ones count against the app's two client budgets under the per-app quota
-- lock, as dynamic registrations do, but in a count of their own: the two
-- ways in cannot starve each other. Outcomes: `admitted`, `retired` (the
-- operator retired this URL's client), `provisional_full`, `dynamic_full`.
CREATE FUNCTION {{schema}}.admit_metadata_client(
    p_org uuid, p_app uuid, p_url text, p_name text, p_redirect_uris text[],
    p_max_provisional integer, p_max_dynamic integer
)
RETURNS TABLE (outcome text, client_id uuid)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    known {{schema}}.delegated_clients%ROWTYPE;
    provisional bigint;
    total bigint;
    new_client uuid;
BEGIN
    IF p_url IS NULL OR p_max_provisional IS NULL OR p_max_provisional < 1
        OR p_max_dynamic IS NULL OR p_max_dynamic < p_max_provisional THEN
        RAISE EXCEPTION USING ERRCODE = 'P1020', MESSAGE = 'invalid client admission';
    END IF;
    PERFORM 1 FROM {{schema}}.apps a WHERE a.id = p_app AND a.org_id = p_org;
    IF NOT FOUND THEN
        RAISE EXCEPTION USING ERRCODE = 'P1020', MESSAGE = 'invalid client admission scope';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(
        'strongroom:delegation-quota:' || p_app::text, 0));
    SELECT * INTO known FROM {{schema}}.delegated_clients c
    WHERE c.app_id = p_app AND c.org_id = p_org AND c.metadata_url = p_url
    FOR UPDATE;
    IF FOUND THEN
        IF known.retired_at IS NOT NULL THEN
            RETURN QUERY SELECT 'retired'::text, NULL::uuid;
            RETURN;
        END IF;
        IF known.name IS DISTINCT FROM p_name
            OR known.redirect_uris IS DISTINCT FROM p_redirect_uris THEN
            UPDATE {{schema}}.delegated_clients c
            SET name = p_name, redirect_uris = p_redirect_uris
            WHERE c.id = known.id;
        END IF;
        RETURN QUERY SELECT 'admitted'::text, known.id;
        RETURN;
    END IF;
    SELECT count(*) INTO total FROM {{schema}}.delegated_clients c
    WHERE c.app_id = p_app AND c.org_id = p_org AND c.origin = 'metadata_document';
    SELECT count(*) INTO provisional FROM {{schema}}.delegated_clients c
    WHERE c.app_id = p_app AND c.org_id = p_org AND c.origin = 'metadata_document'
      AND NOT EXISTS (SELECT 1 FROM {{schema}}.delegated_grants g WHERE g.client_id = c.id);
    IF provisional >= p_max_provisional THEN
        RETURN QUERY SELECT 'provisional_full'::text, NULL::uuid;
        RETURN;
    END IF;
    IF total >= p_max_dynamic THEN
        RETURN QUERY SELECT 'dynamic_full'::text, NULL::uuid;
        RETURN;
    END IF;
    INSERT INTO {{schema}}.delegated_clients
        (org_id, app_id, origin, name, redirect_uris, metadata_url)
    VALUES (p_org, p_app, 'metadata_document', p_name, p_redirect_uris, p_url)
    RETURNING id INTO new_client;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, meta)
    VALUES (p_org, p_app, 'service', 'client', new_client, 'DelegationClientRegister',
            clock_timestamp(),
            jsonb_build_object('client_id', new_client, 'origin', 'metadata_document'));
    RETURN QUERY SELECT 'admitted'::text, new_client;
END
$$;
