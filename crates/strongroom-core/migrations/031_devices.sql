CREATE TYPE {{schema}}.device_kind AS ENUM ('browser', 'native', 'cli', 'other');
CREATE TYPE {{schema}}.device_state AS ENUM ('Active', 'Revoked');

CREATE TABLE {{schema}}.devices (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL,
    app_id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES {{schema}}.users (id) ON DELETE CASCADE,
    external_id text NOT NULL CHECK (octet_length(external_id) BETWEEN 1 AND 128
                                     AND external_id !~ '[[:cntrl:]]'),
    label text NOT NULL CHECK (octet_length(label) BETWEEN 1 AND 128
                               AND label !~ '[[:cntrl:]]'),
    kind {{schema}}.device_kind NOT NULL,
    state {{schema}}.device_state NOT NULL DEFAULT 'Active',
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((state = 'Revoked') = (revoked_at IS NOT NULL)),
    CONSTRAINT devices_external_key UNIQUE (user_id, app_id, external_id),
    CONSTRAINT devices_owner_key UNIQUE (id, user_id, app_id, org_id),
    CONSTRAINT devices_app_fkey FOREIGN KEY (app_id, org_id)
        REFERENCES {{schema}}.apps (id, org_id) ON DELETE CASCADE
);
COMMENT ON TABLE {{schema}}.devices IS
    'Where a member signs in, as the application declared it. A label for listing and revocation, never proof of anything.';
COMMENT ON COLUMN {{schema}}.devices.external_id IS
    'The application''s own identifier for the device: client-supplied and unauthenticated.';
COMMENT ON COLUMN {{schema}}.devices.state IS
    'Revoked is terminal: the same external_id is never linked again.';

ALTER TABLE {{schema}}.sessions
    ADD COLUMN device_id uuid,
    ADD CONSTRAINT sessions_device_fkey FOREIGN KEY (device_id, user_id, app_id, org_id)
        REFERENCES {{schema}}.devices (id, user_id, app_id, org_id)
        ON DELETE SET NULL (device_id);
CREATE INDEX sessions_device_idx ON {{schema}}.sessions (device_id)
    WHERE device_id IS NOT NULL;

ALTER TABLE {{schema}}.delegated_codes
    ADD COLUMN client_device_id uuid,
    ADD CONSTRAINT delegated_codes_device_fkey
        FOREIGN KEY (client_device_id, user_id, app_id, org_id)
        REFERENCES {{schema}}.devices (id, user_id, app_id, org_id)
        ON DELETE SET NULL (client_device_id);
CREATE INDEX delegated_codes_device_idx ON {{schema}}.delegated_codes (client_device_id)
    WHERE client_device_id IS NOT NULL;

ALTER TABLE {{schema}}.delegated_grants
    ADD COLUMN client_device_id uuid,
    ADD CONSTRAINT delegated_grants_device_fkey
        FOREIGN KEY (client_device_id, user_id, app_id, org_id)
        REFERENCES {{schema}}.devices (id, user_id, app_id, org_id)
        ON DELETE SET NULL (client_device_id),
    DROP CONSTRAINT delegated_grants_revoke_reason_check,
    ADD CONSTRAINT delegated_grants_revoke_reason_check CHECK (revoke_reason IN (
        'member', 'sign_out_all', 'suspension', 'recovery', 'password_change',
        'password_replace', 'refresh_reuse', 'code_replay', 'client_retired', 'client',
        'account_closed', 'device'));
CREATE INDEX delegated_grants_device_idx ON {{schema}}.delegated_grants (client_device_id)
    WHERE client_device_id IS NOT NULL;
COMMENT ON COLUMN {{schema}}.delegated_grants.client_device_id IS
    'The device the grant was issued to, not the one that consented.';

CREATE FUNCTION {{schema}}.inherit_session_device() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    SELECT s.device_id INTO NEW.device_id FROM {{schema}}.sessions s
    WHERE s.family_id = NEW.family_id AND s.user_id = NEW.user_id
      AND s.org_id = NEW.org_id AND s.app_id = NEW.app_id
    ORDER BY s.issued_at DESC, s.id DESC LIMIT 1;
    RETURN NEW;
END;
$$;
COMMENT ON FUNCTION {{schema}}.inherit_session_device() IS
    'A successor keeps its family''s device, across a password change too.';

CREATE TRIGGER sessions_inherit_device BEFORE INSERT ON {{schema}}.sessions
FOR EACH ROW WHEN (NEW.family_id IS NOT NULL AND NEW.device_id IS NULL)
EXECUTE FUNCTION {{schema}}.inherit_session_device();

CREATE FUNCTION {{schema}}.inherit_grant_device() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    UPDATE {{schema}}.delegated_grants g SET client_device_id = NEW.client_device_id
    WHERE g.id = NEW.issued_grant_id;
    RETURN NULL;
END;
$$;

CREATE TRIGGER delegated_codes_grant_device AFTER UPDATE OF issued_grant_id
ON {{schema}}.delegated_codes
FOR EACH ROW WHEN (NEW.issued_grant_id IS NOT NULL AND NEW.client_device_id IS NOT NULL)
EXECUTE FUNCTION {{schema}}.inherit_grant_device();

CREATE FUNCTION {{schema}}.declare_device(
    p_org uuid, p_app uuid, p_user uuid, p_external text, p_label text,
    p_kind {{schema}}.device_kind
)
RETURNS uuid
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    found uuid;
    fresh boolean;
BEGIN
    IF (SELECT count(*) FROM {{schema}}.devices d
        WHERE d.user_id = p_user AND d.app_id = p_app AND d.state = 'Active') >= 100
       AND NOT EXISTS (SELECT 1 FROM {{schema}}.devices d
                       WHERE d.user_id = p_user AND d.app_id = p_app
                         AND d.external_id = p_external) THEN
        RETURN NULL;
    END IF;
    INSERT INTO {{schema}}.devices AS d (org_id, app_id, user_id, external_id, label, kind)
    VALUES (p_org, p_app, p_user, p_external, p_label, p_kind)
    ON CONFLICT ON CONSTRAINT devices_external_key
    DO UPDATE SET last_seen_at = clock_timestamp() WHERE d.state = 'Active'
    RETURNING d.id, d.xmax = 0 INTO found, fresh;
    IF fresh THEN
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at,
             user_id, meta)
        VALUES (p_org, p_app, 'user', p_user, 'device', found, 'DeviceDeclared',
                clock_timestamp(), p_user,
                jsonb_build_object('device_id', found, 'kind', p_kind));
    END IF;
    RETURN found;
END
$$;
COMMENT ON FUNCTION {{schema}}.declare_device(uuid, uuid, uuid, text, text, {{schema}}.device_kind) IS
    'The device a sign-in links to, created on first sight. NULL for a revoked one, or past 100 active devices.';

CREATE FUNCTION {{schema}}.list_user_devices(p_org uuid, p_app uuid, p_user uuid)
RETURNS TABLE (
    device_id uuid, external_id text, label text, kind text, created_at timestamptz,
    last_seen_at timestamptz, sessions bigint, grants bigint
)
LANGUAGE SQL STABLE
AS $$
SELECT d.id, d.external_id, d.label, d.kind::text, d.created_at, d.last_seen_at,
       (SELECT count(*) FROM {{schema}}.sessions s
        WHERE s.device_id = d.id AND s.state = 'Issued' AND s.expires_at > clock_timestamp()),
       (SELECT count(*) FROM {{schema}}.delegated_grants g
        WHERE g.client_device_id = d.id AND g.state = 'Granted'
          AND least(greatest(g.access_expires_at, g.refresh_expires_at), g.absolute_expires_at)
              > clock_timestamp())
FROM {{schema}}.devices d
WHERE d.user_id = p_user AND d.org_id = p_org AND d.app_id = p_app AND d.state = 'Active'
ORDER BY d.last_seen_at DESC, d.id DESC
LIMIT 100
$$;

CREATE FUNCTION {{schema}}.rename_device(
    p_org uuid, p_app uuid, p_user uuid, p_device uuid, p_label text
)
RETURNS boolean
LANGUAGE SQL VOLATILE
AS $$
WITH renamed AS (
    UPDATE {{schema}}.devices d SET label = p_label
    WHERE d.id = p_device AND d.user_id = p_user AND d.org_id = p_org AND d.app_id = p_app
      AND d.state = 'Active' AND d.label <> p_label
    RETURNING d.id
)
SELECT EXISTS (SELECT 1 FROM renamed)
$$;

CREATE FUNCTION {{schema}}.revoke_device(p_org uuid, p_app uuid, p_user uuid, p_device uuid)
RETURNS TABLE (revoked boolean, revoked_sessions bigint, revoked_grants bigint)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    held record;
    session_count bigint;
    grant_count bigint := 0;
BEGIN
    PERFORM 1 FROM {{schema}}.users u WHERE u.id = p_user FOR UPDATE OF u;
    PERFORM 1 FROM {{schema}}.devices d
    WHERE d.id = p_device AND d.user_id = p_user AND d.org_id = p_org AND d.app_id = p_app
      AND d.state = 'Active'
    FOR UPDATE OF d;
    IF NOT FOUND THEN
        RETURN QUERY SELECT false, 0::bigint, 0::bigint;
        RETURN;
    END IF;
    PERFORM 1 FROM {{schema}}.sessions s
    WHERE s.device_id = p_device AND s.state IN ('Issued', 'Rotated')
      AND s.expires_at > clock_timestamp()
    FOR UPDATE OF s NOWAIT;
    WITH ended AS (
        UPDATE {{schema}}.sessions s SET state = 'Revoked', updated_at = clock_timestamp()
        WHERE s.device_id = p_device AND s.state IN ('Issued', 'Rotated')
          AND s.expires_at > clock_timestamp()
        RETURNING s.id, s.identity_id
    ), logged AS (
        INSERT INTO {{schema}}.events
            (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id,
             identity_id, meta)
        SELECT p_org, p_app, 'service', 'session', e.id, 'Revoke', clock_timestamp(), p_user,
               e.identity_id, '{"reason":"device"}'::jsonb
        FROM ended e
    )
    SELECT count(*) INTO session_count FROM ended;
    FOR held IN
        SELECT g.id, g.client_id FROM {{schema}}.delegated_grants g
        WHERE g.client_device_id = p_device AND g.state = 'Granted'
        ORDER BY g.client_id, g.id
    LOOP
        PERFORM 1 FROM {{schema}}.delegated_clients c WHERE c.id = held.client_id FOR SHARE OF c;
        PERFORM 1 FROM {{schema}}.delegated_grants g WHERE g.id = held.id FOR UPDATE OF g;
        IF {{schema}}.revoke_delegated_grant(held.id, 'device', 'service', NULL) THEN
            grant_count := grant_count + 1;
        END IF;
    END LOOP;
    UPDATE {{schema}}.delegated_codes c SET invalidated_at = clock_timestamp()
    WHERE c.client_device_id = p_device AND c.consumed_at IS NULL AND c.invalidated_at IS NULL;
    UPDATE {{schema}}.devices d SET state = 'Revoked', revoked_at = clock_timestamp()
    WHERE d.id = p_device;
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, subject_type, subject_id, event_type, at, user_id, meta)
    VALUES (p_org, p_app, 'service', 'device', p_device, 'DeviceRevoked', clock_timestamp(),
            p_user, jsonb_build_object('device_id', p_device, 'sessions', session_count,
                                       'grants', grant_count));
    RETURN QUERY SELECT true, session_count, grant_count;
END
$$;
COMMENT ON FUNCTION {{schema}}.revoke_device(uuid, uuid, uuid, uuid) IS
    'Ends the device, its sessions, its grants and its pending codes in one transaction. A session being rotated refuses it with lock_not_available.';

DROP FUNCTION {{schema}}.list_user_sessions(uuid, uuid, uuid, bigint);
CREATE FUNCTION {{schema}}.list_user_sessions(
    p_org uuid, p_app uuid, p_user uuid, p_grace bigint
)
RETURNS TABLE (
    session_id uuid, family_id uuid, signed_in_at timestamptz, rotated_at timestamptz,
    expires_at timestamptz, amr text[], device_id uuid
)
LANGUAGE SQL VOLATILE
AS $$
SELECT s.id, s.family_id, s.root_issued_at,
       CASE WHEN s.issued_at > s.root_issued_at THEN s.issued_at END,
       s.expires_at, s.amr, s.device_id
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

DROP FUNCTION {{schema}}.issue_delegation_code(
    uuid, uuid, bytea, bigint, uuid, text, text, text, text, bytea, bigint, bigint);
CREATE FUNCTION {{schema}}.issue_delegation_code(
    p_org uuid, p_app uuid, p_session_digest bytea, p_grace bigint, p_client uuid,
    p_redirect_uri text, p_resource text, p_challenge text, p_scope text, p_code_digest bytea,
    p_code_ttl_seconds bigint, p_max_lifetime_seconds bigint, p_device uuid
)
RETURNS TABLE (outcome text, user_id uuid, expires_at timestamptz)
LANGUAGE plpgsql VOLATILE
AS $$
DECLARE
    holder record;
    client {{schema}}.delegated_clients%ROWTYPE;
    now_at timestamptz;
    absolute timestamptz;
    expiry timestamptz;
BEGIN
    IF octet_length(p_session_digest) <> 32 OR octet_length(p_code_digest) <> 32
        OR p_code_ttl_seconds NOT BETWEEN 1 AND 3600
        OR p_max_lifetime_seconds < 86400
        OR p_challenge IS NULL OR p_challenge !~ '^[A-Za-z0-9_-]{43}$' THEN
        RAISE EXCEPTION USING ERRCODE = 'P1021', MESSAGE = 'invalid delegation code request';
    END IF;
    SELECT h.* INTO holder
    FROM {{schema}}.delegation_session_holder(p_org, p_app, p_session_digest, p_grace, false) h;
    IF NOT FOUND THEN
        RETURN QUERY SELECT 'session_invalid'::text, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    SELECT c.* INTO client FROM {{schema}}.delegated_clients c
    WHERE c.id = p_client AND c.app_id = p_app AND c.org_id = p_org
    FOR SHARE OF c;
    IF NOT FOUND OR client.retired_at IS NOT NULL THEN
        RETURN QUERY SELECT 'client_invalid'::text, NULL::uuid, NULL::timestamptz;
        RETURN;
    END IF;
    IF p_device IS NOT NULL THEN
        PERFORM 1 FROM {{schema}}.devices d
        WHERE d.id = p_device AND d.user_id = holder.user_id AND d.org_id = p_org
          AND d.app_id = p_app AND d.state = 'Active'
        FOR SHARE OF d;
        IF NOT FOUND THEN
            RETURN QUERY SELECT 'device_invalid'::text, NULL::uuid, NULL::timestamptz;
            RETURN;
        END IF;
    END IF;
    now_at := clock_timestamp();
    absolute := CASE WHEN p_max_lifetime_seconds IS NULL THEN 'infinity'::timestamptz
                     ELSE now_at + make_interval(secs => p_max_lifetime_seconds) END;
    expiry := least(now_at + make_interval(secs => p_code_ttl_seconds), absolute);
    INSERT INTO {{schema}}.delegated_codes
        (digest, client_id, org_id, app_id, user_id, credential_id, identity_id, session_id,
         session_family_id, resource, redirect_uri, code_challenge, approved_scope,
         consented_at, absolute_expires_at, expires_at, client_device_id)
    VALUES (p_code_digest, client.id, p_org, p_app, holder.user_id, holder.credential_id,
            holder.identity_id, holder.session_id, holder.family_id, p_resource,
            p_redirect_uri, p_challenge, p_scope, now_at, absolute, expiry, p_device);
    RETURN QUERY SELECT 'issued'::text, holder.user_id, expiry;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.declare_device(
    uuid, uuid, uuid, text, text, {{schema}}.device_kind) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.list_user_devices(uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.rename_device(uuid, uuid, uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.revoke_device(uuid, uuid, uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.issue_delegation_code(
    uuid, uuid, bytea, bigint, uuid, text, text, text, text, bytea, bigint, bigint, uuid)
    FROM PUBLIC;
