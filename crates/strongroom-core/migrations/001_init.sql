CREATE SCHEMA {{schema}};

CREATE TABLE {{schema}}.orgs (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE {{schema}}.users (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE {{schema}}.accounts (
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES {{schema}}.orgs(id) ON DELETE CASCADE,
    state text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, org_id),
    CONSTRAINT accounts_state_check CHECK (state IN ('Active', 'Suspended', 'Disabled'))
);

CREATE TABLE {{schema}}.apps (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL REFERENCES {{schema}}.orgs(id) ON DELETE CASCADE,
    name text NOT NULL,
    state text NOT NULL DEFAULT 'Active',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT apps_state_check CHECK (state IN ('Active', 'Disabled'))
);

CREATE TABLE {{schema}}.app_grants (
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES {{schema}}.apps(id) ON DELETE CASCADE,
    state text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id),
    CONSTRAINT app_grants_state_check CHECK (state IN ('Granted', 'Revoked'))
);

CREATE TABLE {{schema}}.identities (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid NOT NULL REFERENCES {{schema}}.orgs(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE CASCADE,
    kind text NOT NULL,
    value text NOT NULL,
    state text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT identities_state_check CHECK (state IN ('Unverified', 'Verified', 'Disabled')),
    CONSTRAINT identities_unique_value UNIQUE (org_id, kind, value)
);

CREATE TABLE {{schema}}.credentials (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE CASCADE,
    identity_id uuid REFERENCES {{schema}}.identities(id) ON DELETE SET NULL,
    kind text NOT NULL,
    state text NOT NULL,
    secret_hash text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT credentials_state_check CHECK (state IN ('Active', 'Revoked'))
);

CREATE TABLE {{schema}}.sessions (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES {{schema}}.orgs(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES {{schema}}.apps(id) ON DELETE CASCADE,
    state text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT sessions_state_check CHECK (state IN ('Issued', 'Rotated', 'Revoked', 'Expired'))
);

CREATE TABLE {{schema}}.tokens (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id uuid NOT NULL REFERENCES {{schema}}.users(id) ON DELETE CASCADE,
    org_id uuid NOT NULL REFERENCES {{schema}}.orgs(id) ON DELETE CASCADE,
    app_id uuid NOT NULL REFERENCES {{schema}}.apps(id) ON DELETE CASCADE,
    kind text NOT NULL,
    state text NOT NULL,
    secret_hash text NOT NULL,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE {{schema}}.events (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    org_id uuid REFERENCES {{schema}}.orgs(id) ON DELETE SET NULL,
    app_id uuid REFERENCES {{schema}}.apps(id) ON DELETE SET NULL,
    actor_type text NOT NULL,
    actor_id uuid,
    subject_type text NOT NULL,
    subject_id uuid,
    event_type text NOT NULL,
    at timestamptz NOT NULL DEFAULT now(),
    meta jsonb
);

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
    app_state text
)
LANGUAGE SQL
VOLATILE
AS $$
SELECT
    u.id AS user_id,
    a.state AS account_state,
    ag.state AS app_grant_state,
    i.state AS identity_state,
    c.state AS credential_state,
    c.secret_hash AS credential_hash,
    app.state AS app_state
FROM {{schema}}.identities i
JOIN {{schema}}.users u ON u.id = i.user_id
JOIN {{schema}}.credentials c ON c.user_id = u.id AND c.kind = 'password'
JOIN {{schema}}.accounts a ON a.user_id = u.id AND a.org_id = i.org_id
JOIN {{schema}}.apps app ON app.id = p_app_id AND app.org_id = i.org_id
JOIN {{schema}}.app_grants ag ON ag.user_id = u.id AND ag.app_id = app.id
WHERE i.org_id = p_org_id AND i.kind = p_identity_kind AND i.value = p_identity_value
FOR UPDATE
$$;

CREATE FUNCTION {{schema}}.session_context(
    p_session_id uuid
)
RETURNS TABLE (
    org_id uuid,
    app_id uuid,
    user_id uuid,
    state text,
    expires_at timestamptz
)
LANGUAGE SQL
STABLE
AS $$
SELECT org_id, app_id, user_id, state, expires_at
FROM {{schema}}.sessions
WHERE id = p_session_id
$$;

CREATE FUNCTION {{schema}}.rotate_session(
    p_session_id uuid,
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
WITH updated AS (
    UPDATE {{schema}}.sessions
    SET state = 'Rotated', updated_at = now()
    WHERE id = p_session_id AND state = 'Issued'
    RETURNING org_id, app_id, user_id
),
inserted AS (
    INSERT INTO {{schema}}.sessions
        (user_id, org_id, app_id, state, issued_at, expires_at, created_at, updated_at)
    SELECT
        user_id,
        org_id,
        app_id,
        'Issued',
        now(),
        now() + (p_ttl_seconds * interval '1 second'),
        now(),
        now()
    FROM updated
    RETURNING id, org_id, app_id, user_id, expires_at
),
event_insert AS (
    INSERT INTO {{schema}}.events
        (org_id, app_id, actor_type, actor_id, subject_type, subject_id, event_type, at)
    SELECT
        org_id,
        app_id,
        'user',
        user_id,
        'session',
        id,
        'Rotate',
        now()
    FROM inserted
)
SELECT id AS session_id, org_id, app_id, user_id, expires_at
FROM inserted
$$;

CREATE INDEX identities_lookup_idx ON {{schema}}.identities (org_id, kind, value);
CREATE INDEX credentials_user_idx ON {{schema}}.credentials (user_id, kind);
CREATE INDEX sessions_user_idx ON {{schema}}.sessions (user_id, state);
CREATE INDEX app_grants_app_idx ON {{schema}}.app_grants (app_id, state);
