WITH scopes(org_id, app_id, user_id) AS (
    VALUES ('00000000-0000-7000-8000-000000000001'::uuid,
            '00000000-0000-7000-8000-000000000002'::uuid,
            '00000000-0000-7000-8000-000000000003'::uuid),
           ('00000000-0000-7000-8000-000000000011'::uuid,
            '00000000-0000-7000-8000-000000000012'::uuid,
            '00000000-0000-7000-8000-000000000013'::uuid)
), org_added AS (
    INSERT INTO orgs (id, name) SELECT org_id, 'Synthetic namespace' FROM scopes RETURNING id
), user_added AS (
    INSERT INTO users (id) SELECT user_id FROM scopes RETURNING id
), app_added AS (
    INSERT INTO apps (id, org_id, name)
    SELECT s.app_id, o.id, 'Synthetic app' FROM scopes s JOIN org_added o ON o.id = s.org_id
    RETURNING id
), account_added AS (
    INSERT INTO accounts (user_id, org_id, state)
    SELECT u.id, o.id, 'Active' FROM scopes s
    JOIN user_added u ON u.id = s.user_id JOIN org_added o ON o.id = s.org_id
), grant_added AS (
    INSERT INTO app_grants (user_id, app_id, state)
    SELECT u.id, a.id, 'Granted' FROM scopes s
    JOIN user_added u ON u.id = s.user_id JOIN app_added a ON a.id = s.app_id
), identity_added AS (
    INSERT INTO identities (org_id, user_id, kind, value, state)
    SELECT o.id, u.id, 'email', 'same@example.test', 'Verified' FROM scopes s
    JOIN user_added u ON u.id = s.user_id JOIN org_added o ON o.id = s.org_id
    RETURNING id, user_id, org_id
), credential_added AS (
    INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
    SELECT user_id, id, 'password', 'Active',
           CASE WHEN org_id = '00000000-0000-7000-8000-000000000001'::uuid THEN $1 ELSE $2 END
    FROM identity_added RETURNING id
)
SELECT count(*) FROM credential_added
