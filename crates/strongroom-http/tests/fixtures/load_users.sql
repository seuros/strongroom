WITH principals AS (
    INSERT INTO users (id)
    SELECT uuidv7() FROM generate_series(1, 16)
    RETURNING id
), memberships AS (
    INSERT INTO accounts (user_id, org_id, state)
    SELECT id, $1, 'Active' FROM principals
), grants AS (
    INSERT INTO app_grants (user_id, app_id, state)
    SELECT id, $2, 'Granted' FROM principals
), identities_added AS (
    INSERT INTO identities (org_id, user_id, kind, value, state)
    SELECT $1, id, 'email', 'load-' || id::text || '@example.test', 'Verified'
    FROM principals RETURNING id, user_id, value
), credentials_added AS (
    INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
    SELECT user_id, id, 'password', 'Active', $3 FROM identities_added
)
SELECT value FROM identities_added ORDER BY value
