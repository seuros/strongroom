CREATE TABLE {{schema}}.oidc_transactions (
    digest bytea PRIMARY KEY,
    nonce text NOT NULL,
    verifier text NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '5 minutes')
);
CREATE INDEX ON {{schema}}.oidc_transactions (expires_at);
