-- Entry points older binaries called, superseded by the ones the current
-- binaries call: the 0.1 session lookup and rotation without the unverified
-- grace (010), and the 0.3 password replacement without its receipt (012).
DROP FUNCTION {{schema}}.session_context(bytea);
DROP FUNCTION {{schema}}.rotate_session(bytea, bytea, bigint, bigint, bigint);
DROP FUNCTION {{schema}}.replace_provisioned_password(uuid, uuid, text, text, text);
