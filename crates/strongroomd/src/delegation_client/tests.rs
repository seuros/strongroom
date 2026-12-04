use super::*;

const CONFIG: &str = r#"
[server]
listen = "127.0.0.1:8080"
service_listen = "127.0.0.1:8082"

[database]
url = "postgres://strongroom@127.0.0.1:9/strongroom"
schema = "strongroom"
max_connections = 1

[sessions]
ttl_seconds = 3600

[accounts.users]
table = "users"
org_id = "00000000-0000-7000-8000-000000000001"
app_id = "00000000-0000-7000-8000-000000000002"
service_key_env = "STRONGROOM_USERS_SERVICE_KEY"

[accounts.users.delegation]
resources = ["https://rog.usaid.com/mcp"]

[accounts.admin]
table = "admin_users"
org_id = "00000000-0000-7000-8000-000000000011"
app_id = "00000000-0000-7000-8000-000000000012"
"#;

#[test]
fn only_delegating_namespaces_have_clients() {
    let config: Config = CONFIG.parse().expect("config");
    let (scope, policy) = delegating(&config, "users").expect("delegating");
    assert_eq!(scope.app_id.to_string(), "00000000-0000-7000-8000-000000000002");
    assert!(policy.lists("https://rog.usaid.com/mcp"));
    let admin = delegating(&config, "admin").expect_err("no delegation");
    assert_eq!(admin.to_string(), "namespace `admin` has no [accounts.admin.delegation]");
    let missing = delegating(&config, "nope").expect_err("unknown");
    assert_eq!(missing.to_string(), "no namespace `nope` in [accounts]");
}

#[test]
fn listing_names_each_clients_origin_and_state() {
    assert_eq!(listing(&[]), "no clients");
    let client = |origin, retired: bool| Client {
        client_id: Uuid::nil(),
        name: "Claude".to_owned(),
        redirect_uris: vec!["https://a.test/cb".to_owned(), "http://127.0.0.1/cb".to_owned()],
        origin,
        retired_at: retired.then(jiff::Timestamp::now),
    };
    let text =
        listing(&[client(ClientOrigin::Preregistered, false), client(ClientOrigin::Dynamic, true)]);
    assert_eq!(
        text,
        "00000000-0000-0000-0000-000000000000 preregistered active \"Claude\" https://a.test/cb http://127.0.0.1/cb\n\
         00000000-0000-0000-0000-000000000000 dynamic retired \"Claude\" https://a.test/cb http://127.0.0.1/cb"
    );
}
