use super::*;
use strongroom_core::auth::session::{
    SessionScope, load_session_in_scope, revoke_session_in_scope, rotate_session_in_scope,
};
use strongroom_core::config::UnverifiedGrace;

const OWN: SessionScope =
    SessionScope { org_id: ORG, app_id: APP, unverified_grace: UnverifiedGrace::NONE };
const OTHER: SessionScope = SessionScope {
    org_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0011),
    app_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0012),
    unverified_grace: UnverifiedGrace::NONE,
};

async fn snapshot(pool: &PgPool) -> (i64, i64) {
    sqlx::query_as("SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM events)")
        .fetch_one(pool)
        .await
        .expect("snapshot")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn scoped_sessions_refuse_foreign_audiences_without_mutating_them() {
    let (pool, schema) = seeded_database("sessionscope").await;
    let session = issue(&pool).await;
    let before = snapshot(&pool).await;
    for scope in
        [OTHER, SessionScope { org_id: ORG, ..OTHER }, SessionScope { app_id: APP, ..OTHER }]
    {
        assert_matches!(
            load_session_in_scope(&pool, &session.token, scope).await,
            Err(Error::Auth(AuthError::SessionNotFound))
        );
        assert_matches!(
            rotate_session_in_scope(&pool, &session.token, sessions(), scope)
                .await
                .expect("foreign rotation"),
            Rotation::Denied
        );
        assert!(
            !revoke_session_in_scope(&pool, &session.token, scope).await.expect("foreign revoke")
        );
        assert_eq!(snapshot(&pool).await, before);
        load_session(&pool, &session.token).await.expect("foreign attempts preserve original");
    }
    load_session_in_scope(&pool, &session.token, OWN).await.expect("own lookup");
    let next = rotated(
        rotate_session_in_scope(&pool, &session.token, sessions(), OWN).await.expect("own rotate"),
    );
    assert!(revoke_session_in_scope(&pool, &next.token, OWN).await.expect("own logout"));
    cleanup(&pool, &schema).await;
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
async fn scoped_operations_recheck_audience_after_waiting_for_row_locks() {
    let (pool, schema) = seeded_database("scopewait").await;
    sqlx::raw_sql(include_str!("../fixtures/session_scope.sql"))
        .execute(&pool)
        .await
        .expect("valid second audience");
    // A lookup takes no locks, so it cannot "wait" for the writer: it answers
    // from committed state. Only the mutating operations recheck after waiting.
    let session = issue(&pool).await;
    let mut writer = pool.begin().await.expect("writer");
    sqlx::query("UPDATE sessions SET org_id = $1, app_id = $2 WHERE id = $3")
        .bind(OTHER.org_id)
        .bind(OTHER.app_id)
        .bind(session.session_id)
        .execute(&mut *writer)
        .await
        .expect("transplant while locked");
    load_session_in_scope(&pool, &session.token, OWN)
        .await
        .expect("an uncommitted audience change is not in effect yet");
    writer.commit().await.expect("commit audience change");
    assert_matches!(
        load_session_in_scope(&pool, &session.token, OWN).await,
        Err(Error::Auth(AuthError::SessionNotFound)),
        "the committed audience is the one that counts"
    );
    // Moving a session to another org does not move the identity that
    // authenticated it, so the transplanted row authenticates nowhere.
    assert_matches!(
        load_session_in_scope(&pool, &session.token, OTHER).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );
    assert_matches!(
        load_session(&pool, &session.token).await,
        Err(Error::Auth(AuthError::SessionNotFound))
    );

    for operation in ["rotate", "revoke"] {
        let session = issue(&pool).await;
        let before = snapshot(&pool).await;
        let mut writer = pool.begin().await.expect("writer");
        let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *writer)
            .await
            .expect("blocker PID");
        sqlx::query("UPDATE sessions SET org_id = $1, app_id = $2 WHERE id = $3")
            .bind(OTHER.org_id)
            .bind(OTHER.app_id)
            .bind(session.session_id)
            .execute(&mut *writer)
            .await
            .expect("transplant while locked");
        let attempt = async {
            match operation {
                "rotate" => assert_matches!(
                    rotate_session_in_scope(&pool, &session.token, sessions(), OWN)
                        .await
                        .expect("post-wait rotate"),
                    Rotation::Denied
                ),
                _ => assert!(
                    !revoke_session_in_scope(&pool, &session.token, OWN)
                        .await
                        .expect("post-wait revoke")
                ),
            }
        };
        tokio::join!(attempt, async {
            passwords::wait_for_login(&pool, blocker).await;
            writer.commit().await.expect("commit audience change");
        });
        assert_eq!(snapshot(&pool).await, before, "{operation} must not mutate a new audience");
        let current: (Uuid, Uuid, String) =
            sqlx::query_as("SELECT org_id, app_id, state FROM sessions WHERE id = $1")
                .bind(session.session_id)
                .fetch_one(&pool)
                .await
                .expect("the row the writer committed");
        assert_eq!(
            current,
            (OTHER.org_id, OTHER.app_id, "Issued".to_owned()),
            "{operation} must leave the new audience's row untouched",
        );
    }
    cleanup(&pool, &schema).await;
}
