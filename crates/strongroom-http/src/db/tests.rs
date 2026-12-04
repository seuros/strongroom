use std::sync::atomic::{AtomicBool, Ordering};

use strongroom_core::{AuthError, Error};

use super::*;
use crate::test_support::closed_pool;

async fn fail(db: &Db, err: sqlx::Error) -> ApiError {
    db.run(|_| async { Err::<(), _>(Error::Db(err)) }).await.expect_err("fails")
}

#[tokio::test]
async fn unreachable_database_opens_the_circuit_and_skips_the_work() {
    let db = Db::from(closed_pool());
    for _ in 0..FAILURES {
        assert!(fail(&db, sqlx::Error::PoolTimedOut).await.is_outage());
    }
    let ran = AtomicBool::new(false);
    let refused = db
        .run(|_| async {
            ran.store(true, Ordering::Relaxed);
            Ok::<_, Error>(())
        })
        .await;
    assert!(!ran.load(Ordering::Relaxed));
    let Err(ApiError::DbDown(delay)) = refused else { panic!("not refused: {refused:?}") };
    assert!(delay > Duration::ZERO && delay <= Duration::from_secs_f64(COOLDOWN_SECS));
    let rendered = db.metrics().render();
    assert!(rendered.contains("strongroom_db_breaker_open 1"));
    assert!(rendered.contains("strongroom_db_breaker_refusals_total 1"));
}

#[tokio::test]
async fn refusals_and_contention_keep_the_circuit_closed() {
    let db = Db::from(closed_pool());
    for _ in 0..FAILURES * 2 {
        let refused =
            db.run(|_| async { Err::<(), _>(Error::Auth(AuthError::InvalidCredentials)) });
        assert!(matches!(refused.await, Err(ApiError::Auth(_))));
        assert!(!fail(&db, sqlx::Error::RowNotFound).await.is_outage());
    }
    assert!(db.run(|_| async { Ok::<_, Error>(7) }).await.is_ok_and(|n| n == 7));
    assert!(db.metrics().render().contains("strongroom_db_breaker_open 0"));
}

/// `(status, Retry-After, body)` of a rendered refusal.
async fn rendered(error: ApiError) -> (rama::http::StatusCode, bool, String) {
    use rama::http::service::web::response::IntoResponse as _;

    let reply = crate::test_support::reply(error.into_response()).await;
    let retry = reply.headers.contains_key(rama::http::header::RETRY_AFTER);
    (reply.status, retry, reply.text().to_owned())
}

#[tokio::test]
async fn the_first_outage_answers_like_the_open_circuit_and_sql_errors_stay_internal() {
    let db = Db::from(closed_pool());
    // A real query against the closed port: the very first call, before any trip.
    let first = db
        .run(|pool| async move { sqlx::query("SELECT 1").execute(pool).await.map_err(Error::Db) })
        .await
        .expect_err("unreachable");
    assert!(first.is_outage(), "{first:?}");
    let unavailable = (
        rama::http::StatusCode::SERVICE_UNAVAILABLE,
        true,
        r#"{"error":"server busy"}"#.to_owned(),
    );
    assert_eq!(rendered(first).await, unavailable);
    for err in [
        sqlx::Error::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        sqlx::Error::PoolClosed,
    ] {
        let error = fail(&db, err).await;
        assert!(error.is_outage());
        assert_eq!(rendered(error).await, unavailable);
    }
    // Opened by now: the refusal before any work reads the same.
    for _ in 0..FAILURES {
        let _ = fail(&db, sqlx::Error::PoolTimedOut).await;
    }
    let refused = db.run(|_| async { Ok::<_, Error>(()) }).await.expect_err("open circuit");
    assert!(matches!(refused, ApiError::DbDown(_)));
    assert_eq!(rendered(refused).await, unavailable);
    // An unexpected SQL error is neither an outage nor retryable.
    let internal = fail(&Db::from(closed_pool()), sqlx::Error::RowNotFound).await;
    assert!(!internal.is_outage());
    let (status, retry, body) = rendered(internal).await;
    assert_eq!((status, retry), (rama::http::StatusCode::INTERNAL_SERVER_ERROR, false));
    assert_eq!(body, r#"{"error":"internal error"}"#);
}
