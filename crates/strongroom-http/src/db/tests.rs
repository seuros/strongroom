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
