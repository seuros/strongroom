use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

type Gate = Arc<(Mutex<bool>, Condvar)>;

/// Unblock controlled workers even when an assertion panics.
struct ReleaseOnDrop(Gate);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        *self.0.0.lock().expect("gate") = true;
        self.0.1.notify_all();
    }
}

#[tokio::test]
async fn cancelled_callers_do_not_free_running_password_worker_slots() {
    // MOCKED: deterministic held work exercises the real password_job and
    // process-wide semaphore, without guessing when a KDF has started.
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let release = ReleaseOnDrop(Arc::clone(&gate));
    let finished = Arc::new(AtomicUsize::new(0));
    let (started, mut observed) = tokio::sync::mpsc::channel(4);
    let mut callers = Vec::new();
    for _ in 0..4 {
        let gate = Arc::clone(&gate);
        let finished = Arc::clone(&finished);
        let started = started.clone();
        callers.push(tokio::spawn(password_job(String::new(), move |_| {
            started.blocking_send(()).expect("started observer");
            let mut ready = gate.0.lock().expect("gate");
            while !*ready {
                ready = gate.1.wait(ready).expect("gate wait");
            }
            drop(ready);
            finished.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })));
    }
    for _ in 0..4 {
        observed.recv().await.expect("all four workers started");
    }
    for caller in callers {
        caller.abort();
        assert!(caller.await.expect_err("caller cancelled").is_cancelled());
    }
    assert_eq!(PASSWORD_WORKERS.available_permits(), 0);

    let fifth_started = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&fifth_started);
    let mut fifth = Box::pin(password_job(String::new(), move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    std::future::poll_fn(|cx| {
        assert!(fifth.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    assert_eq!(fifth_started.load(Ordering::SeqCst), 0);
    drop(release);
    fifth.await.expect("admission recovers after workers exit");
    // Other parallel tests may now use the same semaphore. Wait only for the
    // controlled jobs, not for an unreliable global 'all permits free' snapshot.
    while finished.load(Ordering::SeqCst) != 4 {
        tokio::task::yield_now().await;
    }
    assert_eq!(fifth_started.load(Ordering::SeqCst), 1);
}
