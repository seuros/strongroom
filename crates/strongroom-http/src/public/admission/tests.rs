use super::*;
use std::assert_matches;

#[test]
fn default_budgets_separate_clients_under_a_high_global_breaker() {
    let admission = LoginAdmission::new(LoginLimits::default());
    assert_eq!(admission.workers.available_permits(), 4);
    assert_eq!(admission.readers.available_permits(), 64);

    let client: IpAddr = "203.0.113.9".parse().expect("address");
    for _ in 0..10 {
        assert!(admission.clients.check_at(&client, 1.0).allowed);
    }
    let denied = admission.clients.check_at(&client, 1.0);
    assert!(!denied.allowed);
    assert!((denied.retry_after - 1.0).abs() < f64::EPSILON, "one attempt per second");
    let other: IpAddr = "198.51.100.1".parse().expect("address");
    assert!(admission.clients.check_at(&other, 1.0).allowed, "budgets are per client");

    for _ in 0..40 {
        assert!(admission.global.check_at(&(), 1.0).allowed);
    }
    let denied = admission.global.check_at(&(), 1.0);
    assert!(!denied.allowed);
    assert!((denied.retry_after - 0.05).abs() < 1e-9, "twenty attempts per second");
}

#[test]
fn a_full_reader_pool_refuses_without_charging_budgets() {
    let admission = LoginAdmission::new(LoginLimits {
        max_body_readers: 1.try_into().expect("nonzero"),
        client_burst: 1.try_into().expect("nonzero"),
        ..LoginLimits::default()
    });
    let client: IpAddr = "203.0.113.9".parse().expect("address");
    let held = admission.readers.try_acquire().expect("only reader");
    assert_matches!(admission.admit(client), Err(ApiError::Busy));
    drop(held);
    let reader = admission.admit(client).expect("budget untouched by the busy refusal");
    drop(reader);
    assert_matches!(
        admission.admit(client),
        Err(ApiError::Throttled(Limiter::Client, _)),
        "client budget spent by the admitted attempt"
    );
    assert_eq!(admission.readers.available_permits(), 1, "refusals release their slot");
}
