use super::*;
use std::assert_matches;

#[test]
fn default_budgets_separate_clients_under_a_high_global_budget() {
    let admission = LoginAdmission::new(LoginLimits::default());
    assert_eq!(admission.workers.available_permits(), 4);
    assert_eq!(admission.readers.available_permits(), 64);

    let client: IpAddr = "203.0.113.9".parse().expect("address");
    let now = Duration::from_secs(1);
    for _ in 0..10 {
        assert_eq!(admission.clients.check_at(&client, now), Ok(()));
    }
    assert_eq!(
        admission.clients.check_at(&client, now),
        Err(Duration::from_secs(1)),
        "one attempt per second"
    );
    let other: IpAddr = "198.51.100.1".parse().expect("address");
    assert_eq!(admission.clients.check_at(&other, now), Ok(()), "budgets are per client");

    for _ in 0..40 {
        assert_eq!(admission.global.check_at(&(), now), Ok(()));
    }
    assert_eq!(
        admission.global.check_at(&(), now),
        Err(Duration::from_millis(50)),
        "twenty attempts per second"
    );
}

#[test]
fn configured_rates_become_the_same_gcra_policies_as_before() {
    // 0.5 took attempts / period per second: the interval is period / attempts
    // and the tolerance burst - 1 intervals.
    let rate = |attempts: u16, period: u16, burst: u16| Rate {
        attempts: attempts.try_into().expect("nonzero"),
        period: period.try_into().expect("nonzero"),
        burst: burst.try_into().expect("nonzero"),
    };
    for (given, interval, tolerance) in [
        (rate(1, 1, 10), Duration::from_secs(1), Duration::from_secs(9)),
        (rate(20, 1, 40), Duration::from_millis(50), Duration::from_millis(1950)),
        (rate(2, 1, 20), Duration::from_millis(500), Duration::from_millis(9500)),
        (rate(1, 60, 1), Duration::from_secs(60), Duration::ZERO),
        (rate(3, 1, 1), Duration::from_nanos(333_333_334), Duration::ZERO),
    ] {
        let policy = policy(given);
        assert_eq!((policy.emission_interval(), policy.delay_tolerance()), (interval, tolerance));
    }
}

#[test]
fn a_full_store_refuses_new_keys_and_keeps_existing_budgets() {
    let budget = Budget::<u8>::new(KeyedGcra::with_hasher(
        policy(Rate {
            attempts: NonZeroU16::MIN,
            period: NonZeroU16::MIN,
            burst: 2.try_into().expect("nonzero"),
        }),
        NonZeroUsize::MIN,
        NonZeroUsize::MIN,
        RandomState::new(),
    ));
    let now = Duration::from_secs(5);
    assert_eq!(budget.check_at(&1, now), Ok(()));
    assert!(budget.check_at(&2, now).is_err(), "the one slot is taken");
    assert_eq!(budget.check_at(&1, now), Ok(()), "the tracked key keeps its burst");
    assert_eq!(budget.check_at(&2, now + Duration::from_secs(3)), Ok(()), "recovered, reclaimed");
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

#[test]
fn one_org_cannot_take_every_login_slot() {
    let admission = LoginAdmission::new(LoginLimits::default());
    let orgs = &admission.orgs;
    let lane = |org: Uuid| KeyedFair::<ORG_LANES>::lane(orgs.seed.hash_one(org));
    let loud = Uuid::from_u128(1);
    let quiet = (2..=u128::from(u16::MAX))
        .map(Uuid::from_u128)
        .find(|org| lane(*org) != lane(loud))
        .expect("org");
    let held = [orgs.admit(loud), orgs.admit(loud)];
    assert!(held.iter().all(Option::is_some), "half of four slots");
    assert!(orgs.admit(loud).is_none());
    assert!(orgs.admit(quiet).is_some());
    drop(held);
    assert!(orgs.admit(loud).is_some(), "slots return on drop");
}
