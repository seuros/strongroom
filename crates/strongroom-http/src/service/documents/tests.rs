use super::*;

#[test]
fn full_cache_refreshes_in_place_and_evicts_only_a_batch_for_new_clients() {
    let docs = Documents::new(Fetcher::public());
    let keys: Vec<_> = (0..CAPACITY).map(|i| i.to_string()).collect();
    for key in &keys {
        docs.remember(key, Uuid::nil(), DEFAULT_FRESH);
    }
    let hits = || keys.iter().filter(|key| docs.known(key).is_some()).count();
    let updated = Uuid::from_u128(1);
    docs.remember("0", updated, DEFAULT_FRESH);
    assert_eq!(docs.known("0"), Some(updated));
    assert_eq!(hits(), CAPACITY);

    docs.remember("extra", updated, DEFAULT_FRESH);
    assert_eq!(docs.known("extra"), Some(updated));
    assert_eq!(hits(), CAPACITY - EVICTION_BATCH);
}
