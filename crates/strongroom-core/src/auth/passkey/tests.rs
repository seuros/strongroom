use super::counter_valid;

#[test]
fn counter_requires_progress_except_for_counterless_passkeys() {
    assert!(counter_valid(0, 0));
    assert!(counter_valid(0, 1));
    assert!(counter_valid(3, 4));
    assert!(!counter_valid(3, 3));
    assert!(!counter_valid(3, 0));
}
