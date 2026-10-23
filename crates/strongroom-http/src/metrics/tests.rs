use super::*;

#[test]
fn renders_every_counter_in_prometheus_text() {
    let metrics = Metrics::default();
    metrics.login(LoginOutcome::Success);
    metrics.login(LoginOutcome::ThrottledClient);
    metrics.login(LoginOutcome::ThrottledClient);
    metrics.connection_refused();
    metrics.request_timeout();
    metrics.session_busy();
    metrics.rotation_throttled();
    let text = metrics.render();
    for line in [
        "# TYPE strongroom_login_total counter",
        "strongroom_login_total{outcome=\"success\"} 1",
        "strongroom_login_total{outcome=\"throttled_client\"} 2",
        "strongroom_login_total{outcome=\"error\"} 0",
        "strongroom_session_busy_total 1",
        "strongroom_rotations_throttled_total 1",
        "strongroom_connections_refused_total 1",
        "strongroom_request_timeouts_total 1",
    ] {
        assert!(text.lines().any(|found| found == line), "missing {line:?} in\n{text}");
    }
    assert_eq!(text.matches("strongroom_login_total{").count(), LoginOutcome::ALL.len());
    for (index, outcome) in LoginOutcome::ALL.into_iter().enumerate() {
        assert_eq!(outcome as usize, index, "counter slots follow declaration order");
    }
}
