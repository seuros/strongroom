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
}

#[test]
fn service_and_verify_outcomes_have_their_own_families() {
    let metrics = Metrics::default();
    metrics.registration(RegistrationOutcome::Created);
    metrics.registration(RegistrationOutcome::Replayed);
    metrics.registration(RegistrationOutcome::Replayed);
    metrics.issue(IssueOutcome::Throttled);
    metrics.verify(VerifyOutcome::AlreadyVerified);
    let text = metrics.render();
    for line in [
        "# TYPE strongroom_registration_total counter",
        "strongroom_registration_total{outcome=\"created\"} 1",
        "strongroom_registration_total{outcome=\"replayed\"} 2",
        "strongroom_registration_total{outcome=\"busy\"} 0",
        "strongroom_verification_issue_total{outcome=\"throttled\"} 1",
        "strongroom_verification_issue_total{outcome=\"issued\"} 0",
        "strongroom_verify_total{outcome=\"already_verified\"} 1",
        "strongroom_verify_total{outcome=\"verified\"} 0",
        "strongroom_login_total{outcome=\"success\"} 0",
    ] {
        assert!(text.lines().any(|found| found == line), "missing {line:?} in\n{text}");
    }
    for (family, outcomes) in [
        ("strongroom_registration_total{", RegistrationOutcome::ALL.len()),
        ("strongroom_verification_issue_total{", IssueOutcome::ALL.len()),
        ("strongroom_verify_total{", VerifyOutcome::ALL.len()),
    ] {
        assert_eq!(text.matches(family).count(), outcomes, "{family}");
    }
}
