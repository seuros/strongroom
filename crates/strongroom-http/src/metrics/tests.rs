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
    metrics.rotation_rate_limited();
    let text = metrics.render();
    for line in [
        "# TYPE strongroom_login_total counter",
        "strongroom_login_total{outcome=\"success\"} 1",
        "strongroom_login_total{outcome=\"throttled_client\"} 2",
        "strongroom_login_total{outcome=\"error\"} 0",
        "strongroom_session_busy_total 1",
        "strongroom_rotations_throttled_total 1",
        "strongroom_rotations_rate_limited_total 1",
        "strongroom_connections_refused_total 1",
        "strongroom_request_timeouts_total 1",
        "# TYPE strongroom_login_refused_distinct_identities gauge",
        "strongroom_login_refused_distinct_identities 0",
    ] {
        assert!(text.lines().any(|found| found == line), "missing {line:?} in\n{text}");
    }
    assert_eq!(text.matches("strongroom_login_total{").count(), LoginOutcome::ALL.len());
}

#[test]
fn service_verify_recovery_and_change_outcomes_have_their_own_families() {
    let metrics = Metrics::default();
    metrics.registration(RegistrationOutcome::Created);
    metrics.registration(RegistrationOutcome::Replayed);
    metrics.registration(RegistrationOutcome::Replayed);
    metrics.issue(IssueOutcome::Throttled);
    metrics.verify(VerifyOutcome::AlreadyVerified);
    metrics.recovery_issue(RecoveryIssueOutcome::Issued);
    metrics.recovery(RecoveryOutcome::InvalidPassword);
    metrics.password_change(PasswordChangeOutcome::Changed);
    metrics.password_change(PasswordChangeOutcome::Refused);
    metrics.account_control(AccountControlOutcome::Suspended);
    metrics.import(ImportOutcome::Replaced);
    metrics.delegation(DelegationOutcome::Answered);
    let text = metrics.render();
    for line in [
        "# TYPE strongroom_registration_total counter",
        "strongroom_registration_total{outcome=\"created\"} 1",
        "# TYPE strongroom_delegation_total counter",
        "strongroom_delegation_total{outcome=\"answered\"} 1",
        "strongroom_delegation_total{outcome=\"busy\"} 0",
        "strongroom_registration_total{outcome=\"replayed\"} 2",
        "strongroom_registration_total{outcome=\"busy\"} 0",
        "strongroom_verification_issue_total{outcome=\"throttled\"} 1",
        "strongroom_verification_issue_total{outcome=\"issued\"} 0",
        "strongroom_verify_total{outcome=\"already_verified\"} 1",
        "strongroom_verify_total{outcome=\"verified\"} 0",
        "strongroom_recovery_issue_total{outcome=\"issued\"} 1",
        "strongroom_recovery_total{outcome=\"invalid_password\"} 1",
        "strongroom_recovery_total{outcome=\"recovered\"} 0",
        "strongroom_password_change_total{outcome=\"changed\"} 1",
        "strongroom_password_change_total{outcome=\"refused\"} 1",
        "strongroom_account_control_total{outcome=\"suspended\"} 1",
        "strongroom_account_control_total{outcome=\"busy\"} 0",
        "strongroom_import_total{outcome=\"replaced\"} 1",
        "strongroom_import_total{outcome=\"created\"} 0",
        "strongroom_login_total{outcome=\"success\"} 0",
    ] {
        assert!(text.lines().any(|found| found == line), "missing {line:?} in\n{text}");
    }
    for (family, outcomes) in [
        ("strongroom_registration_total{", RegistrationOutcome::ALL.len()),
        ("strongroom_verification_issue_total{", IssueOutcome::ALL.len()),
        ("strongroom_verify_total{", VerifyOutcome::ALL.len()),
        ("strongroom_recovery_issue_total{", RecoveryIssueOutcome::ALL.len()),
        ("strongroom_recovery_total{", RecoveryOutcome::ALL.len()),
        ("strongroom_password_change_total{", PasswordChangeOutcome::ALL.len()),
        ("strongroom_account_control_total{", AccountControlOutcome::ALL.len()),
        ("strongroom_import_total{", ImportOutcome::ALL.len()),
    ] {
        assert_eq!(text.matches(family).count(), outcomes, "{family}");
    }
}
