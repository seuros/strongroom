//! A model of the recovery password decision, built on the persisted machines,
//! checked against both SQL functions that apply it: `issue_recovery_token`
//! and `complete_recovery`.
//!
//! The facts are read back from the database for every case, so the model
//! judges what the functions see, not what the setup meant to build.

use super::*;
use strongroom_core::auth::password::hash_password;
use strongroom_core::auth::registration::RegistrationRequest;
use strongroom_core::auth::verification::consume_verification;
use strongroom_core::machines::PersistedState;
use strongroom_core::machines::credential::{CredentialEvent, CredentialState};
use strongroom_core::machines::identity::IdentityState;
use strongroom_core::machines::token::{TokenEvent, TokenState};

use super::registration::{NEW_USER, issued, registered, scope};

/// A registration receipt for this identity, user and org.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Receipt {
    Absent,
    /// Registered without a password: the receipt names no credential.
    Passwordless,
    WithPassword,
}

/// What both functions decide by, for one presented link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Facts {
    identity: IdentityState,
    token: TokenState,
    /// The credential `password_credential` selects for the identity, if it
    /// selects one. Selecting none is an absence, not a credential state.
    selected: Option<CredentialState>,
    /// Any password credential of the principal, any state, any identity.
    any_password: bool,
    receipt: Receipt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Completion {
    /// The first password: nothing revoked, one credential added.
    First,
    /// The selected active credential revoked and replaced.
    Replacement,
    Refused,
}

impl Facts {
    /// What the selected credential, or its absence, allows.
    fn slot(self) -> Option<Completion> {
        self.selected.map_or_else(
            // A qualified empty slot: no password at all, and a receipt that
            // says the registration made none.
            || {
                (!self.any_password && self.receipt == Receipt::Passwordless)
                    .then_some(Completion::First)
            },
            // Replaceable exactly when its machine lets it be revoked.
            |state| state.apply(CredentialEvent::Revoke).is_ok().then_some(Completion::Replacement),
        )
    }

    /// Issuing: a verified identity and a slot the completion could fill.
    fn issues(self) -> bool {
        self.identity == IdentityState::Verified && self.slot().is_some()
    }

    /// Completing: also a link its machine lets be consumed, never one
    /// consumed or revoked.
    fn completes(self) -> Completion {
        let usable = self.identity == IdentityState::Verified
            && self.token.apply(TokenEvent::Consume).is_ok();
        if usable { self.slot().unwrap_or(Completion::Refused) } else { Completion::Refused }
    }
}

/// One case: the link's digest, its identity's address and owner, and the
/// facts the setup must have produced.
struct Case {
    name: &'static str,
    digest: [u8; 32],
    address: String,
    user: Uuid,
    expected: Facts,
}

const VERIFIED_PASSWORDLESS_NONE: Facts = Facts {
    identity: IdentityState::Verified,
    token: TokenState::Issued,
    selected: None,
    any_password: false,
    receipt: Receipt::Passwordless,
};

async fn verified_registration(
    pool: &PgPool,
    external_id: &'static str,
    identity: &'static str,
    password: Option<&'static str>,
) -> (Uuid, Uuid) {
    let receipt =
        registered(pool, RegistrationRequest { external_id, identity, password, ..NEW_USER }).await;
    let token = issued(pool, receipt.user_id).await;
    consume_verification(pool, scope(0), &token).await.expect("verify");
    (receipt.user_id, receipt.identity_id)
}

async fn password(pool: &PgPool, user: Uuid, identity: Uuid, state: CredentialState, hash: &str) {
    sqlx::query(
        "INSERT INTO credentials (user_id, identity_id, kind, state, secret_hash)
         VALUES ($1, $2, 'password', $3, $4)",
    )
    .bind(user)
    .bind(identity)
    .bind(state)
    .bind(hash)
    .execute(pool)
    .await
    .expect("password credential");
}

async fn second_identity(pool: &PgPool, user: Uuid, address: &str) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO identities (org_id, user_id, kind, value, state)
         VALUES ($1, $2, 'email', $3, 'Verified') RETURNING id",
    )
    .bind(ORG)
    .bind(user)
    .bind(address)
    .fetch_one(pool)
    .await
    .expect("second identity")
}

async fn link(pool: &PgPool, user: Uuid, identity: Uuid, digest: [u8; 32], state: TokenState) {
    sqlx::query(
        "INSERT INTO tokens (user_id, org_id, app_id, identity_id, kind, state, token_digest,
                             expires_at, consumed_at)
         VALUES ($1, $2, $3, $4, 'recovery', $5, $6, clock_timestamp() + interval '1 hour',
                 CASE WHEN $5 = 'Consumed' THEN clock_timestamp() END)",
    )
    .bind(user)
    .bind(ORG)
    .bind(APP)
    .bind(identity)
    .bind(state)
    .bind(&digest[..])
    .execute(pool)
    .await
    .expect("recovery link");
}

async fn facts(pool: &PgPool, digest: [u8; 32]) -> Facts {
    let (identity, token, selected, any_password, receipt): (
        IdentityState,
        TokenState,
        Option<CredentialState>,
        bool,
        Option<bool>,
    ) = sqlx::query_as(
        "SELECT i.state, t.state,
                (SELECT c.state FROM credentials c
                 WHERE c.id = password_credential(i.user_id, i.id)),
                EXISTS (SELECT 1 FROM credentials c
                        WHERE c.user_id = i.user_id AND c.kind = 'password'),
                (SELECT b.credential_id IS NULL FROM registration_bindings b
                 WHERE b.identity_id = i.id AND b.user_id = i.user_id AND b.org_id = t.org_id)
         FROM tokens t JOIN identities i ON i.id = t.identity_id
         WHERE t.token_digest = $1",
    )
    .bind(&digest[..])
    .fetch_one(pool)
    .await
    .expect("facts");
    let receipt = match receipt {
        None => Receipt::Absent,
        Some(true) => Receipt::Passwordless,
        Some(false) => Receipt::WithPassword,
    };
    Facts { identity, token, selected, any_password, receipt }
}

/// `(active, revoked)` password credentials of `user`.
async fn passwords(pool: &PgPool, user: Uuid) -> (i64, i64) {
    sqlx::query_as(
        "SELECT count(*) FILTER (WHERE state = 'Active'), count(*) FILTER (WHERE state = 'Revoked')
         FROM credentials WHERE user_id = $1 AND kind = 'password'",
    )
    .bind(user)
    .fetch_one(pool)
    .await
    .expect("passwords")
}

#[tokio::test]
#[ignore = "needs PostgreSQL 18 at STRONGROOM_TEST_DATABASE_URL"]
#[expect(clippy::too_many_lines, reason = "one matrix, one setup per row")]
async fn both_recovery_functions_decide_as_the_model_says() {
    let (pool, schema) = seeded_database("recoverymodel").await;
    let hash = hash_password("staple battery horse").await.expect("hash");
    let mut cases = Vec::new();

    // Verified, usable, no password, but no registration made it.
    let user: Uuid = sqlx::query_scalar(
        "WITH member AS (INSERT INTO users DEFAULT VALUES RETURNING id),
              account AS (INSERT INTO accounts (user_id, org_id, state)
                          SELECT id, $1, 'Active' FROM member),
              granted AS (INSERT INTO app_grants (user_id, app_id, state)
                          SELECT id, $2, 'Granted' FROM member)
         INSERT INTO identities (org_id, user_id, kind, value, state)
         SELECT $1, id, 'email', 'outsider@example.test', 'Verified' FROM member
         RETURNING user_id",
    )
    .bind(ORG)
    .bind(APP)
    .fetch_one(&pool)
    .await
    .expect("outsider");
    let identity: Uuid = sqlx::query_scalar("SELECT id FROM identities WHERE user_id = $1")
        .bind(user)
        .fetch_one(&pool)
        .await
        .expect("identity");
    link(&pool, user, identity, [1; 32], TokenState::Issued).await;
    cases.push(Case {
        name: "no receipt",
        digest: [1; 32],
        address: "outsider@example.test".into(),
        user,
        expected: Facts { receipt: Receipt::Absent, ..VERIFIED_PASSWORDLESS_NONE },
    });

    // A passwordless receipt, but a revoked password on the identity.
    let (user, identity) = verified_registration(&pool, "m-2", "revoked@example.test", None).await;
    password(&pool, user, identity, CredentialState::Revoked, &hash).await;
    link(&pool, user, identity, [2; 32], TokenState::Issued).await;
    cases.push(Case {
        name: "null receipt + revoked password",
        digest: [2; 32],
        address: "revoked@example.test".into(),
        user,
        expected: Facts {
            selected: Some(CredentialState::Revoked),
            any_password: true,
            ..VERIFIED_PASSWORDLESS_NONE
        },
    });

    // A passwordless receipt, and an active password on another identity.
    let (user, identity) = verified_registration(&pool, "m-3", "split@example.test", None).await;
    let other = second_identity(&pool, user, "split-other@example.test").await;
    password(&pool, user, other, CredentialState::Active, &hash).await;
    link(&pool, user, identity, [3; 32], TokenState::Issued).await;
    cases.push(Case {
        name: "password on another identity",
        digest: [3; 32],
        address: "split@example.test".into(),
        user,
        expected: Facts { any_password: true, ..VERIFIED_PASSWORDLESS_NONE },
    });

    // A registration with a password, recovered through its other identity:
    // that one has no password of its own to replace.
    let (user, _) =
        verified_registration(&pool, "m-4", "owner@example.test", Some("correct horse battery"))
            .await;
    let wrong = second_identity(&pool, user, "owner-other@example.test").await;
    link(&pool, user, wrong, [4; 32], TokenState::Issued).await;
    cases.push(Case {
        name: "wrong identity",
        digest: [4; 32],
        address: "owner-other@example.test".into(),
        user,
        expected: Facts {
            any_password: true,
            receipt: Receipt::Absent,
            ..VERIFIED_PASSWORDLESS_NONE
        },
    });

    // The original address is still unverified. A verified alias on that
    // same user cannot claim its empty password slot, even with an issued link.
    let registration = registered(
        &pool,
        RegistrationRequest {
            external_id: "m-alias",
            identity: "original@example.test",
            password: None,
            ..NEW_USER
        },
    )
    .await;
    let user = registration.user_id;
    let alias = second_identity(&pool, user, "alias@example.test").await;
    link(&pool, user, alias, [8; 32], TokenState::Issued).await;
    cases.push(Case {
        name: "alias of passwordless registration",
        digest: [8; 32],
        address: "alias@example.test".into(),
        user,
        expected: Facts { receipt: Receipt::Absent, ..VERIFIED_PASSWORDLESS_NONE },
    });

    // An ordinary active password.
    let (user, identity) =
        verified_registration(&pool, "m-5", "active@example.test", Some("correct horse battery"))
            .await;
    link(&pool, user, identity, [5; 32], TokenState::Issued).await;
    cases.push(Case {
        name: "active password",
        digest: [5; 32],
        address: "active@example.test".into(),
        user,
        expected: Facts {
            selected: Some(CredentialState::Active),
            any_password: true,
            receipt: Receipt::WithPassword,
            ..VERIFIED_PASSWORDLESS_NONE
        },
    });

    // A passwordless registrant: the first password.
    let (user, identity) = verified_registration(&pool, "m-6", "first@example.test", None).await;
    link(&pool, user, identity, [6; 32], TokenState::Issued).await;
    cases.push(Case {
        name: "first password",
        digest: [6; 32],
        address: "first@example.test".into(),
        user,
        expected: VERIFIED_PASSWORDLESS_NONE,
    });

    // The same, presenting a link already consumed.
    let (user, identity) = verified_registration(&pool, "m-7", "consumed@example.test", None).await;
    link(&pool, user, identity, [7; 32], TokenState::Consumed).await;
    cases.push(Case {
        name: "consumed token",
        digest: [7; 32],
        address: "consumed@example.test".into(),
        user,
        expected: Facts { token: TokenState::Consumed, ..VERIFIED_PASSWORDLESS_NONE },
    });

    let mut decided = Vec::new();
    for case in &cases {
        let seen = facts(&pool, case.digest).await;
        assert_eq!(seen, case.expected, "{}: the setup", case.name);

        // Issuing, rolled back: it would revoke the case's own link.
        let mut tx = pool.begin().await.expect("tx");
        let issuing: String = sqlx::query_scalar(
            "SELECT outcome FROM issue_recovery_token($1, $2, 'email', $3, $4, 600)",
        )
        .bind(ORG)
        .bind(APP)
        .bind(&case.address)
        .bind(&[0xee_u8; 32][..])
        .fetch_one(&mut *tx)
        .await
        .expect("issue");
        tx.rollback().await.expect("rollback");
        assert_eq!(issuing == "issued", seen.issues(), "{}: issue answered {issuing}", case.name);

        let before = passwords(&pool, case.user).await;
        let completing: String =
            sqlx::query_scalar("SELECT outcome FROM complete_recovery($1, $2, $3, $4)")
                .bind(ORG)
                .bind(APP)
                .bind(&case.digest[..])
                .bind(&hash)
                .fetch_one(&pool)
                .await
                .expect("complete");
        let after = passwords(&pool, case.user).await;
        let observed = match (completing.as_str(), after.0 - before.0, after.1 - before.1) {
            ("recovered", 1, 0) => Completion::First,
            ("recovered", 0, 1) => Completion::Replacement,
            ("invalid", 0, 0) => Completion::Refused,
            other => panic!("{}: unexpected {other:?}", case.name),
        };
        assert_eq!(observed, seen.completes(), "{}: completion", case.name);
        decided.push((case.name, seen.issues(), observed));
    }
    // The matrix is not vacuous: every outcome occurs.
    assert_eq!(
        decided,
        [
            ("no receipt", false, Completion::Refused),
            ("null receipt + revoked password", false, Completion::Refused),
            ("password on another identity", false, Completion::Refused),
            ("wrong identity", false, Completion::Refused),
            ("alias of passwordless registration", false, Completion::Refused),
            ("active password", true, Completion::Replacement),
            ("first password", true, Completion::First),
            ("consumed token", true, Completion::Refused),
        ]
    );
    cleanup(&pool, &schema).await;
}

/// The model's own corners, over every persisted state: no completion from a
/// link that is not Issued or an identity that is not Verified, and no
/// replacement but of an Active credential.
#[test]
fn the_model_never_completes_from_a_closed_state() {
    for &identity in IdentityState::ALL {
        for &token in TokenState::ALL {
            for selected in CredentialState::ALL.iter().copied().map(Some).chain([None]) {
                for any_password in [false, true] {
                    for receipt in [Receipt::Absent, Receipt::Passwordless, Receipt::WithPassword] {
                        let facts = Facts { identity, token, selected, any_password, receipt };
                        let completion = facts.completes();
                        if token != TokenState::Issued || identity != IdentityState::Verified {
                            assert_eq!(completion, Completion::Refused, "{facts:?}");
                        }
                        if completion == Completion::Replacement {
                            assert_eq!(selected, Some(CredentialState::Active), "{facts:?}");
                        }
                        if completion == Completion::First {
                            assert!(
                                selected.is_none()
                                    && !any_password
                                    && receipt == Receipt::Passwordless,
                                "{facts:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
