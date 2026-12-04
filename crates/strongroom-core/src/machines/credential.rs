//! A secret (e.g. a password hash) proving control of an identity.

persisted_machine! {
    name: Credential,
    state: CredentialState,
    event: CredentialEvent,
    dynamic: DynamicCredential,
    initial: Active,
    states: [Active, Pending, Revoked],
    events {
        confirm {
            transition: { from: Pending, to: Active }
        }
        cancel {
            transition: { from: Pending, to: Revoked }
        }
        revoke {
            transition: { from: Active, to: Revoked }
        }
    }
}
