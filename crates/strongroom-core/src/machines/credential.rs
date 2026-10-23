//! A secret (e.g. a password hash) proving control of an identity.

persisted_machine! {
    name: Credential,
    state: CredentialState,
    event: CredentialEvent,
    dynamic: DynamicCredential,
    initial: Active,
    states: [Active, Revoked],
    events {
        revoke {
            transition: { from: Active, to: Revoked }
        }
    }
}
