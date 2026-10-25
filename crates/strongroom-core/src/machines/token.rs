//! A one-time link token: a verification link or a recovery link.

persisted_machine! {
    name: Token,
    state: TokenState,
    event: TokenEvent,
    dynamic: DynamicToken,
    initial: Issued,
    states: [Issued, Consumed, Revoked],
    events {
        consume {
            transition: { from: Issued, to: Consumed }
        }
        revoke {
            transition: { from: Issued, to: Revoked }
        }
    }
}
