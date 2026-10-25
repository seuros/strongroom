//! A one-time link token: a verification link today, a recovery link later.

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
