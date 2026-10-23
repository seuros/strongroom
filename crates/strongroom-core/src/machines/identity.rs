//! A login handle (email, username, ...) bound to a user within an org.

persisted_machine! {
    name: Identity,
    state: IdentityState,
    event: IdentityEvent,
    dynamic: DynamicIdentity,
    initial: Unverified,
    states: [Unverified, Verified, Disabled],
    events {
        verify {
            transition: { from: Unverified, to: Verified }
        }
        disable {
            transition: { from: [Unverified, Verified], to: Disabled }
        }
        reenable {
            transition: { from: Disabled, to: Unverified }
        }
    }
}
