//! A user's access to an app.

persisted_machine! {
    name: AppGrant,
    state: AppGrantState,
    event: AppGrantEvent,
    dynamic: DynamicAppGrant,
    initial: Granted,
    states: [Granted, Revoked],
    events {
        revoke {
            transition: { from: Granted, to: Revoked }
        }
        grant {
            transition: { from: Revoked, to: Granted }
        }
    }
}
