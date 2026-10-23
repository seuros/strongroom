//! A user's membership of an org.

persisted_machine! {
    name: Account,
    state: AccountState,
    event: AccountEvent,
    dynamic: DynamicAccount,
    initial: Active,
    states: [Active, Suspended, Disabled],
    events {
        suspend {
            transition: { from: Active, to: Suspended }
        }
        reinstate {
            transition: { from: Suspended, to: Active }
        }
        disable {
            transition: { from: [Active, Suspended], to: Disabled }
        }
    }
}
