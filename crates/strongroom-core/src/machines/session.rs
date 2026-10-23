//! An issued login session.

persisted_machine! {
    name: Session,
    state: SessionState,
    event: SessionEvent,
    dynamic: DynamicSession,
    initial: Issued,
    states: [Issued, Rotated, Revoked, Expired],
    events {
        rotate {
            transition: { from: Issued, to: Rotated }
        }
        revoke {
            transition: { from: [Issued, Rotated], to: Revoked }
        }
        expire {
            transition: { from: [Issued, Rotated], to: Expired }
        }
    }
}
