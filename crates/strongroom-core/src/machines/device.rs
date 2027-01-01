//! A device an application declared. Stored as the `device_state` enum.

persisted_machine! {
    name: Device,
    state: DeviceState,
    event: DeviceEvent,
    dynamic: DynamicDevice,
    initial: Active,
    states: [Active, Revoked],
    events {
        revoke {
            transition: { from: Active, to: Revoked }
        }
    }
}
