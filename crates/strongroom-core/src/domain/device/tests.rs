use super::*;

#[test]
fn kinds_round_trip_and_match_the_schema_enum() {
    let sql = include_str!("../../../migrations/031_devices.sql");
    let listed: Vec<&str> = sql
        .split_once("device_kind AS ENUM (")
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(list, _)| list.split(',').map(|name| name.trim().trim_matches('\'')).collect())
        .expect("device_kind enum");
    let kinds = [DeviceKind::Browser, DeviceKind::Native, DeviceKind::Cli, DeviceKind::Other];
    assert_eq!(kinds.map(DeviceKind::as_str).to_vec(), listed);
    for kind in kinds {
        assert_eq!(kind.as_str().parse(), Ok(kind));
    }
    assert_eq!("phone".parse::<DeviceKind>(), Err(DeviceError::UnknownKind));
}

#[test]
fn declarations_bound_their_text() {
    let long = "x".repeat(MAX_BYTES);
    assert!(DeviceDeclaration::new(&long, "Pixel 9", DeviceKind::Native).is_ok());
    assert!(DeviceDeclaration::new("a", "Büro-Laptop", DeviceKind::Browser).is_ok());
    let over = "x".repeat(MAX_BYTES + 1);
    for (id, label) in [
        ("", "l"),
        ("i", ""),
        (over.as_str(), "l"),
        ("i", over.as_str()),
        ("i\n", "l"),
        ("i", "l\0"),
    ] {
        assert_eq!(
            DeviceDeclaration::new(id, label, DeviceKind::Other),
            Err(DeviceError::Invalid),
            "{id:?} {label:?}"
        );
    }
}
