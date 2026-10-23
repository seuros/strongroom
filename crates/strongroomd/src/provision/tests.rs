use super::*;

/// This crate's own copy: a packaged tarball cannot read a sibling crate's
/// fixtures. `tests/provision.rs` checks the copy against the original.
const FIXTURE: &str = include_str!("../../tests/fixtures/provision.toml");

#[test]
fn document_reader_is_bounded_and_masks_secret_parse_errors() {
    use std::io::{Seek as _, Write as _};

    let mut file = tempfile::NamedTempFile::new().expect("private fixture");
    file.write_all(FIXTURE.as_bytes()).expect("fixture");
    read_request(file.path()).expect("valid fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .expect("unsafe mode");
        assert!(read_request(file.path()).is_err(), "refuse group/world-readable import");
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .expect("private mode");
    }
    file.as_file_mut().set_len(0).expect("truncate");
    file.rewind().expect("rewind");
    file.write_all(b"password_hash = 'do-not-echo-this' broken").expect("bad fixture");
    let error = read_request(file.path()).expect_err("invalid TOML");
    assert_eq!(format!("{error:#}"), "invalid provisioning document");
    file.as_file_mut().set_len((MAX_DOCUMENT_BYTES + 1) as u64).expect("oversize");
    assert!(read_request(file.path()).is_err());
}
