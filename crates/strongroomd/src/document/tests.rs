use super::*;
use strongroom_core::auth::provision::ProvisionRequest;
use strongroom_core::auth::replacement::PasswordReplacement;

/// This crate's own copies: a packaged tarball cannot read a sibling crate's
/// fixtures. `tests/provision.rs` checks the copies against the originals.
const IMPORT: &str = include_str!("../../tests/fixtures/provision.toml");
const REPLACEMENT: &str = include_str!("../../tests/fixtures/replace_password.toml");

type Reader = fn(&Path) -> anyhow::Result<()>;

fn import(path: &Path) -> anyhow::Result<()> {
    read(path, "provisioning document", ProvisionRequest::from_toml).map(drop)
}

fn replacement(path: &Path) -> anyhow::Result<()> {
    read(path, "replacement document", PasswordReplacement::from_toml).map(drop)
}

#[test]
fn document_reader_is_bounded_private_and_masks_secret_parse_errors() {
    use std::io::{Seek as _, Write as _};

    let cases: [(&str, Reader, &str, &str); 2] = [
        (IMPORT, import, "provisioning document", "invalid provisioning document"),
        (REPLACEMENT, replacement, "replacement document", "invalid password replacement document"),
    ];
    for (fixture, read_document, what, invalid) in cases {
        let mut file = tempfile::NamedTempFile::new().expect("private fixture");
        file.write_all(fixture.as_bytes()).expect("fixture");
        read_document(file.path()).expect("valid fixture");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for mode in [0o644, 0o640, 0o604] {
                file.as_file()
                    .set_permissions(std::fs::Permissions::from_mode(mode))
                    .expect("unsafe mode");
                let error = read_document(file.path()).expect_err("group/world access");
                assert_eq!(
                    error.to_string(),
                    format!("{what} must not grant group or other permissions"),
                    "{mode:o}"
                );
            }
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))
                .expect("private mode");
        }
        file.as_file_mut().set_len(0).expect("truncate");
        file.rewind().expect("rewind");
        file.write_all(b"password_hash = 'do-not-echo-this' broken").expect("bad fixture");
        let error = read_document(file.path()).expect_err("invalid TOML");
        assert_eq!(format!("{error:#}"), invalid);
        file.as_file_mut().set_len((MAX_DOCUMENT_BYTES + 1) as u64).expect("oversize");
        assert!(read_document(file.path()).is_err());
        let directory = tempfile::TempDir::new().expect("directory");
        let error = read_document(directory.path()).expect_err("not a regular file");
        assert!(error.to_string().contains(what), "{error:#}");
    }
}
