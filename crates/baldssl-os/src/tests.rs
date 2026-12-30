//! The PEM writer and the owner-only file.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;

use baldssl_core::{encoding::Encodable, pem::Pem, text::Text};
use baldssl_crypto::randomness::Randomness as _;

use super::{
    Access, DirectoryEntry, FileKind, WritePem as _, WriteText as _,
    create_owner_only, is_directory, opened_kind, read_entry, read_if_present,
    read_input, write_file,
};

/// A value whose encoding is fixed bytes.
struct Fixed(&'static [u8]);

impl Encodable for Fixed {
    type Bytes = &'static [u8];

    fn encode(&self) -> &'static [u8] {
        self.0
    }
}

impl Pem for Fixed {
    const LABEL: &'static str = "TEST";
}

impl Text for Fixed {
    type Layout = u8;
    type Error = baldssl_core::Error;

    /// The encoding, followed by the layout.
    fn to_text(&self, layout: u8) -> baldssl_core::Result<Vec<u8>> {
        let mut out = self.0.to_vec();
        out.push(layout);
        Ok(out)
    }
}

/// `write_text` writes exactly `to_text`, under the layout given.
#[test]
fn write_text_is_to_text() {
    let value = Fixed(b"baldssl");
    let mut out = Vec::new();
    value.write_text(b'!', &mut out).unwrap();
    assert_eq!(out, value.to_text(b'!').unwrap());
    assert_eq!(out, b"baldssl!");
}

/// `write_pem` writes exactly `to_pem`.
#[test]
fn write_pem_is_to_pem() {
    let value = Fixed(b"baldssl");
    let mut out = Vec::new();
    value.write_pem(&mut out).unwrap();
    assert_eq!(out, value.to_pem().into_bytes());
}

/// A new owner-only file holds what was written, and on Unix is readable
/// and writable by its owner only.
#[test]
fn owner_only_file() {
    let dir =
        std::env::temp_dir().join(format!("baldssl-os-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("k.pem");
    let value = Fixed(b"secret");
    value.write_pem(create_owner_only(&file).unwrap()).unwrap();
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(std::fs::read_to_string(&file).unwrap(), value.to_pem());
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}

/// What is written with an access reads back, a missing file reads as
/// absent, and an owner-only file has mode 0600.
#[test]
fn files_round_trip() {
    let dir = std::env::temp_dir()
        .join(format!("baldssl-os-files-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("f");
    assert_eq!(read_if_present(&path).unwrap(), None);
    assert!(matches!(
        read_input(Some(&path)),
        Err(crate::error::Error::NotFound { .. })
    ));
    for access in [Access::Default, Access::OwnerOnly] {
        std::fs::remove_file(&path).ok();
        write_file(&path, access, b"bytes").unwrap();
        assert_eq!(read_input(Some(&path)).unwrap(), b"bytes");
        assert_eq!(read_if_present(&path).unwrap().unwrap(), b"bytes");
        assert_eq!(opened_kind(&path).unwrap(), FileKind::Regular);
        #[cfg(unix)]
        if access == Access::OwnerOnly {
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
    std::fs::remove_file(&path).unwrap();
    // A directory opens for reading where it is a file like the others, and
    // is not a regular file; a missing file does not open.
    #[cfg(unix)]
    assert_eq!(opened_kind(&dir).unwrap(), FileKind::Other);
    assert!(matches!(
        opened_kind(&path),
        Err(crate::error::Error::NotFound { .. })
    ));
    std::fs::remove_dir(&dir).unwrap();
}

/// Two draws from the operating system differ (a failure has probability
/// `2^-256`).
#[test]
#[allow(
    clippy::disallowed_types,
    reason = "the test checks the operating system's own draws"
)]
fn os_randomness_draws_differ() {
    let draw = || {
        let mut bytes = [0u8; 32];
        super::OsRandomness.fill(&mut bytes).unwrap();
        bytes
    };
    assert_ne!(draw(), draw());
}

/// The system clock is past 2026-01-01T00:00:00Z, when this test was
/// written.
#[test]
fn the_clock_is_past_2026() {
    assert!(super::unix_now().unwrap() > 1_767_225_600);
}

/// A numbered file of a certificate directory: a file reads to its bytes,
/// a missing one is absent, and a directory, and on Unix a broken symbolic
/// link, are there but do not read.
#[test]
fn directory_entries() {
    let dir = std::env::temp_dir()
        .join(format!("baldssl-os-entries-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("1a2b3c4d.0");
    std::fs::write(&file, b"bytes").unwrap();
    assert_eq!(read_entry(&file), DirectoryEntry::Bytes(b"bytes".to_vec()));
    assert_eq!(read_entry(&dir.join("1a2b3c4d.1")), DirectoryEntry::Absent);
    let inner = dir.join("1a2b3c4d.2");
    std::fs::create_dir(&inner).unwrap();
    assert_eq!(read_entry(&inner), DirectoryEntry::Unreadable);
    #[cfg(unix)]
    {
        let link = dir.join("1a2b3c4d.3");
        std::os::unix::fs::symlink(dir.join("missing"), &link).unwrap();
        assert_eq!(read_entry(&link), DirectoryEntry::Unreadable);
        std::fs::remove_file(&link).unwrap();
    }
    assert!(is_directory(&inner));
    assert!(!is_directory(&file));
    assert!(!is_directory(&dir.join("missing")));
    std::fs::remove_dir(&inner).unwrap();
    std::fs::remove_file(&file).unwrap();
    std::fs::remove_dir(&dir).unwrap();
}
