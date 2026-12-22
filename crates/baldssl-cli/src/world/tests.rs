//! The laws of [`ReadInput`], and the agreement of its two interpreters.

#![allow(
    clippy::disallowed_methods,
    reason = "the agreement of Os and Fixture is checked on real files"
)]

use std::ffi::OsStr;

use proptest::prelude::*;

use super::{Fixture, Os, ReadInput};

/// The result of a read, as text, so that two worlds' results compare.
fn shown(world: &mut impl ReadInput, path: Option<&OsStr>) -> String {
    match world.read_input(path) {
        Ok(bytes) => format!("{bytes:?}"),
        Err(e) => format!("error: {e}"),
    }
}

proptest! {
    /// Reading a file twice gives the same result, held or missing.
    #[test]
    fn reading_twice(
        bytes in prop::collection::vec(any::<u8>(), 0..64),
        held in any::<bool>(),
    ) {
        let mut world = Fixture::default();
        if held {
            world = world.with_file("f", bytes);
        }
        let first = shown(&mut world, Some(OsStr::new("f")));
        prop_assert_eq!(shown(&mut world, Some(OsStr::new("f"))), first);
    }

    /// Standard input is read once: the second read is empty.
    #[test]
    fn stdin_once(bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let mut world = Fixture::default().with_stdin(bytes.clone());
        prop_assert_eq!(world.read_input(None).unwrap(), bytes);
        prop_assert!(world.read_input(None).unwrap().is_empty());
    }
}

proptest! {
    /// A path's kind is known exactly when the path can be read.
    #[test]
    fn kind_known_when_readable(held in 0u8..3) {
        let path = OsStr::new("f");
        let mut world = match held {
            0 => Fixture::default(),
            1 => Fixture::default().with_file("f", b"x".to_vec()),
            _ => Fixture::default().with_other("f"),
        };
        prop_assert_eq!(
            world.opened_kind(path).is_ok(),
            world.read_input(Some(path)).is_ok()
        );
    }
}

/// The operating system and a fixture agree on the kind of a regular file,
/// of a missing one, and of `/dev/null`.
#[cfg(unix)]
#[test]
fn os_and_fixture_agree_on_kinds() {
    let path = std::env::temp_dir()
        .join(format!("baldssl-world-kind-{}.bin", std::process::id()));
    std::fs::write(&path, b"x").unwrap();
    let missing = path.with_extension("missing");
    let mut fixture = Fixture::default()
        .with_file(&path, b"x".to_vec())
        .with_other("/dev/null");
    let mut os = Os::default();
    for p in [
        path.as_os_str(),
        missing.as_os_str(),
        OsStr::new("/dev/null"),
    ] {
        let kind =
            |w: &mut dyn ReadInput| w.opened_kind(p).map_err(|e| e.to_string());
        assert_eq!(kind(&mut os), kind(&mut fixture), "{p:?}");
    }
    assert_eq!(
        os.read_input(Some(OsStr::new("/dev/null"))).unwrap(),
        fixture.read_input(Some(OsStr::new("/dev/null"))).unwrap()
    );
    std::fs::remove_file(&path).unwrap();
}

/// The operating system and a fixture holding the same file read the same
/// bytes, and report a missing file alike.
#[test]
fn os_and_fixture_agree() {
    let path = std::env::temp_dir()
        .join(format!("baldssl-world-{}.bin", std::process::id()));
    std::fs::write(&path, b"some bytes\n").unwrap();
    let mut fixture = Fixture::default().with_file(&path, b"some bytes\n");
    let missing = path.with_extension("missing");
    for p in [path.as_os_str(), missing.as_os_str()] {
        assert_eq!(
            shown(&mut Os::default(), Some(p)),
            shown(&mut fixture, Some(p))
        );
    }
    std::fs::remove_file(&path).unwrap();
}
