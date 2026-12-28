//! Validity periods from system times: they agree with the periods from
//! Unix seconds, and refuse what a certificate cannot hold.

use std::time::{Duration, UNIX_EPOCH};

use baldssl_core::der::TimeRangeError;
use proptest::prelude::*;

use crate::{Validity, ValidityError};

/// The last second a four-digit year writes, 9999-12-31T23:59:59Z.
const END_OF_9999: u64 = 253_402_300_799;

proptest! {
    /// From 1970 to 9999, `starting_at` and `between` are
    /// `from_unix_seconds` of the same seconds.
    #[test]
    fn agrees_with_unix_seconds(
        start in 0u64..=END_OF_9999,
        length in 0u64..=END_OF_9999,
    ) {
        let end = start.saturating_add(length).min(END_OF_9999);
        let expected = Validity::from_unix_seconds(start, end);
        let not_before = UNIX_EPOCH + Duration::from_secs(start);
        let not_after = UNIX_EPOCH + Duration::from_secs(end);
        prop_assert_eq!(
            Validity::between(not_before, not_after),
            Ok(expected.clone())
        );
        prop_assert_eq!(
            Validity::starting_at(not_before, Duration::from_secs(end - start)),
            Ok(expected)
        );
    }
}

/// An empty period is one second; an end before the start, a time before
/// 1970 and an end after 9999 are refused.
#[test]
fn boundaries() {
    let at = |seconds: u64| UNIX_EPOCH + Duration::from_secs(seconds);
    assert_eq!(
        Validity::between(at(10), at(10)),
        Ok(Validity::from_unix_seconds(10, 10))
    );
    assert_eq!(
        Validity::between(at(11), at(10)),
        Err(ValidityError::EndBeforeStart)
    );
    assert_eq!(
        Validity::starting_at(
            UNIX_EPOCH - Duration::from_secs(1),
            Duration::ZERO
        ),
        Err(ValidityError::Time(TimeRangeError::BeforeUnixEpoch))
    );
    assert_eq!(
        Validity::starting_at(at(END_OF_9999), Duration::from_secs(1)),
        Err(ValidityError::Time(TimeRangeError::AfterYear9999))
    );
    assert_eq!(
        Validity::starting_at(at(0), Duration::MAX),
        Err(ValidityError::Time(TimeRangeError::AfterYear9999))
    );
    assert_eq!(
        ValidityError::EndBeforeStart.to_string(),
        "the end of the validity is before its start"
    );
}
