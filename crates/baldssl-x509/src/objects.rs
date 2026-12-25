//! Object names exactly as OpenSSL prints them.
//!
//! The table is generated from OpenSSL's `obj_mac.h` by
//! `scripts/gen/objects.py` (see `make objects`).

use crate::{BfCbcOid, Profile, error::Result, objects_table::OBJECTS};
use baldssl_core::{
    der::{Oid, syntax::ObjectId},
    utils::c_buffer,
};

/// Compares two dotted object identifiers arc by arc, as numbers (an arc has
/// no leading zero, so the longer is the larger): the order of [`OBJECTS`].
fn cmp_dotted(a: &str, b: &str) -> core::cmp::Ordering {
    let mut lhs = a.split('.');
    let mut rhs = b.split('.');
    loop {
        match (lhs.next(), rhs.next()) {
            (None, None) => return core::cmp::Ordering::Equal,
            (None, Some(_)) => return core::cmp::Ordering::Less,
            (Some(_), None) => return core::cmp::Ordering::Greater,
            (Some(l), Some(r)) => {
                let ord = l.len().cmp(&r.len()).then_with(|| l.cmp(r));
                if ord != core::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Where OpenSSL 3.5.10, 4.0.4 and 4.1.1 put `bf-cbc`, as the table
/// (generated from 3.5.10) has it ([`BfCbcOid::Moved`]).
const BF_CBC_MOVED: &str = "1.3.6.1.4.1.3029.1.1.2";
/// Where OpenSSL 3.0.22 and 3.6.5 have `bf-cbc` ([`BfCbcOid::Original`]).
const BF_CBC_ORIGINAL: &str = "1.3.6.1.4.1.3029.1.2";

/// OpenSSL's object names as a release line has them: the table, generated
/// from one release's `obj_mac.h`, with the line's own identifier for each
/// object whose identifier differs between lines ([`Profile::BF_CBC`]).
/// Printers find it in their layout ([`TextLayout`](crate::TextLayout),
/// [`NameLayout`](crate::NameLayout)), parsers take it as an argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectNames {
    /// [`Profile::BF_CBC`].
    bf_cbc: BfCbcOid,
}

impl ObjectNames {
    /// The table as generated, from OpenSSL 3.5.10: for names whose
    /// identifier no release line changes, such as a distinguished name's
    /// attribute types.
    pub(crate) const TABLE: ObjectNames = ObjectNames {
        bf_cbc: BfCbcOid::Moved,
    };

    /// The names of the release line `P`.
    #[must_use]
    pub const fn of<P>() -> Self
    where
        P: Profile,
    {
        ObjectNames { bf_cbc: P::BF_CBC }
    }

    /// The table's dotted form of an identifier the line names: itself,
    /// except where the line's identifier is not the table's; `None` for the
    /// table's identifier that the line leaves unnamed.
    fn table_dotted_opt(self, dotted: &str) -> Option<&str> {
        match self.bf_cbc {
            BfCbcOid::Original if dotted == BF_CBC_ORIGINAL => {
                Some(BF_CBC_MOVED)
            }
            BfCbcOid::Original if dotted == BF_CBC_MOVED => None,
            BfCbcOid::Moved | BfCbcOid::Original => Some(dotted),
        }
    }

    /// The line's dotted form of a table entry's identifier: the inverse of
    /// [`ObjectNames::table_dotted_opt`] on the table.
    fn line_dotted(self, table_dotted: &'static str) -> &'static str {
        match self.bf_cbc {
            BfCbcOid::Original if table_dotted == BF_CBC_MOVED => {
                BF_CBC_ORIGINAL
            }
            BfCbcOid::Moved | BfCbcOid::Original => table_dotted,
        }
    }

    /// The short and the long name of an object identifier, when the line
    /// has it.
    fn find_opt(self, dotted: &str) -> Option<(&'static str, &'static str)> {
        let dotted = self.table_dotted_opt(dotted)?;
        OBJECTS
            .binary_search_by(|(d, _, _)| cmp_dotted(d, dotted))
            .ok()
            .and_then(|i| OBJECTS.get(i))
            .map(|(_, sn, ln)| (*sn, *ln))
    }

    /// The line's identifier of a table entry, `None` for the three roots
    /// (see [`entry_oid_opt`]).
    fn entry_opt(self, entry: &(&'static str, &str, &str)) -> Option<ObjectId> {
        entry_oid_opt(self.line_dotted(entry.0))
    }

    /// `OBJ_nid2sn`, falling back to the dotted form like
    /// `OBJ_obj2txt(.., 1)`.
    ///
    /// # Errors
    ///
    /// When the OID cannot be rendered (see [`Oid::to_dotted`]).
    pub(crate) fn short_name(self, oid: &Oid<'_>) -> Result<String> {
        let dotted = oid.to_dotted()?;
        Ok(self
            .find_opt(&dotted)
            .map_or(dotted, |(sn, _)| sn.to_string()))
    }

    /// `i2a_ASN1_OBJECT` / `OBJ_obj2txt(.., 0)`: the long name if the line
    /// knows the object, else the dotted form.
    ///
    /// # Errors
    ///
    /// When the OID cannot be rendered (see [`Oid::to_dotted`]).
    pub(crate) fn long_name(self, oid: &Oid<'_>) -> Result<String> {
        let dotted = oid.to_dotted()?;
        Ok(self
            .find_opt(&dotted)
            .map_or(dotted, |(_, ln)| ln.to_string()))
    }

    /// Whether a short name, a long name or a dotted OID is in the line's
    /// table, as `OBJ_txt2nid` finds it, encodable or not.
    #[must_use]
    pub(crate) fn is_name(self, text: &str) -> bool {
        OBJECTS.iter().any(|(d, sn, ln)| {
            *sn == text || *ln == text || self.line_dotted(d) == text
        })
    }

    /// The object of a short name only, as OpenSSL's `OBJ_sn2nid` finds it:
    /// how a configuration names an extension.
    pub(crate) fn find_by_short_name_opt(self, text: &str) -> Option<ObjectId> {
        OBJECTS
            .iter()
            .find(|(_, sn, _)| *sn == text)
            .and_then(|entry| self.entry_opt(entry))
    }

    /// `OBJ_txt2nid`: the object a short name, a long name, or a dotted OID
    /// names, in that order, when the line has it in its table and it has
    /// an encoding (see [`entry_oid_opt`]). Names are case-sensitive, as in
    /// OpenSSL.
    #[must_use]
    pub(crate) fn find_by_name_opt(self, text: &str) -> Option<ObjectId> {
        OBJECTS
            .iter()
            .find(|(_, sn, _)| *sn == text)
            .or_else(|| OBJECTS.iter().find(|(_, _, ln)| *ln == text))
            .or_else(|| {
                OBJECTS.iter().find(|(d, _, _)| self.line_dotted(d) == text)
            })
            .and_then(|entry| self.entry_opt(entry))
    }

    /// Whether the line has this object in its table. An identifier without
    /// a dotted form (an arc of 2^128 or more, see [`Oid::to_dotted`]) is
    /// not in it: every entry has one.
    #[must_use]
    pub(crate) fn is_known(self, oid: &Oid<'_>) -> bool {
        oid.to_dotted()
            .is_ok_and(|dotted| self.find_opt(&dotted).is_some())
    }
}

/// OpenSSL's texts of an object identifier written into a C buffer, as
/// methods of the identifier: what an `i2v` method gets from
/// `OBJ_nid2sn` or `i2t_ASN1_OBJECT` into its fixed buffer, in the names
/// of a release line.
pub(crate) trait ObjectText {
    /// The short name in `objects`, or the dotted form, cut to a buffer of
    /// `size` bytes.
    ///
    /// # Errors
    ///
    /// When the OID cannot be rendered (see [`Oid::to_dotted`]).
    fn short_name_in(
        &self,
        objects: ObjectNames,
        size: usize,
    ) -> Result<String>;

    /// The long name in `objects`, or the dotted form, cut to a buffer of
    /// `size` bytes: `i2t_ASN1_OBJECT`.
    ///
    /// # Errors
    ///
    /// When the OID cannot be rendered (see [`Oid::to_dotted`]).
    fn long_name_in(&self, objects: ObjectNames, size: usize)
    -> Result<String>;
}

impl ObjectText for Oid<'_> {
    fn short_name_in(
        &self,
        objects: ObjectNames,
        size: usize,
    ) -> Result<String> {
        let name = objects.short_name(self)?;
        let written = c_buffer(&name, size);
        Ok(written.to_owned())
    }

    fn long_name_in(
        &self,
        objects: ObjectNames,
        size: usize,
    ) -> Result<String> {
        let name = objects.long_name(self)?;
        let written = c_buffer(&name, size);
        Ok(written.to_owned())
    }
}

/// The identifier of a table entry's dotted form, `None` for the three
/// roots `itu-t` (0), `iso` (1) and `joint-iso-itu-t` (2): an OBJECT
/// IDENTIFIER has at least two arcs ([X.690] 8.19.4), so these have no
/// encoding, in OpenSSL as here. Every other entry has one
/// (`entries_are_identifiers` tests the whole table).
///
/// [X.690]: https://www.itu.int/rec/T-REC-X.690
fn entry_oid_opt(dotted: &str) -> Option<ObjectId> {
    ObjectId::from_dotted_opt(dotted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted() {
        for pair in OBJECTS.windows(2) {
            assert_eq!(
                cmp_dotted(pair[0].0, pair[1].0),
                core::cmp::Ordering::Less,
                "{} !< {}",
                pair[0].0,
                pair[1].0
            );
        }
    }

    /// Every entry's dotted form is an object identifier, which the
    /// lookups' conversion relies on.
    #[test]
    fn entries_are_identifiers() {
        for (dotted, _, _) in OBJECTS {
            let root = !dotted.contains('.');
            assert_eq!(entry_oid_opt(dotted).is_none(), root, "{dotted}");
        }
        let table = ObjectNames::TABLE;
        assert!(
            table.is_name("ISO") && table.find_by_name_opt("ISO").is_none()
        );
    }

    /// Identifiers, buffer sizes, and the short and long texts that fit:
    /// a name, or a dotted form of 80 characters cut to the 79 of OpenSSL's
    /// 80-byte buffers.
    const EXP_BUFFER_TEXTS: [(&str, usize, &str, &str); 3] = [
        ("2.5.4.3", 80, "CN", "commonName"),
        ("2.5.4.3", 4, "CN", "com"),
        (
            "1.2.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.11",
            80,
            "1.2.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1",
            "1.2.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1",
        ),
    ];

    #[test]
    fn buffer_texts() {
        for (dotted, size, exp_short, exp_long) in EXP_BUFFER_TEXTS {
            let oid = ObjectId::from_dotted_opt(dotted).unwrap();
            assert_eq!(
                oid.as_oid()
                    .short_name_in(ObjectNames::TABLE, size)
                    .unwrap(),
                exp_short
            );
            assert_eq!(
                oid.as_oid().long_name_in(ObjectNames::TABLE, size).unwrap(),
                exp_long
            );
        }
    }

    #[test]
    fn lookups() {
        let table = ObjectNames::TABLE;
        assert_eq!(
            table.find_opt("1.2.840.113549.1.1.11"),
            Some(("RSA-SHA256", "sha256WithRSAEncryption"))
        );
        assert_eq!(table.find_opt("2.5.4.3"), Some(("CN", "commonName")));
        assert_eq!(table.find_opt("1.2.3.4.5"), None);
        let oid = Oid::parse(&[0x2a, 0x03, 0x04, 0x05]).unwrap();
        assert_eq!(table.long_name(&oid).unwrap(), "1.2.3.4.5");
        assert!(!table.is_known(&oid));
        assert_eq!(
            table.find_by_short_name_opt("keyUsage"),
            ObjectId::from_dotted_opt("2.5.29.15")
        );
        assert_eq!(table.find_by_short_name_opt("X509v3 Key Usage"), None);
        assert_eq!(
            table.find_by_name_opt("X509v3 Key Usage"),
            ObjectId::from_dotted_opt("2.5.29.15")
        );
        assert_eq!(
            table.find_by_name_opt("2.5.29.15"),
            ObjectId::from_dotted_opt("2.5.29.15")
        );
    }

    /// The identifier each line names `bf-cbc`, as `openssl asn1parse
    /// -genstr OID:<identifier>` prints it with OpenSSL 3.0.22 and 3.6.5
    /// ([`BfCbcOid::Original`]), and 3.5.10, 4.0.4 and 4.1.1
    /// ([`BfCbcOid::Moved`]): the line's identifier has the name, the other
    /// prints dotted, and the name gives back the line's identifier.
    #[test]
    fn bf_cbc_is_the_lines() {
        for (bf_cbc, named, unnamed) in [
            (BfCbcOid::Moved, BF_CBC_MOVED, BF_CBC_ORIGINAL),
            (BfCbcOid::Original, BF_CBC_ORIGINAL, BF_CBC_MOVED),
        ] {
            let names = ObjectNames { bf_cbc };
            let named_oid = ObjectId::from_dotted_opt(named).unwrap();
            let unnamed_oid = ObjectId::from_dotted_opt(unnamed).unwrap();
            assert_eq!(names.long_name(&named_oid.as_oid()).unwrap(), "bf-cbc");
            assert_eq!(
                names.short_name(&named_oid.as_oid()).unwrap(),
                "BF-CBC"
            );
            assert_eq!(
                names.long_name(&unnamed_oid.as_oid()).unwrap(),
                unnamed,
                "{bf_cbc:?}"
            );
            assert!(names.is_known(&named_oid.as_oid()));
            assert!(!names.is_known(&unnamed_oid.as_oid()));
            for text in ["bf-cbc", "BF-CBC", named] {
                assert_eq!(
                    names.find_by_name_opt(text),
                    Some(named_oid.clone()),
                    "{bf_cbc:?} {text}"
                );
            }
            assert_eq!(names.find_by_name_opt(unnamed), None, "{bf_cbc:?}");
            assert!(names.is_name(named) && !names.is_name(unnamed));
        }
    }

    /// Every other entry names the same identifier on every line: the two
    /// maps between the line's identifiers and the table's are inverse,
    /// and the identity off the moved object.
    #[test]
    fn only_bf_cbc_differs() {
        for bf_cbc in [BfCbcOid::Moved, BfCbcOid::Original] {
            let names = ObjectNames { bf_cbc };
            for (dotted, sn, ln) in OBJECTS {
                let line = names.line_dotted(dotted);
                assert_eq!(names.table_dotted_opt(line), Some(*dotted));
                if *dotted != BF_CBC_MOVED {
                    assert_eq!(line, *dotted);
                    assert_eq!(names.find_opt(dotted), Some((*sn, *ln)));
                }
            }
        }
    }

    /// Each profile names `bf-cbc` as its line does.
    #[test]
    fn profiles_choose_their_identifier() {
        assert_eq!(
            ObjectNames::of::<crate::profile::AnyProfile>(),
            ObjectNames {
                bf_cbc: <crate::profile::AnyProfile as Profile>::BF_CBC
            }
        );
        #[cfg(feature = "openssl-3-0")]
        assert_eq!(
            ObjectNames::of::<crate::OpenSsl30>().bf_cbc,
            BfCbcOid::Original
        );
        #[cfg(feature = "openssl-3-5")]
        assert_eq!(
            ObjectNames::of::<crate::OpenSsl35>().bf_cbc,
            BfCbcOid::Moved
        );
        #[cfg(feature = "openssl-3-6")]
        assert_eq!(
            ObjectNames::of::<crate::OpenSsl36>().bf_cbc,
            BfCbcOid::Original
        );
        #[cfg(feature = "openssl-4")]
        assert_eq!(
            ObjectNames::of::<crate::OpenSsl4>().bf_cbc,
            BfCbcOid::Moved
        );
        #[cfg(feature = "openssl-4-1")]
        assert_eq!(
            ObjectNames::of::<crate::OpenSsl41>().bf_cbc,
            BfCbcOid::Moved
        );
    }
}
