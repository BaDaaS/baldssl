//! RSA-PSS public keys: read and written as OpenSSL 3.5.9 reads and writes
//! them, and the signatures a restricted key takes, as its provider decides
//! (`rsa_sig.c`).

use baldssl_core::{
    Error,
    encoding::{Decodable, Encodable},
};
use baldssl_crypto::{
    hash::Algorithm as Hash,
    signature::{
        SignatureAlgorithm,
        rsa::pss::{PssParameters, SaltLength},
    },
};
use baldssl_test_utils::hex;

use super::RsaPssPublicKey;
use crate::{PkeyPublic, PkeyType, SignatureCheck};

/// A 1024-bit RSA-PSS key without restrictions, as
/// `openssl genpkey -algorithm RSA-PSS` makes it and `pkey -pubout -outform
/// DER` writes it (3.5.9).
const UNRESTRICTED: &str = concat!(
    "30819d300b06092a864886f70d01010a03818d0030818902818100d809898057",
    "10f92a0f46a439eae0fb0a1b831c084e1caff9729a6e6068fa69f9218b002002",
    "a40bdd2ddfa4ca6240591e8de555d7cb294620a0cf7fa5c9d80e28d5c59041b0",
    "fac852d75b7cd977e92fcdc368bf2358889953e05a647b3445e116f7bf569b95",
    "997d0e5fac06f1585d48832f5c1be87eb9037ff5c0c13fbad2c14d0203010001",
);

/// A 1024-bit RSA-PSS key restricted to SHA-256, MGF1 with SHA-256 and a
/// salt of at least 32 bytes, as OpenSSL 3.5.9 makes and writes it
/// (`rsa_pss_keygen_md:sha256`, `rsa_pss_keygen_mgf1_md:sha256`,
/// `rsa_pss_keygen_saltlen:32`).
pub(crate) const RESTRICTED: &str = concat!(
    "3081d3304106092a864886f70d01010a3034a00f300d06096086480165030402",
    "010500a11c301a06092a864886f70d010108300d060960864801650304020105",
    "00a20302012003818d0030818902818100f06d999325b72be8b7887fbeafd45a",
    "cd637d8aa482398a289dcc753a5ce29111b5b7ba44c800e08ebc6252a176ec11",
    "915aaf07a2a6137183172bb6c86f2ab0582c577430a4fc337cf3eda4f1f7fe2a",
    "dadbb1a677b2c495705099a0072e6b852d5948fed6b83c8102991e069b3432b0",
    "508829ff3aca9b6dd52d8b3f469a68ff270203010001",
);

/// [`RESTRICTED`] with its hashes written without NULL parameters, which
/// OpenSSL 3.5.9 reads and writes back as [`RESTRICTED`].
const BARE: &str = concat!(
    "3081cf303d06092a864886f70d01010a3030a00d300b06096086480165030402",
    "01a11a301806092a864886f70d010108300b0609608648016503040201a20302",
    "012003818d0030818902818100f06d999325b72be8b7887fbeafd45acd637d8a",
    "a482398a289dcc753a5ce29111b5b7ba44c800e08ebc6252a176ec11915aaf07",
    "a2a6137183172bb6c86f2ab0582c577430a4fc337cf3eda4f1f7fe2adadbb1a6",
    "77b2c495705099a0072e6b852d5948fed6b83c8102991e069b3432b0508829ff",
    "3aca9b6dd52d8b3f469a68ff270203010001",
);

/// The key `hex` holds, read as `PkeyPublic` reads an RSA-PSS key.
fn rsa_pss(hex_der: &str) -> RsaPssPublicKey {
    match PkeyPublic::decode(&hex(hex_der)).unwrap() {
        PkeyPublic::RsaPss(key) => key,
        other @ (PkeyPublic::Typed(_) | PkeyPublic::Rsa(_)) => {
            panic!("not an RSA-PSS key: {other:?}")
        }
    }
}

/// OpenSSL's keys read back to their bytes, and a key in another form is
/// written as OpenSSL writes it.
#[test]
fn keys_are_written_as_openssl_writes_them() {
    for (input, written) in [
        (UNRESTRICTED, UNRESTRICTED),
        (RESTRICTED, RESTRICTED),
        (BARE, RESTRICTED),
    ] {
        let key = PkeyPublic::decode(&hex(input)).unwrap();
        assert_eq!(key.key_type(), PkeyType::RsaPss);
        assert_eq!(key.encode(), hex(written));
    }
}

/// [`UNRESTRICTED`] with NULL parameters, which OpenSSL 3.5.9 does not
/// load (`ossl_rsa_param_decode`: not a SEQUENCE).
const NULL_PARAMETERS: &str = concat!(
    "30819f300d06092a864886f70d01010a050003818d0030818902818100d80989",
    "805710f92a0f46a439eae0fb0a1b831c084e1caff9729a6e6068fa69f9218b00",
    "2002a40bdd2ddfa4ca6240591e8de555d7cb294620a0cf7fa5c9d80e28d5c590",
    "41b0fac852d75b7cd977e92fcdc368bf2358889953e05a647b3445e116f7bf56",
    "9b95997d0e5fac06f1585d48832f5c1be87eb9037ff5c0c13fbad2c14d020301",
    "0001",
);

/// [`UNRESTRICTED`] restricted to a trailer field of 2, which OpenSSL 3.5.9
/// loads and does not write back (`ossl_DER_w_RSASSA_PSS_params`).
const TRAILER_2: &str = concat!(
    "3081a4301206092a864886f70d01010a3005a30302010203818d003081890281",
    "8100d80989805710f92a0f46a439eae0fb0a1b831c084e1caff9729a6e6068fa",
    "69f9218b002002a40bdd2ddfa4ca6240591e8de555d7cb294620a0cf7fa5c9d8",
    "0e28d5c59041b0fac852d75b7cd977e92fcdc368bf2358889953e05a647b3445",
    "e116f7bf569b95997d0e5fac06f1585d48832f5c1be87eb9037ff5c0c13fbad2",
    "c14d0203010001",
);

/// The parameters OpenSSL does not load (NULL, which is not a SEQUENCE)
/// and those it does not write back (a trailer field of 2) are refused.
#[test]
fn refused_parameters() {
    for (spki, reason) in [
        (
            NULL_PARAMETERS,
            "RSA-PSS key parameters OpenSSL cannot load",
        ),
        (TRAILER_2, "RSA-PSS key with a trailer field other than 1"),
    ] {
        assert_eq!(
            PkeyPublic::decode(&hex(spki)).err(),
            Some(Error::unsupported(reason))
        );
    }
}

/// RSASSA-PSS with `hash`, MGF1 on `mgf1`, and `salt_length`.
fn pss(hash: Hash, mgf1: Hash, salt_length: SaltLength) -> PssParameters {
    PssParameters {
        hash,
        mgf1,
        salt_length,
    }
}

/// What the restricted key takes: its hash and MGF1 hash, a salt of at
/// least 32 bytes, or a salt OpenSSL computes; the unrestricted key takes
/// every PSS signature. OpenSSL 3.5.9's `verify` refuses a signature of a
/// restricted CA key with another hash, another MGF1 hash, or a 20-byte
/// salt ("digest not allowed", "pss saltlen too small"), and takes the
/// rest.
#[test]
fn what_a_restricted_key_takes() {
    let restricted = rsa_pss(RESTRICTED);
    let unrestricted = rsa_pss(UNRESTRICTED);
    for (parameters, taken) in [
        (pss(Hash::Sha256, Hash::Sha256, SaltLength::Exact(32)), true),
        (pss(Hash::Sha256, Hash::Sha256, SaltLength::Exact(64)), true),
        (pss(Hash::Sha256, Hash::Sha256, SaltLength::Digest), true),
        (pss(Hash::Sha256, Hash::Sha256, SaltLength::Auto), true),
        (pss(Hash::Sha256, Hash::Sha256, SaltLength::Max), true),
        (
            pss(Hash::Sha256, Hash::Sha256, SaltLength::AutoDigestMax),
            true,
        ),
        (
            pss(Hash::Sha256, Hash::Sha256, SaltLength::Exact(20)),
            false,
        ),
        (
            pss(Hash::Sha512, Hash::Sha256, SaltLength::Exact(32)),
            false,
        ),
        (
            pss(Hash::Sha256, Hash::Sha384, SaltLength::Exact(32)),
            false,
        ),
    ] {
        assert_eq!(restricted.allows(&parameters), taken, "{parameters:?}");
        assert!(unrestricted.allows(&parameters), "{parameters:?}");
    }
}

/// The key checks a signature only with parameters it takes: another
/// algorithm, or PSS parameters it refuses, is an error before any
/// verification; bytes that are no signature under taken parameters fail.
#[test]
fn signatures_are_checked_with_parameters_the_key_takes() {
    let key = PkeyPublic::decode(&hex(RESTRICTED)).unwrap();
    let taken = SignatureAlgorithm::RsaPss(pss(
        Hash::Sha256,
        Hash::Sha256,
        SaltLength::Exact(32),
    ));
    let refused = SignatureAlgorithm::RsaPss(pss(
        Hash::Sha512,
        Hash::Sha256,
        SaltLength::Exact(32),
    ));
    let signature = [0u8; 128];
    assert_eq!(
        key.check_signature(taken, b"message", &signature),
        Ok(SignatureCheck::Failed)
    );
    for algorithm in [refused, SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256)] {
        assert_eq!(
            key.check_signature(algorithm, b"message", &signature).err(),
            Some(Error::invalid(
                "the signature algorithm does not match the key"
            ))
        );
        assert!(!key.verify(algorithm, b"message", &signature));
    }
    assert!(key.signs_with(refused));
    assert!(!key.signs_with(SignatureAlgorithm::RsaPkcs1v15(Hash::Sha256)));
}
