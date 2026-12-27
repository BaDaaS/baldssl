//! The OpenSSL release line this build of baldssl imitates.
//!
//! The line is chosen when baldssl is built, by exactly one of the Cargo
//! features of this crate, `openssl-3-0`, `openssl-3-5` (the default),
//! `openssl-3-6`, `openssl-4` (OpenSSL 4.0) or `openssl-4-1`, which each
//! binary forwards: a binary imitates one release line, and [`Line`] is its
//! [`Profile`]. The library, `baldssl-x509`, can compile several lines at
//! once (its tests check each); only the binaries depend on this crate, so
//! its features are unified with no other crate's and can exclude each
//! other.

#[cfg(not(any(
    all(
        feature = "openssl-3-0",
        not(feature = "openssl-3-5"),
        not(feature = "openssl-3-6"),
        not(feature = "openssl-4"),
        not(feature = "openssl-4-1")
    ),
    all(
        feature = "openssl-3-5",
        not(feature = "openssl-3-0"),
        not(feature = "openssl-3-6"),
        not(feature = "openssl-4"),
        not(feature = "openssl-4-1")
    ),
    all(
        feature = "openssl-3-6",
        not(feature = "openssl-3-0"),
        not(feature = "openssl-3-5"),
        not(feature = "openssl-4"),
        not(feature = "openssl-4-1")
    ),
    all(
        feature = "openssl-4",
        not(feature = "openssl-3-0"),
        not(feature = "openssl-3-5"),
        not(feature = "openssl-3-6"),
        not(feature = "openssl-4-1")
    ),
    all(
        feature = "openssl-4-1",
        not(feature = "openssl-3-0"),
        not(feature = "openssl-3-5"),
        not(feature = "openssl-3-6"),
        not(feature = "openssl-4")
    ),
)))]
compile_error!(
    "baldssl imitates one OpenSSL release line: enable exactly one of the \
     features openssl-3-0, openssl-3-5, openssl-3-6, openssl-4 and \
     openssl-4-1"
);

use baldssl_pkey::PrivateKeyDer;
use baldssl_x509::{DefaultKeyIdentifiers, Profile, SelfSignedAuthorityKeyId};

use crate::args::IntKind;

/// The release line this build imitates: OpenSSL 3.0.
#[cfg(feature = "openssl-3-0")]
pub type Line = baldssl_x509::OpenSsl30;

/// The release line this build imitates: OpenSSL 3.5.
#[cfg(all(feature = "openssl-3-5", not(feature = "openssl-3-0")))]
pub type Line = baldssl_x509::OpenSsl35;

/// The release line this build imitates: OpenSSL 3.6.
#[cfg(all(
    feature = "openssl-3-6",
    not(feature = "openssl-3-0"),
    not(feature = "openssl-3-5")
))]
pub type Line = baldssl_x509::OpenSsl36;

/// The release line this build imitates: OpenSSL 4.0.
#[cfg(all(
    feature = "openssl-4",
    not(feature = "openssl-3-0"),
    not(feature = "openssl-3-5"),
    not(feature = "openssl-3-6")
))]
pub type Line = baldssl_x509::OpenSsl4;

/// The release line this build imitates: OpenSSL 4.1.
#[cfg(all(
    feature = "openssl-4-1",
    not(feature = "openssl-3-0"),
    not(feature = "openssl-3-5"),
    not(feature = "openssl-3-6"),
    not(feature = "openssl-4")
))]
pub type Line = baldssl_x509::OpenSsl41;

/// The release line as a value, for the tests that pick their known answer
/// by line.
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub const fn compat() -> baldssl_x509::Compat {
    Line::COMPAT
}

/// What `opt_cipher_any` (`apps/lib/opt.c`) says of a name that is not a
/// cipher, in OpenSSL 3.0 and 3.1.
#[cfg(feature = "openssl-3-0")]
const UNKNOWN_CIPHER: &str = "Unknown cipher";

/// What `opt_cipher_any` says of a name that is not a cipher from OpenSSL
/// 3.2, where an undeclared option is read as one.
const UNKNOWN_OPTION_OR_CIPHER: &str = "Unknown option or cipher";

/// Where the release lines' applications (OpenSSL's `apps/`) differ: what
/// the commands print, accept and write, beyond the library's [`Profile`].
/// Each item's default is what the lines share; each line's type
/// overrides it where it differs.
pub trait Apps: Profile {
    /// What a second option an application does not declare does
    /// (`opt_next` in `apps/lib/opt.c`): OpenSSL 3.0 and 3.1 keep the last
    /// one, and from 3.2 the second is refused as it is read ("Multiple
    /// digest or unknown options").
    const UNDECLARED_OPTIONS: UndeclaredOptions = UndeclaredOptions::OneOnly;

    /// How an operand where an application takes none is reported. OpenSSL
    /// 3.0 and 3.1's applications go to their `opthelp` label, which prints
    /// only the hint at `-help` (`apps/pkey.c`, `apps/genpkey.c`); from 3.2,
    /// `opt_check_rest_arg` (`apps/lib/opt.c`) names the operand first.
    const EXTRA_OPERANDS: ExtraOperands = ExtraOperands::Named;

    /// What `opt_cipher_any` (`apps/lib/opt.c`) says of a name that is not
    /// a cipher: "Unknown cipher" in OpenSSL 3.0 and 3.1, "Unknown option or
    /// cipher" from 3.2, where an undeclared option is read as one.
    const UNKNOWN_CIPHER_MESSAGE: &'static str = UNKNOWN_OPTION_OR_CIPHER;

    /// The form `openssl pkey -outform DER` writes a private key in.
    /// OpenSSL 3.0 to 3.5 call `i2d_PrivateKey_bio` (`apps/pkey.c`), which
    /// writes the algorithm's traditional form (SEC 1's ECPrivateKey for
    /// EC); from 3.6, `apps/pkey.c` calls `i2d_PKCS8PrivateKey_bio` unless
    /// `-traditional` is given.
    const PRIVATE_KEY_DER: PrivateKeyDer = PrivateKeyDer::Traditional;

    /// The form `openssl genpkey -outform DER` writes the key it generates
    /// in. OpenSSL 3.0 to 3.6 call `i2d_PrivateKey_bio`
    /// (`apps/genpkey.c`), which writes the algorithm's traditional form
    /// (SEC 1's ECPrivateKey for EC); from 4.0, `apps/genpkey.c` calls
    /// `encode_private_key` (`apps/lib/apps.c`), which asks for
    /// "PrivateKeyInfo", PKCS#8. The change comes one release after
    /// [`Apps::PRIVATE_KEY_DER`]'s.
    const GENERATED_KEY_DER: PrivateKeyDer = PrivateKeyDer::Traditional;

    /// Whether `openssl x509 -req` warns, before its own message, that the
    /// request's self-signature does not match. From 3.2, `load_csr` in
    /// `apps/lib/apps.c` checks the signature as it loads the request and
    /// prints "Warning: CSR self-signature does not match the contents";
    /// 3.0's `load_csr` does not check it.
    const CSR_SIGNATURE_WARNING: CsrSignatureWarning =
        CsrSignatureWarning::Printed;

    /// What `openssl x509 -extensions` does without `-extfile`. In 3.x,
    /// `apps/x509.c` prints "Warning: ignoring -extensions option without
    /// -extfile" and goes on; in 4, it looks the section up in the default
    /// configuration file (`app_conf_try_string` on the loaded
    /// configuration), and fails with "Error checking extension section"
    /// when it is not there.
    const EXTENSIONS_WITHOUT_FILE: ExtensionsWithoutFile =
        ExtensionsWithoutFile::Ignored;

    /// The stream `openssl req -verify` prints "Certificate request
    /// self-signature verify OK" on: `bio_err` in `apps/req.c` of 3.0 and
    /// 3.1, `bio_out` (standard output, whatever `-out` says) from 3.2.
    const REQUEST_VERIFIED_STREAM: Stream = Stream::Stdout;

    /// How `openssl dgst -verify` loads its public key (`load_pubkey` in
    /// `apps/lib/apps.c`): 3.0 reads a public key only; from 3.2, it falls
    /// back to reading a private key and taking its public half, and a file
    /// that holds neither is reported as the failure of that fallback.
    const PUBLIC_KEY_LOADING: PublicKeyLoading =
        PublicKeyLoading::PrivateFallback;

    /// The form of the message `load_key_certs_crls` in `apps/lib/apps.c`
    /// prints for keys or certificates it cannot load. 3.0 says "Could not
    /// read" (with " any" for a list of certificates), names the credential
    /// as its first draft did ("key", "cert", "certs"), and gives no reason
    /// for a file that does not open. 3.2 rewrote it with `FAIL_NAME`: "Could
    /// not find", the credential named in full ("private key",
    /// "certificate", "certificates"), and the system's reason ("No such
    /// file or directory") after a file that does not open. 4 says "Could
    /// not find or decode".
    const LOAD_MESSAGE: LoadMessage = LoadMessage::Find;

    /// What `openssl x509 -checkend` asks of the certificate
    /// (`apps/x509.c`). OpenSSL 3.0 to 3.6 ask `X509_cmp_time` about the
    /// notAfter alone. OpenSSL 4 asks `X509_check_certificate_times`, which
    /// looks at the notBefore first: a certificate not valid yet will not
    /// expire, whatever its notAfter.
    const END_CHECK: EndCheck = EndCheck::NotAfter;

    /// Whether `load_cert` in `apps/lib/apps.c` follows a certificate it
    /// could not load with `Unable to load <desc>`: 3.0 does after every
    /// failure; from 3.2 it does only for a certificate fetched over HTTP.
    const CERTIFICATE_LOAD_SUMMARY: CertificateLoadSummary =
        CertificateLoadSummary::Omitted;

    /// Whether `openssl dgst` signs and verifies with a key that signs the
    /// message itself (Ed25519). 3.0's `apps/dgst.c` feeds the input
    /// through `EVP_DigestSignUpdate`, which such a key refuses ("Key type
    /// not supported for this operation"); later lines read the input whole
    /// and sign it in one shot (`do_fp_oneshot_sign`).
    const DGST_ONESHOT: OneshotSigning = OneshotSigning::Supported;

    /// How `openssl dgst` reads the input of a one-shot signature or
    /// verification (Ed25519), `do_fp_oneshot_sign` in `apps/dgst.c`. To
    /// 4.0 every input is read into memory, at most 16 MiB. From 4.1 a
    /// named file is mapped into memory instead (`app_mmap_file` in
    /// `apps/lib/apps.c`), with no limit, and only standard input is read;
    /// on Unix systems only, as elsewhere 4.1 reads every input as 4.0.
    const ONESHOT_INPUT: OneshotInput = OneshotInput::Buffered;

    /// How `x509` and `req` read the value of `-days`, once `opt_next`
    /// has checked it: `days = atoi(opt_arg())` in `apps/x509.c` and
    /// `apps/req.c` to 4.0, which reads the decimal digits at the start (so
    /// `0x10` is 0 days and `010` is 10); `days = opt_int_arg()` from 4.1,
    /// the value checked (16 and 8).
    const DAYS_VALUE: NumberReading = NumberReading::Atoi;

    /// How `dgst` reads the value of `-xoflen`, once `opt_next` has checked
    /// it as a positive `int`: `xoflen = atoi(opt_arg())` in `apps/dgst.c`
    /// to 4.0 (`0x10` is 0, no length, and `010` is 10); `xoflen =
    /// opt_int_arg()` from 4.1, the value checked (16 and 8).
    const XOFLEN_VALUE: NumberReading = NumberReading::Atoi;

    /// What `x509 -days` takes (its entry in `x509_options`, `apps/x509.c`):
    /// any `int` (`'n'`) to 4.0, which lets 0 and -1 through; a positive
    /// one (`'p'`) from 4.1. `req -days` takes a positive one in every line.
    const X509_DAYS: IntKind = IntKind::Any;

    /// What `req` and `x509` do with a validity that ends before it starts
    /// (`-days -1`): 3.0's `set_cert_times` (`apps/lib/apps.c`) does not
    /// compare the times; from 3.2 it refuses it, "Error: end date before
    /// start date".
    const END_BEFORE_START: EndBeforeStart = EndBeforeStart::Refused;

    /// Whether `req` and `x509` say why a validity's end cannot be set
    /// (`-days` past 9999): `set_cert_times` (`apps/lib/apps.c`) prints
    /// "Error setting notAfter certificate field" from 3.4, and fails
    /// without a word before.
    const TIME_FIELD_ERROR: TimeFieldReport = TimeFieldReport::Printed;

    /// What `openssl x509` checks of the certificate before it writes it.
    /// To 4.0, `check_cert_attributes` (`apps/lib/apps.c`) checks only
    /// `-checkhost`, `-checkemail` and `-checkip`, so nothing without them.
    /// 4.1 replaced it with `check_cert_might_be_valid`, which verifies the
    /// certificate against itself, trusted, whatever the options (with
    /// `X509_V_FLAG_NO_CHECK_TIME`, `X509_V_FLAG_PARTIAL_CHAIN`,
    /// `X509_V_FLAG_IGNORE_CRITICAL` and any purpose), and fails, after the
    /// printing options, on any error but a rejection.
    const CERTIFICATE_CHECK: CertificateCheck = CertificateCheck::None;

    /// The options of `rand` that only some lines declare (`rand_options`,
    /// `apps/rand.c`): `-engine` in the 3.x lines (3.0.18, 3.5.10, 3.6.5),
    /// neither in 4.0 (4.0.4, which removed engines), and `-n`, which drops
    /// the newline after `-hex`, from 4.1 (4.1.0).
    const RAND_OPTIONS: RandOptions = RandOptions::Engine;

    /// Whether `req -x509` puts an authority key identifier on the
    /// self-signed certificate it writes with the default configuration:
    /// the `v3_ca` section of `apps/openssl.cnf` says `keyid:always,issuer`
    /// in the 3.x lines, so it does, and `keyid:nonss,issuer:nonss` from
    /// 4.0, so it does not.
    const SELF_SIGNED_AUTHORITY_KEY_ID: SelfSignedAuthorityKeyId =
        SelfSignedAuthorityKeyId::Written;

    /// When `x509 -req -CA` adds a subject and an authority key identifier:
    /// when signing (`do_X509_sign` in `apps/lib/apps.c`) from 3.2, and in
    /// 3.0 only to a certificate with extensions already; from 4.0, from
    /// the `default_skid_akid` section of `apps/openssl.cnf`.
    const DEFAULT_KEY_IDENTIFIERS: DefaultKeyIdentifiers =
        DefaultKeyIdentifiers::AtSigning;

    /// How `openssl pkeyutl` checks `-peerkey` against the operation, in
    /// `apps/pkeyutl.c`. 3.0 tests `peerkey != NULL && pkey_op !=
    /// EVP_PKEY_OP_DERIVE` and prints "no peer key given (-peerkey
    /// parameter).", the message of the opposite case, which it does not
    /// check: `-derive` without `-peerkey` goes on, and fails to derive.
    /// 3.5 and later check both cases, each with its own message.
    const PKEYUTL_PEER_OPTION: PeerKeyOption = PeerKeyOption::Checked;

    /// What `openssl pkeyutl` prints when its key does not load, after the
    /// loader's own line (`apps/pkeyutl.c`): 3.0 loads it in `init_ctx`,
    /// and reports "Error initializing context"; 3.5 and later load it in
    /// `get_pkey`, and report "Error loading key".
    const PKEYUTL_KEY_FAILURE: &'static str = PKEYUTL_ERROR_LOADING_KEY;

    /// What `openssl pkeyutl` does with a peer key of another type than
    /// its own (`setup_peer` in `apps/pkeyutl.c`): 3.0 hands it to
    /// `EVP_PKEY_derive_set_peer`, which refuses it; 3.5 and later compare
    /// the types first, and name both.
    const PKEYUTL_PEER_TYPE: PeerTypeCheck = PeerTypeCheck::Named;

    /// Whether `genpkey` reports the steps of a generation without
    /// `-verbose` or `-quiet` (`verbose` in `apps/genpkey.c`): to 3.6 it
    /// does (3.0's `genpkey_cb` unless `-quiet`, then `static int verbose =
    /// 1`), from 4.0 it does not (`static int verbose = 0`).
    const GENPKEY_PROGRESS: Verbosity = Verbosity::Verbose;

    /// What a verbose `genpkey` writes before it generates: nothing to 3.6,
    /// which passes `0 /* not verbose */` to `app_keygen`; from 4.0, which
    /// passes `verbose`, `app_keygen` (`apps/lib/apps.c`) writes
    /// `Generating <algorithm> key`, the algorithm as given.
    const GENPKEY_ANNOUNCEMENT: Announcement = Announcement::Silent;

    /// How `prime` reads a number to test (`apps/prime.c`): 3.0 (3.0.22)
    /// hands it to `BN_dec2bn` or `BN_hex2bn` alone, which read its longest
    /// prefix of digits, after a `-`; from 3.5 (3.5.10) `check_num` first
    /// refuses a number with anything but digits.
    const PRIME_VALUE: PrimeValue = PrimeValue::Whole;

    /// What `prime` does after a number it cannot read (`apps/prime.c`): to
    /// 3.5 (3.5.10) it says so and stops, with exit code 1; from 3.6
    /// (3.6.5), whose `process_num` says so and returns, it goes on to the
    /// next, and exits with 0.
    const PRIME_UNREADABLE: PrimeUnreadable = PrimeUnreadable::Stops;

    /// What `prime` says when there is no number to test (`apps/prime.c`):
    /// 3.0 (3.0.22) goes to `opthelp` at once, with the hint at `-help`
    /// alone; from 3.5 (3.5.10) it says "Missing number (s) to check" first.
    const PRIME_MISSING_NUMBERS: PrimeMissingNumbers =
        PrimeMissingNumbers::Said;

    /// The options of `prime` that only some lines declare
    /// (`prime_options`, `apps/prime.c`): `-in`, which reads the numbers
    /// from files, from 3.6 (3.6.5), which also moves `-hex` to the
    /// general options with a longer description.
    const PRIME_OPTIONS: PrimeOptions = PrimeOptions::Base;

    /// The options of `genrsa` that only some lines declare
    /// (`genrsa_options`, `apps/genrsa.c`): `-engine` in the 3.x lines
    /// (3.0.22, 3.5.10, 3.6.5), which 4.0 removed with the engines; `-quiet`
    /// from 3.5 (3.5.10), not in 3.0 (3.0.22).
    const GENRSA_OPTIONS: GenrsaOptions = GenrsaOptions::EngineAndQuiet;

    /// What `genrsa` says of a size of 0 bits or fewer (`apps/genrsa.c`):
    /// nothing in the 3.x lines, which go to `end` (3.6.5); from 4.0
    /// (4.0.4), `<command>: Invalid number of bits: <size>`.
    const GENRSA_NONPOSITIVE_BITS: NonPositiveBits = NonPositiveBits::Silent;

    /// What `genrsa` says of a second operand (`apps/genrsa.c`): 3.0
    /// (3.0.22) says "Extra arguments given." before the hint at `-help`;
    /// from 3.5 (3.5.10), `opt_check_rest_arg` names the first operand, as
    /// the other applications do.
    const GENRSA_EXTRA_OPERANDS: GenrsaExtraOperands =
        GenrsaExtraOperands::Named;

    /// The options of `ec` that only some lines declare (`ec_options`,
    /// `apps/ec.c`): `-engine` in the 3.x lines (3.0.22, 3.5.10, 3.6.5),
    /// which 4.0 removed with the engines (4.1.1).
    const EC_OPTIONS: EngineOption = EngineOption::Engine;

    /// The options of `rsa` that only some lines declare (`rsa_options`,
    /// `apps/rsa.c`): `-engine` in the 3.x lines (3.0.22, 3.5.10, 3.6.5),
    /// which 4.0 removed with the engines (4.1.1).
    const RSA_OPTIONS: EngineOption = EngineOption::Engine;

    /// The options of `ecparam` that only some lines declare
    /// (`ecparam_options`, `apps/ecparam.c`): `-engine` in the 3.x lines
    /// (3.0.22, 3.5.10, 3.6.5), which 4.0 removed with the engines (4.1.1).
    const ECPARAM_OPTIONS: EngineOption = EngineOption::Engine;

    /// When `ecparam` creates its output (`bio_open_owner`,
    /// `apps/ecparam.c`): 3.0 (3.0.22) at once, after the command line, so
    /// that a curve that does not load leaves the file `-out` names empty;
    /// from 3.5 (3.5.10), once the parameters are made or loaded.
    const ECPARAM_OUTPUT: OutputOpening = OutputOpening::AfterParameters;

    /// How `ecparam` reads a file given `-inform DER` (`load_keyparams_suppress`,
    /// `apps/lib/apps.c`): the 3.x lines read DER alone; from 4.0 (4.1.1) a
    /// decoder that takes any encoding reads it, PEM included, and says
    /// `Unable to decode file <file>` for each key type it tries (EC, then
    /// SM2) when nothing decodes.
    const ECPARAM_DER_FILES: DerFiles = DerFiles::Der;

    /// What `ecparam` says of an input file that does not open, before its
    /// own line (`load_key_certs_crls`, `apps/lib/apps.c`): 3.0 (3.0.22)
    /// "Could not open file or uri for loading", with no newline, once for
    /// each key type it tries (EC, then SM2); from 3.5 (3.5.10), which asks
    /// the loader to be quiet, nothing.
    const ECPARAM_MISSING_INPUT: MissingInput = MissingInput::Silent;

    /// What `BIO_printf` writes for a null string (`%s` of `NULL`): the 3.x
    /// lines `<NULL>` (`fmtstr`, `crypto/bio/bio_print.c`, 3.6.5); from 4.0
    /// (4.1.1), which formats through the C library, `(null)`.
    const PRINTED_NULL: &'static str = "<NULL>";

    /// What `ec` says on standard error as it goes (`apps/ec.c`): "read EC
    /// key" before it loads the key and "writing EC key" before it writes
    /// one, in 3.0 (3.0.22) and 3.5 (3.5.10); nothing from 3.6 (3.6.5),
    /// which removed both lines.
    const EC_PROGRESS: EcProgress = EcProgress::Said;
}

#[cfg(feature = "openssl-3-0")]
impl Apps for baldssl_x509::OpenSsl30 {
    const DEFAULT_KEY_IDENTIFIERS: DefaultKeyIdentifiers =
        DefaultKeyIdentifiers::AtSigningWithExtensions;
    const UNDECLARED_OPTIONS: UndeclaredOptions = UndeclaredOptions::LastKept;
    const EXTRA_OPERANDS: ExtraOperands = ExtraOperands::HintOnly;
    const UNKNOWN_CIPHER_MESSAGE: &'static str = UNKNOWN_CIPHER;
    const CSR_SIGNATURE_WARNING: CsrSignatureWarning =
        CsrSignatureWarning::Silent;
    const REQUEST_VERIFIED_STREAM: Stream = Stream::Stderr;
    const PUBLIC_KEY_LOADING: PublicKeyLoading = PublicKeyLoading::PublicOnly;
    const LOAD_MESSAGE: LoadMessage = LoadMessage::Read;
    const CERTIFICATE_LOAD_SUMMARY: CertificateLoadSummary =
        CertificateLoadSummary::Printed;
    const DGST_ONESHOT: OneshotSigning = OneshotSigning::Refused;
    const END_BEFORE_START: EndBeforeStart = EndBeforeStart::Accepted;
    const TIME_FIELD_ERROR: TimeFieldReport = TimeFieldReport::Silent;
    const PKEYUTL_PEER_OPTION: PeerKeyOption = PeerKeyOption::Inverted;
    const PKEYUTL_KEY_FAILURE: &'static str = PKEYUTL_ERROR_INITIALIZING;
    const PKEYUTL_PEER_TYPE: PeerTypeCheck = PeerTypeCheck::Library;
    const PRIME_VALUE: PrimeValue = PrimeValue::Prefix;
    const PRIME_MISSING_NUMBERS: PrimeMissingNumbers =
        PrimeMissingNumbers::HintOnly;
    const GENRSA_OPTIONS: GenrsaOptions = GenrsaOptions::Engine;
    const GENRSA_EXTRA_OPERANDS: GenrsaExtraOperands =
        GenrsaExtraOperands::Said;
    const ECPARAM_OUTPUT: OutputOpening = OutputOpening::First;
    const ECPARAM_MISSING_INPUT: MissingInput = MissingInput::Said;
}

#[cfg(feature = "openssl-3-5")]
impl Apps for baldssl_x509::OpenSsl35 {}

#[cfg(feature = "openssl-3-6")]
impl Apps for baldssl_x509::OpenSsl36 {
    const EC_PROGRESS: EcProgress = EcProgress::Silent;
    const PRIVATE_KEY_DER: PrivateKeyDer = PrivateKeyDer::Pkcs8;
    const PRIME_UNREADABLE: PrimeUnreadable = PrimeUnreadable::Skipped;
    const PRIME_OPTIONS: PrimeOptions = PrimeOptions::InFiles;
}

#[cfg(feature = "openssl-4")]
impl Apps for baldssl_x509::OpenSsl4 {
    const EC_OPTIONS: EngineOption = EngineOption::Base;
    const RSA_OPTIONS: EngineOption = EngineOption::Base;
    const ECPARAM_OPTIONS: EngineOption = EngineOption::Base;
    const ECPARAM_DER_FILES: DerFiles = DerFiles::AnyEncoding;
    const PRINTED_NULL: &'static str = "(null)";
    const EC_PROGRESS: EcProgress = EcProgress::Silent;
    const END_CHECK: EndCheck = EndCheck::NotBeforeFirst;
    const SELF_SIGNED_AUTHORITY_KEY_ID: SelfSignedAuthorityKeyId =
        SelfSignedAuthorityKeyId::Omitted;
    const DEFAULT_KEY_IDENTIFIERS: DefaultKeyIdentifiers =
        DefaultKeyIdentifiers::FromConfiguration;
    const RAND_OPTIONS: RandOptions = RandOptions::Neither;
    const PRIVATE_KEY_DER: PrivateKeyDer = PrivateKeyDer::Pkcs8;
    const GENERATED_KEY_DER: PrivateKeyDer = PrivateKeyDer::Pkcs8;
    const EXTENSIONS_WITHOUT_FILE: ExtensionsWithoutFile =
        ExtensionsWithoutFile::DefaultConfiguration;
    const LOAD_MESSAGE: LoadMessage = LoadMessage::FindOrDecode;
    const GENPKEY_PROGRESS: Verbosity = Verbosity::Quiet;
    const GENPKEY_ANNOUNCEMENT: Announcement = Announcement::Named;
    const PRIME_UNREADABLE: PrimeUnreadable = PrimeUnreadable::Skipped;
    const PRIME_OPTIONS: PrimeOptions = PrimeOptions::InFiles;
    const GENRSA_OPTIONS: GenrsaOptions = GenrsaOptions::Quiet;
    const GENRSA_NONPOSITIVE_BITS: NonPositiveBits = NonPositiveBits::Said;
}

#[cfg(feature = "openssl-4-1")]
impl Apps for baldssl_x509::OpenSsl41 {
    const EC_OPTIONS: EngineOption = EngineOption::Base;
    const RSA_OPTIONS: EngineOption = EngineOption::Base;
    const ECPARAM_OPTIONS: EngineOption = EngineOption::Base;
    const ECPARAM_DER_FILES: DerFiles = DerFiles::AnyEncoding;
    const PRINTED_NULL: &'static str = "(null)";
    const EC_PROGRESS: EcProgress = EcProgress::Silent;
    const END_CHECK: EndCheck = EndCheck::NotBeforeFirst;
    const SELF_SIGNED_AUTHORITY_KEY_ID: SelfSignedAuthorityKeyId =
        SelfSignedAuthorityKeyId::Omitted;
    const DEFAULT_KEY_IDENTIFIERS: DefaultKeyIdentifiers =
        DefaultKeyIdentifiers::FromConfiguration;
    const PRIVATE_KEY_DER: PrivateKeyDer = PrivateKeyDer::Pkcs8;
    const GENERATED_KEY_DER: PrivateKeyDer = PrivateKeyDer::Pkcs8;
    const EXTENSIONS_WITHOUT_FILE: ExtensionsWithoutFile =
        ExtensionsWithoutFile::DefaultConfiguration;
    const LOAD_MESSAGE: LoadMessage = LoadMessage::FindOrDecode;
    // OpenSSL maps files on Unix only (`OPENSSL_SYS_UNIX` with
    // `_POSIX_MAPPED_FILES`, `apps/dgst.c`), and reads them elsewhere.
    #[cfg(unix)]
    const ONESHOT_INPUT: OneshotInput = OneshotInput::MappedFiles;
    const DAYS_VALUE: NumberReading = NumberReading::Checked;
    const XOFLEN_VALUE: NumberReading = NumberReading::Checked;
    const X509_DAYS: IntKind = IntKind::Positive;
    const CERTIFICATE_CHECK: CertificateCheck = CertificateCheck::MightVerify;
    const RAND_OPTIONS: RandOptions = RandOptions::NoNewline;
    const GENPKEY_PROGRESS: Verbosity = Verbosity::Quiet;
    const GENPKEY_ANNOUNCEMENT: Announcement = Announcement::Named;
    const PRIME_UNREADABLE: PrimeUnreadable = PrimeUnreadable::Skipped;
    const PRIME_OPTIONS: PrimeOptions = PrimeOptions::InFiles;
    const GENRSA_OPTIONS: GenrsaOptions = GenrsaOptions::Quiet;
    const GENRSA_NONPOSITIVE_BITS: NonPositiveBits = NonPositiveBits::Said;
}

/// Whether `genpkey` reports the steps of a generation
/// ([`Apps::GENPKEY_PROGRESS`], `-verbose` and `-quiet`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    /// It does not (`-quiet`).
    Quiet,
    /// It does (`-verbose`).
    Verbose,
}

/// What a verbose `genpkey` writes before it generates
/// ([`Apps::GENPKEY_ANNOUNCEMENT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum Announcement {
    /// Nothing (3.0 to 3.6).
    Silent,
    /// `Generating <algorithm> key` (4.0 and 4.1).
    Named,
}

/// The options of `genrsa` a line declares beyond the ones they share
/// ([`Apps::GENRSA_OPTIONS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum GenrsaOptions {
    /// `-engine`, which baldssl does not implement (3.0).
    Engine,
    /// `-engine` and `-quiet` (3.5 and 3.6).
    EngineAndQuiet,
    /// `-quiet` (4.0 and 4.1).
    Quiet,
}

/// What `genrsa` says of a size of 0 bits or fewer
/// ([`Apps::GENRSA_NONPOSITIVE_BITS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum NonPositiveBits {
    /// Nothing: it fails with exit code 1 (3.x).
    Silent,
    /// `Invalid number of bits: <size>` (4.0 and 4.1).
    Said,
}

/// Whether a command's options include `-engine`, which the 3.x lines
/// declare and 4.0 removed with the engines ([`Apps::EC_OPTIONS`],
/// [`Apps::ECPARAM_OPTIONS`], [`Apps::RSA_OPTIONS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum EngineOption {
    /// `-engine`, which baldssl does not implement (3.x).
    Engine,
    /// None (4.0 and 4.1).
    Base,
}

/// How `ecparam` reads a file given `-inform DER`
/// ([`Apps::ECPARAM_DER_FILES`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum DerFiles {
    /// As DER alone (3.x).
    Der,
    /// In any encoding, PEM included, with a line for each key type tried
    /// when nothing decodes (4.0 and 4.1).
    AnyEncoding,
}

/// What `ecparam` says of an input file that does not open
/// ([`Apps::ECPARAM_MISSING_INPUT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum MissingInput {
    /// "Could not open file or uri for loading" twice, with no newline (3.0).
    Said,
    /// Nothing (3.5 and later).
    Silent,
}

/// When `ecparam` creates its output ([`Apps::ECPARAM_OUTPUT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum OutputOpening {
    /// After the command line, before anything is loaded (3.0).
    First,
    /// Once the parameters are made or loaded (3.5 and later).
    AfterParameters,
}

/// What `ec` says on standard error as it goes ([`Apps::EC_PROGRESS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum EcProgress {
    /// "read EC key" and "writing EC key" (3.0 and 3.5).
    Said,
    /// Nothing (3.6 and later).
    Silent,
}

/// What `genrsa` says of a second operand
/// ([`Apps::GENRSA_EXTRA_OPERANDS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum GenrsaExtraOperands {
    /// "Extra arguments given.", then the hint (3.0).
    Said,
    /// `Extra option: "<first operand>"`, then the hint (3.5 and later).
    Named,
}

/// How `prime` reads a number to test ([`Apps::PRIME_VALUE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum PrimeValue {
    /// Its longest prefix of digits, after an optional `-`; unreadable
    /// without a digit (3.0).
    Prefix,
    /// Digits only, all of it (3.5 and later).
    Whole,
}

/// What `prime` does after a number it cannot read
/// ([`Apps::PRIME_UNREADABLE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum PrimeUnreadable {
    /// It stops, with exit code 1 (to 3.5).
    Stops,
    /// It goes on to the next number (3.6 and later).
    Skipped,
}

/// What `prime` says without a number to test
/// ([`Apps::PRIME_MISSING_NUMBERS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum PrimeMissingNumbers {
    /// The hint at `-help` alone (3.0).
    HintOnly,
    /// "Missing number (s) to check", then the hint (3.5 and later).
    Said,
}

/// The options of `prime` a line declares beyond the ones they share
/// ([`Apps::PRIME_OPTIONS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum PrimeOptions {
    /// None (to 3.5).
    Base,
    /// `-in`: the operands name files of numbers (3.6 and later).
    InFiles,
}

/// The options of `rand` a line declares beyond the ones they share
/// ([`Apps::RAND_OPTIONS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum RandOptions {
    /// `-engine`, which baldssl does not implement.
    Engine,
    /// Neither.
    Neither,
    /// `-n`: no newline after `-hex`.
    NoNewline,
}

/// What a second undeclared option does ([`Apps::UNDECLARED_OPTIONS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum UndeclaredOptions {
    /// Each replaces the one before it, and the last is read (OpenSSL 3.0
    /// and 3.1).
    LastKept,
    /// The second is refused (from OpenSSL 3.2).
    OneOnly,
}

/// How an operand where none is taken is reported
/// ([`Apps::EXTRA_OPERANDS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum ExtraOperands {
    /// With the hint at `-help` alone (OpenSSL 3.0 and 3.1).
    HintOnly,
    /// With a line naming it, then the hint (from OpenSSL 3.2).
    Named,
}

/// Whether a mismatched request signature gets a warning first
/// ([`Apps::CSR_SIGNATURE_WARNING`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum CsrSignatureWarning {
    /// No warning.
    Silent,
    /// "Warning: CSR self-signature does not match the contents".
    Printed,
}

/// What `-extensions` without `-extfile` does
/// ([`Apps::EXTENSIONS_WITHOUT_FILE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum ExtensionsWithoutFile {
    /// It is ignored, with a warning.
    Ignored,
    /// The section is looked up in the default configuration file.
    DefaultConfiguration,
}

/// A standard stream of the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// How `dgst -verify` loads its public key
/// ([`Apps::PUBLIC_KEY_LOADING`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum PublicKeyLoading {
    /// A public key only.
    PublicOnly,
    /// A public key, or else the public half of a private key.
    PrivateFallback,
}

/// The form of the message for keys or certificates that do not load
/// ([`Apps::LOAD_MESSAGE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum LoadMessage {
    /// "Could not read", the first draft's names, and no reason for a file
    /// that does not open (3.0).
    Read,
    /// "Could not find", the full names, and the reason for a file that
    /// does not open (3.2 to 3.6).
    Find,
    /// "Could not find or decode", otherwise as [`LoadMessage::Find`] (4.0
    /// and 4.1).
    FindOrDecode,
}

/// What `openssl x509 -checkend` asks of the certificate
/// ([`Apps::END_CHECK`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum EndCheck {
    /// Whether the notAfter has passed (`X509_cmp_time`, 3.0 to 3.6).
    NotAfter,
    /// Whether the certificate is valid yet, then whether the notAfter has
    /// passed (`X509_check_certificate_times`, 4.0 and 4.1).
    NotBeforeFirst,
}

/// Whether a certificate that does not load is followed by
/// `Unable to load <desc>` ([`Apps::CERTIFICATE_LOAD_SUMMARY`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum CertificateLoadSummary {
    /// It is (3.0).
    Printed,
    /// It is not.
    Omitted,
}

/// Whether `dgst` signs with a one-shot key such as Ed25519
/// ([`Apps::DGST_ONESHOT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum OneshotSigning {
    /// It refuses the key.
    Refused,
    /// It signs and verifies in one shot.
    Supported,
}

/// How `dgst` reads the input of a one-shot signature
/// ([`Apps::ONESHOT_INPUT`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum OneshotInput {
    /// Every input is read into memory, at most 16 MiB; a longer one is
    /// reported as `Read error in <file>` (to 4.0).
    Buffered,
    /// A named file is mapped into memory, at any length, and one that is
    /// not a regular file (a pipe, a directory, `/dev/null`) fails with
    /// "Error: failed to use memory-mapped file"; standard input is read
    /// as [`OneshotInput::Buffered`] reads it, and one longer than 16 MiB
    /// fails with no message (from 4.1).
    MappedFiles,
}

/// How an application reads a number after `opt_next` checked it
/// ([`Apps::DAYS_VALUE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum NumberReading {
    /// With `atoi`, the decimal digits at its start
    /// ([`atoi`](baldssl_core::num::atoi)).
    Atoi,
    /// As checked, in base 0 (`opt_int_arg`).
    Checked,
}

/// What a validity that ends before it starts gives
/// ([`Apps::END_BEFORE_START`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum EndBeforeStart {
    /// The certificate is written (3.0).
    Accepted,
    /// It is refused (from 3.2).
    Refused,
}

/// Whether a failure to set a certificate's time is reported
/// ([`Apps::TIME_FIELD_ERROR`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeFieldReport {
    /// Nothing is printed: the command fails silently (3.0).
    Silent,
    /// "Error setting notAfter certificate field" (from 3.4).
    Printed,
}

/// `openssl pkeyutl`'s report of a key that does not load, from 3.5
/// ([`Apps::PKEYUTL_KEY_FAILURE`]).
const PKEYUTL_ERROR_LOADING_KEY: &str = "Error loading key";
/// The same in 3.0, and every line's report of a key that does not derive
/// (`apps/pkeyutl.c`).
pub const PKEYUTL_ERROR_INITIALIZING: &str = "Error initializing context";

/// How `pkeyutl` checks `-peerkey` ([`Apps::PKEYUTL_PEER_OPTION`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerKeyOption {
    /// `-peerkey` without `-derive` is refused with the message for a
    /// missing peer key, and `-derive` without one is not (3.0).
    Inverted,
    /// Each case is refused with its own message (from 3.5).
    Checked,
}

/// What `pkeyutl` does with a peer key of another type
/// ([`Apps::PKEYUTL_PEER_TYPE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTypeCheck {
    /// The library refuses it, and the application names nothing (3.0).
    Library,
    /// The application names both types (from 3.5).
    Named,
}

/// What `x509` checks of a certificate ([`Apps::CERTIFICATE_CHECK`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which constructs only its \
              own variant"
)]
pub enum CertificateCheck {
    /// Nothing, without `-checkhost`, `-checkemail` or `-checkip` (to 4.0).
    None,
    /// That it might verify, trusted by itself: an error is written on the
    /// output, `Certificate may not verify: error <message>`, and `x509`
    /// fails (from 4.1). Of the errors such a verification finds, baldssl
    /// finds two extensions of one type
    /// ([`Profile::DUPLICATE_EXTENSIONS`]).
    MightVerify,
}
