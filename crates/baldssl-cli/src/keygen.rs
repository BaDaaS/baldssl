//! Generating a key from the options OpenSSL takes for it, shared by
//! `genpkey` (`-algorithm`, `-pkeyopt`) and `req` (`-newkey`, `-pkeyopt`).

use std::{
    ffi::{OsStr, OsString},
    fmt,
    str::FromStr,
};

use baldssl_core::{der::syntax::RawTlv, num::low_i32_of_u64, pem};
use baldssl_crypto::keys::rsa::{
    Generation, RsaKeyParameters, TWO_PRIMES, max_primes,
};
use baldssl_math::{
    algebra::{
        natural::{NaturalVartime, SemiringVartime},
        neutral::{One, Zero},
    },
    bignum::{
        BigUint,
        prime::progress::{Progress, Step},
    },
    ct::ChoiceVartime,
};
use baldssl_pkey::{Algorithm, KeySpec};

use crate::{
    args::utf8,
    error::{Error, Result},
    line::Verbosity,
    outputs::Outputs,
    world::ReadInput,
};

/// The PEM label of EC parameters, as `openssl ecparam` writes them
/// (`PEM_STRING_ECPARAMETERS` in `include/openssl/pem.h`).
const EC_PARAMETERS_LABEL: &str = "EC PARAMETERS";

/// The key algorithms OpenSSL names that baldssl generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// `EC`: an elliptic-curve key, on the curve the options name.
    Ec,
    /// `ED25519`.
    Ed25519,
    /// `ED448`.
    Ed448,
    /// `RSA`, with the `rsa_keygen_*` options.
    Rsa,
    /// `X25519`.
    X25519,
    /// `X448`.
    X448,
}

impl KeyAlgorithm {
    /// Every algorithm, with the name OpenSSL gives it.
    const ALL: [(&'static str, KeyAlgorithm); 6] = [
        ("EC", KeyAlgorithm::Ec),
        ("ED25519", KeyAlgorithm::Ed25519),
        ("ED448", KeyAlgorithm::Ed448),
        ("RSA", KeyAlgorithm::Rsa),
        ("X25519", KeyAlgorithm::X25519),
        ("X448", KeyAlgorithm::X448),
    ];
}

/// The exit code of `openssl genpkey` and `openssl req` when a key's options
/// or its generation fail (`ret = 1` in `apps/genpkey.c` and `apps/req.c`).
const KEYGEN_FAILED: u8 = 1;

/// What `req` prints before a `-pkeyopt` the key type refuses, the option
/// quoted after it (`apps/req.c`).
const KEY_PARAMETER_ERROR: &str = "Key parameter error";

/// A failure OpenSSL reports on standard error in a line of its own,
/// followed by its error stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// `<command>: Error setting <option> parameter:`, for a `-pkeyopt` the
    /// key type refuses (`apps/genpkey.c`, `apps/lib/apps.c`'s
    /// `pkey_ctrl_string` caller).
    Setting(String),
    /// `<command>: Error generating RSA key`, for options the key
    /// generation refuses.
    GeneratingRsa,
}

/// Why the options give no key: a line OpenSSL prints, or any other error.
#[derive(Debug)]
pub enum KeygenError {
    /// A failure with OpenSSL's line.
    Reported(Report),
    /// Any other error.
    Error(Error),
}

/// The message without the command's name, which OpenSSL puts first
/// ([`KeygenError::report`]).
impl fmt::Display for KeygenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeygenError::Reported(Report::Setting(option)) => {
                write!(f, "Error setting {option} parameter")
            }
            KeygenError::Reported(Report::GeneratingRsa) => {
                write!(f, "Error generating RSA key")
            }
            KeygenError::Error(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for KeygenError {}

impl From<Error> for KeygenError {
    fn from(e: Error) -> Self {
        KeygenError::Error(e)
    }
}

impl From<Report> for KeygenError {
    fn from(r: Report) -> Self {
        KeygenError::Reported(r)
    }
}

impl KeygenError {
    /// The error as `req` reports a `-pkeyopt` the key type refuses, given
    /// as `value`: `Key parameter error "<value>"` (`apps/req.c`), exit code
    /// 1.
    #[must_use]
    pub fn report_key_parameter(
        self,
        value: &OsStr,
        out: &mut Outputs,
    ) -> Error {
        match self {
            KeygenError::Error(e) => e,
            KeygenError::Reported(
                Report::Setting(_) | Report::GeneratingRsa,
            ) => {
                out.diagnostic(format!(
                    "{KEY_PARAMETER_ERROR} \"{}\"",
                    value.to_string_lossy()
                ));
                Error::Reported {
                    code: KEYGEN_FAILED,
                    output: Vec::new(),
                }
            }
        }
    }

    /// The error as `req` reports a key it could not generate:
    /// `<command>: Error generating <name> key`, with the key type as
    /// `-newkey` spelled it (`app_keygen`, `apps/lib/apps.c`), exit code 1.
    #[must_use]
    pub fn report_generation(
        self,
        command: &str,
        name: &str,
        out: &mut Outputs,
    ) -> Error {
        match self {
            KeygenError::Error(e) => e,
            KeygenError::Reported(
                Report::Setting(_) | Report::GeneratingRsa,
            ) => {
                out.diagnostic(format!(
                    "{command}: Error generating {name} key"
                ));
                Error::Reported {
                    code: KEYGEN_FAILED,
                    output: Vec::new(),
                }
            }
        }
    }

    /// The error, with OpenSSL's line written on standard error for a
    /// reported one.
    pub fn report(self, command: &str, out: &mut Outputs) -> Error {
        let line = match self {
            KeygenError::Error(e) => return e,
            KeygenError::Reported(Report::Setting(option)) => {
                format!("{command}: Error setting {option} parameter:")
            }
            KeygenError::Reported(Report::GeneratingRsa) => {
                format!("{command}: Error generating RSA key")
            }
        };
        out.diagnostic(line);
        Error::Reported {
            code: KEYGEN_FAILED,
            output: Vec::new(),
        }
    }
}

/// The steps of a generation as `openssl genpkey` and `openssl req` write
/// them on standard error (`progress_cb`, `apps/lib/s_cb.c`, and 3.0's
/// `genpkey_cb` in `apps/genpkey.c` and `apps/req.c`, which write the same
/// characters): one character per step, none when quiet.
#[derive(Debug)]
pub struct ProgressCharacters {
    /// Whether they are written at all.
    verbosity: Verbosity,
    /// The characters so far.
    written: Vec<u8>,
}

impl ProgressCharacters {
    /// None written yet, and more only when `verbosity` is verbose.
    #[must_use]
    pub fn new(verbosity: Verbosity) -> Self {
        ProgressCharacters {
            verbosity,
            written: Vec::new(),
        }
    }

    /// The characters written, in order.
    #[must_use]
    pub fn written(self) -> Vec<u8> {
        self.written
    }
}

impl Progress for ProgressCharacters {
    fn step(&mut self, step: Step) {
        match self.verbosity {
            Verbosity::Quiet => {}
            Verbosity::Verbose => self.written.push(match step {
                Step::Candidate => b'.',
                Step::Round => b'+',
                Step::Found => b'*',
                Step::Prime => b'\n',
            }),
        }
    }
}

/// `rsa_keygen_bits`'s default (`gctx->nbits = 2048` in
/// `providers/implementations/keymgmt/rsa_kmgmt.c`).
const RSA_DEFAULT_BITS: u64 = 2048;
/// `rsa_keygen_pubexp`'s default, `RSA_F4` (`include/openssl/rsa.h`).
const RSA_DEFAULT_E: u64 = 65_537;
/// `rsa_keygen_primes`'s default and the only count of the FIPS path,
/// `RSA_DEFAULT_PRIME_NUM` (`include/crypto/rsa.h`).
const RSA_TWO_PRIMES: i32 = 2;
/// The smallest size `rsa_gen_set_params` and `rsa_multiprime_keygen`
/// accept, `RSA_MIN_MODULUS_BITS` (`include/openssl/rsa.h`).
const RSA_MIN_BITS: u64 = 512;
/// The most 64-bit words a BIGNUM holds, `INT_MAX / (4 * BN_BITS2)`
/// (`bn_expand_internal`, `crypto/bn/bn_lib.c`): beyond, `bignum too long`.
const BN_MAX_WORDS: usize = 8_388_607;
/// The words of `BN_value_one()`, which the FIPS path shifts left by a
/// prime's size to make the top of its range
/// (`ossl_bn_rsa_fips186_4_derive_prime`: `BN_lshift(range, BN_value_one(),
/// bits)`), the first BIGNUM too long for a huge size.
const ONE_WORDS: usize = 1;
/// Bits in a BIGNUM word on LP64 (`BN_BITS2`).
const BN_BITS2: usize = 64;

/// The radix of `BN_asc2bn`'s numbers after `0x` or `0X`.
const HEX_RADIX: u32 = 16;
/// The radix of `BN_asc2bn`'s other numbers.
const DECIMAL_RADIX: u32 = 10;

/// A number as `params_from_text` reads an integer parameter
/// (`BN_asc2bn`, `crypto/bn/bn_conv.c`): an optional `-`, then hexadecimal
/// after `0x` or `0X`, or decimal, as many digits as there are; what
/// follows is ignored (`2048abc` is 2048). `None` without a digit, or for a
/// negative number ("invalid negative value"; zero is not negative).
fn bn_text_opt(text: &str) -> Option<BigUint> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (radix, digits) = match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => (HEX_RADIX, hex),
        None => (DECIMAL_RADIX, digits),
    };
    let base = BigUint::from(radix);
    let mut value = BigUint::zero();
    let mut any = false;
    for d in digits.chars().map_while(|c| c.to_digit(radix)) {
        value = value.mul_vartime(&base).add_vartime(&BigUint::from(d));
        any = true;
    }
    // A negative zero is zero, which BN_asc2bn does not make negative.
    (any && (!negative || value.is_zero().to_bool_vartime())).then_some(value)
}

/// `rsa_keygen_*` as OpenSSL takes them: the values as given (the sizes
/// as `size_t`s, before the conversion to `int` of key generation).
#[derive(Debug, Clone, PartialEq, Eq)]
struct RsaOptions {
    /// `rsa_keygen_bits`.
    bits: u64,
    /// `rsa_keygen_pubexp`.
    e: BigUint,
    /// `rsa_keygen_primes`.
    primes: u64,
}

impl Default for RsaOptions {
    fn default() -> Self {
        RsaOptions {
            bits: RSA_DEFAULT_BITS,
            e: BigUint::from(RSA_DEFAULT_E),
            primes: u64::from(RSA_TWO_PRIMES.unsigned_abs()),
        }
    }
}

impl RsaOptions {
    /// One `-pkeyopt` of an RSA key, as `rsa_gen_set_params` takes it.
    ///
    /// # Errors
    ///
    /// [`Report::Setting`] for an option RSA has not, a value without a
    /// digit or negative, a size or count of 64 bits or more ("too small
    /// buffer"), and a size below 512 ("key size too small").
    fn set(&mut self, option: &str) -> std::result::Result<(), Report> {
        let refused = || Report::Setting(option.to_string());
        let (name, value) = option.split_once(':').ok_or_else(refused)?;
        let number = bn_text_opt(value).ok_or_else(refused)?;
        let size = || u64::try_from(&number).ok();
        match name.to_ascii_lowercase().as_str() {
            "rsa_keygen_bits" => {
                let bits = size().ok_or_else(refused)?;
                if bits < RSA_MIN_BITS {
                    return Err(refused());
                }
                self.bits = bits;
            }
            "rsa_keygen_primes" => self.primes = size().ok_or_else(refused)?,
            "rsa_keygen_pubexp" => self.e = number,
            _ => return Err(refused()),
        }
        Ok(())
    }

    /// The key these options give, as `rsa_gen` and `rsa_keygen` decide
    /// (`crypto/rsa/rsa_gen.c`). The size and the count are first truncated
    /// to C's `int`, as `rsa_gen` passes `(int)gctx->nbits`: OpenSSL checks
    /// the size as a `size_t` and uses its low 32 bits, so `2^32 + 512`
    /// gives a 512-bit key. That is an OpenSSL bug, which baldssl
    /// reproduces. Two primes, at least 2048 bits and `e` above `2^16` take
    /// the FIPS 186-5 path, the others `rsa_multiprime_keygen`'s: the
    /// [`Generation`] OpenSSL chooses. baldssl implements both, for two
    /// primes.
    ///
    /// # Errors
    ///
    /// [`Report::GeneratingRsa`] where OpenSSL's generation fails: on the
    /// FIPS path, an even `e`, or a size whose primes a BIGNUM cannot hold
    /// ("bignum too long"); on the other, a size below 512, `e` even or 1,
    /// or a count of primes outside `[2, cap]`, or a size whose first prime a
    /// BIGNUM cannot hold; and [`baldssl_core::Error::Unsupported`] for more than two
    /// primes.
    fn spec(&self) -> std::result::Result<RsaKeyParameters, KeygenError> {
        let bits = low_i32_of_u64(self.bits);
        let primes = low_i32_of_u64(self.primes);
        let e = &self.e;
        let odd = e.bit_vartime(0) && *e != BigUint::one();
        // A negative size is below 512 bits on either path.
        let size = usize::try_from(bits).ok();
        // A negative count is refused below; as 0 it takes the other
        // generation, as any count but two does.
        let count = usize::try_from(primes).unwrap_or(0);
        let generation = size.map(|bits| {
            Generation::of(&RsaKeyParameters {
                bits,
                e: e.clone(),
                primes: count,
            })
        });
        match (primes == RSA_TWO_PRIMES, generation) {
            (true, Some(Generation::Fips186)) => {
                // The first BIGNUM too long: 1 shifted left by size / 2
                // bits, which `BN_lshift` expands to `top + nw + 1` words.
                // So OpenSSL 3.5.9 and 4.1.0 refuse 1073741568 bits and
                // take 1073741567. A generation comes only from a size, so
                // the default is never taken.
                let size = size.unwrap_or_default();
                let words = ONE_WORDS + (size / 2) / BN_BITS2 + 1;
                if !odd || words > BN_MAX_WORDS {
                    return Err(Report::GeneratingRsa.into());
                }
                Ok(RsaKeyParameters {
                    bits: size,
                    e: e.clone(),
                    primes: TWO_PRIMES,
                })
            }
            (_, Some(Generation::Multiprime) | None)
            | (false, Some(Generation::Fips186)) => {
                // The size is one from 512 bits, so the fallback is not
                // read.
                let refused = bits < low_i32_of_u64(RSA_MIN_BITS)
                    || !odd
                    || primes < RSA_TWO_PRIMES
                    || count > max_primes(size.unwrap_or_default());
                if refused {
                    return Err(Report::GeneratingRsa.into());
                }
                // Here bits >= 512, so the size is one.
                let size = size.unwrap_or_default();
                // The first prime, of ceil(size / primes) bits, drawn as
                // bytes that `BN_bin2bn` expands to as many words: so
                // OpenSSL 3.5.9 and 4.1.0 refuse 1073741697 bits with e = 3
                // and take 1073741696.
                if size.div_ceil(2).div_ceil(BN_BITS2) > BN_MAX_WORDS {
                    return Err(Report::GeneratingRsa.into());
                }
                Ok(RsaKeyParameters {
                    bits: size,
                    e: e.clone(),
                    primes: count,
                })
            }
        }
    }
}

/// An algorithm name baldssl does not generate, lower case, as the error
/// names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownAlgorithm(String);

/// An algorithm name, in any case, as OpenSSL reads `-algorithm` and
/// `-newkey`.
///
/// # Errors
///
/// [`UnknownAlgorithm`] for a name baldssl does not generate.
impl FromStr for KeyAlgorithm {
    type Err = UnknownAlgorithm;

    fn from_str(name: &str) -> std::result::Result<Self, UnknownAlgorithm> {
        KeyAlgorithm::ALL
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, a)| a)
            .ok_or_else(|| UnknownAlgorithm(name.to_ascii_lowercase()))
    }
}

/// What the options say about the key to generate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyParameters {
    /// The algorithm named; an unknown name is kept so that it is refused
    /// after the other options, where OpenSSL refuses it.
    algorithm: Option<std::result::Result<KeyAlgorithm, UnknownAlgorithm>>,
    /// `-pkeyopt ec_paramgen_curve:<name>` (or `group:<name>`).
    curve: Option<String>,
    /// The parameters file of `-newkey ec:<file>`.
    parameters: Option<OsString>,
    /// The `rsa_keygen_*` options.
    rsa: RsaOptions,
    /// The key type `-newkey` named, as it was spelled, or `RSA` for a size
    /// alone: what `req`'s messages repeat (`keyalgstr` in `apps/req.c`).
    newkey_name: Option<String>,
    /// The size `-newkey` gave (`rsa:<bits>`, or `<bits>` alone).
    newkey_bits: Option<u64>,
}

/// The key type `set_keygen_ctx` (`apps/req.c`) takes for a `-newkey`
/// value that is a size alone.
const NEWKEY_SIZE_ALONE: &str = "RSA";

/// The base `atol` reads a number in.
const DECIMAL: u64 = 10;

/// The number at the start of `text`, as C's `atol` reads one there: its
/// leading digits, the rest ignored. A number past `u64` saturates, where
/// `atol` is undefined; no key of that size can be generated either way.
fn leading_number(text: &str) -> u64 {
    text.bytes()
        .take_while(u8::is_ascii_digit)
        .fold(0_u64, |n, digit| {
            n.saturating_mul(DECIMAL)
                .saturating_add(u64::from(digit - b'0'))
        })
}

impl KeyParameters {
    /// `genpkey -algorithm <name>`.
    ///
    /// # Errors
    ///
    /// A name that is not UTF-8.
    pub fn set_algorithm(&mut self, value: &OsStr) -> Result<()> {
        self.algorithm = Some(utf8("algorithm", value)?.parse());
        Ok(())
    }

    /// `req -newkey <name>` or `-newkey <name>:<parameters file>`.
    ///
    /// # Errors
    ///
    /// A value that is not UTF-8.
    pub fn set_newkey(&mut self, value: &OsStr) -> Result<()> {
        let text = utf8("newkey", value)?;
        let starts_with_digit =
            |t: &str| t.starts_with(|c: char| c.is_ascii_digit());
        // As `set_keygen_ctx` (`apps/req.c`) reads it: a size alone is an
        // RSA key's; after a type and a colon, a size or a parameters file.
        let (name, bits) = if starts_with_digit(text) {
            (NEWKEY_SIZE_ALONE, Some(leading_number(text)))
        } else {
            match text.split_once(':') {
                Some((name, rest)) if starts_with_digit(rest) => {
                    (name, Some(leading_number(rest)))
                }
                Some((name, file)) => {
                    self.parameters = Some(file.into());
                    (name, None)
                }
                None => (text, None),
            }
        };
        self.algorithm = Some(name.parse());
        self.newkey_name = Some(name.to_string());
        if let Some(bits) = bits {
            self.newkey_bits = Some(bits);
            self.rsa.bits = bits;
        }
        Ok(())
    }

    /// Whether the key to generate is RSA.
    #[must_use]
    pub fn is_rsa(&self) -> bool {
        self.algorithm == Some(Ok(KeyAlgorithm::Rsa))
    }

    /// The key type `-newkey` named, as it was spelled (`RSA` for a size
    /// alone).
    #[must_use]
    pub fn newkey_name_opt(&self) -> Option<&str> {
        self.newkey_name.as_deref()
    }

    /// The size `req` checks an RSA key against its minimum: the one
    /// `-newkey` gave, or OpenSSL's default (`DEFAULT_KEY_LENGTH` in
    /// `apps/req.c`, and the `default_bits` of its configuration file).
    /// A `-pkeyopt rsa_keygen_bits` does not change it, as in OpenSSL.
    #[must_use]
    pub fn newkey_size(&self) -> u64 {
        self.newkey_bits.unwrap_or(RSA_DEFAULT_BITS)
    }

    /// `-pkeyopt <option>:<value>`.
    ///
    /// # Errors
    ///
    /// For an RSA key, the [`Report::Setting`] of `RsaOptions::set`; for
    /// the others, unsupported for any option but the curve and
    /// `ec_param_enc`.
    pub fn pkeyopt(
        &mut self,
        command: &str,
        value: &OsStr,
    ) -> std::result::Result<(), KeygenError> {
        let v = utf8("pkeyopt", value)?;
        if self.algorithm == Some(Ok(KeyAlgorithm::Rsa)) {
            return Ok(self.rsa.set(v)?);
        }
        match v.split_once(':') {
            Some(("ec_paramgen_curve" | "group", name)) => {
                self.curve = Some(name.to_string());
                Ok(())
            }
            Some(("ec_param_enc", "named_curve")) => Ok(()),
            _ => {
                Err(Error::unsupported(format!("{command} -pkeyopt {v}"))
                    .into())
            }
        }
    }

    /// The key to generate, RSA included (`genpkey`).
    ///
    /// # Errors
    ///
    /// The errors of `RsaOptions::spec` for an RSA key, and of
    /// [`KeyParameters::algorithm`] for the others.
    pub fn key_spec<W>(
        &self,
        input: &mut W,
    ) -> std::result::Result<KeySpec, KeygenError>
    where
        W: ReadInput,
    {
        match &self.algorithm {
            Some(Ok(KeyAlgorithm::Rsa)) => Ok(KeySpec::Rsa(self.rsa.spec()?)),
            Some(
                Ok(
                    KeyAlgorithm::Ec
                    | KeyAlgorithm::Ed25519
                    | KeyAlgorithm::Ed448
                    | KeyAlgorithm::X25519
                    | KeyAlgorithm::X448,
                )
                | Err(_),
            )
            | None => Ok(KeySpec::Typed(self.algorithm(input)?)),
        }
    }

    /// Whether an algorithm was named (`-newkey` was given).
    #[must_use]
    pub fn is_named(&self) -> bool {
        self.algorithm.is_some()
    }

    /// The algorithm the options name.
    ///
    /// # Errors
    ///
    /// No algorithm, an EC key without a curve, a parameters file `input`
    /// cannot read, or an algorithm or curve baldssl does not implement.
    pub fn algorithm<W>(&self, input: &mut W) -> Result<Algorithm>
    where
        W: ReadInput,
    {
        match &self.algorithm {
            Some(Ok(KeyAlgorithm::Ec)) => {
                if let Some(file) = &self.parameters {
                    let bytes = input.read_input(Some(file))?;
                    let block =
                        pem::decode_first(&bytes, &[EC_PARAMETERS_LABEL])?;
                    return Ok(Algorithm::try_from(&RawTlv::parse(
                        &block.contents,
                    )?)?);
                }
                let name = self.curve.as_deref().ok_or_else(|| {
                    Error::Usage(
                        "EC needs -pkeyopt ec_paramgen_curve:<curve>".into(),
                    )
                })?;
                // RFC 8410's keys are not curves EC parameters can name.
                match name.parse() {
                    Ok(
                        curve @ (Algorithm::P256
                        | Algorithm::P384
                        | Algorithm::P521
                        | Algorithm::Secp256k1),
                    ) => Ok(curve),
                    Ok(
                        Algorithm::Ed25519
                        | Algorithm::Ed448
                        | Algorithm::X25519
                        | Algorithm::X448,
                    )
                    | Err(_) => {
                        Err(Error::unsupported(format!("EC curve {name}")))
                    }
                }
            }
            Some(Ok(KeyAlgorithm::Ed25519)) => {
                self.parameterless(Algorithm::Ed25519)
            }
            Some(Ok(KeyAlgorithm::Ed448)) => {
                self.parameterless(Algorithm::Ed448)
            }
            Some(Ok(KeyAlgorithm::X25519)) => {
                self.parameterless(Algorithm::X25519)
            }
            Some(Ok(KeyAlgorithm::X448)) => self.parameterless(Algorithm::X448),
            // A key that signs requests and certificates: RSA keys do not
            // sign yet.
            Some(Ok(KeyAlgorithm::Rsa)) => {
                Err(Error::unsupported("key algorithm rsa for signing"))
            }
            Some(Err(UnknownAlgorithm(name))) => {
                Err(Error::unsupported(format!("key algorithm {name}")))
            }
            None => Err(Error::Usage(
                "no algorithm given (EC, ED25519, ED448, RSA, X25519 or X448)"
                    .into(),
            )),
        }
    }

    /// An algorithm of RFC 8410, which takes no parameters file.
    ///
    /// # Errors
    ///
    /// [`baldssl_core::Error::Unsupported`] with a parameters file.
    fn parameterless(&self, algorithm: Algorithm) -> Result<Algorithm> {
        if self.parameters.is_none() {
            return Ok(algorithm);
        }
        let name = format!("{algorithm:?}").to_ascii_lowercase();
        Err(Error::unsupported(format!(
            "key algorithm {name} with parameters"
        )))
    }
}

#[cfg(test)]
mod tests;
