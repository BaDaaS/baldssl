//! OpenSSL-style option parsing.
//!
//! OpenSSL's `opt_next` accepts `-name`, `--name` and `-name=value`, and an
//! option's value is the next argument even if it starts with `-`. Options
//! are returned in command-line order because some commands (`x509`) print
//! in that order.
//!
//! Each command declares its options as an enum and a table of [`Spec`]s,
//! one per option, pairing its name with its variant: the name is written
//! once, and the command matches the parsed variants exhaustively.

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt as _;
#[cfg(all(target_os = "wasi", target_env = "p1"))]
use std::os::wasi::ffi::OsStrExt as _;
use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
};

use crate::error::{Error, Result};
use baldssl_core::num::C_SPACE;

use crate::{
    line::{Apps, ExtraOperands, Line, UndeclaredOptions},
    outputs::Outputs,
    world::ReadInput,
};

/// The messages of OpenSSL's option parser, `apps/lib/opt.c`, after the
/// command name and a colon.
mod message {
    /// `opt_next`: an option of kind `-` given `-name=value`.
    pub(super) const TAKES_NO_VALUE: &str = "does not take a value";
    /// `opt_next`: an option that takes a value, last on the line.
    pub(super) const NEEDS_A_VALUE: &str = "needs a value";
    /// `opt_next`: a name no option has, for a command without digest
    /// options.
    pub(super) const UNKNOWN_OPTION: &str = "Unknown option";
    /// `opt_md`: a name that is neither an option nor a digest, for a
    /// command whose unknown options are digests (`-sha256`).
    pub(super) const UNKNOWN_OPTION_OR_DIGEST: &str =
        "Unknown option or message digest";
    /// `opt_check_rest_arg`: an argument that is not an option.
    pub(super) const EXTRA_OPTION: &str = "Extra option";
    /// `opt_check_rest_arg`: an argument that is not an option, after an
    /// undeclared one.
    pub(super) const EXTRA_UNKNOWN_OPTIONS: &str = "Extra (unknown) options";
    /// `opt_next`: a second undeclared option, between the word for what
    /// the application reads them as and the two names.
    pub(super) const MULTIPLE: (&str, &str) =
        ("Multiple", "or unknown options");
    /// What a digest application calls an undeclared option
    /// (`opt_set_unknown_name`).
    pub(super) const DIGEST: &str = "digest";
    /// What a cipher application calls an undeclared option
    /// (`opt_set_unknown_name`).
    pub(super) const CIPHER: &str = "cipher";
    /// The line every OpenSSL application ends a usage error with, after
    /// its name and a colon (the `opthelp:` label of each `apps/*.c`).
    pub(super) const USE_HELP: &str = "Use -help for summary.";
    /// `opt_number_error`: a value `opt_intmax` refuses, before the value
    /// quoted.
    pub(super) const CANT_PARSE: &str = "Can't parse";
    /// `opt_number_error`: the base a refused value names by its first
    /// characters, tried in this order.
    pub(super) const NUMBER_BASES: [(&str, &str); 3] = [
        ("0x", "a hexadecimal"),
        ("0X", "a hexadecimal"),
        ("0", "an octal"),
    ];
    /// `opt_next`: the value of an option of kind `/` that is not a
    /// directory, before the value.
    pub(super) const NOT_A_DIRECTORY: &str = "Not a directory:";
    /// `opt_number_error`: a refused value without one of those prefixes.
    pub(super) const A_NUMBER: &str = "a";
    /// `opt_int`: a number that does not fit an `int`, around the value
    /// quoted.
    pub(super) const OUTSIDE_INT: (&str, &str) =
        ("Value", "outside integer range");
    /// `opt_next`: a value of an option of type `p` that is not positive,
    /// around the value quoted and before the option's name.
    pub(super) const NON_POSITIVE: (&str, &str) =
        ("Non-positive number", "for option");
}

/// What a numeric option of OpenSSL's takes (its `valtype` in
/// `apps/include/opt.h`), as `opt_next` (`apps/lib/opt.c`) checks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    dead_code,
    reason = "a build imitates one release line, which may construct only \
              one variant"
)]
pub enum IntKind {
    /// Any `int` (`'n'`).
    Any,
    /// A positive `int` (`'p'`).
    Positive,
}

/// An `int` as `opt_next` checks the value of an option `-<name>` of kind
/// `kind`: [`intmax`] (OpenSSL's `opt_long`, on targets whose `long` has 64
/// bits, as `strtol` reads it like `strtoimax`), within an `int` as
/// `opt_int` asks, and positive for [`IntKind::Positive`].
///
/// # Errors
///
/// [`Error::Usage`] with OpenSSL's message for each check: [`intmax`]'s,
/// then `Value "<value>" outside integer range`, then `Non-positive number
/// "<value>" for option -<name>`.
pub fn int(
    command: &str,
    name: &str,
    value: &OsStr,
    kind: IntKind,
) -> Result<i32> {
    let shown = value.to_string_lossy();
    let n = i32::try_from(intmax(command, value)?).map_err(|_| {
        let (before, after) = message::OUTSIDE_INT;
        opthelp(command, Some(&format!("{before} \"{shown}\" {after}")))
    })?;
    match kind {
        IntKind::Positive if n <= 0 => {
            let (before, after) = message::NON_POSITIVE;
            Err(opthelp(
                command,
                Some(&format!("{before} \"{shown}\" {after} -{name}")),
            ))
        }
        IntKind::Positive | IntKind::Any => Ok(n),
    }
}

/// A signed number, as OpenSSL's `opt_intmax` (`apps/lib/opt.c`) reads an
/// option's value: `strtoimax` in base 0, so C white space and a sign,
/// then hexadecimal after `0x` or `0X`, octal after `0`, decimal
/// otherwise; all of the value read, and no overflow of 64 bits. The value
/// is read as bytes, as OpenSSL reads it.
///
/// # Errors
///
/// [`Error::Usage`] with `opt_number_error`'s message, which names the base
/// by the value's first characters.
pub fn intmax(command: &str, value: &OsStr) -> Result<i64> {
    let bytes = value.as_encoded_bytes();
    strtoimax_opt(bytes).ok_or_else(|| {
        let kind = message::NUMBER_BASES
            .iter()
            .find(|(prefix, _)| bytes.starts_with(prefix.as_bytes()))
            .map_or(message::A_NUMBER, |(_, kind)| kind);
        opthelp(
            command,
            Some(&format!(
                "{} \"{}\" as {kind} number",
                message::CANT_PARSE,
                value.to_string_lossy()
            )),
        )
    })
}

/// The value of an option OpenSSL declares a directory (kind `/` in an
/// application's options table): `opt_next` (`apps/lib/opt.c`) refuses one
/// that `opt_isdir` does not find to be a directory, the whole value taken
/// as one path, before the option is applied.
///
/// # Errors
///
/// [`Error::Usage`] with `opt_next`'s message for a value that is not a
/// directory in `world`.
pub fn directory<W>(command: &str, world: &W, value: &OsStr) -> Result<()>
where
    W: ReadInput,
{
    if world.is_directory(value) {
        return Ok(());
    }
    Err(opthelp(
        command,
        Some(&format!(
            "{} {}",
            message::NOT_A_DIRECTORY,
            value.to_string_lossy()
        )),
    ))
}

/// A usage error as OpenSSL's applications end one (`goto opthelp`): the
/// line saying what is wrong, if there is one, then `<command>: Use -help
/// for summary.`. The `<command>: ` before the first line is the one every
/// error gets when it is printed.
#[must_use]
pub fn opthelp(command: &str, line: Option<&str>) -> Error {
    Error::Usage(match line {
        Some(line) => format!("{line}\n{command}: {}", message::USE_HELP),
        None => message::USE_HELP.into(),
    })
}

/// The usage error of `opt_md` (`apps/lib/opt.c`) for a name that is
/// neither an option nor a digest: `Unknown option or message digest:
/// <name>`, then the hint at `-help`.
#[must_use]
pub fn unknown_digest(command: &str, name: &str) -> Error {
    let line = format!("{}: {name}", message::UNKNOWN_OPTION_OR_DIGEST);
    opthelp(command, Some(&line))
}

/// A usage error whose first line OpenSSL prints as it is, without the
/// command's name (`BIO_printf(bio_err, line)` and then `goto opthelp`):
/// `line`, then `<command>: Use -help for summary.`, both on standard error
/// through `out`. The failure carries nothing more to print.
#[must_use]
pub fn opthelp_after(command: &str, out: &mut Outputs, line: &[u8]) -> Error {
    out.diagnostic(line);
    out.diagnostic(format!("{command}: {}", message::USE_HELP));
    Error::Reported {
        code: USAGE_FAILED,
        output: Vec::new(),
    }
}

/// The exit code of an OpenSSL application after `goto opthelp`: every
/// `apps/*.c` sets `ret = 1` on that path.
const USAGE_FAILED: u8 = 1;

/// A suffix of a count: a power of 1024, in upper case only, as
/// `apps/rand.c` reads one after the number of bytes. The discriminant is
/// the power of two it multiplies by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum BinarySuffix {
    /// `K`, 2^10.
    Kibi = 10,
    /// `M`, 2^20.
    Mebi = 20,
    /// `G`, 2^30.
    Gibi = 30,
    /// `T`, 2^40.
    Tebi = 40,
}

impl BinarySuffix {
    /// Every suffix, in increasing order.
    pub const ALL: [Self; 4] = [Self::Kibi, Self::Mebi, Self::Gibi, Self::Tebi];

    /// The letter that names the suffix.
    #[must_use]
    pub const fn letter(self) -> u8 {
        match self {
            Self::Kibi => b'K',
            Self::Mebi => b'M',
            Self::Gibi => b'G',
            Self::Tebi => b'T',
        }
    }

    /// The power of two the suffix multiplies by: its discriminant.
    #[must_use]
    #[allow(
        clippy::as_conversions,
        reason = "reading a fieldless enum's discriminant, which is its shift"
    )]
    pub const fn shift(self) -> u32 {
        self as u32
    }

    /// `count` times the suffix, `None` when the product passes 64 bits.
    #[must_use]
    pub const fn scale_opt(self, count: u64) -> Option<u64> {
        if u64::MAX >> self.shift() < count {
            None
        } else {
            Some(count << self.shift())
        }
    }
}

impl TryFrom<u8> for BinarySuffix {
    type Error = u8;

    /// The suffix a letter names; the letter itself when it names none.
    fn try_from(letter: u8) -> core::result::Result<Self, u8> {
        Self::ALL
            .into_iter()
            .find(|suffix| suffix.letter() == letter)
            .ok_or(letter)
    }
}

/// `strtoimax(s, &end, 0)`, when it reads the whole of `s` without
/// overflow: C white space, an optional sign, then digits of the base the
/// prefix selects (`0x` only when a hexadecimal digit follows, as
/// `strtoimax` reads `"0x"` as a zero followed by an `x`).
fn strtoimax_opt(s: &[u8]) -> Option<i64> {
    let start = s.iter().position(|b| !C_SPACE.contains(b))?;
    let s = s.get(start..)?;
    let (negative, s) = match s.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        Some(_) | None => (false, s),
    };
    let hex = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X"));
    let (base, digits) = match hex {
        Some(rest) if rest.first().is_some_and(u8::is_ascii_hexdigit) => {
            (16, rest)
        }
        Some(_) | None if s.starts_with(b"0") => (8, s),
        Some(_) | None => (10, s),
    };
    // Digits of the base are ASCII, so the conversion to text cannot fail
    // on what is left; an empty or foreign digit is refused here.
    if digits.is_empty()
        || !digits.iter().all(|&b| char::from(b).is_digit(base))
    {
        return None;
    }
    let magnitude =
        u64::from_str_radix(core::str::from_utf8(digits).ok()?, base).ok()?;
    if negative {
        0i64.checked_sub_unsigned(magnitude)
    } else {
        i64::try_from(magnitude).ok()
    }
}

/// What an option is: a flag, or an option that takes a value, given as
/// the variant it parses to.
#[derive(Debug, Clone, Copy)]
pub enum Kind<O> {
    /// `-text`: the variant.
    Flag(O),
    /// `-in <file>`: the variant holding the value.
    Value(fn(OsString) -> O),
}

/// One accepted option.
#[derive(Debug, Clone, Copy)]
pub struct Spec<O> {
    /// The name without dashes.
    pub name: &'static str,
    /// Flag or value, and the variant.
    pub kind: Kind<O>,
    /// One line for `-help`.
    pub help: &'static str,
}

/// What a command does with an option its table does not name.
#[derive(Debug)]
pub enum Unknown<O> {
    /// It is refused (`Unknown option: -name`).
    Refused,
    /// It may name a cipher (`-aes256`), read once the options are, as
    /// OpenSSL's `opt_cipher_any` reads it; baldssl encrypts no key, so it
    /// is refused, in OpenSSL's words.
    Ciphers,
    /// It may name a digest (`-sha256`), read once the options are, as
    /// OpenSSL's `opt_md` reads it: the function gives its variant, or
    /// `None` to refuse it.
    Digests(fn(&str) -> Option<O>),
}

// Derived, these would ask `O: Copy`, which a function pointer does not need.
impl<O> Clone for Unknown<O> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<O> Copy for Unknown<O> {}

/// A parsed option occurrence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given<O> {
    /// The name as typed, without dashes (case preserved, so `-SHA256`
    /// stays `SHA256`).
    pub name: String,
    /// What it parsed to, its value included.
    pub option: O,
}

/// `bytes` as an argument: the bytes themselves where arguments are bytes
/// (Unix and WASI preview 1), and only UTF-8 elsewhere, where the standard
/// library offers no stable, safe way to build an `OsString` from part of
/// another.
#[cfg_attr(
    any(unix, all(target_os = "wasi", target_env = "p1")),
    allow(
        clippy::unnecessary_wraps,
        reason = "None only off Unix and WASI preview 1"
    )
)]
pub(crate) fn os_string_opt(bytes: &[u8]) -> Option<OsString> {
    #[cfg(any(unix, all(target_os = "wasi", target_env = "p1")))]
    {
        Some(OsStr::from_bytes(bytes).to_os_string())
    }
    #[cfg(not(any(unix, all(target_os = "wasi", target_env = "p1"))))]
    {
        std::str::from_utf8(bytes).ok().map(OsString::from)
    }
}

/// Splits `arg` into an option name (dashes removed) and an inline value.
/// The name must be UTF-8; the value is taken as bytes, as OpenSSL takes
/// it, so `-subj=<bytes>` reads as `-subj <bytes>` does.
fn split_option_opt(arg: &OsStr) -> Option<(String, Option<OsString>)> {
    let bytes = arg.as_encoded_bytes();
    let body = bytes
        .strip_prefix(b"--")
        .or_else(|| bytes.strip_prefix(b"-"))?;
    if body.is_empty() {
        return None;
    }
    match body.iter().position(|&b| b == b'=') {
        Some(at) => {
            let (name, rest) = body.split_at(at);
            let value = os_string_opt(rest.get(1..)?)?;
            Some((std::str::from_utf8(name).ok()?.to_string(), Some(value)))
        }
        None => Some((std::str::from_utf8(body).ok()?.to_string(), None)),
    }
}

/// The option a command line gives that the application does not declare,
/// which a digest or cipher application reads once the others are.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Undeclared {
    /// Its name, without dashes.
    name: String,
    /// The value given with `=`, which no digest or cipher takes.
    inline: Option<OsString>,
    /// How many options came before it, where it goes once read.
    at: usize,
}

/// A command line read against its options: the options in order, the
/// operands, and the undeclared option, which the caller checks in its
/// application's order ([`Parsed::check_no_operands`],
/// [`Parsed::into_options`], [`Parsed::split`]).
#[derive(Debug)]
#[must_use]
pub struct Parsed<O> {
    /// The options, in command-line order.
    options: Vec<Given<O>>,
    /// The arguments from the first that is not an option.
    operands: Vec<OsString>,
    /// What the application makes of an undeclared option.
    unknown: Unknown<O>,
    /// The undeclared option: one, as from OpenSSL 3.2 a second is refused
    /// when read, and OpenSSL 3.0 keeps the last.
    undeclared: Option<Undeclared>,
    /// How the release line reports operands ([`Apps::EXTRA_OPERANDS`]).
    extra_operands: ExtraOperands,
    /// What the release line says of a name that is not a cipher
    /// ([`Apps::UNKNOWN_CIPHER_MESSAGE`]).
    unknown_cipher_message: &'static str,
}

impl<O> Parsed<O> {
    /// OpenSSL's error when there are operands (`opt_check_rest_arg`):
    /// `Extra option: "<operand>"`, or `Extra (unknown) options: "<name>"
    /// "<operand>"` after an undeclared option; in OpenSSL 3.0, the hint
    /// alone ([`Apps::EXTRA_OPERANDS`]).
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] for an operand.
    pub fn check_no_operands(&self, command: &str) -> Result<()> {
        let Some(operand) = self.operands.first() else {
            return Ok(());
        };
        let line = match self.extra_operands {
            ExtraOperands::HintOnly => return Err(opthelp(command, None)),
            ExtraOperands::Named => match &self.undeclared {
                None => format!(
                    "{}: \"{}\"",
                    message::EXTRA_OPTION,
                    operand.to_string_lossy()
                ),
                Some(undeclared) => format!(
                    "{}: \"{}\" \"{}\"",
                    message::EXTRA_UNKNOWN_OPTIONS,
                    undeclared.name,
                    operand.to_string_lossy()
                ),
            },
        };
        Err(opthelp(command, Some(&line)))
    }

    /// As [`Parsed::check_no_operands`], for an application that takes one
    /// operand at most (`rand`'s count): two or more are refused, naming the
    /// first, as `opt_check_rest_arg` does when the application calls it
    /// with them left.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] for a second operand.
    pub fn check_at_most_one_operand(&self, command: &str) -> Result<()> {
        match self.operands.as_slice() {
            [] | [_] => Ok(()),
            [_, _, ..] => self.check_no_operands(command),
        }
    }

    /// The options and operands, the undeclared option read as the
    /// application reads it ([`Pending::read`]).
    ///
    /// # Errors
    ///
    /// As [`Pending::read`].
    pub fn into_options(
        self,
        command: &str,
    ) -> Result<(Vec<Given<O>>, Vec<OsString>)> {
        let (mut options, operands, pending) = self.split();
        pending.read(command, &mut options)?;
        Ok((options, operands))
    }

    /// The declared options, the operands, and the undeclared option, for
    /// an application that reads it after checks of its own (`genpkey`
    /// reads its algorithm first).
    pub fn split(self) -> (Vec<Given<O>>, Vec<OsString>, Pending<O>) {
        let Parsed {
            options,
            operands,
            unknown,
            undeclared,
            unknown_cipher_message,
            ..
        } = self;
        (
            options,
            operands,
            Pending {
                unknown,
                undeclared,
                unknown_cipher_message,
            },
        )
    }
}

/// The undeclared option of a command line, to be read once the declared
/// ones are, as a digest or cipher application reads it.
#[derive(Debug)]
#[must_use]
pub struct Pending<O> {
    /// What the application makes of it.
    unknown: Unknown<O>,
    /// The option, if one was given.
    undeclared: Option<Undeclared>,
    /// What the release line says of a name that is not a cipher
    /// ([`Apps::UNKNOWN_CIPHER_MESSAGE`]).
    unknown_cipher_message: &'static str,
}

impl<O> Pending<O> {
    /// Reads the undeclared option: a digest goes to its place among
    /// `options`; anything else is OpenSSL's error.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`] for an undeclared option that is not a digest the
    /// application takes; baldssl encrypts no key, so a cipher application
    /// refuses every one ([`Apps::UNKNOWN_CIPHER_MESSAGE`]).
    pub fn read(
        self,
        command: &str,
        options: &mut Vec<Given<O>>,
    ) -> Result<()> {
        let Some(Undeclared { name, inline, at }) = self.undeclared else {
            return Ok(());
        };
        let line = match self.unknown {
            // Refused when read, so never recorded.
            Unknown::Refused => {
                format!("{}: -{name}", message::UNKNOWN_OPTION)
            }
            Unknown::Ciphers => {
                format!("{}: {name}", self.unknown_cipher_message)
            }
            Unknown::Digests(digest) => match (inline, digest(&name)) {
                (None, Some(option)) => {
                    options.insert(at, Given { name, option });
                    return Ok(());
                }
                (Some(_) | None, _) => {
                    format!("{}: {name}", message::UNKNOWN_OPTION_OR_DIGEST)
                }
            },
        };
        Err(opthelp(command, Some(&line)))
    }
}

impl<O> Unknown<O> {
    /// What OpenSSL calls the undeclared options of an application
    /// (`opt_set_unknown_name`), in `Multiple <it> or unknown options`.
    fn noun(self) -> &'static str {
        match self {
            Unknown::Refused | Unknown::Digests(_) => message::DIGEST,
            Unknown::Ciphers => message::CIPHER,
        }
    }
}

/// Parses `args` against `specs`, without operands; options not in `specs`
/// are what `unknown` says.
///
/// # Errors
///
/// [`Error::Usage`] with OpenSSL's lines, in OpenSSL's order: a missing
/// value, a value given to a flag or a refused option as it is read, then
/// an operand, then the undeclared option.
pub fn parse<O>(
    command: &str,
    args: &[OsString],
    specs: &[Spec<O>],
    unknown: Unknown<O>,
) -> Result<Vec<Given<O>>>
where
    O: Clone,
{
    let parsed = parse_line(command, args, specs, unknown)?;
    parsed.check_no_operands(command)?;
    Ok(parsed.into_options(command)?.0)
}

/// As [`parse`], also taking arguments that are not options (the files of
/// `verify` and `dgst`).
///
/// # Errors
///
/// As [`parse`], except for operands.
pub fn parse_with_operands<O>(
    command: &str,
    args: &[OsString],
    specs: &[Spec<O>],
    unknown: Unknown<O>,
) -> Result<(Vec<Given<O>>, Vec<OsString>)>
where
    O: Clone,
{
    parse_line(command, args, specs, unknown)?.into_options(command)
}

/// Reads a command line as OpenSSL's `opt_next` does, and as `opt_rest`:
/// the options end at the first argument that is not one, or after `--`,
/// and everything from there is an operand, even what looks like an
/// option. The checks of operands and of the undeclared option are left to
/// the caller, which makes them in its application's order.
///
/// # Errors
///
/// [`Error::Usage`] for a missing value, a value given to a flag, an
/// undeclared option when `unknown` is [`Unknown::Refused`], and, from
/// OpenSSL 3.2, a second undeclared option
/// ([`Apps::UNDECLARED_OPTIONS`]).
pub fn parse_line<O>(
    command: &str,
    args: &[OsString],
    specs: &[Spec<O>],
    unknown: Unknown<O>,
) -> Result<Parsed<O>>
where
    O: Clone,
{
    parse_line_as::<Line, O>(command, args, specs, unknown)
}

/// As [`parse_line`], with the messages of the release line `P`.
///
/// # Errors
///
/// As [`parse_line`].
fn parse_line_as<P, O>(
    command: &str,
    args: &[OsString],
    specs: &[Spec<O>],
    unknown: Unknown<O>,
) -> Result<Parsed<O>>
where
    P: Apps,
    O: Clone,
{
    let mut options = Vec::new();
    let mut parsed =
        read_line_as::<P, O>(command, args, specs, unknown, &mut options)?;
    parsed.options = options;
    Ok(parsed)
}

/// The options of a command line in order, and then its operands or the
/// usage error that ended the reading: what an application needs that acts
/// on each option as it reads it, as OpenSSL's applications do in their
/// `opt_next` loops, so that an option refused when applied ends the
/// command before an error further on the line is seen. The undeclared
/// option is refused ([`Unknown::Refused`]).
#[derive(Debug)]
pub struct InOrder<O> {
    /// The options read, in command-line order, up to the first that does
    /// not read.
    pub options: Vec<Given<O>>,
    /// The operands, or the error that ended the reading, which the
    /// application raises once it has applied `options`.
    pub operands: Result<Vec<OsString>>,
}

/// The command line read as [`parse_with_operands`] reads it with
/// [`Unknown::Refused`], keeping the options read before a usage error.
#[must_use]
pub fn parse_in_order<O>(
    command: &str,
    args: &[OsString],
    specs: &[Spec<O>],
) -> InOrder<O>
where
    O: Clone,
{
    let mut options = Vec::new();
    let operands = read_line_as::<Line, O>(
        command,
        args,
        specs,
        Unknown::Refused,
        &mut options,
    )
    .and_then(|parsed| parsed.into_options(command))
    .map(|(_, operands)| operands);
    InOrder { options, operands }
}

/// The reading of [`parse_line_as`], the declared options pushed to
/// `options` as they are read, so that a caller keeps those read before an
/// error; the [`Parsed`] it gives holds no options.
///
/// # Errors
///
/// As [`parse_line`].
fn read_line_as<P, O>(
    command: &str,
    args: &[OsString],
    specs: &[Spec<O>],
    unknown: Unknown<O>,
    options: &mut Vec<Given<O>>,
) -> Result<Parsed<O>>
where
    P: Apps,
    O: Clone,
{
    let mut operands = Vec::new();
    let mut undeclared: Option<Undeclared> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--" {
            operands.extend(it.cloned());
            break;
        }
        let Some((name, inline)) = split_option_opt(arg) else {
            operands.push(arg.clone());
            operands.extend(it.cloned());
            break;
        };
        let Some(spec) = specs.iter().find(|s| s.name == name) else {
            match (unknown, &undeclared, P::UNDECLARED_OPTIONS) {
                (Unknown::Refused, _, _) => {
                    let line = format!("{}: -{name}", message::UNKNOWN_OPTION);
                    return Err(opthelp(command, Some(&line)));
                }
                (
                    Unknown::Ciphers | Unknown::Digests(_),
                    Some(first),
                    UndeclaredOptions::OneOnly,
                ) => {
                    let (multiple, unknown_options) = message::MULTIPLE;
                    let line = format!(
                        "{multiple} {} {unknown_options}: -{} and -{name}",
                        unknown.noun(),
                        first.name
                    );
                    return Err(opthelp(command, Some(&line)));
                }
                (
                    Unknown::Ciphers | Unknown::Digests(_),
                    Some(_) | None,
                    UndeclaredOptions::LastKept | UndeclaredOptions::OneOnly,
                ) => {
                    undeclared = Some(Undeclared {
                        name,
                        inline,
                        at: options.len(),
                    });
                }
            }
            continue;
        };
        let option = match (&spec.kind, inline) {
            (Kind::Value(make), Some(value)) => make(value),
            (Kind::Value(make), None) => {
                make(it.next().cloned().ok_or_else(|| {
                    let line =
                        format!("Option -{name} {}", message::NEEDS_A_VALUE);
                    opthelp(command, Some(&line))
                })?)
            }
            (Kind::Flag(option), None) => option.clone(),
            (Kind::Flag(_), Some(_)) => {
                let line =
                    format!("Option -{name} {}", message::TAKES_NO_VALUE);
                return Err(opthelp(command, Some(&line)));
            }
        };
        options.push(Given { name, option });
    }
    Ok(Parsed {
        options: Vec::new(),
        operands,
        unknown,
        undeclared,
        extra_operands: P::EXTRA_OPERANDS,
        unknown_cipher_message: P::UNKNOWN_CIPHER_MESSAGE,
    })
}

/// The `-help` text.
#[must_use]
pub fn usage<O>(command: &str, specs: &[Spec<O>]) -> String {
    let mut s = format!("Usage: baldssl {command} [options]\n");
    for spec in specs {
        let arg = match spec.kind {
            Kind::Flag(_) => "",
            Kind::Value(_) => " val",
        };
        // Writing to a String cannot fail.
        let _ = writeln!(
            s,
            " -{:<20} {}",
            format!("{}{arg}", spec.name),
            spec.help
        );
    }
    s
}

/// An option value as UTF-8.
///
/// # Errors
///
/// A usage error when it is not.
pub fn utf8<'a>(option: &str, value: &'a OsStr) -> Result<&'a str> {
    value
        .to_str()
        .ok_or_else(|| Error::Usage(format!("-{option}: not UTF-8")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A directory is accepted; anything else is refused with
    /// `opt_next`'s message, the whole value named.
    #[test]
    fn directories() {
        let world = crate::world::Fixture::default()
            .with_directory("certs")
            .with_file("file.pem", b"".to_vec());
        assert!(directory("verify", &world, OsStr::new("certs")).is_ok());
        for value in ["file.pem", "missing", "certs:certs", ""] {
            let Err(Error::Usage(m)) =
                directory("verify", &world, OsStr::new(value))
            else {
                panic!("{value} is not a directory");
            };
            assert_eq!(
                m,
                format!(
                    "Not a directory: {value}\nverify: Use -help for summary."
                )
            );
        }
    }

    /// Values OpenSSL 3.5.9 and 4.1.0 accept and refuse for `verify
    /// -attime`, with the message each refusal prints.
    #[test]
    fn intmax_known_answers() {
        for (v, n) in [
            ("0", 0),
            ("010", 8),
            ("-0x10", -16),
            (" +0x1f", 31),
            ("\t5", 5),
            ("+5", 5),
            ("9223372036854775807", i64::MAX),
            ("-9223372036854775808", i64::MIN),
            ("-0x8000000000000000", i64::MIN),
        ] {
            assert_eq!(intmax("verify", OsStr::new(v)).unwrap(), n, "{v:?}");
        }
        for (v, kind) in [
            ("abc", "a"),
            ("12x", "a"),
            ("", "a"),
            ("5 ", "a"),
            ("-08", "a"),
            (" 08", "a"),
            ("++5", "a"),
            ("9223372036854775808", "a"),
            ("99999999999999999999", "a"),
            ("08", "an octal"),
            ("0x", "a hexadecimal"),
            ("0X1g", "a hexadecimal"),
        ] {
            let Err(Error::Usage(m)) = intmax("verify", OsStr::new(v)) else {
                panic!("{v:?} accepted");
            };
            assert_eq!(
                m,
                format!(
                    "Can't parse \"{v}\" as {kind} number\nverify: Use -help \
                     for summary."
                )
            );
        }
    }

    /// `opt_int` and the positivity of `'p'`, with OpenSSL's messages.
    #[test]
    fn int_known_answers() {
        let int = |v: &str, kind| int("x", "days", OsStr::new(v), kind);
        assert_eq!(int("0x10", IntKind::Positive).unwrap(), 16);
        assert_eq!(int("010", IntKind::Positive).unwrap(), 8);
        assert_eq!(int("0", IntKind::Any).unwrap(), 0);
        assert_eq!(int("-1", IntKind::Any).unwrap(), -1);
        assert_eq!(int("-2147483648", IntKind::Any).unwrap(), i32::MIN);
        let refused = |v: &str, kind| {
            let Err(Error::Usage(m)) = int(v, kind) else {
                panic!("{v:?} accepted");
            };
            m
        };
        let help = "\nx: Use -help for summary.";
        assert_eq!(
            refused("0", IntKind::Positive),
            format!("Non-positive number \"0\" for option -days{help}")
        );
        assert_eq!(
            refused("-1", IntKind::Positive),
            format!("Non-positive number \"-1\" for option -days{help}")
        );
        assert_eq!(
            refused("2147483648", IntKind::Any),
            format!("Value \"2147483648\" outside integer range{help}")
        );
        assert_eq!(
            refused("abc", IntKind::Any),
            format!("Can't parse \"abc\" as a number{help}")
        );
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Opt {
        In(OsString),
        Text,
        Digest,
    }

    const SPECS: &[Spec<Opt>] = &[
        Spec {
            name: "in",
            kind: Kind::Value(Opt::In),
            help: "",
        },
        Spec {
            name: "text",
            kind: Kind::Flag(Opt::Text),
            help: "",
        },
    ];

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn options(v: &[&str]) -> Vec<Opt> {
        parse("x", &os(v), SPECS, Unknown::Refused)
            .unwrap()
            .into_iter()
            .map(|g| g.option)
            .collect()
    }

    #[test]
    fn forms() {
        assert_eq!(
            options(&["-in", "a", "--text", "-in=b"]),
            [Opt::In("a".into()), Opt::Text, Opt::In("b".into())]
        );
        // A value may start with a dash, as in OpenSSL.
        assert_eq!(options(&["-in", "-text"]), [Opt::In("-text".into())]);
        let digests =
            Unknown::Digests(|n| (n == "SHA256").then_some(Opt::Digest));
        let given = parse("x", &os(&["-SHA256"]), SPECS, digests).unwrap();
        assert_eq!(
            given,
            [Given {
                name: "SHA256".into(),
                option: Opt::Digest
            }]
        );
    }

    /// The line before the hint at `-help`, as OpenSSL prints it: from
    /// 3.2, and in 3.0 where it differs.
    struct Case {
        /// The command line.
        args: &'static [&'static str],
        /// What the command makes of an undeclared option.
        unknown: Unknown<Opt>,
        /// The line OpenSSL 3.2 and later print.
        from_32: &'static str,
        /// The line OpenSSL 3.0 prints, when it differs.
        v30: Option<&'static str>,
    }

    /// OpenSSL's lines, in OpenSSL's order: option syntax as it is read,
    /// then an operand, then the undeclared option, worded by what the
    /// application makes of it.
    fn error_cases() -> [Case; 13] {
        let digest =
            Unknown::Digests(|name| (name == "sha256").then_some(Opt::Text));
        [
            Case {
                args: &["-in"],
                unknown: Unknown::Refused,
                from_32: "Option -in needs a value",
                v30: None,
            },
            Case {
                args: &["-text=1"],
                unknown: Unknown::Refused,
                from_32: "Option -text does not take a value",
                v30: None,
            },
            Case {
                args: &["-bogus"],
                unknown: Unknown::Refused,
                from_32: "Unknown option: -bogus",
                v30: None,
            },
            Case {
                args: &["-bogus"],
                unknown: digest,
                from_32: "Unknown option or message digest: bogus",
                v30: None,
            },
            Case {
                args: &["-sha256=1"],
                unknown: digest,
                from_32: "Unknown option or message digest: sha256",
                v30: None,
            },
            Case {
                args: &["-bogus"],
                unknown: Unknown::Ciphers,
                from_32: "Unknown option or cipher: bogus",
                v30: Some("Unknown cipher: bogus"),
            },
            Case {
                args: &["file"],
                unknown: digest,
                from_32: "Extra option: \"file\"",
                v30: Some(""),
            },
            Case {
                args: &["-"],
                unknown: digest,
                from_32: "Extra option: \"-\"",
                v30: Some(""),
            },
            // Option syntax as it is read, before the undeclared option.
            Case {
                args: &["-bogus", "-in"],
                unknown: digest,
                from_32: "Option -in needs a value",
                v30: None,
            },
            Case {
                args: &["-bogus", "-text=1"],
                unknown: digest,
                from_32: "Option -text does not take a value",
                v30: None,
            },
            // An operand before the undeclared option.
            Case {
                args: &["-bogus", "file"],
                unknown: digest,
                from_32: "Extra (unknown) options: \"bogus\" \"file\"",
                v30: Some(""),
            },
            // A second undeclared option, even a digest: refused from 3.2,
            // the last kept in 3.0.
            Case {
                args: &["-sha256", "-bogus"],
                unknown: digest,
                from_32: "Multiple digest or unknown options: -sha256 and -bogus",
                v30: Some("Unknown option or message digest: bogus"),
            },
            Case {
                args: &["-a", "-b"],
                unknown: Unknown::Ciphers,
                from_32: "Multiple cipher or unknown options: -a and -b",
                v30: Some("Unknown cipher: b"),
            },
        ]
    }

    #[test]
    fn errors() {
        let cases = error_cases();
        {
            for case in &cases {
                let line = match (Line::UNDECLARED_OPTIONS, case.v30) {
                    (UndeclaredOptions::LastKept, Some(v30)) => v30,
                    (UndeclaredOptions::LastKept, None)
                    | (UndeclaredOptions::OneOnly, _) => case.from_32,
                };
                let expected = match line {
                    "" => "Use -help for summary.".to_string(),
                    line => format!("{line}\nx: Use -help for summary."),
                };
                let got = parse_line_as::<Line, _>(
                    "x",
                    &os(case.args),
                    SPECS,
                    case.unknown,
                )
                .and_then(|p| {
                    p.check_no_operands("x")?;
                    p.into_options("x")
                });
                assert_eq!(
                    got.err(),
                    Some(Error::Usage(expected)),
                    "{:?}",
                    case.args
                );
            }
        }
    }

    /// A digest is read in its place among the options; in 3.0 the last
    /// undeclared option is the one read; and operands are the caller's to
    /// check.
    #[test]
    fn undeclared_digests() {
        let digest =
            Unknown::Digests(|name| (name == "sha256").then_some(Opt::Text));
        // In 3.0 the last undeclared option is the one read, so a refused
        // one may come first.
        let args: &[&str] = match Line::UNDECLARED_OPTIONS {
            UndeclaredOptions::OneOnly => &["-in", "a", "-sha256", "-text"],
            UndeclaredOptions::LastKept => {
                &["-in", "a", "-bogus", "-sha256", "-text"]
            }
        };
        {
            let (o, rest) =
                parse_line_as::<Line, _>("x", &os(args), SPECS, digest)
                    .unwrap()
                    .into_options("x")
                    .unwrap();
            let names: Vec<&str> = o.iter().map(|g| g.name.as_str()).collect();
            assert_eq!(names, ["in", "sha256", "text"]);
            assert_eq!(rest, Vec::<OsString>::new());
        }
        // Operands are the caller's to check.
        assert!(
            parse_line_as::<Line, _>(
                "x",
                &os(&["-in", "a", "f"]),
                SPECS,
                digest
            )
            .unwrap()
            .into_options("x")
            .is_ok()
        );
        assert_eq!(opthelp("x", None).to_string(), "Use -help for summary.");
    }

    /// The help lists every option, a value option with ` val`.
    #[test]
    fn help() {
        let text = usage("x", SPECS);
        assert!(text.starts_with("Usage: baldssl x [options]\n"));
        assert!(text.contains(" -in val"));
        assert!(text.contains(" -text "));
    }

    /// An inline value is taken as bytes: `-in=<bytes>` gives what
    /// `-in <bytes>` gives, UTF-8 or not.
    #[cfg(unix)]
    #[test]
    fn inline_values_are_bytes() {
        let value = OsStr::from_bytes(b"/CN=\xe9t\xe9").to_os_string();
        let mut inline = OsString::from("-in=");
        inline.push(&value);
        assert_eq!(
            parse("x", &[inline], SPECS, Unknown::Refused).unwrap()[0].option,
            Opt::In(value.clone())
        );
        let separate = vec![OsString::from("-in"), value.clone()];
        assert_eq!(
            parse("x", &separate, SPECS, Unknown::Refused).unwrap()[0].option,
            Opt::In(value)
        );
    }

    /// The options end at the first operand, or after `--`.
    #[test]
    fn operands() {
        let (o, rest) = parse_with_operands(
            "x",
            &os(&["-text", "a", "-in", "b"]),
            SPECS,
            Unknown::Refused,
        )
        .unwrap();
        assert_eq!(o.len(), 1);
        assert_eq!(rest, os(&["a", "-in", "b"]));
        let (o, rest) = parse_with_operands(
            "x",
            &os(&["--", "-text"]),
            SPECS,
            Unknown::Refused,
        )
        .unwrap();
        assert_eq!(o, []);
        assert_eq!(rest, os(&["-text"]));
    }

    /// Reading in order gives what [`parse_with_operands`] gives when the
    /// line reads, and otherwise the options before the error, then the
    /// same error.
    #[test]
    fn in_order() {
        let lines: [&[&str]; 3] = [
            &["-text", "a", "-in", "b"],
            &["--", "-text"],
            &["-in", "f", "-text"],
        ];
        for line in lines {
            let args = os(line);
            let InOrder { options, operands } =
                parse_in_order("x", &args, SPECS);
            let (o, rest) =
                parse_with_operands("x", &args, SPECS, Unknown::Refused)
                    .unwrap();
            assert_eq!(options, o);
            assert_eq!(operands.unwrap(), rest);
        }
        let failing: [&[&str]; 2] =
            [&["-text", "-nope", "-in", "f"], &["-text", "-in"]];
        for line in failing {
            let args = os(line);
            let InOrder { options, operands } =
                parse_in_order("x", &args, SPECS);
            let whole =
                parse_with_operands("x", &args, SPECS, Unknown::Refused)
                    .unwrap_err();
            assert_eq!(options.len(), 1, "{line:?}");
            assert_eq!(
                format!("{:?}", operands.unwrap_err()),
                format!("{whole:?}")
            );
        }
    }

    proptest! {
        /// Every 64-bit number reads back from its decimal, hexadecimal and
        /// octal spellings, with any sign and leading white space.
        #[test]
        fn intmax_reads_every_spelling(n in any::<i64>(), ws in "[ \t\n]{0,2}") {
            let m = n.unsigned_abs();
            let sign = if n < 0 { "-" } else { "" };
            for body in [format!("{m}"), format!("0x{m:x}"), format!("0X{m:X}"),
                format!("0{m:o}")] {
                let v = format!("{ws}{sign}{body}");
                prop_assert_eq!(intmax("x", OsStr::new(&v)).ok(), Some(n));
            }
            if n >= 0 {
                let v = format!("+{n}");
                prop_assert_eq!(intmax("x", OsStr::new(&v)).ok(), Some(n));
            }
        }

        /// Trailing characters, and magnitudes past 64 bits, are refused.
        #[test]
        fn intmax_refuses(n in any::<i64>(), tail in "[ g.x-]{1,3}",
                over in (1u64 << 63)..=u64::MAX) {
            let v = format!("{n}{tail}");
            prop_assert!(intmax("x", OsStr::new(&v)).is_err());
            let v = format!("{over}");
            prop_assert!(intmax("x", OsStr::new(&v)).is_err());
            let v = format!("-{}", u128::from(over) + 1);
            prop_assert!(intmax("x", OsStr::new(&v)).is_err());
        }

        /// Order and multiplicity of flags are preserved.
        #[test]
        fn preserves_order(flags in prop::collection::vec(prop::bool::ANY, 0..20)) {
            let args: Vec<OsString> = flags
                .iter()
                .flat_map(|&t| if t { vec!["-text"] } else { vec!["-in", "f"] })
                .map(OsString::from)
                .collect();
            let opts = parse("x", &args, SPECS, Unknown::Refused).unwrap();
            let got: Vec<bool> =
                opts.iter().map(|o| matches!(o.option, Opt::Text)).collect();
            prop_assert_eq!(got, flags);
        }
    }

    /// Each suffix is the letter it is read from, and nothing else is one:
    /// lower case, other letters and digits are refused.
    #[test]
    fn binary_suffix_letters() {
        for suffix in BinarySuffix::ALL {
            assert_eq!(BinarySuffix::try_from(suffix.letter()), Ok(suffix));
        }
        for letter in *b"kmgtPBx0" {
            assert_eq!(BinarySuffix::try_from(letter), Err(letter));
        }
        let shifts = BinarySuffix::ALL.map(BinarySuffix::shift);
        assert_eq!(shifts, [10, 20, 30, 40]);
    }

    /// `scale_opt` multiplies up to the last count whose product fits in
    /// 64 bits, and refuses the next.
    #[test]
    fn binary_suffix_overflow_boundary() {
        for suffix in BinarySuffix::ALL {
            let last = u64::MAX >> suffix.shift();
            assert_eq!(suffix.scale_opt(last), Some(last << suffix.shift()));
            assert_eq!(suffix.scale_opt(last + 1), None);
            assert_eq!(suffix.scale_opt(1), Some(1u64 << suffix.shift()));
            assert_eq!(suffix.scale_opt(0), Some(0));
        }
    }

    proptest! {
        /// Where it fits, scaling is multiplication by `2^shift`.
        #[test]
        fn binary_suffix_scales_by_its_power(count in any::<u64>()) {
            for suffix in BinarySuffix::ALL {
                let factor = 1u64 << suffix.shift();
                prop_assert_eq!(suffix.scale_opt(count), count.checked_mul(factor));
            }
        }
    }

    /// The line as it is, then the hint after the command's name, and a
    /// failure with exit code 1 and nothing more to print.
    #[test]
    fn opthelp_after_lines() {
        let mut out = Outputs::default();
        let error = opthelp_after("rand", &mut out, b"Invalid size suffix x");
        assert!(matches!(
            error,
            Error::Reported { code: 1, ref output } if output.is_empty()
        ));
        assert_eq!(
            out.stderr_bytes(),
            b"Invalid size suffix x\nrand: Use -help for summary.\n"
        );
    }
}
