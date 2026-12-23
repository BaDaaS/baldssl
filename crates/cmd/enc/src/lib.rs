//! `baldssl base64` and `baldssl enc`: base64 encoding and decoding, as
//! `apps/enc.c` does it for both commands.
//!
//! `base64` is `enc -base64`. Supported: `-e` (the default) and `-d`, of
//! which the last given wins; `-a` and `-base64`; `-A`, which encodes on one
//! line and decodes the input as one line; `-in` and `-out`. Without
//! `-base64`, `enc` copies its input, as OpenSSL does without a cipher.
//! Ciphers, keys and the other options are reported as unsupported.
//!
//! Encoding is [RFC 4648, section 4][rfc4648-4] in lines of 64 characters,
//! each followed by a newline, as `EVP_EncodeUpdate` writes them
//! (`crypto/evp/encode.c`); with `-A`, one line and no newline. Decoding is
//! OpenSSL's, lenient and truncating, as the `decode` module describes.
//!
//! The crate is a library, whose [`Enc`] and [`Base64`] the `baldssl`
//! binary runs, and two binaries, `baldssl-enc` and `baldssl-base64`, that
//! run them alone.
//!
//! [rfc4648-4]: https://www.rfc-editor.org/rfc/rfc4648#section-4

mod decode;

use std::ffi::OsString;

use baldssl_cli::{
    args::{self, Kind, Spec, Unknown},
    error::{Error, Result},
    outputs::Outputs,
    world::ReadInput,
    wrapped_base64,
};
use baldssl_core::base64;
use baldssl_os::Access;

pub(crate) use decode::Layout;

/// The command `apps/enc.c` runs as, which decides whether it starts in
/// base64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Name {
    /// `base64`: base64 from the start.
    Base64,
    /// `enc`: base64 only with `-a` or `-base64`.
    Enc,
}

impl Name {
    /// The command's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Name::Base64 => "base64",
            Name::Enc => "enc",
        }
    }

    /// Whether the command starts in base64.
    fn initial_coding(self) -> Coding {
        match self {
            Name::Base64 => Coding::Base64,
            Name::Enc => Coding::Copy,
        }
    }
}

/// An option of `baldssl enc` and `baldssl base64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Opt {
    /// `-help`.
    Help,
    /// `-e`.
    Encode,
    /// `-d`.
    Decode,
    /// `-a` or `-base64`.
    Base64,
    /// `-A`.
    OneLine,
    /// `-in`.
    In(OsString),
    /// `-out`.
    Out(OsString),
    /// An option of OpenSSL's that baldssl does not implement, by name.
    Unsupported(&'static str),
}

/// The options `apps/enc.c` declares in OpenSSL 3.5 and 4.1 alike, with
/// what baldssl does with each.
pub(crate) const SPECS: &[Spec<Opt>] = &[
    Spec {
        name: "help",
        kind: Kind::Flag(Opt::Help),
        help: "Display this summary",
    },
    Spec {
        name: "list",
        kind: Kind::Flag(Opt::Unsupported("list")),
        help: "List ciphers (unsupported)",
    },
    Spec {
        name: "ciphers",
        kind: Kind::Flag(Opt::Unsupported("ciphers")),
        help: "Alias for -list (unsupported)",
    },
    Spec {
        name: "e",
        kind: Kind::Flag(Opt::Encode),
        help: "Encode (the default)",
    },
    Spec {
        name: "d",
        kind: Kind::Flag(Opt::Decode),
        help: "Decode",
    },
    Spec {
        name: "p",
        kind: Kind::Flag(Opt::Unsupported("p")),
        help: "Print the iv/key (unsupported)",
    },
    Spec {
        name: "P",
        kind: Kind::Flag(Opt::Unsupported("P")),
        help: "Print the iv/key and exit (unsupported)",
    },
    Spec {
        name: "in",
        kind: Kind::Value(Opt::In),
        help: "Input file (default stdin)",
    },
    Spec {
        name: "out",
        kind: Kind::Value(Opt::Out),
        help: "Output file (default stdout)",
    },
    Spec {
        name: "v",
        kind: Kind::Flag(Opt::Unsupported("v")),
        help: "Verbose output (unsupported)",
    },
    Spec {
        name: "a",
        kind: Kind::Flag(Opt::Base64),
        help: "Base64 encode or decode",
    },
    Spec {
        name: "base64",
        kind: Kind::Flag(Opt::Base64),
        help: "Same as option -a",
    },
    Spec {
        name: "A",
        kind: Kind::Flag(Opt::OneLine),
        help: "With -a, the base64 on a single line",
    },
    Spec {
        name: "nopad",
        kind: Kind::Flag(Opt::Unsupported("nopad")),
        help: "Disable standard block padding (unsupported)",
    },
    Spec {
        name: "salt",
        kind: Kind::Flag(Opt::Unsupported("salt")),
        help: "Use salt in the KDF (unsupported)",
    },
    Spec {
        name: "nosalt",
        kind: Kind::Flag(Opt::Unsupported("nosalt")),
        help: "Do not use salt in the KDF (unsupported)",
    },
    Spec {
        name: "debug",
        kind: Kind::Flag(Opt::Unsupported("debug")),
        help: "Print debug info (unsupported)",
    },
    Spec {
        name: "bufsize",
        kind: Kind::Value(|_| Opt::Unsupported("bufsize")),
        help: "Buffer size (unsupported)",
    },
    Spec {
        name: "K",
        kind: Kind::Value(|_| Opt::Unsupported("K")),
        help: "Raw key, in hex (unsupported)",
    },
    Spec {
        name: "S",
        kind: Kind::Value(|_| Opt::Unsupported("S")),
        help: "Salt, in hex (unsupported)",
    },
    Spec {
        name: "iv",
        kind: Kind::Value(|_| Opt::Unsupported("iv")),
        help: "IV in hex (unsupported)",
    },
    Spec {
        name: "md",
        kind: Kind::Value(|_| Opt::Unsupported("md")),
        help: "Digest of the key derivation (unsupported)",
    },
    Spec {
        name: "k",
        kind: Kind::Value(|_| Opt::Unsupported("k")),
        help: "Passphrase (unsupported)",
    },
    Spec {
        name: "kfile",
        kind: Kind::Value(|_| Opt::Unsupported("kfile")),
        help: "Read the passphrase from a file (unsupported)",
    },
    Spec {
        name: "pass",
        kind: Kind::Value(|_| Opt::Unsupported("pass")),
        help: "Passphrase source (unsupported)",
    },
    Spec {
        name: "iter",
        kind: Kind::Value(|_| Opt::Unsupported("iter")),
        help: "PBKDF2 iterations (unsupported)",
    },
    Spec {
        name: "pbkdf2",
        kind: Kind::Flag(Opt::Unsupported("pbkdf2")),
        help: "Use PBKDF2 (unsupported)",
    },
    Spec {
        name: "none",
        kind: Kind::Flag(Opt::Unsupported("none")),
        help: "Don't encrypt (unsupported)",
    },
    Spec {
        name: "saltlen",
        kind: Kind::Value(|_| Opt::Unsupported("saltlen")),
        help: "Salt length (unsupported)",
    },
    Spec {
        name: "z",
        kind: Kind::Flag(Opt::Unsupported("z")),
        help: "Compress or decompress with zlib (unsupported)",
    },
    Spec {
        name: "skeyopt",
        kind: Kind::Value(|_| Opt::Unsupported("skeyopt")),
        help: "Opaque key option (unsupported)",
    },
    Spec {
        name: "skeymgmt",
        kind: Kind::Value(|_| Opt::Unsupported("skeymgmt")),
        help: "Opaque key management (unsupported)",
    },
];

/// Which way the data goes; the last of `-e` and `-d` wins, as in
/// `apps/enc.c`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// `-e`, the default.
    Encode,
    /// `-d`.
    Decode,
}

/// What is done to the data. Base64 only moves up: no option clears
/// `-base64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Coding {
    /// The data is copied, as `enc` does without a cipher.
    Copy,
    /// Base64 (`-a`, `-base64`, or the command `base64`).
    Base64,
}

/// Runs `enc` or `base64` in `world`, which it reads its input from, and
/// records what it writes.
///
/// # Errors
///
/// Usage errors, unsupported options, and a missing input file.
pub(crate) fn run<W>(
    name: Name,
    raw: &[OsString],
    world: &mut W,
    out: &mut Outputs,
) -> Result<()>
where
    W: ReadInput,
{
    let command = name.as_str();
    let parsed = args::parse_line(command, raw, SPECS, Unknown::Ciphers)?;
    parsed.check_no_operands(command)?;
    let (opts, _, pending) = parsed.split();
    let mut direction = Direction::Encode;
    let mut coding = name.initial_coding();
    let mut layout = Layout::Lines;
    let mut input = None;
    let mut output = None;
    for given in opts {
        match given.option {
            Opt::Help => {
                out.stdout(args::usage(command, SPECS));
                return Ok(());
            }
            Opt::Encode => direction = Direction::Encode,
            Opt::Decode => direction = Direction::Decode,
            Opt::Base64 => coding = coding.max(Coding::Base64),
            Opt::OneLine => layout = Layout::OneLine,
            Opt::In(v) => input = Some(v),
            Opt::Out(v) => output = Some(v),
            Opt::Unsupported(option) => {
                return Err(Error::unsupported(format!("{command} -{option}")));
            }
        }
    }
    pending.read(command, &mut Vec::new())?;
    let data = world.read_input(input.as_deref())?;
    let bytes = match (coding, direction) {
        (Coding::Copy, _) => data,
        (Coding::Base64, Direction::Encode) => encode(&data, layout),
        (Coding::Base64, Direction::Decode) => decode::decode(&data, layout),
    };
    out.output(output.as_deref(), Access::Default, bytes);
    Ok(())
}

/// The base64 of `data` as `openssl enc -base64` writes it: in lines of
/// [`wrapped_base64::LINE_CHARS`] characters, each followed by a newline, or with
/// [`Layout::OneLine`] on one line without a newline; nothing for nothing.
#[must_use]
pub(crate) fn encode(data: &[u8], layout: Layout) -> Vec<u8> {
    match layout {
        Layout::OneLine => base64::encode(data).into_bytes(),
        Layout::Lines => wrapped_base64::encode(data),
    }
}

/// `baldssl enc`, as a [`Command`](baldssl_cli::command::Command).
pub struct Enc;

impl baldssl_cli::command::Command for Enc {
    const NAME: &'static str = Name::Enc.as_str();
    const ABOUT: &'static str =
        "Base64 encode and decode files (-a), or copy them";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: baldssl_cli::command::World,
    {
        run(Name::Enc, args, world, out)
    }
}

/// `baldssl base64`, as a [`Command`](baldssl_cli::command::Command).
pub struct Base64;

impl baldssl_cli::command::Command for Base64 {
    const NAME: &'static str = Name::Base64.as_str();
    const ABOUT: &'static str = "Base64 encode and decode files";

    fn run<W>(args: &[OsString], world: &mut W, out: &mut Outputs) -> Result<()>
    where
        W: baldssl_cli::command::World,
    {
        run(Name::Base64, args, world, out)
    }
}

#[cfg(test)]
mod tests;
