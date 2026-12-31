//! `baldssl`: a reimplementation of the `openssl` command-line tool.
//!
//! The first goal is compatibility: the same arguments, the same output
//! bytes. The OpenSSL-compatible commands are a thin layer over the library
//! crates, which hold the primitives. Each command records what it writes
//! (standard output, standard error, files) in an [`Outputs`], and only
//! `main` writes it, through [`baldssl_cli::finish`].
//!
//! Terms, as the commands use them: PKCS#8 (Public-Key Cryptography
//! Standards #8, private keys, [RFC 5958]) and PKCS#10 (certificate
//! requests, [RFC 2986]); EC (elliptic curve) keys, which SEC 1
//! (Standards for Efficient Cryptography 1, [SEC 1]) also encodes; DER
//! (Distinguished Encoding Rules, [X.690]) and PEM (Privacy-Enhanced Mail,
//! [RFC 7468]) encodings; a CA (certificate authority) and the RDNs
//! (relative distinguished names) of a name ([RFC 5280 section 4.1.2.4]).
//!
//! Exit codes: 0 on success, 1 on any error, 2 when an input file is missing.
//!
//! [RFC 5958]: https://www.rfc-editor.org/rfc/rfc5958
//! [RFC 2986]: https://www.rfc-editor.org/rfc/rfc2986
//! [SEC 1]: https://www.secg.org/sec1-v2.pdf
//! [X.690]: https://www.itu.int/rec/T-REC-X.690
//! [RFC 7468]: https://www.rfc-editor.org/rfc/rfc7468
//! [RFC 5280 section 4.1.2.4]: https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.4

use std::{ffi::OsString, fmt::Write as _, process::ExitCode, str::FromStr};

use baldssl_cli::error::Result;
use baldssl_x509::Profile;

use baldssl_cli::{
    command::{Command as _, World},
    digest::{DigestChoice, Preset, Shortcut},
    outputs::Outputs,
    world::{DrawRandomness, Os},
};

/// A command of `baldssl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    /// `dgst`.
    Dgst,
    /// `enc` or `base64`, which `apps/enc.c` runs both.
    Enc(baldssl_cmd_enc::Name),
    /// `genpkey`.
    Genpkey,
    /// `help`.
    Help,
    /// `pkey`.
    Pkey,
    /// `pkeyutl`.
    Pkeyutl,
    /// `rand`.
    Rand,
    /// `req`.
    Req,
    /// `verify`.
    Verify,
    /// `version`.
    Version,
    /// `x509`.
    X509,
    /// A digest shortcut, named after its digest (`sha256` is
    /// `dgst -sha256`), one for each of [`Shortcut::all`].
    Digest(Shortcut),
}

/// The other spellings of `help`, as OpenSSL accepts them.
const HELP_ALIASES: [&str; 2] = ["-help", "--help"];

impl Command {
    /// Every command but the digest shortcuts.
    const NAMED: [Command; 12] = [
        Command::Enc(baldssl_cmd_enc::Name::Base64),
        Command::Dgst,
        Command::Enc(baldssl_cmd_enc::Name::Enc),
        Command::Genpkey,
        Command::Help,
        Command::Pkey,
        Command::Pkeyutl,
        Command::Rand,
        Command::Req,
        Command::Verify,
        Command::Version,
        Command::X509,
    ];

    /// The commands `help` lists, by name: every one but the digest
    /// shortcuts OpenSSL runs without listing them ([`Shortcut::listed`]).
    fn listed() -> Vec<Command> {
        let mut listed: Vec<Command> = Command::NAMED
            .into_iter()
            .chain(Shortcut::listed().map(Command::Digest))
            .collect();
        listed.sort_by_key(|c| c.name());
        listed
    }

    /// Every command, the digest shortcuts included.
    fn all() -> impl Iterator<Item = Command> {
        Command::NAMED
            .into_iter()
            .chain(Shortcut::all().map(Command::Digest))
    }

    /// The name it is called by.
    fn name(self) -> &'static str {
        match self {
            Command::Dgst => baldssl_cmd_dgst::Dgst::NAME,
            Command::Enc(baldssl_cmd_enc::Name::Enc) => {
                baldssl_cmd_enc::Enc::NAME
            }
            Command::Enc(baldssl_cmd_enc::Name::Base64) => {
                baldssl_cmd_enc::Base64::NAME
            }
            Command::Genpkey => baldssl_cmd_genpkey::Genpkey::NAME,
            Command::Help => "help",
            Command::Pkey => baldssl_cmd_pkey::PkeyCommand::NAME,
            Command::Pkeyutl => baldssl_cmd_pkeyutl::Pkeyutl::NAME,
            Command::Rand => baldssl_cmd_rand::Rand::NAME,
            Command::Req => baldssl_cmd_req::Req::NAME,
            Command::Verify => baldssl_cmd_verify::Verify::NAME,
            Command::Version => "version",
            Command::X509 => baldssl_cmd_x509::X509::NAME,
            Command::Digest(shortcut) => shortcut.name(),
        }
    }

    /// What it does, for `help`.
    fn about(self) -> String {
        match self {
            Command::Dgst => baldssl_cmd_dgst::Dgst::ABOUT.into(),
            Command::Enc(baldssl_cmd_enc::Name::Base64) => {
                baldssl_cmd_enc::Base64::ABOUT.into()
            }
            Command::Enc(baldssl_cmd_enc::Name::Enc) => {
                baldssl_cmd_enc::Enc::ABOUT.into()
            }
            Command::Genpkey => baldssl_cmd_genpkey::Genpkey::ABOUT.into(),
            Command::Help => "List the commands".into(),
            Command::Pkey => baldssl_cmd_pkey::PkeyCommand::ABOUT.into(),
            Command::Pkeyutl => baldssl_cmd_pkeyutl::Pkeyutl::ABOUT.into(),
            Command::Rand => baldssl_cmd_rand::Rand::ABOUT.into(),
            Command::Req => baldssl_cmd_req::Req::ABOUT.into(),
            Command::Verify => baldssl_cmd_verify::Verify::ABOUT.into(),
            Command::Version => "Print the baldssl version".into(),
            Command::X509 => baldssl_cmd_x509::X509::ABOUT.into(),
            Command::Digest(shortcut) => match shortcut.preset() {
                Preset::Digest(digest) => format!(
                    "Hash files with {} (dgst -{})",
                    digest.fetched_name(),
                    digest.name()
                ),
                Preset::LegacyName(legacy) => format!(
                    "Hash files with {} (dgst -{} -provider legacy)",
                    legacy.fetched_name(),
                    legacy.name()
                ),
                Preset::Nothing => format!(
                    "Hash files with {}, as OpenSSL does (dgst)",
                    DigestChoice::DGST_DEFAULT.fetched_name()
                ),
            },
        }
    }

    /// Runs the command on `args` in `world`, recording what it writes in
    /// `out`. The bounds on `W` are every effect a command performs.
    fn run<W>(
        self,
        args: &[OsString],
        world: &mut W,
        out: &mut Outputs,
    ) -> Result<()>
    where
        W: World,
    {
        match self {
            Command::Dgst => baldssl_cmd_dgst::Dgst::run(args, world, out),
            Command::Enc(baldssl_cmd_enc::Name::Enc) => {
                baldssl_cmd_enc::Enc::run(args, world, out)
            }
            Command::Enc(baldssl_cmd_enc::Name::Base64) => {
                baldssl_cmd_enc::Base64::run(args, world, out)
            }
            Command::Digest(shortcut) => baldssl_cmd_dgst::run(
                self.name(),
                shortcut.preset(),
                args,
                world,
                out,
            ),
            Command::Genpkey => {
                baldssl_cmd_genpkey::Genpkey::run(args, world, out)
            }
            Command::Help => {
                out.stdout(help());
                Ok(())
            }
            Command::Pkey => {
                baldssl_cmd_pkey::PkeyCommand::run(args, world, out)
            }
            Command::Pkeyutl => {
                baldssl_cmd_pkeyutl::Pkeyutl::run(args, world, out)
            }
            Command::Rand => baldssl_cmd_rand::Rand::run(args, world, out),
            Command::Req => baldssl_cmd_req::Req::run(args, world, out),
            Command::Verify => {
                baldssl_cmd_verify::Verify::run(args, world, out)
            }
            Command::Version => {
                out.stdout(format!(
                    "baldssl {}, imitating {} (feature {})\n",
                    env!("CARGO_PKG_VERSION"),
                    <baldssl_cli::line::Line as Profile>::NAME,
                    <baldssl_cli::line::Line as Profile>::FEATURE,
                ));
                Ok(())
            }
            Command::X509 => baldssl_cmd_x509::X509::run(args, world, out),
        }
    }
}

/// The exit code of a name that is no command (`do_cmd` in
/// `apps/openssl.c` returns 1).
const INVALID_COMMAND: u8 = 1;

/// A name that is no command.
#[derive(Debug, Clone, PartialEq, Eq)]
struct UnknownCommand(String);

impl UnknownCommand {
    /// OpenSSL's line for it (`do_cmd` in `apps/openssl.c`), which no
    /// `<command>: ` precedes.
    fn line(&self) -> String {
        format!("Invalid command '{}'; type \"help\" for a list.", self.0)
    }
}

/// A command's name, exactly (`sha256` and not `SHA256`), or one of
/// [`HELP_ALIASES`].
///
/// # Errors
///
/// [`UnknownCommand`] for any other name.
impl FromStr for Command {
    type Err = UnknownCommand;

    fn from_str(name: &str) -> Result<Self, UnknownCommand> {
        if HELP_ALIASES.contains(&name) {
            return Ok(Command::Help);
        }
        Command::all()
            .find(|c| c.name() == name)
            .ok_or_else(|| UnknownCommand(name.into()))
    }
}

/// The list of commands.
fn help() -> String {
    let mut s = String::from("Commands:\n");
    for command in Command::listed() {
        // Writing to a String cannot fail.
        let _ = writeln!(s, "  {:<10} {}", command.name(), command.about());
    }
    s
}

/// Runs the command `args` names in `world`, recording what it writes in
/// `out`.
fn dispatch<W>(
    args: &[OsString],
    world: &mut W,
    out: &mut Outputs,
) -> Result<()>
where
    W: World,
{
    let Some((name, rest)) = args.split_first() else {
        out.stdout(help());
        return Ok(());
    };
    let parsed = name.to_str().map_or_else(
        || Err(UnknownCommand(name.to_string_lossy().into_owned())),
        str::parse::<Command>,
    );
    match parsed {
        Ok(command) => command.run(rest, world, out),
        Err(unknown) => Err(out.fail(INVALID_COMMAND, unknown.line())),
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "main is the binary's entry point: it reads the arguments the \
              command it dispatches to takes as a parameter"
)]
fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut out = Outputs::default();
    let mut world = Os::default();
    let outcome = dispatch(&args, &mut world, &mut out);
    let command = args
        .first()
        .map_or_else(|| "baldssl".into(), |c| c.to_string_lossy());
    baldssl_cli::finish(&command, outcome, out, world.randomness())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every command parses back from its name, and `help` from its
    /// aliases; a digest shortcut takes its name exactly.
    #[test]
    fn names() {
        for command in Command::all() {
            assert_eq!(command.name().parse::<Command>().unwrap(), command);
        }
        for shortcut in Shortcut::all() {
            assert_eq!(
                shortcut.name().parse::<Command>(),
                Ok(Command::Digest(shortcut))
            );
        }
        for alias in HELP_ALIASES {
            assert_eq!(alias.parse::<Command>().unwrap(), Command::Help);
        }
        for bad in ["bogus", "SHA256"] {
            assert_eq!(bad.parse::<Command>(), Err(UnknownCommand(bad.into())));
        }
    }

    /// A name that is no command gets OpenSSL's line alone, which no
    /// `<command>: ` precedes, and exit code 1.
    #[test]
    fn invalid_command() {
        let mut out = Outputs::default();
        let mut world = baldssl_cli::world::Fixture::default();
        let args = [OsString::from("bogus"), OsString::from("-x")];
        let outcome = dispatch(&args, &mut world, &mut out);
        assert!(matches!(
            outcome,
            Err(baldssl_cli::error::Error::Reported {
                code: INVALID_COMMAND,
                ..
            })
        ));
        assert_eq!(
            out.stderr_bytes(),
            b"Invalid command 'bogus'; type \"help\" for a list.\n"
        );
    }

    /// `help` lists the listed commands, once, in order.
    #[test]
    fn help_lists_every_command() {
        let listed: Vec<String> = help()
            .lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect();
        let names: Vec<&str> =
            Command::listed().into_iter().map(Command::name).collect();
        assert_eq!(listed, names);
    }
}
