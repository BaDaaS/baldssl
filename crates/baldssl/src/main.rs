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

use baldssl_cli::error::{Error, Result};
use baldssl_x509::Profile;

use baldssl_cli::{
    command::{Command as _, World},
    digest::DigestChoice,
    outputs::Outputs,
    world::{DrawRandomness, Os},
};

/// A command of `baldssl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    /// `dgst`.
    Dgst,
    /// `ec`.
    Ec,
    /// `ecparam`.
    Ecparam,
    /// `enc` or `base64`, which `apps/enc.c` runs both.
    Enc(baldssl_cmd_enc::Name),
    /// `genpkey`.
    Genpkey,
    /// `genrsa`.
    Genrsa,
    /// `help`.
    Help,
    /// `pkey`.
    Pkey,
    /// `pkeyutl`.
    Pkeyutl,
    /// `prime`.
    Prime,
    /// `rand`.
    Rand,
    /// `req`.
    Req,
    /// `rsa`.
    Rsa,
    /// `verify`.
    Verify,
    /// `version`.
    Version,
    /// `x509`.
    X509,
    /// A digest shortcut, named after its digest (`sha256` is
    /// `dgst -sha256`), one for each of [`DigestChoice::all`].
    Digest(DigestChoice),
}

/// The other spellings of `help`, as OpenSSL accepts them.
const HELP_ALIASES: [&str; 2] = ["-help", "--help"];

impl Command {
    /// Every command but the digest shortcuts.
    const NAMED: [Command; 17] = [
        Command::Enc(baldssl_cmd_enc::Name::Base64),
        Command::Dgst,
        Command::Ec,
        Command::Ecparam,
        Command::Enc(baldssl_cmd_enc::Name::Enc),
        Command::Genpkey,
        Command::Genrsa,
        Command::Help,
        Command::Pkey,
        Command::Pkeyutl,
        Command::Prime,
        Command::Rand,
        Command::Req,
        Command::Rsa,
        Command::Verify,
        Command::Version,
        Command::X509,
    ];

    /// Every command, the digest shortcuts included, in the order `help`
    /// lists them: by name.
    fn all() -> Vec<Command> {
        let mut all: Vec<Command> = Command::NAMED
            .into_iter()
            .chain(DigestChoice::all().map(Command::Digest))
            .collect();
        all.sort_by_key(|c| c.name());
        all
    }

    /// The name it is called by.
    fn name(self) -> &'static str {
        match self {
            Command::Dgst => baldssl_cmd_dgst::Dgst::NAME,
            Command::Ec => baldssl_cmd_ec::Ec::NAME,
            Command::Ecparam => baldssl_cmd_ecparam::Ecparam::NAME,
            Command::Rsa => baldssl_cmd_rsa::Rsa::NAME,
            Command::Enc(baldssl_cmd_enc::Name::Enc) => {
                baldssl_cmd_enc::Enc::NAME
            }
            Command::Enc(baldssl_cmd_enc::Name::Base64) => {
                baldssl_cmd_enc::Base64::NAME
            }
            Command::Genpkey => baldssl_cmd_genpkey::Genpkey::NAME,
            Command::Genrsa => baldssl_cmd_genrsa::Genrsa::NAME,
            Command::Help => "help",
            Command::Pkey => baldssl_cmd_pkey::PkeyCommand::NAME,
            Command::Pkeyutl => baldssl_cmd_pkeyutl::Pkeyutl::NAME,
            Command::Prime => baldssl_cmd_prime::Prime::NAME,
            Command::Rand => baldssl_cmd_rand::Rand::NAME,
            Command::Req => baldssl_cmd_req::Req::NAME,
            Command::Verify => baldssl_cmd_verify::Verify::NAME,
            Command::Version => "version",
            Command::X509 => baldssl_cmd_x509::X509::NAME,
            Command::Digest(algorithm) => algorithm.name(),
        }
    }

    /// What it does, for `help`.
    fn about(self) -> String {
        match self {
            Command::Dgst => baldssl_cmd_dgst::Dgst::ABOUT.into(),
            Command::Ec => baldssl_cmd_ec::Ec::ABOUT.into(),
            Command::Ecparam => baldssl_cmd_ecparam::Ecparam::ABOUT.into(),
            Command::Rsa => baldssl_cmd_rsa::Rsa::ABOUT.into(),
            Command::Enc(baldssl_cmd_enc::Name::Base64) => {
                baldssl_cmd_enc::Base64::ABOUT.into()
            }
            Command::Enc(baldssl_cmd_enc::Name::Enc) => {
                baldssl_cmd_enc::Enc::ABOUT.into()
            }
            Command::Genpkey => baldssl_cmd_genpkey::Genpkey::ABOUT.into(),
            Command::Genrsa => baldssl_cmd_genrsa::Genrsa::ABOUT.into(),
            Command::Help => "List the commands".into(),
            Command::Pkey => baldssl_cmd_pkey::PkeyCommand::ABOUT.into(),
            Command::Pkeyutl => baldssl_cmd_pkeyutl::Pkeyutl::ABOUT.into(),
            Command::Prime => baldssl_cmd_prime::Prime::ABOUT.into(),
            Command::Rand => baldssl_cmd_rand::Rand::ABOUT.into(),
            Command::Req => baldssl_cmd_req::Req::ABOUT.into(),
            Command::Verify => baldssl_cmd_verify::Verify::ABOUT.into(),
            Command::Version => "Print the baldssl version".into(),
            Command::X509 => baldssl_cmd_x509::X509::ABOUT.into(),
            Command::Digest(algorithm) => format!(
                "Hash files with {} (dgst -{})",
                algorithm.fetched_name(),
                algorithm.name()
            ),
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
            Command::Ec => baldssl_cmd_ec::Ec::run(args, world, out),
            Command::Ecparam => {
                baldssl_cmd_ecparam::Ecparam::run(args, world, out)
            }
            Command::Rsa => baldssl_cmd_rsa::Rsa::run(args, world, out),
            Command::Enc(baldssl_cmd_enc::Name::Enc) => {
                baldssl_cmd_enc::Enc::run(args, world, out)
            }
            Command::Enc(baldssl_cmd_enc::Name::Base64) => {
                baldssl_cmd_enc::Base64::run(args, world, out)
            }
            Command::Digest(algorithm) => baldssl_cmd_dgst::run(
                self.name(),
                Some(algorithm),
                args,
                world,
                out,
            ),
            Command::Genpkey => {
                baldssl_cmd_genpkey::Genpkey::run(args, world, out)
            }
            Command::Genrsa => {
                baldssl_cmd_genrsa::Genrsa::run(args, world, out)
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
            Command::Prime => baldssl_cmd_prime::Prime::run(args, world, out),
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

/// A command's name, exactly (`sha256` and not `SHA256`), or one of
/// [`HELP_ALIASES`].
///
/// # Errors
///
/// [`Error::Usage`] with OpenSSL's message for any other name.
impl FromStr for Command {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        if HELP_ALIASES.contains(&name) {
            return Ok(Command::Help);
        }
        Command::all()
            .into_iter()
            .find(|c| c.name() == name)
            .ok_or_else(|| {
                Error::Usage(format!(
                    "Invalid command '{name}'; type \"help\" for a list."
                ))
            })
    }
}

/// The list of commands.
fn help() -> String {
    let mut s = String::from("Commands:\n");
    for command in Command::all() {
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
    let command: Command = name.to_str().map_or_else(
        || {
            Err(Error::Usage(format!(
                "Invalid command '{}'; type \"help\" for a list.",
                name.to_string_lossy()
            )))
        },
        str::parse,
    )?;
    command.run(rest, world, out)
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
        for digest in DigestChoice::all() {
            assert_eq!(
                digest.name().parse::<Command>().unwrap(),
                Command::Digest(digest)
            );
        }
        for alias in HELP_ALIASES {
            assert_eq!(alias.parse::<Command>().unwrap(), Command::Help);
        }
        for bad in ["bogus", "SHA256"] {
            assert!(matches!(bad.parse::<Command>(), Err(Error::Usage(_))));
        }
    }

    /// `help` lists every command, once, in order.
    #[test]
    fn help_lists_every_command() {
        let listed: Vec<String> = help()
            .lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().next().map(String::from))
            .collect();
        let names: Vec<&str> =
            Command::all().into_iter().map(Command::name).collect();
        assert_eq!(listed, names);
    }
}
