//! A command of baldssl as a type: its name, its line in `help`, and how it
//! runs. A standalone binary is [`run_main`] of one command; the `baldssl`
//! binary dispatches to them all.

use std::{ffi::OsString, process::ExitCode};

use crate::error::Result;

use crate::{
    finish,
    outputs::Outputs,
    world::{Clock, DrawRandomness, Os, ReadInput},
};

/// Every effect a command may perform: what [`Command::run`] is given.
///
/// A command's own functions are bounded by exactly the effects they use
/// (a parser by none, a reader by [`ReadInput`]); the trait fixes the row
/// at its largest, because Rust has no way to abstract over a set of bounds
/// in a trait method. Implemented for every type with the three effects.
pub trait World: Clock + DrawRandomness + ReadInput {}

impl<W> World for W where W: Clock + DrawRandomness + ReadInput {}

/// A command of baldssl.
pub trait Command {
    /// The name it is called by, and the prefix of its errors.
    const NAME: &'static str;

    /// What it does, for `help`.
    const ABOUT: &'static str;

    /// Runs the command on `args` in `world`, recording what it writes in
    /// `out`.
    ///
    /// # Errors
    ///
    /// The command's: usage errors, unreadable inputs, and
    /// [`Error::Reported`](crate::error::Error::Reported) for what it reports itself.
    fn run<W>(
        args: &[OsString],
        world: &mut W,
        out: &mut Outputs,
    ) -> Result<()>
    where
        W: World;
}

/// The `main` of a binary that is the command `C`: its arguments are the
/// process's, its world the operating system, and what it records is
/// written by [`finish`], so it reports errors as `baldssl` does.
#[allow(
    clippy::disallowed_methods,
    reason = "run_main is a binary's entry point: it reads the arguments \
              the command's run takes as a parameter"
)]
pub fn run_main<C>() -> ExitCode
where
    C: Command,
{
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut world = Os::default();
    let mut out = Outputs::default();
    let outcome = C::run(&args, &mut world, &mut out);
    finish(C::NAME, outcome, out, world.randomness())
}
