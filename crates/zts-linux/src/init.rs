//! What `zts-init` is told on its command line.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

pub const USAGE: &str = "zts-init --ctl <socket> [--wineserver <path>] [--read-only <folder>] [--dxvk <folder>] [--disc <folder>] [--beside-in <folder> --beside <word>…] -- <program> [args…]";

/// The words before the program's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Told {
    /// Where the supervisor listens.
    pub ctl: OsString,
    /// Wine's server, asked to save the registry when the program has ended.
    pub wineserver: Option<OsString>,
    /// The program may not open files in here for writing.
    pub read_only: Option<PathBuf>,
    /// Wine draws with the libraries in here (see [`crate::prefix::draw_with`]).
    pub dxvk: Option<PathBuf>,
    /// The disc the app came on, for Wine (see [`crate::prefix::show_disc`]).
    pub disc: Option<PathBuf>,
    pub beside: Option<Beside>,
}

/// A second program that is started with the first, and ended with it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Beside {
    /// The program and its arguments; each one is an option of its own.
    pub command: Vec<OsString>,
    /// Where it is started.
    pub folder: PathBuf,
}

impl Told {
    pub fn arguments(&self) -> Vec<OsString> {
        let mut args = vec!["--ctl".into(), self.ctl.clone()];
        args.extend(self.wineserver.iter().flat_map(|server| ["--wineserver".into(), server.clone()]));
        args.extend(self.read_only.iter().flat_map(|folder| ["--read-only".into(), folder.clone().into()]));
        args.extend(self.dxvk.iter().flat_map(|folder| ["--dxvk".into(), folder.clone().into()]));
        args.extend(self.disc.iter().flat_map(|folder| ["--disc".into(), folder.clone().into()]));
        if let Some(beside) = &self.beside {
            args.extend(["--beside-in".into(), beside.folder.clone().into()]);
            args.extend(beside.command.iter().flat_map(|word| ["--beside".into(), word.clone()]));
        }
        args
    }

    /// The options and the program with its arguments; `None`: not what this version understands.
    pub fn parse(args: &[OsString]) -> Option<(Told, &[OsString])> {
        let end = args.iter().position(|arg| arg == "--")?;
        let (options, program) = (&args[..end], &args[end + 1..]);
        let mut told = Told::default();
        for option in options.chunks(2) {
            let [name, value] = option else { return None };
            if value.is_empty() {
                return None;
            }
            match name.to_str()? {
                "--ctl" => told.ctl = value.clone(),
                "--wineserver" => told.wineserver = Some(value.clone()),
                "--read-only" => told.read_only = Some(value.into()),
                "--dxvk" => told.dxvk = Some(value.into()),
                "--disc" => told.disc = Some(value.into()),
                "--beside-in" => told.beside.get_or_insert_default().folder = value.into(),
                "--beside" => told.beside.get_or_insert_default().command.push(value.clone()),
                _ => return None,
            }
        }
        let whole = told.beside.as_ref().is_none_or(|beside| !beside.command.is_empty() && beside.folder.is_absolute());
        (told.ctl != OsStr::new("") && !program.is_empty() && whole).then_some((told, program))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_zts_tells_it_is_what_it_reads() {
        let all = Told { ctl: "/run/zts/ctl".into(), wineserver: Some("/usr/bin/wineserver".into()), read_only: Some("/dev/input".into()), dxvk: Some("/run/zts/dxvk".into()), disc: Some("/app/Old Game".into()), beside: Some(Beside { command: ["/usr/bin/wine", "/app/tools/--ctl.exe"].map(OsString::from).into(), folder: "/app/tools".into() }) };
        for told in [all.clone(), Told { ctl: "/run/zts/ctl".into(), ..Told::default() }, Told { wineserver: None, ..all }] {
            let mut args = told.arguments();
            args.extend(["--", "/app/game", "--", "--ctl", "x"].map(OsString::from));
            let (read, program) = Told::parse(&args).unwrap();
            assert_eq!((read, program), (told, &["/app/game", "--", "--ctl", "x"].map(OsString::from)[..]));
        }
    }

    /// An option it does not know could be a guard that is missing then: nothing is started.
    #[test]
    fn anything_else_starts_nothing() {
        let no = |args: &[&str]| Told::parse(&args.iter().map(OsString::from).collect::<Vec<_>>()).is_none();
        assert!(no(&[]) && no(&["--ctl", "s"]) && no(&["--ctl", "s", "--"]) && no(&["--", "p"]) && no(&["--ctl", "--", "p"]));
        assert!(no(&["--ctl", "s", "--beside", "x", "--", "p"]) && no(&["--ctl", "s", "--beside-in", "/app", "--", "p"]), "half of it");
        assert!(no(&["--ctl", "s", "--read-only", "--", "p"]) && no(&["--ctl", "s", "--no-writes", "x", "--", "p"]) && no(&["--ctl", "", "--", "p"]));
    }
}
