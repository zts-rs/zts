//! The user's terminal, for a Linux installer that asks its questions in text: without one it has nobody to ask, and some
//! ask the same question for ever. zts gives the app a terminal of its own inside this one (`zts_linux::tty`).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Terminal programs, and what each one is told before the command it is to run. The user's own choice comes first
/// (`xdg-terminal-exec`); each of them stays until the command has ended.
const KNOWN: &[(&str, &[&str])] = &[
    ("xdg-terminal-exec", &[]),
    ("foot", &[]),
    ("kitty", &[]),
    ("alacritty", &["-e"]),
    ("ghostty", &["-e"]),
    ("wezterm", &["start", "--always-new-process", "--"]),
    ("konsole", &["--separate", "-e"]),
    ("gnome-terminal", &["--wait", "--"]),
    ("ptyxis", &["--standalone", "--"]),
    ("kgx", &["--"]),
    ("xfce4-terminal", &["--disable-server", "-x"]),
    ("mate-terminal", &["--disable-factory", "-x"]),
    ("lxterminal", &["--no-remote", "-e"]),
    ("terminator", &["--no-dbus", "-x"]),
    ("xterm", &["-e"]),
    ("x-terminal-emulator", &["-e"]),
];

/// Runs its arguments. The window closes when all went well; otherwise what was said can still be read.
const STAY_ON_ERROR: &str = r#""$@"; code=$?; [ "$code" = 0 ] || { printf '\n%s ' 'Press Enter to close this window.'; read -r _; }; exit "$code""#;

/// `command` in the first terminal that is in one of the folders of `path` (`$PATH`), or `None` if there is none.
pub fn command_in(path: Option<&OsStr>, command: &Command) -> Option<Command> {
    let folders: Vec<PathBuf> = path.map(|p| std::env::split_paths(p).filter(|f| f.is_absolute()).collect()).unwrap_or_default();
    let place = |name: &str| folders.iter().map(|f| f.join(name)).find(|p| is_program(p));
    let (program, told) = KNOWN.iter().find_map(|(name, told)| place(name).map(|p| (p, *told)))?;
    let mut terminal = Command::new(program);
    terminal.args(told).args(["/bin/sh", "-c", STAY_ON_ERROR, "zts"]).arg(command.get_program()).args(command.get_args());
    Some(terminal)
}

fn is_program(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    path.is_file()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Stdio;

    /// A folder with terminals that write down what they were told and run the command.
    fn terminals(names: &[&str]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("zts-ui-terminals-{}-{}", std::process::id(), names.join("-")));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in names {
            std::fs::write(dir.join(name), "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        dir
    }

    #[test]
    fn the_first_known_terminal_runs_the_command_as_it_is() {
        let dir = terminals(&["xterm", "konsole"]);
        let mut zts = Command::new("/opt/my zts/zts");
        zts.args(["run", "--", "a; b \"c\""]);
        let terminal = command_in(Some(dir.as_os_str()), &zts).unwrap();
        assert_eq!(terminal.get_program(), dir.join("konsole"));
        let args: Vec<_> = terminal.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(args, ["--separate", "-e", "/bin/sh", "-c", STAY_ON_ERROR, "zts", "/opt/my zts/zts", "run", "--", "a; b \"c\""]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn without_a_terminal_there_is_no_command() {
        let dir = terminals(&["editor"]);
        assert!(command_in(Some(dir.as_os_str()), &Command::new("zts")).is_none());
        assert!(command_in(None, &Command::new("zts")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The exit code reaches the launcher, and only a failed run keeps the window open.
    #[test]
    fn the_window_closes_after_a_run_that_went_well() {
        let run = |script: &str| Command::new("/bin/sh").args(["-c", STAY_ON_ERROR, "zts", "/bin/sh", "-c", script]).stdin(Stdio::null()).output().unwrap();
        let well = run("exit 0");
        assert!(well.status.success() && well.stdout.is_empty());
        let failed = run("exit 69");
        assert_eq!(failed.status.code(), Some(69));
        assert!(String::from_utf8_lossy(&failed.stdout).contains("Press Enter"));
    }
}
