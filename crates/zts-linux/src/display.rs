//! Isolated display through a nested gamescope.
//!
//! gamescope runs *outside* the sandbox as a trusted host client; it starts
//! `zts __display-child <spec>`, which looks up gamescope's own Xwayland
//! display, binds only that one X socket into the sandbox and execs bwrap.
//! The sandbox never sees the host Wayland socket, the host X server or
//! anything else under `/run/user`. Abstract X sockets are unreachable
//! because the sandbox has its own network namespace.

use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zts_core::profile::DisplaySection;
use zts_core::{Result, ZtsError};

pub const SUBCOMMAND: &str = "__display-child";

pub fn gamescope_argv(gamescope: &Path, d: &DisplaySection, child: Vec<String>) -> Vec<String> {
    let mut v = vec![
        gamescope.display().to_string(),
        "-W".into(),
        d.width.to_string(),
        "-H".into(),
        d.height.to_string(),
        "-w".into(),
        d.width.to_string(),
        "-h".into(),
        d.height.to_string(),
        "--xwayland-count".into(),
        "1".into(),
    ];
    if let Some(r) = d.refresh {
        v.extend(["-r".into(), r.to_string()]);
    }
    if d.fullscreen {
        v.push("-f".into());
    }
    v.push("--".into());
    v.extend(child);
    v
}

/// Written by the supervisor, read by `zts __display-child`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayChildSpec {
    /// bwrap argv up to (not including) the `--` that precedes the command.
    pub bwrap_options: Vec<String>,
    pub command: Vec<String>,
}

/// `:N` / `:N.S` → (N, /tmp/.X11-unix/XN). Remote or odd displays are refused.
pub fn x11_socket_for(display: &str) -> Result<(u32, PathBuf)> {
    let rest = display
        .strip_prefix(':')
        .ok_or_else(|| ZtsError::Sandbox(format!("DISPLAY {display:?} is not a local display")))?;
    let num = rest.split('.').next().unwrap_or("");
    if num.is_empty() || num.len() > 4 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ZtsError::Sandbox(format!("DISPLAY {display:?} is not of the form :N")));
    }
    let n: u32 = num.parse().map_err(|_| ZtsError::Sandbox("bad display number".into()))?;
    Ok((n, PathBuf::from(format!("/tmp/.X11-unix/X{n}"))))
}

/// Final bwrap argv for the display child, given gamescope's DISPLAY.
pub fn display_child_argv(spec: &DisplayChildSpec, display: &str) -> Result<Vec<String>> {
    let (n, sock) = x11_socket_for(display)?;
    let mut argv = spec.bwrap_options.clone();
    let s = sock.display().to_string();
    argv.extend([
        "--dir".into(),
        "/tmp/.X11-unix".into(),
        "--bind".into(),
        s.clone(),
        s,
        "--setenv".into(),
        "DISPLAY".into(),
        format!(":{n}"),
        "--".into(),
    ]);
    argv.extend(spec.command.iter().cloned());
    Ok(argv)
}

/// Where the display child leaves the app's exit code, next to its spec (outside the sandbox).
fn exit_file(spec_path: &Path) -> PathBuf {
    spec_path.with_extension("exit")
}

/// The app's own exit code, once the display child has seen it end. gamescope ends with 0 whatever its child did.
/// `None`: the app was ended from outside, by closing the window for example.
pub fn app_exit_code(spec_path: &Path) -> Option<i32> {
    std::fs::read_to_string(exit_file(spec_path)).ok()?.trim().parse().ok()
}

/// Entry point of `zts __display-child <spec.json>`; answers the app's exit code.
pub fn display_child_main(spec_path: &Path) -> Result<i32> {
    let r = run_app(spec_path);
    // An app that could not be started did not end well either.
    std::fs::write(exit_file(spec_path), r.as_ref().map_or(125, |code| *code).to_string()).map_err(|e| ZtsError::io("writing the exit code", e))?;
    r
}

fn run_app(spec_path: &Path) -> Result<i32> {
    use std::os::unix::process::ExitStatusExt;
    let s = std::fs::read_to_string(spec_path).map_err(|e| ZtsError::io("reading display spec", e))?;
    let spec: DisplayChildSpec =
        serde_json::from_str(&s).map_err(|e| ZtsError::Sandbox(format!("display spec: {e}")))?;
    let display = std::env::var("DISPLAY")
        .map_err(|_| ZtsError::Sandbox("gamescope did not provide DISPLAY".into()))?;
    let (_, sock) = x11_socket_for(&display)?;
    let ft = std::fs::symlink_metadata(&sock).map_err(|e| ZtsError::io(format!("{}", sock.display()), e))?;
    if !ft.file_type().is_socket() {
        return Err(ZtsError::Sandbox(format!("{} is not a socket", sock.display())));
    }
    let argv = display_child_argv(&spec, &display)?;
    let (prog, args) = argv.split_first().ok_or_else(|| ZtsError::Sandbox("empty argv".into()))?;
    // bwrap --clearenv drops gamescope's environment inside the sandbox; it dies with this process.
    let status = std::process::Command::new(prog).args(args).status().map_err(|e| ZtsError::io(format!("exec {prog}"), e))?;
    Ok(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_parsing() {
        assert_eq!(x11_socket_for(":1").unwrap(), (1, PathBuf::from("/tmp/.X11-unix/X1")));
        assert_eq!(x11_socket_for(":12.0").unwrap().0, 12);
        for bad in ["host:0", ":", ":a", "", ":1/../../x", ":99999"] {
            assert!(x11_socket_for(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_the_gamescope_socket_is_bound() {
        let spec = DisplayChildSpec { bwrap_options: vec!["/usr/bin/bwrap".into(), "--unshare-net".into()], command: vec!["/run/zts/init".into()] };
        let a = display_child_argv(&spec, ":3").unwrap();
        let j = a.join(" ");
        assert!(j.contains("--bind /tmp/.X11-unix/X3 /tmp/.X11-unix/X3"));
        assert!(j.contains("--setenv DISPLAY :3 -- /run/zts/init"));
        assert!(!j.contains("WAYLAND"));
    }

    /// gamescope hides how the app ended; an app that could not even start looked like a clean end.
    #[test]
    fn the_apps_exit_code_reaches_the_supervisor() {
        let spec = std::env::temp_dir().join(format!("zts-display-{}.json", std::process::id()));
        assert_eq!(app_exit_code(&spec), None, "ended from outside: nothing was written");
        std::fs::write(exit_file(&spec), "125").unwrap();
        assert_eq!(app_exit_code(&spec), Some(125));
        std::fs::remove_file(exit_file(&spec)).unwrap();
    }

    #[test]
    fn gamescope_args() {
        let d = DisplaySection { refresh: Some(60), fullscreen: true, ..DisplaySection::default() };
        let a = gamescope_argv(Path::new("/usr/bin/gamescope"), &d, vec!["child".into()]);
        assert_eq!(a.join(" "), "/usr/bin/gamescope -W 1280 -H 720 -w 1280 -h 720 --xwayland-count 1 -r 60 -f -- child");
    }
}
