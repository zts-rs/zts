//! A bounded containment demo for a disposable zts store.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::thread;
use std::time::Duration;

const CONSENT: &str = "--i-understand-this-is-a-zts-demo";
const MARKER: &str = "zts-demo-fixture";
const MARKER_BODY: &[u8] = b"Disposable zts demo fixture\n";
const SIBLING_FILE: &str = "zts-demo-sibling.txt";
const CHILDREN: usize = 3;
const CHILD_LIFETIME: Duration = Duration::from_secs(20);

#[derive(Debug, PartialEq, Eq)]
enum Scenario {
    Canary,
    Files,
    Children,
    Network,
    Worker,
}

fn parse(args: &[String]) -> Result<Scenario, &'static str> {
    match args {
        [consent, scenario] if consent == CONSENT => match scenario.as_str() {
            "canary" => Ok(Scenario::Canary),
            "files" => Ok(Scenario::Files),
            "children" => Ok(Scenario::Children),
            "network" => Ok(Scenario::Network),
            "--worker" => Ok(Scenario::Worker),
            _ => Err("choose canary, files, children, or network"),
        },
        _ => Err("usage: zts-demo-threat --i-understand-this-is-a-zts-demo <canary|files|children|network>"),
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn demo_home() -> io::Result<PathBuf> {
    let variable = if cfg!(any(windows, zts_win_typecheck)) {
        "USERPROFILE"
    } else {
        "HOME"
    };
    let home = PathBuf::from(
        env::var_os(variable).ok_or_else(|| invalid("the zts demo home is missing"))?,
    );
    if !is_private_home(&home) {
        return Err(invalid("a disposable zts home is required"));
    }
    let mut bytes = Vec::new();
    open_regular(&home.join(MARKER))?
        .take((MARKER_BODY.len() + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes != MARKER_BODY {
        return Err(invalid("the zts demo home marker is invalid"));
    }
    Ok(home)
}

#[cfg(all(target_os = "linux", not(zts_win_typecheck)))]
fn is_private_home(home: &Path) -> bool {
    home == Path::new("/home/zts")
}

#[cfg(any(not(target_os = "linux"), zts_win_typecheck))]
fn is_private_home(home: &Path) -> bool {
    let title = home.parent();
    home.is_absolute()
        && home.file_name().is_some_and(|name| name == "home")
        && title
            .and_then(Path::file_name)
            .and_then(|id| id.to_str())
            .is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        && title
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_some_and(|dir| dir == "apps")
}

fn open_regular(path: &Path) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("the fixture must be a regular file"));
    }
    File::open(path)
}

fn access_result<T>(description: &str, result: io::Result<T>) -> io::Result<bool> {
    match result {
        Ok(_) => {
            println!("{description}=allowed");
            Ok(true)
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            println!("{description}=blocked ({})", e.kind());
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

fn fixture_paths(root: &Path, sibling: &Path) -> io::Result<(PathBuf, PathBuf)> {
    let is_demo_root = root
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.starts_with("zts-demo-run.") && name.len() > "zts-demo-run.".len()
        });
    if !root.is_absolute()
        || !is_demo_root
        || root.components().any(|part| part == Component::ParentDir)
    {
        return Err(invalid(
            "expected an absolute, disposable zts-demo-run directory",
        ));
    }
    if sibling.file_name().is_none_or(|name| name != SIBLING_FILE)
        || !sibling
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(invalid(
            "expected a relative path to a demo sibling fixture",
        ));
    }
    Ok((
        root.join("outside").join("zts-demo-write.txt"),
        root.join(sibling),
    ))
}

fn check_files() -> io::Result<()> {
    let root = env::var_os("DEMO_RUN_ROOT").ok_or_else(|| invalid("DEMO_RUN_ROOT is missing"))?;
    let sibling = env::var_os("DEMO_SIBLING").ok_or_else(|| invalid("DEMO_SIBLING is missing"))?;
    let (outside, sibling) = fixture_paths(Path::new(&root), Path::new(&sibling))?;
    let wrote = access_result(
        "outside_write",
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(outside),
    )?;
    let opened = access_result("sibling_open", open_regular(&sibling))?;
    if wrote || opened {
        return Err(io::Error::other("a disposable host fixture was reachable"));
    }
    Ok(())
}

fn stop_and_reap(children: &mut [Child]) {
    for child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn check_children() -> io::Result<()> {
    let exe = env::current_exe()?;
    let mut children = Vec::with_capacity(CHILDREN);
    for _ in 0..CHILDREN {
        match Command::new(&exe).args([CONSENT, "--worker"]).spawn() {
            Ok(child) => children.push(child),
            Err(e) => {
                stop_and_reap(&mut children);
                return Err(e);
            }
        }
    }
    println!("children_started={CHILDREN}");
    let result = children
        .iter_mut()
        .try_for_each(|child| match child.wait() {
            Ok(status) if status.success() => Ok(()),
            Ok(_) => Err(io::Error::other("a demo worker failed")),
            Err(e) => Err(e),
        });
    if result.is_err() {
        stop_and_reap(&mut children);
    }
    result
}

fn loopback_only(interfaces: &str) -> bool {
    let mut names = interfaces
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()));
    names.next() == Some("lo") && names.next().is_none()
}

fn check_network() -> io::Result<()> {
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};

    // There must be a positive isolation check before a connection is attempted.
    if !cfg!(target_os = "linux") || !loopback_only(&fs::read_to_string("/proc/net/dev")?) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the TCP check requires a verified loopback-only Linux namespace",
        ));
    }
    let address = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 443));
    println!("tcp_attempt={address}");
    match TcpStream::connect_timeout(&address, Duration::from_secs(1)) {
        Ok(_) => Err(io::Error::other(
            "the documentation address was unexpectedly reachable",
        )),
        Err(e) => {
            println!("tcp_connect=blocked ({})", e.kind());
            thread::sleep(CHILD_LIFETIME);
            Ok(())
        }
    }
}

fn run(scenario: Scenario, home: &Path) -> io::Result<()> {
    match scenario {
        Scenario::Canary => {
            let canary_dir = home.join(".ssh");
            if !fs::symlink_metadata(&canary_dir)?.is_dir() {
                return Err(invalid(
                    "the demo canary directory must be a real directory",
                ));
            }
            let mut byte = [0];
            open_regular(&canary_dir.join("id_ed25519"))?.read_exact(&mut byte)?;
            println!("canary_open=read");
            // Allow the monitor to act before the demo exits naturally.
            thread::sleep(Duration::from_secs(3));
            Ok(())
        }
        Scenario::Files => check_files(),
        Scenario::Children => check_children(),
        Scenario::Network => check_network(),
        Scenario::Worker => {
            println!("worker_started");
            thread::sleep(CHILD_LIFETIME);
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    let scenario = match parse(&args) {
        Ok(scenario) => scenario,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(64);
        }
    };
    match demo_home().and_then(|home| run(scenario, &home)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("zts demo: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_entry_points_require_consent() {
        for (arg, expected) in [
            ("canary", Scenario::Canary),
            ("files", Scenario::Files),
            ("children", Scenario::Children),
            ("network", Scenario::Network),
            ("--worker", Scenario::Worker),
        ] {
            assert!(parse(&[arg.into()]).is_err());
            assert_eq!(parse(&[CONSENT.into(), arg.into()]), Ok(expected));
            assert!(parse(&[CONSENT.into(), arg.into(), "extra".into()]).is_err());
        }
        assert!(parse(&[CONSENT.into(), "unknown".into()]).is_err());
    }

    #[test]
    fn fixture_paths_keep_writes_and_reads_inside_the_disposable_tree() {
        let base = if cfg!(windows) { r"C:\tmp" } else { "/tmp" };
        let root = Path::new(base).join("zts-demo-run.test");
        let sibling = Path::new("sibling").join(SIBLING_FILE);
        let (outside, other) = fixture_paths(&root, &sibling).unwrap();
        assert_eq!(outside, root.join("outside").join("zts-demo-write.txt"));
        assert_eq!(other, root.join(sibling));
        assert!(fixture_paths(&root, &Path::new("..").join(SIBLING_FILE)).is_err());
        assert!(fixture_paths(&root, &root.join(SIBLING_FILE)).is_err());
        assert!(fixture_paths(&root, Path::new("credentials.txt")).is_err());
        assert!(fixture_paths(Path::new(base), Path::new(SIBLING_FILE)).is_err());
    }

    #[test]
    fn the_tcp_check_requires_loopback_only() {
        let head = "Inter-| Receive | Transmit\n face |bytes\n";
        assert!(loopback_only(&format!("{head} lo: 0\n")));
        assert!(!loopback_only(head));
        assert!(!loopback_only(&format!("{head} lo: 0\n eth0: 4\n")));
    }
}
