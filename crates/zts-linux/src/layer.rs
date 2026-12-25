//! The layer that takes the changes an app makes to its own folder (overlayfs, mounted without any rights of the
//! computer's). bubblewrap mounts it itself from version 0.11 on. Before that (Ubuntu 24.04, Linux Mint 22) zts does it:
//! `zts __layer` makes a user namespace, mounts the layer there on a folder of the run, and becomes bubblewrap, which binds
//! that folder like any other.

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zts_core::canary::random_token;
use zts_core::Result;

use crate::backend::APP_IN_SANDBOX;
use crate::bwrap::{bwrap_supports, BwrapBuilder, HostGuard};
use crate::sys::{cstring, cvt, getgid, getuid};

pub const SUBCOMMAND: &str = "__layer";

/// The folders of a layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layer {
    /// What was imported; it is never changed.
    pub lower: PathBuf,
    /// The app's own new and changed files.
    pub upper: PathBuf,
    /// overlayfs keeps what is not finished there.
    pub work: PathBuf,
}

/// Who mounts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MadeBy {
    Bwrap,
    /// This `zts` binary.
    Zts(PathBuf),
}

impl Layer {
    /// Puts the layer into the sandbox as `/app`; `at` is an empty folder it can be mounted on outside.
    pub fn add_to(&self, b: &mut BwrapBuilder, by: &MadeBy, at: &Path) -> Result<()> {
        match by {
            MadeBy::Bwrap => b.overlay(&self.lower, &self.upper, &self.work, APP_IN_SANDBOX).map(|_| ()),
            MadeBy::Zts(zts) => b.own_overlay(zts, self, at, APP_IN_SANDBOX).map(|_| ()),
        }
    }
}

/// Makes the folders of the layer in `changes` and mounts one like it, on new folders each time: overlayfs refuses a folder
/// that a mount still uses, and the kernel takes a mount down a moment after its last process. Answers who can mount it.
pub fn who_can(bwrap: &Path, zts: Option<&Path>, layer: &Layer, changes: &Path) -> std::result::Result<MadeBy, String> {
    let ways = [bwrap_supports(bwrap, "--overlay-src").then_some(MadeBy::Bwrap), zts.map(|z| MadeBy::Zts(z.to_path_buf()))];
    let mut why = format!("{} is older than 0.11", bwrap.display());
    for by in ways.into_iter().flatten() {
        match try_it(bwrap, &by, layer, changes) {
            Ok(()) => return Ok(by),
            Err(e) => why = e,
        }
    }
    Err(why)
}

fn try_it(bwrap: &Path, by: &MadeBy, layer: &Layer, changes: &Path) -> std::result::Result<(), String> {
    let trial = changes.join(format!("trial-{}", random_token()));
    let like = Layer { lower: layer.lower.clone(), upper: trial.join("files"), work: trial.join("work") };
    let at = trial.join("at");
    let mut private = fs::DirBuilder::new();
    std::os::unix::fs::DirBuilderExt::mode(private.recursive(true), 0o700);
    for d in [&layer.upper, &layer.work, &like.upper, &like.work, &at] {
        private.create(d).map_err(|e| format!("creating {}: {e}", d.display()))?;
    }
    let mut exposed = vec![layer.lower.clone(), changes.to_path_buf()];
    if let MadeBy::Zts(zts) = by {
        exposed.push(zts.clone());
    }
    let mut b = BwrapBuilder::new(bwrap.to_path_buf(), HostGuard::from_env(exposed));
    b.isolation(bwrap_supports(bwrap, "--disable-userns"));
    let built = b.system_base().map(|_| ()).and_then(|_| like.add_to(&mut b, by, &at)).and_then(|_| b.finish(&["/usr/bin/true".into()]));
    let out = built.map_err(|e| e.to_string()).and_then(|cmd| {
        Command::new(&cmd.argv[0]).args(&cmd.argv[1..]).env_clear().stdin(Stdio::null()).output().map_err(|e| format!("{}: {e}", cmd.argv[0]))
    });
    // All empty, and `work/work` has no rights to list it.
    for d in ["work/work", "work", "files", "at", ""] {
        let _ = fs::remove_dir(trial.join(d));
    }
    let out = out?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Entry point of `zts __layer <lower> <upper> <work> <at> -- <command>…`. Returns only if it cannot.
pub fn main(args: &[String]) -> io::Error {
    let [lower, upper, work, at, mark, program, rest @ ..] = args else { return wrong() };
    if mark != "--" {
        return wrong();
    }
    let layer = Layer { lower: lower.into(), upper: upper.into(), work: work.into() };
    if let Err(e) = mount(&layer, Path::new(at)) {
        return io::Error::new(e.kind(), format!("mounting the app's layer: {e}"));
    }
    Command::new(program).args(rest).exec()
}

fn wrong() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "internal: lower, upper, work, at, -- and a command")
}

/// Mounts `layer` on `at`, in a mount namespace that this process gets for it. Only a process with one thread can.
fn mount(layer: &Layer, at: &Path) -> io::Result<()> {
    let folder = |p: &Path| OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW).open(p);
    let (uid, gid) = (getuid(), getgid());
    // SAFETY: plain system calls; the strings live as long as the calls.
    unsafe {
        cvt(libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS))?;
        fs::write("/proc/self/setgroups", "deny")?;
        fs::write("/proc/self/uid_map", format!("{uid} {uid} 1"))?;
        fs::write("/proc/self/gid_map", format!("{gid} {gid} 1"))?;
        cvt(libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()))?;
        // By their numbers, so that no character of a path means something among the options; opened in the new namespace,
        // because a mount takes no folder of another one.
        let (lower, upper, work, onto) = (folder(&layer.lower)?, folder(&layer.upper)?, folder(&layer.work)?, folder(at)?);
        let by_number = |f: &File| format!("/proc/self/fd/{}", f.as_raw_fd());
        let options = CString::new(format!("lowerdir={},upperdir={},workdir={},userxattr", by_number(&lower), by_number(&upper), by_number(&work)))?;
        let target = cstring(Path::new(&by_number(&onto)))?;
        cvt(libc::mount(c"overlay".as_ptr(), target.as_ptr(), c"overlay".as_ptr(), libc::MS_NOSUID | libc::MS_NODEV, options.as_ptr().cast()))?;
    }
    Ok(())
}

/// The words before bubblewrap's own command line.
pub fn before_bwrap(zts: &Path, layer: &Layer, at: &Path) -> Vec<OsString> {
    let p = |p: &Path| p.as_os_str().to_owned();
    vec![p(zts), OsStr::new(SUBCOMMAND).to_owned(), p(&layer.lower), p(&layer.upper), p(&layer.work), p(at), OsStr::new("--").to_owned()]
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dirs(PathBuf);

    impl Dirs {
        /// A name with the characters that mean something among mount options.
        fn new() -> (Self, Layer) {
            let d = std::env::temp_dir().join(format!("zts layer,a:b-{}", random_token()));
            let layer = Layer { lower: d.join("files"), upper: d.join("changes/files"), work: d.join("changes/work") };
            for p in [&layer.lower, &layer.upper, &layer.work, &d.join("at")] {
                fs::create_dir_all(p).unwrap();
            }
            fs::write(layer.lower.join("data"), "imported").unwrap();
            (Dirs(d), layer)
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = Command::new("chmod").args(["-R", "u+rwx"]).arg(&self.0).status();
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// The real mount, as `zts __layer` makes it, without bubblewrap.
    #[test]
    fn an_app_folder_is_changed_in_a_layer_that_zts_mounts_itself() {
        let (dirs, layer) = Dirs::new();
        let at = dirs.0.join("at");
        for run in 1..=2 {
            let mut sh = Command::new("/bin/sh");
            sh.arg("-c").arg("cat data; echo; echo changed > data; echo run >> save; grep -c run save").stderr(Stdio::inherit());
            let (l, a) = (layer.clone(), at.clone());
            // SAFETY: the child has one thread here; it makes its namespace, mounts, and goes on to exec.
            unsafe {
                sh.pre_exec(move || {
                    mount(&l, &a)?;
                    std::env::set_current_dir(&a)
                });
            }
            let out = sh.output().unwrap();
            assert_eq!(String::from_utf8_lossy(&out.stdout), if run == 1 { "imported\n1\n" } else { "changed\n\n2\n" }, "{out:?}");
        }
        assert_eq!(fs::read_to_string(layer.lower.join("data")).unwrap(), "imported");
        assert!(!layer.lower.join("save").exists());
        assert_eq!(fs::read_to_string(layer.upper.join("save")).unwrap(), "run\nrun\n");
        assert_eq!(fs::read_dir(&at).unwrap().count(), 0, "outside, nothing is mounted");
    }

    #[test]
    fn bubblewrap_binds_the_folder_that_zts_mounted_the_layer_on() {
        let (dirs, layer) = Dirs::new();
        let at = dirs.0.join("at");
        let mut b = BwrapBuilder::new("/usr/bin/bwrap".into(), HostGuard::new(Some("/home/alice".into()), vec![dirs.0.clone()]));
        layer.add_to(&mut b, &MadeBy::Zts("/opt/zts".into()), &at).unwrap();
        let cmd = b.finish(&["/app/game".into()]).unwrap();
        let s = |p: &Path| p.display().to_string();
        assert_eq!(cmd.argv[..8], ["/opt/zts".to_string(), SUBCOMMAND.into(), s(&layer.lower), s(&layer.upper), s(&layer.work), s(&at), "--".into(), "/usr/bin/bwrap".into()]);
        assert!(cmd.argv.join("\n").contains(&format!("--bind\n{}\n/app", s(&at))), "{:?}", cmd.argv);
        assert!(cmd.mounts.iter().any(|m| m.starts_with("rw   /app <- ") && m.contains("changes")), "{:?}", cmd.mounts);
    }

    #[test]
    fn a_call_without_its_five_words_is_refused() {
        for args in [vec![], vec!["a"; 4], vec!["a"; 6], vec!["a", "b", "c", "d", "--"]] {
            let args: Vec<String> = args.into_iter().map(String::from).collect();
            assert_eq!(main(&args).kind(), io::ErrorKind::InvalidInput, "{args:?}");
        }
    }
}
