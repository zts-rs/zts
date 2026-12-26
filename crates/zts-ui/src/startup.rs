//! What the desktop app does with its command line.
//!
//! Explorer's "Run in zts" entry starts `zts-ui.exe "<file>"`. The app opens straight into the Add flow with that
//! file chosen. The path is only ever *data*: it is checked here and handed to the same `inspect_source` command
//! that a dropped file goes through; nothing is run or copied before the user presses Add.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::single::Handoff;

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    /// Nothing was asked for: the normal start.
    None,
    /// An existing file or folder to add, as an absolute path.
    Open(PathBuf),
    /// The app of this name is to be played (its shortcut was opened).
    Play(String),
    /// Something was asked for that cannot be opened; the text is shown to the user.
    Refused(String),
}

impl Target {
    /// What the page is told. A path that is not valid text cannot be sent to it and is refused like `import::inspect`
    /// refuses it.
    pub fn handoff(self) -> Handoff {
        match self {
            Target::None => Handoff::Focus,
            Target::Open(path) => path.to_str().map_or_else(|| Handoff::Notice("That path uses an unsupported name.".to_owned()), |p| Handoff::Open(p.to_owned())),
            Target::Play(name) => Handoff::Play(name),
            Target::Refused(why) => Handoff::Notice(why),
        }
    }
}

/// The target named by `args` (the process arguments, program name first).
pub fn target(args: impl IntoIterator<Item = OsString>) -> Target {
    target_for(args, cfg!(windows))
}

/// [`target`] with the platform made explicit, so both rules are tested on any host. What a file is good for (a program,
/// an archive, a shortcut) is the import's to say.
fn target_for(args: impl IntoIterator<Item = OsString>, windows: bool) -> Target {
    let mut args = args.into_iter().skip(1);
    let Some(first) = args.next() else { return Target::None };
    let second = args.next();
    if first == "--play" {
        // (The page is told a name that can be one, and says itself if there is no such app.)
        return match second.as_deref().and_then(|name| name.to_str()).filter(|name| zts_core::profile::validate_name(name).is_ok()) {
            Some(name) if args.next().is_none() => Target::Play(name.to_owned()),
            _ => Target::Refused("This shortcut names no app that zts could play.".into()),
        };
    }
    if second.is_some() {
        return Target::Refused("Open one app at a time: zts was started with more than one file.".into());
    }
    let text = first.to_string_lossy();
    if text.is_empty() {
        return Target::None;
    }
    if text.starts_with('-') {
        return Target::Refused(format!("Unknown option {}. Start zts with no arguments, or with the app file to add.", zts_core::quoted(&text)));
    }
    // Decided from the text alone, before anything is looked up: on Windows a `\\server\share` path (or the
    // `\\?\` / `\\.\` forms) makes the lookup itself a request to that server.
    if windows && is_network_or_device_path(&text) {
        return Target::Refused("zts only adds apps from a local drive, not from a network share or a device path. Copy the app to a local folder first.".into());
    }
    let path = match std::path::absolute(Path::new(&first)) {
        Ok(path) => path,
        Err(_) => return Target::Refused("Could not read the app path zts was started with.".into()),
    };
    let Ok(metadata) = std::fs::symlink_metadata(&path) else {
        return Target::Refused(format!("{} was not found, so it was not added.", path.display()));
    };
    if metadata.is_dir() || metadata.is_symlink() {
        return Target::Open(path);
    }
    if !metadata.is_file() {
        return Target::Refused(format!("{} is not an app file or folder.", path.display()));
    }
    Target::Open(path)
}

/// Two leading separators of either kind: a UNC share, or the `\\?\` and `\\.\` namespaces (Windows reads `/`
/// as `\`).
fn is_network_or_device_path(text: &str) -> bool {
    let mut chars = text.chars();
    matches!((chars.next(), chars.next()), (Some('\\' | '/'), Some('\\' | '/')))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        std::iter::once("zts-ui").chain(values.iter().copied()).map(OsString::from).collect()
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zts-ui-startup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_handoff_carries_the_path_or_the_notice_and_nothing_for_a_normal_start() {
        assert_eq!(Target::None.handoff(), Handoff::Focus);
        assert_eq!(Target::Open(PathBuf::from("/a/b.exe")).handoff(), Handoff::Open("/a/b.exe".to_owned()));
        assert_eq!(Target::Play("game".into()).handoff(), Handoff::Play("game".to_owned()));
        assert_eq!(Target::Refused("no".into()).handoff(), Handoff::Notice("no".to_owned()));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let odd = PathBuf::from(OsString::from_vec(b"/caf\xE9".to_vec()));
            assert!(matches!(Target::Open(odd).handoff(), Handoff::Notice(why) if why.contains("unsupported name")));
        }
    }

    #[test]
    fn no_argument_is_the_normal_start() {
        assert_eq!(target_for(args(&[]), true), Target::None);
        assert_eq!(target_for(args(&[""]), true), Target::None);
        assert_eq!(target_for(Vec::<OsString>::new(), true), Target::None, "not even a program name");
    }

    /// What a shortcut of an app starts. Only a name goes on, never a path or an option.
    #[test]
    fn an_app_can_be_played_by_its_name() {
        assert_eq!(target_for(args(&["--play", "my-game_2"]), true), Target::Play("my-game_2".into()));
        for odd in [&["--play"][..], &["--play", ""], &["--play", "../x"], &["--play", "--silent"], &["--play", "a", "b"], &["--play", "My Game"]] {
            assert!(matches!(target_for(args(odd), false), Target::Refused(_)), "{odd:?}");
        }
    }

    #[test]
    fn an_existing_exe_is_opened_by_its_absolute_path() {
        let dir = scratch("exe");
        let exe = dir.join("My Game (2026).EXE");
        std::fs::write(&exe, b"MZ").unwrap();
        let path = exe.to_str().unwrap();
        assert_eq!(target_for(args(&[path]), true), Target::Open(exe.clone()));
        assert_eq!(target_for(args(&[path]), false), Target::Open(exe.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_relative_path_is_made_absolute_and_never_run_through_a_shell() {
        let dir = scratch("relative");
        let exe = dir.join("a & b.exe");
        std::fs::write(&exe, b"MZ").unwrap();
        let relative = std::env::current_dir().unwrap();
        let rel = pathdiff(&exe, &relative);
        match target_for(args(&[&rel]), true) {
            Target::Open(path) => {
                assert!(path.is_absolute(), "{path:?}");
                assert!(path.ends_with("a & b.exe"), "metacharacters stay part of the name: {path:?}");
            }
            other => panic!("{other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `to` relative to `from`, spelled with `..` where needed (both absolute).
    fn pathdiff(to: &Path, from: &Path) -> String {
        let to: Vec<_> = to.components().collect();
        let from: Vec<_> = from.components().collect();
        let common = to.iter().zip(&from).take_while(|(a, b)| a == b).count();
        let mut out = PathBuf::new();
        for _ in common..from.len() {
            out.push("..");
        }
        for part in &to[common..] {
            out.push(part);
        }
        out.to_str().unwrap().to_owned()
    }

    /// What it leads to is the import's to find and to judge.
    #[cfg(unix)]
    #[test]
    fn a_link_is_passed_on() {
        let dir = scratch("link");
        std::os::unix::fs::symlink(dir.join("other drive"), dir.join("Game")).unwrap();
        let link = dir.join("Game");
        for windows in [true, false] {
            assert_eq!(target_for(args(&[link.to_str().unwrap()]), windows), Target::Open(link.clone()));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_is_opened_on_any_platform() {
        let dir = scratch("folder");
        assert_eq!(target_for(args(&[dir.to_str().unwrap()]), true), Target::Open(dir.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A network (UNC) or device path is refused from its text alone: looking it up is already a request to
    /// that server, which could carry the user's Windows credentials, before the user has seen anything.
    #[test]
    fn a_network_or_device_path_is_refused_on_windows_before_any_lookup() {
        for bad in [r"\\attacker\share\a.exe", "//attacker/share/a.exe", r"\/attacker\share\a.exe", r"\\?\UNC\attacker\share\a.exe", r"\\.\pipe\x", r"\\?\C:\a.exe"] {
            match target_for(args(&[bad]), true) {
                Target::Refused(why) => assert!(why.contains("network") && why.contains("local"), "{bad}: {why}"),
                other => panic!("{bad}: {other:?}"),
            }
        }
        // Elsewhere `//x` is an ordinary path and the import decides.
        assert!(matches!(target_for(args(&["//definitely-not-here/a.exe"]), false), Target::Refused(why) if why.contains("not found")));
    }

    #[test]
    fn a_missing_path_is_refused_with_its_name() {
        let dir = scratch("missing");
        let gone = dir.join("gone.exe");
        match target_for(args(&[gone.to_str().unwrap()]), true) {
            Target::Refused(why) => assert!(why.contains("gone.exe") && why.contains("not found"), "{why}"),
            other => panic!("{other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn any_file_is_passed_on() {
        let dir = scratch("notexe");
        for name in ["Game.part1.rar", "setup.msi", "notes.txt"] {
            let file = dir.join(name);
            std::fs::write(&file, b"hello").unwrap();
            for windows in [true, false] {
                assert_eq!(target_for(args(&[file.to_str().unwrap()]), windows), Target::Open(file.clone()), "the import knows what to say about it");
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn options_and_several_files_are_refused_not_guessed() {
        // An argument that looks like an option is an option (named as one), never looked up as a path.
        for bad in [vec!["--help"], vec!["-x"], vec!["--exe=C:\\x.exe"]] {
            match target_for(args(&bad), true) {
                Target::Refused(why) => assert!(why.contains("Unknown option"), "{bad:?}: {why}"),
                other => panic!("{bad:?}: {other:?}"),
            }
        }
        let dir = scratch("two");
        let a = dir.join("a.exe");
        let b = dir.join("b.exe");
        std::fs::write(&a, b"MZ").unwrap();
        std::fs::write(&b, b"MZ").unwrap();
        match target_for(args(&[a.to_str().unwrap(), b.to_str().unwrap()]), true) {
            Target::Refused(why) => assert!(why.contains("one app at a time"), "{why}"),
            other => panic!("{other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_name_is_opened_by_its_real_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let dir = scratch("bytes");
        let mut name = dir.clone().into_os_string().into_vec();
        name.extend_from_slice(b"/caf\xE9.bin");
        let path = PathBuf::from(OsString::from_vec(name));
        std::fs::write(&path, b"x").unwrap();
        match target_for([OsString::from("zts-ui"), path.clone().into_os_string()], false) {
            Target::Open(opened) => assert_eq!(opened, path),
            other => panic!("{other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
