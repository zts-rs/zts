//! What an app folder can start: the programs in it, what each one is, and the likeliest first. The launcher shows the list;
//! `zts add` takes the first one when it is not told which.

use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::archive::is_archive;
use crate::old;
use crate::profile::{validate_relative_path, AppKind};
use crate::programs::{cleans_up, is_helper_name, is_installer_name, is_installer_part, is_linux_program_name, is_opened_by_a_program, is_program_name, is_skipped_folder, is_unpacker, windows_file, WindowsFile};
use crate::{Result, ZtsError};

#[derive(Clone, Debug, Serialize)]
pub struct Choice {
    /// Relative to the app folder, with `/`.
    pub path: String,
    pub role: Role,
}

/// What a file is, judged by its name and place, so the page can say which one to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Installer,
    Program,
    /// Comes along with an app or an installer (a file checker, a runtime): rarely what should start.
    Tool,
}

/// What a file called `name` is; `aside`: it lies in a folder of runtimes and the like.
pub fn role_of(name: &str, aside: bool) -> Role {
    let tool = match windows_file(name) {
        Some(WindowsFile::Script) => true,
        // (The first part of an archive in parts can be a program that unpacks it.)
        Some(WindowsFile::Program) => !is_program_name(name) || is_archive(name),
        Some(WindowsFile::Installer) => false,
        None => !is_linux_program_name(name) && !is_opened_by_a_program(name),
    };
    if aside || tool {
        Role::Tool
    } else if is_installer_name(name) {
        Role::Installer
    } else {
        Role::Program
    }
}

/// Whether a folder called `name` holds what goes on top of an app that is already there (a patch, an update, extras).
fn goes_on_top(name: &str) -> bool {
    const WORDS: &[&str] = &["fix", "hotfix", "crack", "nodvd", "nocd", "patch", "patches", "update", "updates", "upgrade", "trainer", "bonus", "extra", "extras", "goodies"];
    let name = name.to_lowercase();
    let mut words = name.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty() && !w.bytes().all(|b| b.is_ascii_digit()));
    let first = words.next().unwrap_or_default();
    WORDS.contains(&first) || WORDS.contains(&words.next_back().unwrap_or_default())
}

/// `label` as an app name that zts takes.
pub fn suggest_name(label: &str) -> String {
    let mut name = String::new();
    for c in label.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
        if name.len() == 64 {
            break;
        }
    }
    name.truncate(name.trim_end_matches('-').len());
    if name.is_empty() { "app".into() } else { name }
}

/// The program that `zts add` starts when nobody said which one, and what else the folder could start.
#[derive(Debug)]
pub struct Picked {
    pub path: String,
    pub others: Vec<String>,
}

impl fmt::Display for Picked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "starts {}, the likeliest program in the folder", self.path)?;
        if let Some((first, more)) = self.others.split_first() {
            write!(f, " (also there: {first}{})", if more.is_empty() { String::new() } else { format!(" and {} more", more.len()) })?;
        }
        Ok(())
    }
}

/// The likeliest program of the folder `root`; `kind`: only of this kind.
pub fn likeliest(root: &Path, name: &str, kind: Option<AppKind>) -> Result<Picked> {
    let mut found = candidates(root, name);
    found.retain(|c| kind.is_none_or(|kind| (kind == AppKind::Windows) == windows_file(&c.path).is_some()));
    let paths = |found: Vec<Choice>| found.into_iter().map(|c| c.path);
    match found.first() {
        Some(first) if first.role != Role::Tool => {
            let mut paths = paths(found);
            Ok(Picked { path: paths.next().unwrap_or_default(), others: paths.collect() })
        }
        _ => {
            let there: Vec<String> = paths(found).collect();
            let hint = if there.is_empty() { String::new() } else { format!(" (it holds {}: name the right one with --exe)", there.join(", ")) };
            Err(ZtsError::Usage(format!("no program that could start was found in {}{hint}", root.display())))
        }
    }
}

/// How much of a folder is searched for what it can start, and how many folders down.
const SEARCH_MAX_ENTRIES: usize = 30_000;
const SEARCH_MAX_DEPTH: usize = 8;

/// What the app folder `root` (the app will be called `name`) can start, the likeliest first: the program named like
/// the folder; an installer that has its archives next to it; other programs, nearest to the top first, before an
/// installer beside them (an installed game often brings a setup.exe for its settings); what comes with a game by its
/// name (an editor, a server); then tools, and what lies in a folder of patches or extras. A script counts as a tool unless
/// there is no program but those it unpacks with.
pub fn candidates(root: &Path, name: &str) -> Vec<Choice> {
    // The search is bounded, and nearest to the top first, so a folder of a thousand sounds hides nothing beside it.
    // The user can enter another path.
    let mut folders = VecDeque::from([(PathBuf::from(root), 0, false, false)]);
    let mut hits = Vec::new();
    let mut remaining = SEARCH_MAX_ENTRIES;
    while let Some((folder, depth, aside, on_top)) = folders.pop_front() {
        let Ok(entries) = fs::read_dir(folder) else { continue };
        let (mut names, mut found) = (Vec::new(), Vec::new());
        for entry in entries.take(remaining) {
            remaining -= 1;
            let Ok(entry) = entry else { continue };
            let Ok(kind) = entry.file_type() else { continue };
            let Ok(file) = entry.file_name().into_string() else { continue };
            let path = entry.path();
            if kind.is_dir() && depth < SEARCH_MAX_DEPTH {
                folders.push_back((path, depth + 1, aside || is_skipped_folder(&file), on_top || goes_on_top(&file)));
            } else if kind.is_file() {
                if let Some(sure) = executable_candidate(&entry, &path) {
                    found.push((file.clone(), path, sure));
                }
                names.push(file);
            }
        }
        let installers: Vec<&String> = names.iter().filter(|name| is_installer_name(name)).collect();
        for (file, path, sure) in found {
            if installers.iter().any(|exe| is_installer_part(exe, &file)) {
                continue;
            }
            let relative = path.strip_prefix(root).ok().and_then(Path::to_str).map(|relative| relative.replace(std::path::MAIN_SEPARATOR, "/"));
            let Some(relative) = relative.filter(|path| validate_relative_path(path).is_ok()) else { continue };
            let settings = is_dos_settings(&file, &path);
            let role = match role_of(&file, aside || !sure) {
                Role::Installer if settings => Role::Program,
                role => role,
            };
            let matches = path.file_stem().and_then(|stem| stem.to_str()).is_some_and(|stem| suggest_name(stem) == name);
            let class = match role {
                Role::Tool => 4,
                _ if matches => 0,
                Role::Installer if names.iter().any(|part| is_installer_part(&file, part)) => 1,
                Role::Program if settings || is_helper_name(&file) => 3,
                _ => 2,
            };
            hits.push((on_top, (class, depth, role == Role::Installer, relative.to_lowercase()), Choice { path: relative, role }));
        }
        if remaining == 0 {
            break;
        }
    }
    if hits.iter().any(|(on_top, _, choice)| !on_top && choice.role != Role::Tool) {
        for (_, (class, ..), choice) in hits.iter_mut().filter(|(on_top, ..)| *on_top) {
            (*class, choice.role) = (4, Role::Tool);
        }
    }
    let name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_string();
    if !hits.iter().any(|(.., choice)| choice.role != Role::Tool && !is_unpacker(&name(&choice.path))) {
        for (on_top, (class, ..), choice) in &mut hits {
            let file = name(&choice.path);
            if *on_top || windows_file(&file) != Some(WindowsFile::Script) || choice.path.split('/').any(is_skipped_folder) || cleans_up(&file) {
                continue;
            }
            (*class, choice.role) = if is_installer_name(&file) { (1, Role::Installer) } else { (2, Role::Program) };
        }
    }
    hits.sort_by(|a, b| a.1.cmp(&b.1));
    hits.into_iter().take(30).map(|(.., choice)| choice).collect()
}

/// Whether the file is something to start, and whether that is sure: a text that may be run and does not say what runs it
/// can be a script, or a license from a drive where every file may be run.
fn executable_candidate(entry: &fs::DirEntry, path: &Path) -> Option<bool> {
    let name = path.file_name()?.to_str()?;
    if windows_file(name).is_some() {
        return Some(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // (A program can lose its right to run on the way here, in an archive made on Windows for one: zts gives it back to
        // its own copy.)
        if crate::programs::starts_on_linux(path) || is_opened_by_a_program(name) {
            return Some(true);
        }
        let may_run = entry.metadata().is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0);
        (may_run && crate::programs::is_named_like_a_linux_program(name) && is_text(path)).then_some(false)
    }
    #[cfg(not(unix))]
    {
        let _ = entry;
        None
    }
}

/// Whether the file is the `SETUP.EXE` of a DOS game: it asks for the sound card. (What installs one is `INSTALL.EXE`.)
fn is_dos_settings(name: &str, path: &Path) -> bool {
    matches!(name.to_lowercase().as_str(), "setup.exe" | "setup.com") && old::of_file(path) == Some(old::Old::Dos)
}

/// The first bytes of the file; none if it cannot be read.
fn head(path: &Path) -> Vec<u8> {
    let mut head = Vec::new();
    let read = fs::File::open(path).and_then(|file| std::io::Read::read_to_end(&mut std::io::Read::take(file, 512), &mut head));
    if read.is_ok() { head } else { Vec::new() }
}

/// Whether the first bytes of the file are text.
#[cfg(unix)]
fn is_text(path: &Path) -> bool {
    let head = head(path);
    !head.is_empty() && !head.contains(&0)
}

/// Whether the file is certainly data for a Linux system, whatever it is called: no text and no kind of program. (One for
/// another system is told apart where it would be started.)
pub fn is_data(path: &Path) -> bool {
    const PROGRAMS: [&[u8]; 8] = [b"\x7fELF", b"MZ", b"PK", b"\xCF\xFA\xED\xFE", b"\xCE\xFA\xED\xFE", b"\xFE\xED\xFA\xCF", b"\xFE\xED\xFA\xCE", b"\xCA\xFE\xBA\xBE"];
    let head = head(path);
    // (A script may have what it unpacks behind its first lines.)
    head.contains(&0) && !head.starts_with(b"#!") && !PROGRAMS.iter().any(|begin| head.starts_with(begin))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Archives made on Windows and drives of Windows give every file the right to run.
    #[cfg(unix)]
    #[test]
    fn the_right_to_run_alone_makes_no_program() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("zts-pick-{}", crate::canary::random_token()));
        std::fs::create_dir_all(dir.join("lib")).unwrap();
        for (name, content) in [("api64.dll", "MZ"), ("art.png", "\x7fPNG"), ("notes.txt", "hello"), ("LICENSE", "free"), ("data", "\0\0"), ("chrome-sandbox", "\x7fELF"), ("lib/libfoo.so.1", "\x7fELF"), ("لعبة.exe", "MZ")] {
            std::fs::write(dir.join(name), content).unwrap();
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o777)).unwrap();
        }
        let found = |name: &str| candidates(&dir, name).into_iter().map(|c| (c.path, c.role)).collect::<Vec<_>>();
        assert_eq!(found("x"), [("لعبة.exe".to_string(), Role::Program), ("chrome-sandbox".into(), Role::Tool), ("LICENSE".into(), Role::Tool)]);
        // What Linux starts with the help of another program, whatever its rights.
        std::fs::write(dir.join("game.jar"), "PK").unwrap();
        std::fs::write(dir.join("other.love"), "PK").unwrap();
        std::fs::write(dir.join("zgame"), "\x7fELF").unwrap();
        assert_eq!(found("x")[..3].iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), ["game.jar", "other.love", "zgame"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// In DOS a game's `SETUP.EXE` asks for the sound card; what installs it is called `INSTALL.EXE`.
    #[test]
    fn the_setup_of_a_dos_game_is_not_its_installer() {
        let dir = std::env::temp_dir().join(format!("zts-pick-{}", crate::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut dos = vec![0u8; 0x200];
        for (at, bytes) in [(0, &b"MZ"[..]), (4, &[1]), (8, &[4])] {
            dos[at..at + bytes.len()].copy_from_slice(bytes);
        }
        let first = |name: &str| candidates(&dir, name).into_iter().map(|c| (c.path, c.role)).next().unwrap();
        for file in ["SETUP.EXE", "KEEN4.EXE", "LEVELS.1", "LEVELS.2", "SETUP.DAT"] {
            std::fs::write(dir.join(file), &dos).unwrap();
        }
        assert_eq!(first("x"), ("KEEN4.EXE".to_string(), Role::Program));
        std::fs::write(dir.join("INSTALL.EXE"), &dos).unwrap();
        std::fs::write(dir.join("INSTALL.DAT"), &dos).unwrap();
        assert_eq!(first("x"), ("INSTALL.EXE".to_string(), Role::Installer));
        // The same names on Windows.
        std::fs::write(dir.join("SETUP.EXE"), "MZ").unwrap();
        std::fs::remove_file(dir.join("INSTALL.EXE")).unwrap();
        assert_eq!(first("x"), ("SETUP.EXE".to_string(), Role::Installer));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn what_only_goes_on_top_of_a_game_is_not_what_starts() {
        let dir = std::env::temp_dir().join(format!("zts-pick-{}", crate::canary::random_token()));
        for path in ["Fix/valley.exe", "Update 1.1/setup.exe", "disc/setup.exe", "disc/setup.ini"] {
            std::fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
            std::fs::write(dir.join(path), "").unwrap();
        }
        let found = candidates(&dir, "x");
        assert_eq!((found[0].path.as_str(), found[0].role), ("disc/setup.exe", Role::Installer));
        assert!(found[1..].iter().all(|c| c.role == Role::Tool), "{found:?}");
        // (A game may be called so.)
        std::fs::create_dir_all(dir.join("Patchwork")).unwrap();
        std::fs::write(dir.join("Patchwork/patchwork.exe"), "").unwrap();
        assert!(candidates(&dir, "x").iter().any(|c| c.path == "Patchwork/patchwork.exe" && c.role == Role::Program));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_script_starts_a_folder_that_has_nothing_better() {
        let dir = std::env::temp_dir().join(format!("zts-pick-{}", crate::canary::random_token()));
        let put = |names: &[&str]| {
            for path in names {
                std::fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
                std::fs::write(dir.join(path), "x").unwrap();
            }
        };
        let found = || candidates(&dir, "x").into_iter().map(|c| (c.path, c.role)).collect::<Vec<_>>();
        let tool = |path: &str| (path.to_string(), Role::Tool);
        // A game that starts with a script.
        put(&["play.bat", "Uninstall.bat", "_Redist/all.bat", "data.pak"]);
        assert_eq!(found()[0], ("play.bat".to_string(), Role::Program));
        assert!(found().contains(&tool("Uninstall.bat")) && found().contains(&tool("_Redist/all.bat")), "{:?}", found());
        // One that a script unpacks with the programs next to it.
        put(&["setup.bat", "arc.exe", "bin/xdelta3.exe", "data.arc"]);
        assert_eq!(found()[..2], [("setup.bat".to_string(), Role::Installer), ("play.bat".to_string(), Role::Program)]);
        assert_eq!(likeliest(&dir, "x", None).unwrap().path, "setup.bat");
        // A game is better than any script.
        put(&["bin/game.exe"]);
        assert_eq!(found()[0], ("bin/game.exe".to_string(), Role::Program));
        assert!(found().contains(&tool("setup.bat")) && found().contains(&tool("play.bat")), "{:?}", found());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_folder_added_without_a_program_named_starts_its_likeliest_one() {
        let dir = std::env::temp_dir().join(format!("zts-pick-{}", crate::canary::random_token()));
        std::fs::create_dir_all(dir.join("_Redist")).unwrap();
        std::fs::write(dir.join("_Redist/vc_redist.exe"), "").unwrap();
        std::fs::write(dir.join("readme.txt"), "").unwrap();
        let e = likeliest(&dir, "valley", None).unwrap_err().to_string();
        assert!(e.contains("no program that could start"), "a runtime installer is none: {e}");
        std::fs::write(dir.join("Valley.exe"), "").unwrap();
        std::fs::write(dir.join("Editor.exe"), "").unwrap();
        let picked = likeliest(&dir, "valley", None).unwrap();
        assert_eq!((picked.path.as_str(), &picked.others[..]), ("Valley.exe", &["Editor.exe".to_string(), "_Redist/vc_redist.exe".into()][..]));
        // Asked for a Linux app, a Windows program is no answer.
        assert!(likeliest(&dir, "valley", Some(AppKind::Linux)).is_err());
        std::fs::write(dir.join("start.sh"), "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        assert_eq!(likeliest(&dir, "valley", Some(AppKind::Linux)).unwrap().path, "start.sh");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn suggestions_are_valid_app_names() {
        assert_eq!(suggest_name(" My App (2026) "), "my-app-2026");
        assert_eq!(suggest_name("مرحبا"), "app");
        assert!(crate::profile::validate_name(&suggest_name(&"a".repeat(80))).is_ok());
    }
}
