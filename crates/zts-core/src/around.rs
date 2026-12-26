//! What lies around an app that was picked: the files it needs next to it, its own folder, and what is missing. The
//! launcher asks before an app is added; `zts add` says it.

use std::fs;
use std::path::{Path, PathBuf};

use crate::pick::{candidates, role_of, Choice, Role};
use crate::profile::validate_relative_path;
use crate::programs::{is_installer_name, is_installer_part, missing_parts, not_a_program, windows_file, NotAProgram, WindowsFile};

/// Folders that hold everything else too: an .exe there is not part of a game folder.
const COMMON_FOLDERS: [&str; 12] = [
    "desktop",
    "downloads",
    "download",
    "documents",
    "my documents",
    "temp",
    "tmp",
    "program files",
    "program files (x86)",
    "windows",
    "system32",
    "syswow64",
];

/// Whether a folder called `name` is one of the [`COMMON_FOLDERS`].
pub fn is_common_folder(name: &str) -> bool {
    COMMON_FOLDERS.iter().any(|common| name.eq_ignore_ascii_case(common))
}

/// The most entries a folder may have to be offered whole; a bigger one is more likely a collection than a game.
const WHOLE_FOLDER_MAX_ENTRIES: usize = 4096;

/// The folder of a picked .exe and how many other entries it holds, when it looks like the game's own folder: a real
/// folder (not a link) with something else in it, not a drive root (unless it is a disc), the home folder, the temp
/// folder or one of the [`COMMON_FOLDERS`], and not too big.
pub fn game_folder(file: &Path, home: Option<&Path>) -> Option<(PathBuf, usize)> {
    let exe = file.file_name()?;
    // (An .msi holds what it installs.)
    if !matches!(windows_file(exe.to_str()?), Some(WindowsFile::Program | WindowsFile::Script)) {
        return None;
    }
    let folder = own_folder(file, home)?;
    let mut others = 0;
    for entry in fs::read_dir(folder).ok()? {
        if entry.ok()?.file_name() != exe {
            others += 1;
        }
        if others > WHOLE_FOLDER_MAX_ENTRIES {
            return None;
        }
    }
    (others > 0).then(|| (folder.to_path_buf(), others))
}

/// The folder of `file` if it can be an app's own.
fn own_folder<'a>(file: &'a Path, home: Option<&Path>) -> Option<&'a Path> {
    let folder = file.parent()?;
    let name = match folder.file_name() {
        Some(name) => name.to_str()?,
        None if is_disc(folder) => "",
        None => return None,
    };
    let same = |a: &Path, b: &Path| a.to_string_lossy().trim_end_matches(['/', '\\']).eq_ignore_ascii_case(b.to_string_lossy().trim_end_matches(['/', '\\']));
    let shared = is_common_folder(name) || home.is_some_and(|home| same(home, folder)) || same(&std::env::temp_dir(), folder);
    (!shared && fs::symlink_metadata(folder).ok()?.is_dir()).then_some(folder)
}

/// What to choose instead of `file`, which is no program (for `windows`, or for Linux).
pub fn instead_of(file: &Path, home: Option<&Path>, windows: bool) -> String {
    let beside = own_folder(file, home).and_then(|folder| {
        let first = candidates(folder, &folder.file_name()?.to_string_lossy()).into_iter().find(|c| !windows || windows_file(&c.path).is_some())?;
        (first.role != Role::Tool).then_some(first.path)
    });
    match beside {
        Some(program) if program.contains('/') => format!("Choose {program} in its folder, or the whole folder."),
        Some(program) => format!("Choose {program}, which lies next to it, or the whole folder."),
        None if windows => "Choose the app's .exe file (or .msi, .bat), or its whole folder.".into(),
        None => "Choose the app's own program (of a game for Windows: its .exe file), or its whole folder.".into(),
    }
}

/// Whether a drive root is a disc made to be started: it is in a disc drive (an opened .iso is) or says so itself, and
/// it is not the drive a system runs from.
pub fn is_disc(root: &Path) -> bool {
    (crate::disk::is_disc_drive(root) || crate::disc::is_root(root)) && !["Windows", "Users", "etc", "usr"].iter().any(|system| root.join(system).exists())
}

/// The names of the files in `folder` itself.
fn files_in(folder: &Path) -> Vec<String> {
    fs::read_dir(folder).into_iter().flatten().flatten().take(WHOLE_FOLDER_MAX_ENTRIES).filter(|e| e.file_type().is_ok_and(|kind| kind.is_file())).filter_map(|e| e.file_name().into_string().ok()).collect()
}

fn first_of(names: &[String], what: NotAProgram) -> Option<&String> {
    names.iter().filter(|name| not_a_program(name) == Some(what)).min()
}

/// A file in `folder` whose download is not finished, in words.
pub fn unfinished_in(folder: &Path) -> Option<String> {
    unfinished(&files_in(folder))
}

fn unfinished(names: &[String]) -> Option<String> {
    first_of(names, NotAProgram::Unfinished).map(|file| format!("The download of {file} is not finished. Wait until it is complete, or the app will not work."))
}

/// Why the app folder `root`, which can start `choices`, will probably not work as it is.
pub fn folder_warning(root: &Path, choices: &[Choice]) -> Option<String> {
    let top = files_in(root);
    if let Some(why) = unfinished(&top) {
        return Some(why);
    }
    let Some(start) = choices.first() else {
        return Some(match first_of(&top, NotAProgram::Archive).or_else(|| first_of(&top, NotAProgram::Disc)) {
            Some(archive) => format!("There is no program in this folder, only {archive}. Extract that first, then choose the extracted folder."),
            None => "zts found no program in this folder. Choose the folder that holds the app's own files.".into(),
        });
    };
    let (folder, exe) = start.path.rsplit_once('/').unwrap_or(("", &start.path));
    let parts: Vec<String> = files_in(&root.join(folder)).into_iter().filter(|name| is_installer_part(exe, name)).collect();
    missing_warning(&parts)
}

/// Says which of an installer's numbered data files are not there.
pub fn missing_warning(parts: &[String]) -> Option<String> {
    let missing = missing_parts(parts);
    let (first, more) = (missing.first()?, missing.len() - 1);
    let others = if more > 0 { format!(" and {more} more") } else { String::new() };
    Some(format!("Part of this installer is missing: {first}{others}. Download it to the same folder first, or the installation will fail."))
}

/// What to say about an add that is done: `src` is the file or folder that was added, `exe` what it starts, `with` the files
/// that were named to come along, `home` the user's home folder.
pub fn after_add(src: &Path, exe: &str, with: &[String], home: Option<&Path>) -> Option<String> {
    if src.is_dir() {
        return folder_warning(src, &[Choice { path: exe.into(), role: role_of(exe, false) }]);
    }
    let left: Vec<String> = installer_parts(src, exe).into_iter().filter(|part| !with.iter().any(|w| Path::new(w).file_name().is_some_and(|w| w == part.as_str()))).collect();
    if let Some((first, more)) = left.split_first() {
        let which = if more.is_empty() { first.clone() } else { format!("{first} and {} more", more.len()) };
        return Some(format!("{exe} needs the data files that lie next to it, and they were not added: {which}. Without them it cannot install. Add its folder instead, or name each one with --with."));
    }
    if !with.is_empty() {
        return missing_warning(&with.iter().filter_map(|w| Path::new(w).file_name()?.to_str().map(Into::into)).collect::<Vec<_>>());
    }
    let (folder, others) = game_folder(src, home)?;
    Some(format!("only {exe} was added, not the {others} other file(s) and folder(s) next to it. If it needs them, add its whole folder: {} with --exe {}", folder.display(), crate::quoted(exe)))
}

/// The names of the archives next to the installer `exe` (the file at `path`) that it unpacks.
pub fn installer_parts(path: &Path, exe: &str) -> Vec<String> {
    let entries = path.parent().filter(|_| is_installer_name(exe)).and_then(|folder| fs::read_dir(folder).ok());
    let mut parts: Vec<String> = entries
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_installer_part(exe, name) && validate_relative_path(name).is_ok())
        .take(WHOLE_FOLDER_MAX_ENTRIES)
        .collect();
    parts.sort();
    parts
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The file with the most data in it is easily taken for the game.
    #[test]
    fn a_data_file_is_answered_with_the_program_beside_it() {
        let root = std::env::temp_dir().join(format!("zts-around-{}", crate::canary::random_token()));
        for file in ["Repack/setup.exe", "Repack/setup-1.bin", "Downloads/other.exe", "Downloads/game.bin", "Only data/data.pak", "Tools/dxwebsetup.exe", "Tools/x.dat", "Deep/bin/game.exe", "Deep/data.pak"] {
            fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            fs::write(root.join(file), "x").unwrap();
        }
        let instead = |file: &str, windows| instead_of(&root.join(file), None, windows);
        for windows in [true, false] {
            assert_eq!(instead("Repack/setup-1.bin", windows), "Choose setup.exe, which lies next to it, or the whole folder.");
            assert_eq!(instead("Deep/data.pak", windows), "Choose bin/game.exe in its folder, or the whole folder.");
        }
        for nothing in ["Downloads/game.bin", "Only data/data.pak", "Tools/x.dat", "gone/x.dat"] {
            assert_eq!(instead(nothing, true), "Choose the app's .exe file (or .msi, .bat), or its whole folder.", "{nothing}");
            assert!(instead(nothing, false).starts_with("Choose the app's own program"), "{nothing}");
        }
        assert!(instead_of(&root.join("Repack/setup-1.bin"), Some(&root.join("Repack")), true).contains("the app's .exe"), "the home folder holds everything");
        let _ = fs::remove_dir_all(&root);
    }

    /// Added from a terminal nothing asks first, so what was left behind is said.
    #[test]
    fn what_an_add_left_behind_is_said() {
        let root = std::env::temp_dir().join(format!("zts-around-{}", crate::canary::random_token()));
        let folder = root.join("My Game");
        fs::create_dir_all(folder.join("data")).unwrap();
        for file in ["Game.exe", "engine.dll", "setup.exe", "setup-1.bin", "setup-2.bin"] {
            fs::write(folder.join(file), "x").unwrap();
        }
        let said = |file: &str, with: &[&str]| after_add(&folder.join(file), file, &with.iter().map(ToString::to_string).collect::<Vec<_>>(), None);

        let game = said("Game.exe", &[]).unwrap();
        assert!(game.contains("only Game.exe was added, not the 5 other") && game.contains(folder.to_str().unwrap()), "{game}");
        let setup = said("setup.exe", &[]).unwrap();
        assert!(setup.contains("setup-1.bin and 1 more") && setup.contains("--with"), "{setup}");
        assert!(said("setup.exe", &["setup-1.bin"]).unwrap().contains("setup-2.bin"), "one of them is still not there");
        assert_eq!(said("setup.exe", &["setup-1.bin", "sub/setup-2.bin"]), None);
        // The home folder and Downloads hold everything else, too.
        assert_eq!(after_add(&folder.join("Game.exe"), "Game.exe", &[], Some(&folder)), None);

        // A folder brings its files along; what is not there, it cannot.
        assert_eq!(after_add(&folder, "setup.exe", &[], None), None);
        fs::rename(folder.join("setup-1.bin"), folder.join("setup-3.bin")).unwrap();
        assert!(after_add(&folder, "setup.exe", &[], None).unwrap().contains("setup-1.bin"));
        assert!(said("setup.exe", &["setup-2.bin", "setup-3.bin"]).unwrap().contains("setup-1.bin"));
        let _ = fs::remove_dir_all(&root);
    }
}
