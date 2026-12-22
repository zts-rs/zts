use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zts_core::profile::{validate_name, validate_relative_path, AppKind};

#[derive(Debug, Serialize)]
pub struct Selection {
    pub path: String,
    pub label: String,
    pub name: String,
    pub executable: String,
    pub choices: Vec<String>,
    pub directory: bool,
    pub kind: AppKind,
    /// The platforms the Add dialog offers: the ones this computer runs.
    pub kinds: Vec<AppKind>,
    /// Set when an .exe was picked that has other files next to it: the dialog then offers to add its whole folder.
    pub whole_folder: Option<WholeFolder>,
}

#[derive(Debug, Serialize)]
pub struct WholeFolder {
    /// Whether this selection is the folder (true) or the .exe alone.
    pub chosen: bool,
    /// The .exe that was picked (inspect it again with or without `only_file` to switch).
    pub file: String,
    /// How many other files and folders sit next to it.
    pub others: usize,
}

/// The computer the launcher runs on, made explicit so both cases are tested on any host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    Windows,
    Other,
}

impl Host {
    pub fn current() -> Self {
        if cfg!(windows) { Self::Windows } else { Self::Other }
    }

    fn kinds(self) -> Vec<AppKind> {
        match self {
            Self::Windows => vec![AppKind::Windows],
            Self::Other => vec![AppKind::Linux, AppKind::Windows],
        }
    }
}

/// The platform an app is added for: an .exe is a Windows program, whatever was chosen before its name was typed.
pub fn kind_of(executable: &str, chosen: AppKind) -> AppKind {
    if Path::new(executable).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) { AppKind::Windows } else { chosen }
}

/// Refuses a platform this computer does not run (a Linux title on Windows).
pub fn supported_on(kind: AppKind, host: Host) -> Result<(), String> {
    if host.kinds().contains(&kind) { Ok(()) } else { Err("This computer cannot run that platform's apps. Choose Windows.".into()) }
}

/// What the Add dialog shows for `path`. `only_file`: an .exe with files next to it is added alone, not with its folder.
pub fn inspect(path: &Path, only_file: bool) -> Result<Selection, String> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    inspect_on(path, Host::current(), only_file, home.as_deref())
}

fn inspect_on(path: &Path, host: Host, only_file: bool, home: Option<&Path>) -> Result<Selection, String> {
    if metadata(path)?.is_file() {
        if let Some((folder, others)) = game_folder(path, home) {
            let file = path.to_str().ok_or("That path uses an unsupported name.")?.to_owned();
            let exe = path.file_name().and_then(|v| v.to_str()).ok_or("That path uses an unsupported name.")?.to_owned();
            let mut selection = if only_file {
                plain(path, host)?
            } else {
                let mut whole = plain(&folder, host)?;
                whole.label = format!("{} (the folder of {exe})", whole.label);
                whole.name = suggest_name(path.file_stem().and_then(|v| v.to_str()).unwrap_or(&exe));
                whole.choices.retain(|choice| *choice != exe);
                whole.choices.insert(0, exe.clone());
                whole.executable = exe;
                whole.kind = AppKind::Windows;
                whole
            };
            selection.whole_folder = Some(WholeFolder { chosen: !only_file, file, others });
            return Ok(selection);
        }
    }
    plain(path, host)
}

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
/// The most entries a folder may have to be offered whole; a bigger one is more likely a collection than a game.
const WHOLE_FOLDER_MAX_ENTRIES: usize = 4096;

/// The folder of a picked .exe and how many other entries it holds, when it looks like the game's own folder: a real
/// folder (not a link) with something else in it, not a drive root, the home folder, the temp folder or one of the
/// [`COMMON_FOLDERS`], and not too big.
fn game_folder(file: &Path, home: Option<&Path>) -> Option<(PathBuf, usize)> {
    if !file.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) {
        return None;
    }
    let exe = file.file_name()?;
    let folder = file.parent()?;
    let name = folder.file_name()?.to_str()?;
    let same = |a: &Path, b: &Path| a.to_string_lossy().trim_end_matches(['/', '\\']).eq_ignore_ascii_case(b.to_string_lossy().trim_end_matches(['/', '\\']));
    if COMMON_FOLDERS.iter().any(|common| name.eq_ignore_ascii_case(common))
        || home.is_some_and(|home| same(home, folder))
        || same(&std::env::temp_dir(), folder)
        || !fs::symlink_metadata(folder).ok()?.is_dir()
    {
        return None;
    }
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

fn plain(path: &Path, host: Host) -> Result<Selection, String> {
    let metadata = metadata(path)?;
    let label = path.file_name().and_then(|value| value.to_str()).ok_or("Choose a file or its app folder.")?;
    let name = suggest_name(if metadata.is_dir() { Some(label) } else { path.file_stem().and_then(|value| value.to_str()) }.unwrap_or(label));
    let choices = if metadata.is_dir() { candidates(path, &name) } else { vec![label.to_owned()] };
    let executable = choices.first().cloned().unwrap_or_default();
    let kind = kind_of(&executable, if host == Host::Windows { AppKind::Windows } else { AppKind::Linux });
    Ok(Selection {
        path: path.to_str().ok_or("That path uses an unsupported name.")?.into(),
        label: label.into(),
        name,
        executable,
        choices,
        directory: metadata.is_dir(),
        kind,
        kinds: host.kinds(),
        whole_folder: None,
    })
}

pub fn validate(path: &Path, name: &str, executable: &str) -> Result<(), String> {
    validate_name(name).map_err(|_| "Use up to 64 lowercase letters, digits, dashes or underscores for the app name. Start with a letter or digit.")?;
    validate_relative_path(executable).map_err(|_| "Choose an executable inside the selected app folder.")?;
    if metadata(path)?.is_file() && path.file_name().is_none_or(|file| file != executable) {
        return Err("Use the selected file as the executable.".into());
    }
    Ok(())
}

fn metadata(path: &Path) -> Result<fs::Metadata, String> {
    if !path.is_absolute() {
        return Err("Choose an app file or folder first.".into());
    }
    let md = fs::symlink_metadata(path).map_err(|_| "Could not read the selected file or folder.")?;
    if !md.is_dir() && !md.is_file() {
        return Err("Choose an actual app file or folder.".into());
    }
    Ok(md)
}

fn suggest_name(label: &str) -> String {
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

fn candidates(root: &Path, name: &str) -> Vec<String> {
    // Suggestions are shallow and bounded. The user can enter a deeper path.
    let mut folders = vec![(PathBuf::from(root), 0)];
    let mut hits = Vec::new();
    let mut remaining = 2048;
    while let Some((folder, depth)) = folders.pop() {
        let Ok(entries) = fs::read_dir(folder) else { continue };
        for entry in entries.take(remaining) {
            remaining -= 1;
            let Ok(entry) = entry else { continue };
            let Ok(kind) = entry.file_type() else { continue };
            let path = entry.path();
            if kind.is_dir() && depth < 2 {
                folders.push((path, depth + 1));
            } else if kind.is_file() && executable_candidate(&entry, &path) {
                let relative = path.strip_prefix(root).ok().and_then(Path::to_str).map(|relative| relative.replace(std::path::MAIN_SEPARATOR, "/"));
                if let Some(relative) = relative.filter(|path| validate_relative_path(path).is_ok()) {
                    let matches = path.file_stem().and_then(|stem| stem.to_str()).is_some_and(|stem| suggest_name(stem) == name);
                    hits.push((!matches, depth, relative));
                }
            }
        }
        if remaining == 0 {
            break;
        }
    }
    hits.sort();
    hits.into_iter().take(30).map(|(_, _, path)| path).collect()
}

fn executable_candidate(entry: &fs::DirEntry, path: &Path) -> bool {
    if path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe")) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        entry.metadata().is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = entry;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggestions_are_valid_cli_names() {
        assert_eq!(suggest_name(" My App (2026) "), "my-app-2026");
        assert_eq!(suggest_name("مرحبا"), "app");
        assert!(validate_name(&suggest_name(&"a".repeat(80))).is_ok());
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zts-ui-import-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Windows runs only Windows titles: the Add dialog offers no Linux there, and an add that asks for one anyway is
    /// refused before zts is asked. Elsewhere both are offered.
    #[test]
    fn the_platforms_offered_are_the_ones_this_computer_runs() {
        let dir = scratch("kinds");
        let tool = dir.join("tool.sh");
        fs::write(&tool, b"#!/bin/sh\n").unwrap();
        assert_eq!(inspect_on(&tool, Host::Windows, false, None).unwrap().kinds, [AppKind::Windows]);
        assert_eq!(inspect_on(&tool, Host::Windows, false, None).unwrap().kind, AppKind::Windows);
        assert_eq!(inspect_on(&tool, Host::Other, false, None).unwrap().kinds, [AppKind::Linux, AppKind::Windows]);
        assert!(supported_on(AppKind::Linux, Host::Windows).is_err());
        assert!(supported_on(AppKind::Windows, Host::Windows).is_ok());
        assert!(supported_on(AppKind::Linux, Host::Other).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    fn game(root: &Path, folder: &str, others: &[&str]) -> PathBuf {
        let dir = root.join(folder);
        fs::create_dir_all(&dir).unwrap();
        for other in others {
            fs::write(dir.join(other), b"x").unwrap();
        }
        let exe = dir.join("Game.exe");
        fs::write(&exe, b"MZ").unwrap();
        exe
    }

    /// A multi-file Windows game picked by its .exe ("Run in zts" on Game.exe) is added as its whole folder, with that
    /// .exe as the entry point, unless the user asks for the file alone. Copying only the .exe would leave its DLLs and
    /// data behind and the game would not start in the box.
    #[test]
    fn an_exe_with_files_next_to_it_is_added_with_its_folder() {
        let root = scratch("game");
        let exe = game(&root, "Some Game", &["engine.dll", "data.pak"]);
        let folder = exe.parent().unwrap();
        let picked = inspect_on(&exe, Host::Windows, false, None).unwrap();
        assert_eq!(picked.path, folder.to_str().unwrap());
        assert!(picked.directory);
        assert_eq!(picked.executable, "Game.exe");
        assert_eq!(picked.choices.first().map(String::as_str), Some("Game.exe"), "the picked .exe comes first");
        assert_eq!(picked.name, "game", "named after what the user picked");
        assert_eq!(picked.kind, AppKind::Windows);
        let offer = picked.whole_folder.expect("the choice is shown");
        assert!(offer.chosen);
        assert_eq!(offer.others, 2);
        assert_eq!(offer.file, exe.to_str().unwrap());
        // the same on a Linux host (a Windows title under Wine)
        assert!(inspect_on(&exe, Host::Other, false, None).unwrap().directory);
        // "only this file": the plain single-file add, with the choice still shown so it can be turned back on
        let alone = inspect_on(&exe, Host::Windows, true, None).unwrap();
        assert_eq!(alone.path, exe.to_str().unwrap());
        assert!(!alone.directory);
        assert_eq!(alone.executable, "Game.exe");
        let offer = alone.whole_folder.expect("still offered");
        assert!(!offer.chosen);
        assert_eq!(offer.others, 2);
        let _ = fs::remove_dir_all(&root);
    }

    /// No folder is offered for an .exe alone in its folder, for one that is not an .exe, or for an .exe in a folder
    /// that holds everything else too (the home folder, Desktop, Downloads, Documents, a drive root).
    #[test]
    fn a_lone_exe_or_one_in_a_common_folder_is_added_alone() {
        let root = scratch("lone");
        let lone = game(&root, "lone", &[]);
        assert!(inspect_on(&lone, Host::Windows, false, None).unwrap().whole_folder.is_none());
        assert!(!inspect_on(&lone, Host::Windows, false, None).unwrap().directory);
        for common in ["Downloads", "desktop", "Documents", "Download", "Temp", "Program Files", "System32"] {
            let exe = game(&root, common, &["readme.txt", "other.zip"]);
            let picked = inspect_on(&exe, Host::Windows, false, None).unwrap();
            assert!(picked.whole_folder.is_none() && !picked.directory, "{common}");
        }
        let home = root.join("home");
        let exe = game(&root, "home", &["notes.txt"]);
        assert!(inspect_on(&exe, Host::Windows, false, Some(&home)).unwrap().whole_folder.is_none(), "the home folder");
        let script = root.join("Some Game").join("start.sh");
        game(&root, "Some Game", &["engine.dll"]);
        fs::write(&script, b"#!/bin/sh\n").unwrap();
        assert!(inspect_on(&script, Host::Other, false, None).unwrap().whole_folder.is_none(), "not an .exe");
        let _ = fs::remove_dir_all(&root);
    }
}
