use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zts_core::profile::{validate_name, validate_relative_path, AppKind};
use zts_core::programs::{installed_name, is_helper_name, is_installer_name, is_installer_part, is_program_name, is_skipped_folder, missing_parts, not_a_program, windows_file, NotAProgram, WindowsFile};
use zts_core::store::behind_link;

#[derive(Debug, Serialize)]
pub struct Selection {
    pub path: String,
    pub label: String,
    pub name: String,
    pub executable: String,
    /// What the app may start, the likeliest first.
    pub choices: Vec<Choice>,
    /// The archives of a picked installer that lie next to it: added with it, or it cannot install anything.
    pub parts: Vec<String>,
    pub directory: bool,
    pub kind: AppKind,
    /// The platforms the Add dialog offers: the ones this computer runs.
    pub kinds: Vec<AppKind>,
    /// Set when an .exe was picked that has other files next to it: the dialog then offers to add its whole folder.
    pub whole_folder: Option<WholeFolder>,
    /// Why this will probably not work as it is (a part is missing, nothing was extracted). It can still be added.
    pub warning: Option<String>,
}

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

/// The platform an app is added for: an .exe (.msi, .bat) is for Windows, whatever was chosen before its name was typed.
pub fn kind_of(executable: &str, chosen: AppKind) -> AppKind {
    if windows_file(executable).is_some() { AppKind::Windows } else { chosen }
}

/// Refuses a platform this computer does not run (a Linux title on Windows).
pub fn supported_on(kind: AppKind, host: Host) -> Result<(), String> {
    if host.kinds().contains(&kind) { Ok(()) } else { Err("This computer cannot run that platform's apps. Choose Windows.".into()) }
}

/// What the Add dialog shows for `path`. `only_file`: an .exe with files next to it is added alone, not with its folder.
pub fn inspect(path: &Path, only_file: bool) -> Result<Selection, String> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
    let real = if path.is_symlink() { behind_link(path).map_err(|e| e.to_string())? } else { None };
    let Some(real) = real else {
        return inspect_on(path, Host::current(), only_file, home.as_deref());
    };
    let mut selection = inspect_on(&real, Host::current(), only_file, home.as_deref())?;
    // Not where the user was looking, so the place is named.
    selection.label = format!("{} (a link to {})", selection.label, real.display());
    Ok(selection)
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
                whole.name = name_of(&exe, Some(&folder));
                whole.choices.retain(|choice| choice.path != exe);
                whole.choices.insert(0, Choice { path: exe.clone(), role: role_of(&exe, false) });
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
fn is_common_folder(name: &str) -> bool {
    COMMON_FOLDERS.iter().any(|common| name.eq_ignore_ascii_case(common))
}

/// The most entries a folder may have to be offered whole; a bigger one is more likely a collection than a game.
const WHOLE_FOLDER_MAX_ENTRIES: usize = 4096;

/// The folder of a picked .exe and how many other entries it holds, when it looks like the game's own folder: a real
/// folder (not a link) with something else in it, not a drive root (unless it is a disc), the home folder, the temp
/// folder or one of the [`COMMON_FOLDERS`], and not too big.
fn game_folder(file: &Path, home: Option<&Path>) -> Option<(PathBuf, usize)> {
    let exe = file.file_name()?;
    // (An .msi holds what it installs.)
    if !matches!(windows_file(exe.to_str()?), Some(WindowsFile::Program | WindowsFile::Script)) {
        return None;
    }
    let folder = file.parent()?;
    let name = match folder.file_name() {
        Some(name) => name.to_str()?,
        None if is_disc(folder) => "",
        None => return None,
    };
    let same = |a: &Path, b: &Path| a.to_string_lossy().trim_end_matches(['/', '\\']).eq_ignore_ascii_case(b.to_string_lossy().trim_end_matches(['/', '\\']));
    if is_common_folder(name)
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
    let label = match path.file_name() {
        Some(name) => name.to_str().ok_or("That path uses an unsupported name.")?,
        // A drive has no name of its own.
        None if is_disc(path) => path.to_str().ok_or("That path uses an unsupported name.")?,
        None => return Err("Choose the app's own folder, not the whole drive.".into()),
    };
    if metadata.is_file() {
        check_startable(label, host)?;
    }
    let name = if metadata.is_dir() { suggest_name(label) } else { name_of(label, path.parent()) };
    let choices = if metadata.is_dir() { candidates(path, &name) } else { vec![Choice { path: label.to_owned(), role: role_of(label, false) }] };
    let parts = if metadata.is_dir() { Vec::new() } else { installer_parts(path, label) };
    let executable = choices.first().map(|c| c.path.clone()).unwrap_or_default();
    let warning = if metadata.is_dir() { folder_warning(path, &choices) } else { missing_warning(&parts) };
    let kind = kind_of(&executable, if host == Host::Windows { AppKind::Windows } else { AppKind::Linux });
    Ok(Selection {
        path: path.to_str().ok_or("That path uses an unsupported name.")?.into(),
        label: label.into(),
        name,
        executable,
        choices,
        parts,
        directory: metadata.is_dir(),
        kind,
        kinds: host.kinds(),
        whole_folder: None,
        warning,
    })
}

/// Whether a drive root is a disc made to be started: it is in a disc drive (an opened .iso is) or says so itself, and
/// it is not the drive a system runs from.
fn is_disc(root: &Path) -> bool {
    (zts_core::disk::is_disc_drive(root) || root.join("autorun.inf").is_file()) && !["Windows", "Users", "etc", "usr"].iter().any(|system| root.join(system).exists())
}

/// Refuses a picked file that certainly cannot start, and says what to do with it instead.
fn check_startable(name: &str, host: Host) -> Result<(), String> {
    let windows = host == Host::Windows;
    Err(match not_a_program(name) {
        Some(NotAProgram::Archive) if windows => "This is an archive. Extract it first (right-click it, then Extract All; a .rar or .7z file needs 7-Zip), then choose the extracted folder here.",
        Some(NotAProgram::Archive) => "This is an archive. Extract it first, then choose the extracted folder here.",
        Some(NotAProgram::Disc) if windows => "This is a disc image. Double-click it in File Explorer to open it as a drive, then choose the setup.exe on that drive here.",
        Some(NotAProgram::Disc) => "This is a disc image. Extract it first, then choose the extracted folder here.",
        Some(NotAProgram::Unfinished) => "This download is not finished. Wait until it is complete, or download it again.",
        Some(NotAProgram::Torrent) => "This is only the torrent file. Download the app with it first, then choose what was downloaded.",
        Some(NotAProgram::Package) if windows => "zts cannot open this kind of package. Look for a version of the app that comes as an .exe file.",
        Some(NotAProgram::Package) => "zts cannot open this kind of package. Look for a version of the app that comes as an AppImage or an archive, or for its Windows .exe file.",
        Some(NotAProgram::Shortcut) if windows => "This is only a shortcut to an app. Right-click it, choose Open file location, and choose the app's .exe file from there, or its whole folder.",
        Some(NotAProgram::Shortcut) => "This is only a shortcut to an app. Choose the app's own file here, or its whole folder.",
        None if windows && windows_file(name).is_none() => "This file is not a program. Choose the app's .exe file, or its whole folder.",
        None => return Ok(()),
    }
    .into())
}

/// Why the app folder `root`, which can start `choices`, will probably not work as it is.
fn folder_warning(root: &Path, choices: &[Choice]) -> Option<String> {
    let names = |folder: &Path| -> Vec<String> {
        fs::read_dir(folder).into_iter().flatten().flatten().take(WHOLE_FOLDER_MAX_ENTRIES).filter(|e| e.file_type().is_ok_and(|kind| kind.is_file())).filter_map(|e| e.file_name().into_string().ok()).collect()
    };
    let top = names(root);
    let first = |what: NotAProgram| top.iter().filter(|name| not_a_program(name) == Some(what)).min();
    if let Some(file) = first(NotAProgram::Unfinished) {
        return Some(format!("The download of {file} is not finished. Wait until it is complete, or the app will not work."));
    }
    let Some(start) = choices.first() else {
        return Some(match first(NotAProgram::Archive).or_else(|| first(NotAProgram::Disc)) {
            Some(archive) => format!("There is no program in this folder, only {archive}. Extract that first, then choose the extracted folder."),
            None => "zts found no program in this folder. Choose the folder that holds the app's own files.".into(),
        });
    };
    let (folder, exe) = start.path.rsplit_once('/').unwrap_or(("", &start.path));
    let parts: Vec<String> = names(&root.join(folder)).into_iter().filter(|name| is_installer_part(exe, name)).collect();
    missing_warning(&parts)
}

/// Says which of an installer's numbered data files are not there.
fn missing_warning(parts: &[String]) -> Option<String> {
    let missing = missing_parts(parts);
    let (first, more) = (missing.first()?, missing.len() - 1);
    let others = if more > 0 { format!(" and {more} more") } else { String::new() };
    Some(format!("Part of this installer is missing: {first}{others}. Download it to the same folder first, or the installation will fail."))
}

/// `name`, or with a number after it when `taken` has it already.
pub fn free_name(name: &str, taken: &[String]) -> String {
    let is_taken = |name: &str| taken.iter().any(|t| t == name);
    if !is_taken(name) {
        return name.into();
    }
    (2..)
        .map(|n| {
            let number = format!("-{n}");
            format!("{}{number}", name[..name.len().min(64 - number.len())].trim_end_matches('-'))
        })
        .find(|name| !is_taken(name))
        .expect("some number is free")
}

/// What a file called `name` is; `aside`: it lies in a folder of runtimes and the like.
fn role_of(name: &str, aside: bool) -> Role {
    let kind = windows_file(name);
    if aside || kind == Some(WindowsFile::Script) || (kind == Some(WindowsFile::Program) && !is_program_name(name)) {
        Role::Tool
    } else if is_installer_name(name) {
        Role::Installer
    } else {
        Role::Program
    }
}

/// The app name for the picked file `file`: its own, or for a file that only says "setup" the name of its folder.
fn name_of(file: &str, folder: Option<&Path>) -> String {
    let stem = Path::new(file).file_stem().and_then(|v| v.to_str()).unwrap_or(file);
    if !is_installer_name(file) {
        return suggest_name(stem);
    }
    let installed = installed_name(file);
    let folder = folder.and_then(Path::file_name).and_then(|v| v.to_str()).filter(|name| !is_common_folder(name));
    suggest_name(if !installed.is_empty() { &installed } else { folder.unwrap_or(stem) })
}

/// The names of the archives next to the installer `exe` (the file at `path`) that it unpacks.
fn installer_parts(path: &Path, exe: &str) -> Vec<String> {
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

/// The name of an app that the user calls `typed` and that comes from `path`.
pub fn name_from(typed: &str, path: &Path) -> String {
    if validate_name(typed).is_ok() {
        typed.into()
    } else if typed.contains(|c: char| c.is_ascii_alphanumeric()) {
        suggest_name(typed)
    } else {
        // Nothing of it can be kept: a name in another script.
        name_of(path.file_name().and_then(|v| v.to_str()).unwrap_or_default(), path.parent())
    }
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

/// How much of a folder is searched for what it can start, and how many folders down.
const SEARCH_MAX_ENTRIES: usize = 30_000;
const SEARCH_MAX_DEPTH: usize = 8;

/// What the app folder `root` (the app will be called `name`) can start, the likeliest first: the program named like
/// the folder; an installer that has its archives next to it; other programs, nearest to the top first, before an
/// installer beside them (an installed game often brings a setup.exe for its settings); what comes with a game by its
/// name (an editor, a server); then tools.
fn candidates(root: &Path, name: &str) -> Vec<Choice> {
    // The search is bounded, and nearest to the top first, so a folder of a thousand sounds hides nothing beside it.
    // The user can enter another path.
    let mut folders = VecDeque::from([(PathBuf::from(root), 0, false)]);
    let mut hits = Vec::new();
    let mut remaining = SEARCH_MAX_ENTRIES;
    while let Some((folder, depth, aside)) = folders.pop_front() {
        let Ok(entries) = fs::read_dir(folder) else { continue };
        let (mut names, mut found) = (Vec::new(), Vec::new());
        for entry in entries.take(remaining) {
            remaining -= 1;
            let Ok(entry) = entry else { continue };
            let Ok(kind) = entry.file_type() else { continue };
            let Ok(file) = entry.file_name().into_string() else { continue };
            let path = entry.path();
            if kind.is_dir() && depth < SEARCH_MAX_DEPTH {
                folders.push_back((path, depth + 1, aside || is_skipped_folder(&file)));
            } else if kind.is_file() {
                if executable_candidate(&entry, &path) {
                    found.push((file.clone(), path));
                }
                names.push(file);
            }
        }
        let installers: Vec<&String> = names.iter().filter(|name| is_installer_name(name)).collect();
        for (file, path) in found {
            // (On a drive that knows no such right every file may be run.)
            if installers.iter().any(|exe| is_installer_part(exe, &file)) {
                continue;
            }
            let relative = path.strip_prefix(root).ok().and_then(Path::to_str).map(|relative| relative.replace(std::path::MAIN_SEPARATOR, "/"));
            let Some(relative) = relative.filter(|path| validate_relative_path(path).is_ok()) else { continue };
            let role = role_of(&file, aside);
            let matches = path.file_stem().and_then(|stem| stem.to_str()).is_some_and(|stem| suggest_name(stem) == name);
            let class = match role {
                Role::Tool => 4,
                _ if matches => 0,
                Role::Installer if names.iter().any(|part| is_installer_part(&file, part)) => 1,
                Role::Program if is_helper_name(&file) => 3,
                _ => 2,
            };
            hits.push(((class, depth, role == Role::Installer, relative.to_lowercase()), Choice { path: relative, role }));
        }
        if remaining == 0 {
            break;
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0));
    hits.into_iter().take(30).map(|(_, choice)| choice).collect()
}

fn executable_candidate(entry: &fs::DirEntry, path: &Path) -> bool {
    if path.file_name().and_then(|name| name.to_str()).is_some_and(|name| windows_file(name).is_some()) {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // (A program can lose its right to run on the way here, in an archive made on Windows for one: zts gives it back to
        // its own copy.)
        entry.metadata().is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0) || zts_core::programs::starts_on_linux(path)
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

    /// People write "GTA San Andreas", or a name in their own script; both are answered with an app, not with a rule.
    #[test]
    fn a_name_as_people_write_it_becomes_one_that_zts_takes() {
        let path = Path::new("/games/Space Valley");
        for (typed, name) in [("GTA San Andreas", "gta-san-andreas"), ("  Doom II: Hell! ", "doom-ii-hell"), ("my_game", "my_game"), ("لعبتي", "space-valley"), ("", "space-valley"), ("Pokémon", "pok-mon")] {
            assert_eq!(name_from(typed, path), name, "{typed:?}");
            assert!(validate_name(&name_from(typed, path)).is_ok());
        }
    }

    /// The editor, the server or the settings of a game lie next to it, and come first in the alphabet.
    #[test]
    fn what_comes_with_a_game_is_not_suggested_before_it() {
        let root = scratch("helpers");
        fs::create_dir_all(root.join("bin")).unwrap();
        for exe in ["bin/Editor.exe", "bin/Game.exe", "Config.exe"] {
            fs::write(root.join(exe), b"MZ").unwrap();
        }
        let selection = inspect_on(&root, Host::Windows, false, None).unwrap();
        assert_eq!(selection.choices.iter().map(|c| c.path.as_str()).collect::<Vec<_>>(), ["bin/Game.exe", "Config.exe", "bin/Editor.exe"]);
        let _ = fs::remove_dir_all(&root);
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
        let exe = dir.join("tool.exe");
        fs::write(&exe, b"MZ").unwrap();
        assert_eq!(inspect_on(&exe, Host::Windows, true, None).unwrap().kinds, [AppKind::Windows]);
        assert_eq!(inspect_on(&exe, Host::Windows, true, None).unwrap().kind, AppKind::Windows);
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
        assert_eq!(picked.choices.first().map(|c| c.path.as_str()), Some("Game.exe"), "the picked .exe comes first");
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

    fn files(dir: &Path, names: &[&str]) {
        fs::create_dir_all(dir).unwrap();
        for name in names {
            let at = dir.join(name);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            fs::write(at, b"x").unwrap();
        }
    }

    fn paths(selection: &Selection) -> Vec<&str> {
        selection.choices.iter().map(|c| c.path.as_str()).collect()
    }

    /// A repacked game: the installer is what starts, not the file checker that sorts before it, and the page can say
    /// which is which. The app is called what its folder is called, not "setup".
    #[test]
    fn a_folder_with_an_installer_starts_the_installer() {
        let root = scratch("repack");
        let dir = root.join("Some Game Valley");
        files(&dir, &["fg-01.bin", "fg-02.bin", "QuickSFV.EXE", "QuickSFV.ini", "setup.exe", "Verify BIN files.bat", "_Redist/dxwebsetup.exe", "_Redist/other.exe"]);
        for host in [Host::Windows, Host::Other] {
            let folder = inspect_on(&dir, host, false, None).unwrap();
            assert_eq!(folder.executable, "setup.exe");
            assert_eq!(folder.name, "some-game-valley");
            assert_eq!(folder.kind, AppKind::Windows);
            assert_eq!(paths(&folder)[0], "setup.exe");
            let role = |path: &str| folder.choices.iter().find(|c| c.path == path).unwrap_or_else(|| panic!("{path} is not offered")).role;
            assert_eq!((role("setup.exe"), role("QuickSFV.EXE"), role("_Redist/other.exe")), (Role::Installer, Role::Tool, Role::Tool));
            assert!(folder.parts.is_empty(), "a folder brings everything");
        }
        // The same folder by its setup.exe ("Run in zts", drag and drop).
        let picked = inspect_on(&dir.join("setup.exe"), Host::Windows, false, None).unwrap();
        assert_eq!((picked.path.as_str(), picked.executable.as_str(), picked.name.as_str()), (dir.to_str().unwrap(), "setup.exe", "some-game-valley"));
        assert_eq!(picked.choices.iter().filter(|c| c.path == "setup.exe").count(), 1);
        assert_eq!(picked.choices[0].role, Role::Installer);
        // The user wants the file alone: its archives are still offered, or it could not install anything.
        let alone = inspect_on(&dir.join("setup.exe"), Host::Windows, true, None).unwrap();
        assert_eq!(alone.parts, ["fg-01.bin", "fg-02.bin"]);
        let _ = fs::remove_dir_all(&root);
    }

    /// An installed game often has a setup.exe of its own to change its settings: the game is still what starts.
    #[test]
    fn a_game_that_is_already_installed_starts_the_game() {
        let root = scratch("installed");
        files(&root.join("Old Game"), &["engine.dll", "play.exe", "setup.exe"]);
        assert_eq!(inspect_on(&root.join("Old Game"), Host::Windows, false, None).unwrap().executable, "play.exe");
        files(&root.join("New Game"), &["setup.exe", "data1.cab", "bin/New Game.exe"]);
        assert_eq!(inspect_on(&root.join("New Game"), Host::Windows, false, None).unwrap().executable, "bin/New Game.exe", "named like the folder");
        files(&root.join("Only Setup"), &["Setup.exe", "tools/extra.exe"]);
        assert_eq!(inspect_on(&root.join("Only Setup"), Host::Windows, false, None).unwrap().executable, "Setup.exe", "nearest to the top");
        let _ = fs::remove_dir_all(&root);
    }

    /// An installer in Downloads (or a shared drive) does not bring that whole folder, but its archives must come: copied
    /// alone it starts and then says that it cannot unpack.
    #[test]
    fn an_installer_in_a_common_folder_brings_its_archives_and_nothing_else() {
        let root = scratch("parts");
        let downloads = root.join("Downloads");
        files(&downloads, &["setup.exe", "fg-02.bin", "fg-01.bin", "holiday.jpg", "other.zip", "taxes.pdf", "tool.exe", "folder.bin/x"]);
        let picked = inspect_on(&downloads.join("setup.exe"), Host::Windows, false, None).unwrap();
        assert!(!picked.directory && picked.whole_folder.is_none());
        assert_eq!(picked.parts, ["fg-01.bin", "fg-02.bin"]);
        assert_eq!(picked.name, "setup", "the Downloads folder is no name for it");
        assert_eq!(inspect_on(&downloads.join("tool.exe"), Host::Windows, false, None).unwrap().parts, [""; 0]);
        files(&downloads, &["setup_some_game_1.6_(64bit).exe", "setup_some_game_1.6_(64bit)-1.bin"]);
        let named = inspect_on(&downloads.join("setup_some_game_1.6_(64bit).exe"), Host::Windows, false, None).unwrap();
        assert_eq!((named.parts, named.name), (vec!["setup_some_game_1.6_(64bit)-1.bin".to_string()], "some-game-1-6".to_string()));
        let _ = fs::remove_dir_all(&root);
    }

    /// Real folders: the program five folders down (Unreal), a folder full of data that is read first, brackets in the
    /// names. The user should not have to type a path that zts can find.
    #[test]
    fn the_program_is_found_deep_and_behind_thousands_of_files() {
        let root = scratch("deep");
        let dir = root.join("Space [v1.2] {GOG}");
        files(&dir, &["Space/Binaries/Win64/Space-Win64-Shipping.exe", "Engine/Binaries/ThirdParty/x/y/z/CrashReportClient.exe"]);
        files(&dir.join("aaa"), &(0..3000).map(|n| format!("{n}.dat")).collect::<Vec<_>>().iter().map(String::as_str).collect::<Vec<_>>());
        let found = inspect_on(&dir, Host::Windows, false, None).unwrap();
        assert_eq!(found.executable, "Space/Binaries/Win64/Space-Win64-Shipping.exe");
        assert!(validate(&dir, "space", &found.executable).is_ok());
        let odd = root.join("odd");
        files(&odd, &["[x64] {bin}/Game [v1.2].exe"]);
        assert_eq!(inspect_on(&odd, Host::Windows, false, None).unwrap().executable, "[x64] {bin}/Game [v1.2].exe");
        if cfg!(unix) {
            let lost = root.join("lost");
            files(&lost, &["assets/a.dat", "notes"]);
            fs::write(lost.join("game.x86_64"), b"\x7fELF....").unwrap();
            let found = inspect_on(&lost, Host::Other, false, None).unwrap();
            assert_eq!(paths(&found), ["game.x86_64"], "an archive made on Windows holds no right to run");
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Each of these was "Could not add this app" after the whole copy, or started nothing.
    #[test]
    fn a_file_that_is_no_program_says_what_to_do_with_it() {
        let root = scratch("not-a-program");
        files(&root, &["Game.zip", "Game.iso", "setup.exe.crdownload", "Game.torrent", "game.deb", "readme.pdf", "Game.lnk", "Game.url", "game.desktop"]);
        for (name, says) in [("Game.zip", "Extract"), ("Game.iso", "disc image"), ("setup.exe.crdownload", "not finished"), ("Game.torrent", "torrent"), ("game.deb", "package"), ("Game.lnk", "shortcut"), ("Game.url", "shortcut"), ("game.desktop", "shortcut")] {
            for host in [Host::Windows, Host::Other] {
                let e = inspect_on(&root.join(name), host, false, None).unwrap_err();
                assert!(e.contains(says), "{name}: {e}");
            }
        }
        // On Windows only an .exe can start; on Linux anything might.
        assert!(inspect_on(&root.join("readme.pdf"), Host::Windows, false, None).unwrap_err().contains(".exe"));
        assert!(inspect_on(&root.join("readme.pdf"), Host::Other, false, None).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    /// A link the user chose is the app it leads to, and the user sees where that is.
    #[cfg(unix)]
    #[test]
    fn a_picked_link_is_the_app_it_leads_to() {
        let root = scratch("picked-link");
        let exe = game(&root, "other drive/Some Game", &["engine.dll", "data.pak"]);
        let folder = exe.parent().unwrap();
        std::os::unix::fs::symlink(folder, root.join("Shortcut")).unwrap();
        std::os::unix::fs::symlink(&exe, root.join("Play me")).unwrap();
        for link in ["Shortcut", "Play me"] {
            let picked = inspect(&root.join(link), false).unwrap();
            assert_eq!((picked.path.as_str(), picked.executable.as_str()), (folder.to_str().unwrap(), "Game.exe"), "{link}");
            assert!(picked.label.contains(folder.to_str().unwrap()), "{}", picked.label);
        }
        assert!(!inspect(folder, false).unwrap().label.contains('/'), "no link, no long name");
        fs::rename(folder, root.join("moved")).unwrap();
        let e = inspect(&root.join("Shortcut"), false).unwrap_err();
        assert!(e.contains("is a link to") && e.contains("not there"), "{e}");
        let _ = fs::remove_dir_all(&root);
    }

    /// The folder was not extracted, or is not all there: said before it is copied.
    #[test]
    fn a_folder_that_cannot_work_as_it_is_says_why() {
        let root = scratch("warnings");
        let warning = |names: &[&str]| {
            let dir = root.join("w");
            let _ = fs::remove_dir_all(&dir);
            files(&dir, names);
            inspect_on(&dir, Host::Windows, false, None).unwrap().warning.unwrap_or_default()
        };
        assert_eq!(warning(&["setup.exe", "setup-1.bin", "setup-2.bin"]), "");
        let e = warning(&["setup.exe", "setup-1.bin", "setup-3.bin"]);
        assert!(e.contains("setup-2.bin"), "{e}");
        let e = warning(&["setup.exe", "setup-1.bin.crdownload"]);
        assert!(e.contains("setup-1.bin.crdownload") && e.contains("not finished"), "{e}");
        let e = warning(&["Game.part1.rar", "Game.part2.rar", "readme.txt"]);
        assert!(e.contains("Game.part1.rar") && e.contains("Extract"), "{e}");
        assert_eq!(warning(&["Game.exe", "mods.zip"]), "", "a game may bring archives of its own");
        let e = warning(&["readme.txt"]);
        assert!(e.contains("no program"), "{e}");
        // The same for an installer that is picked on its own.
        let downloads = root.join("Downloads");
        files(&downloads, &["setup.exe", "fg-01.bin", "fg-03.bin"]);
        assert!(inspect_on(&downloads.join("setup.exe"), Host::Windows, false, None).unwrap().warning.unwrap().contains("fg-02.bin"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_msi_or_a_script_can_be_added() {
        let root = scratch("msi");
        files(&root.join("Downloads"), &["Tool-1.2.msi", "Data1.cab", "photo.jpg"]);
        let picked = inspect_on(&root.join("Downloads/Tool-1.2.msi"), Host::Windows, false, None).unwrap();
        assert_eq!((picked.executable.as_str(), picked.name.as_str(), picked.choices[0].role), ("Tool-1.2.msi", "tool-1-2", Role::Installer));
        assert_eq!((picked.parts, picked.kind, picked.whole_folder.is_none()), (vec!["Data1.cab".to_string()], AppKind::Windows, true));
        assert_eq!(kind_of("play.bat", AppKind::Linux), AppKind::Windows);
        // A script is nothing without its folder.
        files(&root.join("Old Game"), &["play.bat", "engine/old.exe"]);
        let script = inspect_on(&root.join("Old Game/play.bat"), Host::Windows, false, None).unwrap();
        assert_eq!((script.executable.as_str(), script.directory), ("play.bat", true));
        // In a folder the program comes before it.
        assert_eq!(paths(&inspect_on(&root.join("Old Game"), Host::Windows, false, None).unwrap()), ["engine/old.exe", "play.bat"]);
        let _ = fs::remove_dir_all(&root);
    }

    /// "This app name is already in the library" is no answer to the second game with only a setup.exe, or to every
    /// game whose name is written in Arabic.
    #[test]
    fn a_name_that_is_taken_gets_a_number() {
        let taken = ["app", "setup", "setup-2", &"a".repeat(64)].map(str::to_string);
        assert_eq!(free_name("game", &taken), "game");
        assert_eq!(free_name("app", &taken), "app-2");
        assert_eq!(free_name("setup", &taken), "setup-3");
        let long = free_name(&"a".repeat(64), &taken);
        assert!(long.ends_with("-2") && validate_name(&long).is_ok(), "{long}");
    }

    /// A drive root has no name. A game disc is one that can be added; the computer's own drive never is.
    #[test]
    fn a_disc_can_be_added_and_the_system_drive_cannot() {
        let root = scratch("disc");
        files(&root.join("disc"), &["autorun.inf", "setup.exe"]);
        files(&root.join("share"), &["setup.exe", "photos/a.jpg"]);
        files(&root.join("system"), &["autorun.inf", "Windows/notepad.exe"]);
        assert!(is_disc(&root.join("disc")));
        assert!(!is_disc(&root.join("share")) && !is_disc(&root.join("system")));
        if cfg!(unix) {
            assert!(inspect_on(Path::new("/"), Host::Other, false, None).unwrap_err().contains("whole drive"));
        }
        let _ = fs::remove_dir_all(&root);
    }
}
