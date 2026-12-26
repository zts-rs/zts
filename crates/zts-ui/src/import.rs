use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use zts_core::profile::{validate_name, validate_relative_path, AppKind};
use zts_core::archive::Archive;
use zts_core::around::{folder_warning, game_folder, installer_parts, instead_of, is_common_folder, is_disc, missing_warning, unfinished_in};
use zts_core::pick::{candidates, is_data, role_of, suggest_name, Choice, Role};
use zts_core::programs::{installed_name, is_installer_name, not_a_program, windows_file};
use zts_core::store::behind_link;
use zts_core::unpacked::archive_for;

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
    /// Why this will probably not work as it is (a part is missing). It can still be added.
    pub warning: Option<String>,
    /// Set when `path` is an archive: it has to be unpacked first, and what comes out of it is looked at then.
    pub archive: Option<Packed>,
}

#[derive(Debug, Serialize)]
pub struct Packed {
    pub name: String,
    /// How many files it comes in.
    pub parts: usize,
    /// All of them together, in bytes.
    pub size: u64,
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
        let archive = Archive::at(path).map_err(|e| e.to_string())?;
        if let Some((folder, others)) = game_folder(path, home).filter(|_| archive.is_none()) {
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

fn plain(path: &Path, host: Host) -> Result<Selection, String> {
    let metadata = metadata(path)?;
    let label = match path.file_name() {
        Some(name) => name.to_str().ok_or("That path uses an unsupported name.")?,
        // A drive has no name of its own.
        None if is_disc(path) => path.to_str().ok_or("That path uses an unsupported name.")?,
        None => return Err("Choose the app's own folder, not the whole drive.".into()),
    };
    if metadata.is_file() {
        if let Some(archive) = Archive::at(path).map_err(|e| e.to_string())? {
            return packed(&archive, label, suggest_name(&archive.title()), host);
        }
        check_startable(path, label, host)?;
    }
    let name = if metadata.is_dir() { suggest_name(label) } else { name_of(label, path.parent()) };
    let choices = if metadata.is_dir() { candidates(path, &name) } else { vec![Choice { path: label.to_owned(), role: role_of(label, false) }] };
    if metadata.is_dir() && choices.iter().all(|c| c.role == Role::Tool) {
        if let Some(archive) = archive_for(path).map_err(|e| e.to_string())? {
            let mut selection = packed(&archive, &format!("{label} ({} in it)", archive.name()), name, host)?;
            selection.warning = unfinished_in(path);
            return Ok(selection);
        }
    }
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
        archive: None,
    })
}

/// `archive` as something to unpack and then look at again.
fn packed(archive: &Archive, label: &str, name: String, host: Host) -> Result<Selection, String> {
    if !archive.missing.is_empty() {
        return Err(format!("Part of {} is missing: {}. Download it to the same folder first.", archive.name(), archive.missing.join(", ")));
    }
    Ok(Selection {
        path: archive.first.to_str().ok_or("That path uses an unsupported name.")?.into(),
        label: label.into(),
        name,
        executable: String::new(),
        choices: Vec::new(),
        parts: Vec::new(),
        directory: false,
        kind: host.kinds()[0],
        kinds: host.kinds(),
        whole_folder: None,
        warning: None,
        archive: Some(Packed { name: archive.name(), parts: archive.files().count(), size: archive.size() }),
    })
}

/// Refuses a picked file that certainly cannot start, and says what to do with it instead.
fn check_startable(file: &Path, name: &str, host: Host) -> Result<(), String> {
    let windows = host == Host::Windows;
    match not_a_program(name) {
        Some(what) => Err(what.instead(windows).into()),
        None if windows_file(name).is_none() && (windows || is_data(file)) => {
            let home = std::env::var_os(if windows { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
            Err(format!("This file is not a program. {}", instead_of(file, home.as_deref(), windows)))
        }
        None => Ok(()),
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use zts_core::pick::Role;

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
        files(&root, &["Game.nrg", "setup.exe.crdownload", "Game.torrent", "game.deb", "readme.pdf", "Game.lnk", "Game.url", "game.desktop"]);
        for (name, says) in [("Game.nrg", "disc image"), ("setup.exe.crdownload", "not finished"), ("Game.torrent", "torrent"), ("game.deb", "package"), ("Game.lnk", "shortcut"), ("Game.url", "shortcut"), ("game.desktop", "shortcut")] {
            for host in [Host::Windows, Host::Other] {
                let e = inspect_on(&root.join(name), host, false, None).unwrap_err();
                assert!(e.contains(says), "{name}: {e}");
            }
        }
        assert!(inspect_on(&root.join("readme.pdf"), Host::Windows, false, None).unwrap_err().contains(".exe"));
        // The biggest file of a repack is easily taken for the game.
        files(&root.join("Repack"), &["setup.exe", "setup-1.bin"]);
        fs::write(root.join("Repack/setup-1.bin"), b"\x01\0\x02").unwrap();
        fs::write(root.join("Repack/play"), "#!/bin/sh\n").unwrap();
        for host in [Host::Windows, Host::Other] {
            let e = inspect_on(&root.join("Repack/setup-1.bin"), host, false, None).unwrap_err();
            assert!(e.contains("not a program. Choose setup.exe"), "{e}");
        }
        assert!(inspect_on(&root.join("Repack/play"), Host::Other, false, None).is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    /// Most downloads are archives. One is taken apart by zts and not by the user, whichever of its parts was picked, and
    /// also when the folder of the download was picked.
    #[test]
    fn an_archive_is_offered_to_be_unpacked() {
        let root = scratch("archive");
        files(&root.join("Downloads"), &["Space Valley v1.2.zip", "Moon.part1.rar", "Moon.part2.rar", "Sun.part1.rar", "Sun.part3.rar", "photo.jpg"]);
        for host in [Host::Windows, Host::Other] {
            let zip = inspect_on(&root.join("Downloads/Space Valley v1.2.zip"), host, false, None).unwrap();
            let packed = zip.archive.unwrap();
            assert_eq!((packed.name.as_str(), packed.parts, zip.name.as_str()), ("Space Valley v1.2.zip", 1, "space-valley-v1-2"));
            assert!(zip.choices.is_empty() && zip.warning.is_none());
        }
        let second = inspect_on(&root.join("Downloads/Moon.part2.rar"), Host::Windows, false, None).unwrap();
        assert_eq!((second.path.as_str(), second.archive.unwrap().parts), (root.join("Downloads").join("Moon.part1.rar").to_str().unwrap(), 2));
        let e = inspect_on(&root.join("Downloads/Sun.part1.rar"), Host::Windows, false, None).unwrap_err();
        assert!(e.contains("Sun.part2.rar") && e.contains("missing"), "{e}");

        // Also when the first part is a program, and for the discs of an old game.
        let others = root.join("More");
        files(&others, &["Sea.part1.exe", "Sea.part2.rar", "Old Game (CD1).iso", "Old Game (CD2).iso"]);
        let sea = inspect_on(&others.join("Sea.part1.exe"), Host::Windows, false, None).unwrap();
        assert_eq!((sea.archive.unwrap().parts, sea.name.as_str()), (2, "sea"));
        let old = inspect_on(&others.join("Old Game (CD2).iso"), Host::Windows, false, None).unwrap();
        assert_eq!((old.archive.unwrap().parts, old.name.as_str(), old.label.as_str()), (2, "old-game", "Old Game (CD2).iso"));

        let folder = root.join("Moon Base");
        files(&folder, &["mb.iso", "read me.txt"]);
        let picked = inspect_on(&folder, Host::Windows, false, None).unwrap();
        assert_eq!((picked.path.as_str(), picked.name.as_str()), (folder.join("mb.iso").to_str().unwrap(), "moon-base"));
        assert!(picked.label.contains("Moon Base") && picked.label.contains("mb.iso"), "{}", picked.label);
        files(&folder, &["mb2.zip.crdownload"]);
        assert!(inspect_on(&folder, Host::Windows, false, None).unwrap().warning.unwrap().contains("not finished"));
        files(&folder, &["game.exe"]);
        assert!(inspect_on(&folder, Host::Windows, false, None).unwrap().archive.is_none(), "there is something to start without it");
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
        let e = warning(&["Game.nrg", "readme.txt"]);
        assert!(e.contains("Game.nrg") && e.contains("Extract"), "{e}");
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
