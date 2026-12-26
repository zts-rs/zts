//! Programs for DOS: DOSBox runs them, in the sandbox like any other app.
//!
//! zts starts it itself instead of leaving that to Wine, which hands it folder names that DOSBox does not know (each of
//! the two shortens a name like `My Game` in its own way) and keeps quiet when it is not there.

use std::path::Path;

use zts_core::old::is_for_dos;
use zts_core::programs::{windows_file, WindowsFile};
use zts_core::tools::install;

use crate::starter::Pc;

/// Its names on the different systems, the newest one first.
const DOSBOX: [&str; 3] = ["dosbox-staging", "dosbox", "dosbox-x"];

const PACKAGES: [&str; 4] = ["dosbox"; 4];

/// The DOSBox that starts `file` (outside the sandbox), if it is for DOS; or what is missing.
pub fn start(file: &Path, pc: &Pc<'_>) -> Option<Result<String, String>> {
    if !is_for_dos(file) {
        return None;
    }
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let dosbox = DOSBOX.iter().find_map(|name| pc.command(name));
    Some(dosbox.ok_or_else(|| format!("{name} is a program for DOS, and DOSBox is not on this computer. To install it: {}", install(PACKAGES))))
}

/// The same on this computer.
pub fn start_here(file: &Path) -> Option<Result<String, String>> {
    crate::starter::on_this_computer(|pc| start(file, pc))
}

/// The disc an app came on: its folder in the sandbox, and what it is called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disc {
    pub folder: String,
    pub label: Option<String>,
}

/// What DOSBox is given to run the program at `path` with `args`, both as the sandbox sees them: the app's own folder
/// `added` is drive D, or the `disc` in it, and `installed` is drive C.
pub fn arguments(path: &str, args: &[String], added: &str, installed: &str, disc: Option<&Disc>) -> Vec<String> {
    let (folder, name) = path.rsplit_once('/').unwrap_or_default();
    let added = disc.map_or(added, |disc| &disc.folder);
    let inside = |base: &str| folder.strip_prefix(base).filter(|below| below.is_empty() || below.starts_with('/'));
    let (drive, base, below) = match inside(installed) {
        Some(below) => ("c:", installed, below),
        None => ("d:", added, inside(added).unwrap_or_default()),
    };
    // A folder that DOS has no name for cannot be entered: the last one of them is the drive.
    let parts: Vec<&str> = below.split('/').collect();
    let (drive, d, below) = match parts.iter().rposition(|part| !is_dos_name(part)) {
        Some(last) => ("d:", format!("{base}{}", parts[..=last].join("/")), parts[last + 1..].iter().map(|part| format!("/{part}")).collect()),
        None => (drive, added.to_string(), below.to_string()),
    };
    let mount = |drive: char, folder: &str| format!("mount {drive} \"{}\"", folder.replace('%', "%%"));
    let mut commands = vec![mount('c', installed)];
    if disc.is_none() || d != added {
        commands.push(mount('d', &d));
    }
    if let Some(disc) = disc {
        let label: Option<String> = disc.label.as_ref().map(|label| label.chars().filter(|c| !c.is_control() && !matches!(c, '"' | '%')).collect());
        let label = label.map(|label| format!(" -label \"{label}\"")).unwrap_or_default();
        commands.push(mount(if d == added { 'd' } else { 'e' }, added) + " -t cdrom" + &label);
    }
    commands.push(drive.to_string());
    if !below.is_empty() {
        commands.push(format!("cd {}", below.replace('/', "\\")));
    }
    let call = if windows_file(name) == Some(WindowsFile::Script) { "call " } else { "" };
    commands.push(std::iter::once(format!("{call}{}", dos_name(name))).chain(args.iter().map(|arg| arg.replace('%', "%%"))).collect::<Vec<_>>().join(" "));
    commands.push("exit".into());
    // (The settings file of a game may come with commands to start it, too.)
    ["-noautoexec", "-fullscreen"].map(String::from).into_iter().chain(commands.into_iter().flat_map(|command| ["-c".to_string(), command])).collect()
}

/// Whether DOS can name a file or folder so.
fn is_dos_name(name: &str) -> bool {
    let (stem, ending) = name.split_once('.').unwrap_or((name, ""));
    let plain = |part: &str| part.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&'()-@^_`{}~".contains(&b));
    stem.len() <= 8 && ending.len() <= 3 && plain(stem) && plain(ending)
}

/// What DOSBox calls the file `name`: six letters and a number, if it has a longer name than DOS allows. (The number says
/// which one of several it is; a folder with more than one is rare enough.)
fn dos_name(name: &str) -> String {
    if is_dos_name(name) {
        return name.into();
    }
    let (stem, ending) = name.rsplit_once('.').unwrap_or((name, ""));
    let plain = |part: &str, most: usize| part.chars().filter(|c| !matches!(c, ' ' | '.')).take(most).collect::<String>().to_uppercase();
    format!("{}~1.{}", plain(stem, 6), plain(ending, 3))
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: &str = "/home/zts/.wine/drive_c";

    /// What DOSBox is told to do, one command after the other.
    fn told(path: &str, args: &[&str]) -> Vec<String> {
        told_with(path, args, None)
    }

    fn told_with(path: &str, args: &[&str], disc: Option<&Disc>) -> Vec<String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let words = arguments(path, &args, "/app", C, disc);
        assert_eq!(words[..2], ["-noautoexec", "-fullscreen"]);
        words[2..].chunks(2).map(|two| { assert_eq!(two[0], "-c"); two[1].clone() }).collect()
    }

    /// The added files are drive D, like the disc a game came on, and its installer finds a hard disk to install to.
    #[test]
    fn dosbox_sees_the_two_places_of_an_app() {
        let c = format!("mount c \"{C}\"");
        assert_eq!(told("/app/GAME.EXE", &["/s", "2"]), [&c, "mount d \"/app\"", "d:", "GAME.EXE /s 2", "exit"]);
        assert_eq!(told("/app/data/BIN/game.com", &[]), [&c, "mount d \"/app\"", "d:", "cd \\data\\BIN", "game.com", "exit"]);
        assert_eq!(told(&format!("{C}/TYRIAN/TYRIAN.EXE"), &[]), [&c, "mount d \"/app\"", "c:", "cd \\TYRIAN", "TYRIAN.EXE", "exit"]);
        // Without this the script would never come back, and DOSBox would stay open.
        assert_eq!(told("/app/START.BAT", &[]), [&c, "mount d \"/app\"", "d:", "call START.BAT", "exit"]);
    }

    /// Many games play their music and films from the disc and look for a drive of that kind, by its name.
    #[test]
    fn a_disc_is_in_a_disc_drive() {
        let disc = |folder: &str, label: Option<&str>| Disc { folder: folder.into(), label: label.map(String::from) };
        let old = disc("/app/Old Game", Some("OLD_GAME"));
        let c = format!("mount c \"{C}\"");
        let d = "mount d \"/app/Old Game\" -t cdrom -label \"OLD_GAME\"";
        assert_eq!(told_with("/app/Old Game/SETUP.EXE", &[], Some(&old)), [&c, d, "d:", "SETUP.EXE", "exit"]);
        assert_eq!(told_with("/app/Old Game/DOS/SETUP.EXE", &[], Some(&old)), [&c, d, "d:", "cd \\DOS", "SETUP.EXE", "exit"]);
        assert_eq!(told_with(&format!("{C}/GAME/GAME.EXE"), &[], Some(&old)), [&c, d, "c:", "cd \\GAME", "GAME.EXE", "exit"]);
        // A folder with a long name is drive D, so the disc is the next one.
        let e = "mount e \"/app/Old Game\" -t cdrom -label \"OLD_GAME\"";
        assert_eq!(told_with(&format!("{C}/Long Folder/GAME.EXE"), &[], Some(&old)), [&c, &format!("mount d \"{C}/Long Folder\""), e, "d:", "GAME.EXE", "exit"]);
        assert_eq!(told_with("/app/Old Game/Long Folder/GAME.EXE", &[], Some(&old)), [&c, "mount d \"/app/Old Game/Long Folder\"", e, "d:", "GAME.EXE", "exit"]);
        // A name that is none for DOSBox, and none at all.
        assert_eq!(told_with("/app/A.EXE", &[], Some(&disc("/app", Some("50% \"OFF\"\nmount"))))[1], "mount d \"/app\" -t cdrom -label \"50 OFFmount\"");
        assert_eq!(told_with("/app/A.EXE", &[], Some(&disc("/app", None)))[1], "mount d \"/app\" -t cdrom");
    }

    /// DOS has names of eight letters and three. A longer folder is the drive itself, so nobody has to name it.
    #[test]
    fn a_folder_with_a_long_name_is_the_drive() {
        assert_eq!(told("/app/Tyrian 2000 (1999)/TYRIAN.EXE", &[])[1..], ["mount d \"/app/Tyrian 2000 (1999)\"", "d:", "TYRIAN.EXE", "exit"]);
        assert_eq!(told("/app/My Games/disc one/BIN/GAME.EXE", &[])[1..], ["mount d \"/app/My Games/disc one\"", "d:", "cd \\BIN", "GAME.EXE", "exit"]);
        assert_eq!(told("/app/100% fun/GAME.EXE", &[])[1], "mount d \"/app/100%% fun\"", "one alone is lost in a batch file");
        // The game's own folder counts, wherever it is.
        assert_eq!(told(&format!("{C}/Long Folder/GAME.EXE"), &[])[1..], [&format!("mount d \"{C}/Long Folder\""), "d:", "GAME.EXE", "exit"]);
        // The way DOSBox shortens the name of a file.
        assert_eq!(told("/app/Commander Keen.exe", &[])[2..], ["d:", "COMMAN~1.EXE", "exit"]);
    }

    /// Judges the file `name` in a folder with `files`.
    fn judged(name: &str, files: &[(&str, &[u8])], there: &[&str]) -> Option<Result<Vec<String>, String>> {
        let dir = std::env::temp_dir().join(format!("zts-dos-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        for (file, holds) in files {
            std::fs::write(dir.join(file), holds).unwrap();
        }
        let r = start(&dir.join(name), &Pc { arch: "x86_64", has: &|p| there.contains(&p), emulates: false });
        std::fs::remove_dir_all(&dir).unwrap();
        r.map(|r| r.map(|path| vec![path]))
    }

    #[test]
    fn what_is_for_dos_needs_dosbox_and_the_rest_does_not() {
        let mut dos = vec![0u8; 0x200];
        for (at, bytes) in [(0, &b"MZ"[..]), (4, &[1]), (8, &[4])] {
            dos[at..at + bytes.len()].copy_from_slice(bytes);
        }
        let mut windows = dos.clone();
        windows[0x18] = 0x40;
        windows[0x3c] = 0x80;
        windows[0x80..0x84].copy_from_slice(b"PE\0\0");
        let (dos, windows): (&[u8], &[u8]) = (&dos, &windows);
        let both = ["/usr/bin/dosbox", "/usr/bin/dosbox-x"];
        let found = Some(Ok(vec!["/usr/bin/dosbox".to_string()]));
        assert_eq!(judged("GAME.EXE", &[("GAME.EXE", dos)], &both), found);
        let without = judged("GAME.EXE", &[("GAME.EXE", dos)], &[]).unwrap().unwrap_err();
        assert!(without.contains("GAME.EXE is a program for DOS") && without.contains(&install(PACKAGES)), "{without}");
        assert_eq!(judged("game.exe", &[("game.exe", windows)], &both), None);
        // A script is for whatever the programs next to it are for.
        assert_eq!(judged("GO.BAT", &[("GO.BAT", b"game"), ("GAME.EXE", dos), ("README.TXT", b"x")], &both), found);
        assert_eq!(judged("GO.BAT", &[("GO.BAT", b"game"), ("GAME.EXE", dos), ("setup.exe", windows)], &both), None);
        assert_eq!(judged("GO.BAT", &[("GO.BAT", b"game")], &both), None);
        assert_eq!(judged("gone.exe", &[], &both), None, "that is said elsewhere");
    }
}
