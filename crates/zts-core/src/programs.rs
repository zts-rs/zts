//! What a program file is, judged by its name: an installer, a part of one, a tool that comes along, or something to
//! play. The Add dialog uses it to suggest what to start and which files belong together. Both backends use it for the
//! programs that an installer put inside a title's box: they search their own box; what they leave out is the same.

use std::fs::File;
use std::io::Read;
use std::path::Path;

/// How much one search looks at. A box that is larger still answers, with what was found until then.
pub const MAX_ENTRIES: usize = 200_000;
/// How many folders below the drive root are searched.
pub const MAX_DEPTH: usize = 12;
/// How many programs one answer holds.
pub const MAX_FOUND: usize = 200;

/// Folder names that never hold the program itself (compared without case).
const SKIPPED_FOLDERS: &[&str] = &["$recycle.bin", "system volume information", "package cache", "_commonredist", "_redist", "redist", "vcredist", "directx"];
/// Beginnings and parts of the names of uninstallers, runtimes, crash reporters, file checkers and zts's own probe files.
const SKIPPED_STARTS: &[&str] = &["unins", "vcredist", "vc_redist", "dxsetup", "dxwebsetup", "dotnet", "ndp4", "oalinst", "physx", "windowsdesktop-runtime", "createdump", "quicksfv", "hashcheck", "7za", "zts-probe"];
const SKIPPED_PARTS: &[&str] = &["crashhandler", "crashpad", "crashreport", "crashsender"];

/// Whether a file called `name` is worth offering: an `.exe` that is no uninstaller, runtime or crash reporter.
pub fn is_program_name(name: &str) -> bool {
    let n = name.to_lowercase();
    n.ends_with(".exe") && !SKIPPED_STARTS.iter().any(|s| n.starts_with(s)) && !SKIPPED_PARTS.iter().any(|s| n.contains(s))
}

/// Whether a folder called `name` is left out wherever it is.
pub fn is_skipped_folder(name: &str) -> bool {
    SKIPPED_FOLDERS.contains(&name.to_lowercase().as_str())
}

/// The part of a file name before its `.exe`, in lower case.
fn exe_stem(name: &str) -> Option<String> {
    name.to_lowercase().strip_suffix(".exe").map(str::to_string)
}

/// A file Windows can start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsFile {
    Program,
    /// `.msi`: Windows Installer opens it.
    Installer,
    /// `.bat`, `.cmd`: the command interpreter runs it.
    Script,
}

/// What a file called `name` is to Windows, or `None` for one that cannot be started.
pub fn windows_file(name: &str) -> Option<WindowsFile> {
    match name.to_lowercase().rsplit_once('.')?.1 {
        "exe" => Some(WindowsFile::Program),
        "msi" => Some(WindowsFile::Installer),
        "bat" | "cmd" => Some(WindowsFile::Script),
        _ => None,
    }
}

/// `typed`, the path of a program inside an app's folder, as zts stores it. Windows writes `\\` between folders, and
/// shells complete a name to `.\\game.exe` or `./game`.
pub fn inside(typed: &str, kind: crate::profile::AppKind) -> String {
    let path = if kind == crate::profile::AppKind::Windows { typed.replace('\\', "/") } else { typed.to_string() };
    path.strip_prefix("./").map(str::to_string).unwrap_or(path)
}

/// Endings of files a Linux system starts. (Most have none; `Game.bin.x86_64` has two.)
const LINUX_ENDINGS: &[&str] = &["sh", "run", "x86_64", "x86", "x64", "amd64", "appimage", "bin", "elf"];

/// The part of the name of a file that Linux starts before its ending, in lower case; `None` for one that has another
/// kind of ending (a library, a picture, a program for Windows).
fn linux_stem(name: &str) -> Option<String> {
    let name = name.to_lowercase();
    match name.rsplit_once('.') {
        Some((stem, ending)) if LINUX_ENDINGS.contains(&ending) => Some(stem.strip_suffix(".bin").unwrap_or(stem).to_string()),
        // The end of a version number (`game-1.2`) is no ending.
        Some((_, ending)) if !ending.bytes().all(|b| b.is_ascii_digit()) || name.contains(".so.") => None,
        _ => Some(name),
    }
}

/// Beginnings of the names of what comes with a Linux game and is nothing to play.
const LINUX_SKIPPED_STARTS: &[&str] = &["unins", "xdg-", "chrome-sandbox", "chrome_", "createdump", "nvidia-linux", "postinst", "preinst"];

/// Whether a file called `name` is worth offering among what an installer put in a Linux title's places. Whether it is a
/// program at all is judged by what it holds.
pub fn is_linux_program_name(name: &str) -> bool {
    linux_stem(name).is_some_and(|n| !LINUX_SKIPPED_STARTS.iter().any(|s| n.starts_with(s)) && !SKIPPED_PARTS.iter().any(|s| n.contains(s)))
}

/// Whether a file called `name` has the ending of something Linux starts, or none.
pub fn is_named_like_a_linux_program(name: &str) -> bool {
    linux_stem(name).is_some()
}

/// Whether the file is something Linux starts: a program or a script by its first bytes, under a name that is no library's.
pub fn starts_on_linux(path: &Path) -> bool {
    let named = path.file_name().and_then(|name| name.to_str()).is_some_and(|name| linux_stem(name).is_some());
    let mut head = Vec::new();
    named && File::open(path).is_ok_and(|file| file.take(4).read_to_end(&mut head).is_ok()) && (head == b"\x7fELF" || head.starts_with(b"#!"))
}

/// `setup…`, `…-installer` and the like; `stem` is in lower case.
fn says_installer(stem: &str) -> bool {
    ["setup", "install", "autorun"].iter().any(|w| stem.starts_with(w)) || ["setup", "install", "installer"].iter().any(|w| stem.ends_with(w))
}

/// Whether a file called `name` installs an app on Linux: a `.run` file, `install.sh`, `some-game-setup.x86_64`, and the
/// one big script that GOG sells (`some_game_1_6_8_72964.sh`: version, then the number of the build).
fn is_linux_installer_name(name: &str) -> bool {
    let Some(stem) = linux_stem(name).filter(|_| is_linux_program_name(name)) else { return false };
    let lower = name.to_lowercase();
    let script = lower.ends_with(".sh");
    let build = |stem: &str| {
        let parts: Vec<&str> = stem.split('_').collect();
        let numbers = parts.iter().rev().take_while(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())).count();
        numbers >= 2 && parts.last().is_some_and(|p| p.len() >= 4)
    };
    lower.ends_with(".run") || (!lower.ends_with(".bin") && says_installer(&stem)) || (script && (stem.starts_with("gog_") || build(&stem)))
}

/// Whether a file called `name` is an installer by its name: `setup.exe`, `Install.exe`, `setup_some_game_1.6.exe`,
/// `SomeGameInstaller.exe`, every `.msi`, and what installs an app on Linux (`.run`, `install.sh`, GOG's scripts). An
/// uninstaller or the setup of a runtime is not.
pub fn is_installer_name(name: &str) -> bool {
    match windows_file(name) {
        Some(WindowsFile::Installer) => is_program_name(&format!("{}exe", &name[..name.len() - 3])),
        Some(WindowsFile::Program) => is_program_name(name) && exe_stem(name).is_some_and(|s| says_installer(&s)),
        Some(WindowsFile::Script) => false,
        None => is_linux_installer_name(name),
    }
}

/// Whether starting the file `name` sets something up: an installer, an uninstaller, or the setup of a runtime.
pub fn sets_something_up(name: &str) -> bool {
    match windows_file(name) {
        Some(WindowsFile::Program) => is_installer_name(name) || !is_program_name(name),
        Some(WindowsFile::Installer) => true,
        _ => is_installer_name(name),
    }
}

/// What is left of an installer's name without the words that only say what it is: nothing for `setup.exe`.
pub fn installed_name(installer: &str) -> String {
    let stem = exe_stem(installer)
        .or_else(|| installer.to_lowercase().strip_suffix(".msi").map(str::to_string))
        .or_else(|| linux_stem(installer))
        .unwrap_or_else(|| installer.to_lowercase());
    stem.split(|c: char| !c.is_alphanumeric()).filter(|w| !matches!(*w, "" | "setup" | "install" | "installer" | "autorun" | "x64" | "x86" | "64" | "32" | "64bit" | "32bit" | "win" | "windows" | "linux" | "gog")).collect::<Vec<_>>().join("-")
}

/// Kinds of file an installer unpacks (its archives), by their ending.
const PART_ENDINGS: &[&str] = &["bin", "cab", "hdr", "inx", "msi", "mst", "msp", "arc", "doi"];

/// Whether the file `name` next to the installer `exe` is one of its data files. An installer with a name of its own
/// (`setup_some_game.exe`) has only the parts that start with that name; for a plain `setup.exe` every archive counts.
pub fn is_installer_part(exe: &str, name: &str) -> bool {
    // (An installer for Linux is one file.)
    if !is_installer_name(exe) || windows_file(exe).is_none() {
        return false;
    }
    let name = name.to_lowercase();
    let Some((base, ending)) = name.rsplit_once('.') else { return false };
    // An .msi names its cabinets as it likes (`Data1.cab`, `media1.cab`).
    let Some(stem) = exe_stem(exe) else { return matches!(ending, "cab" | "mst") };
    let archive = PART_ENDINGS.contains(&ending) || (ending.len() == 3 && ending.bytes().all(|b| b.is_ascii_digit()));
    // Its settings carry its exact name (`setup.ini`, `setup.dat`).
    let own = base == stem && matches!(ending, "ini" | "dat" | "iss" | "xml" | "lst");
    own || (archive && (installed_name(exe).is_empty() || base.starts_with(&stem)))
}

/// Why a downloaded file is nothing that can be started, judged by its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotAProgram {
    /// It has to be extracted first.
    Archive,
    /// An image of a disc: it has to be opened as a drive (or extracted) first.
    Disc,
    /// The browser or the download program is not done with it.
    Unfinished,
    /// It only tells a download program where the game is.
    Torrent,
    /// It is made for a package manager or a store of another kind.
    Package,
    /// It only says where the app is.
    Shortcut,
}

/// What a file called `name` is when it is certainly not a program. `None` says nothing: it may be one.
pub fn not_a_program(name: &str) -> Option<NotAProgram> {
    let name = name.to_lowercase();
    let (_, ending) = name.rsplit_once('.')?;
    Some(match ending {
        "part" | "partial" | "crdownload" | "download" | "opdownload" | "!qb" | "!ut" | "bc!" | "aria2" | "ytdl" => NotAProgram::Unfinished,
        "zip" | "rar" | "7z" | "tar" | "tgz" | "tbz2" | "txz" | "gz" | "bz2" | "xz" | "zst" | "lzh" | "ace" => NotAProgram::Archive,
        "iso" | "cue" | "mdf" | "mds" | "nrg" | "img" | "ccd" => NotAProgram::Disc,
        "torrent" => NotAProgram::Torrent,
        "deb" | "rpm" | "flatpak" | "flatpakref" | "snap" | "apk" | "xapk" | "dmg" | "pkg" | "msix" | "msixbundle" | "appx" | "appxbundle" => NotAProgram::Package,
        "lnk" | "url" | "desktop" => NotAProgram::Shortcut,
        _ => return None,
    })
}

/// The parts that are missing between the numbered ones in `names` (`setup-1.bin` and `setup-3.bin`: `setup-2.bin`).
/// Names whose numbers do not look like a row of parts (more gaps than parts) say nothing.
pub fn missing_parts(names: &[String]) -> Vec<String> {
    // (before the number, after it) -> the numbers, and how many digits they are written with.
    let mut rows: std::collections::BTreeMap<(String, String), (std::collections::BTreeSet<u32>, usize)> = Default::default();
    for name in names {
        let Some((stem, ending)) = name.rsplit_once('.') else { continue };
        let digits = stem.len() - stem.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let (before, number) = stem.split_at(stem.len() - digits);
        let Ok(number) = number.parse::<u32>() else { continue };
        let row = rows.entry((before.to_string(), ending.to_string())).or_insert_with(|| (Default::default(), digits));
        row.0.insert(number);
        row.1 = row.1.min(digits);
    }
    let mut missing = Vec::new();
    for ((before, ending), (numbers, digits)) in rows {
        let (Some(first), Some(last)) = (numbers.first(), numbers.last()) else { continue };
        let expected = (last - first.min(&1)) as usize + 1;
        if numbers.len() < 2 || expected - numbers.len() > numbers.len() {
            continue;
        }
        missing.extend((*first.min(&1)..=*last).filter(|n| !numbers.contains(n)).map(|n| format!("{before}{n:0digits$}.{ending}")));
    }
    missing
}

/// Words in the name of a program that comes with a game and is not the game.
const HELPER_WORDS: &[&str] = &["server", "utility", "config", "settings", "options", "editor", "benchmark", "report", "diagnos", "updater", "patcher", "helper", "service", "console", "cefprocess", "subprocess", "webhelper"];

/// Whether the program `file` is one that comes with a game, by its name.
pub fn is_helper_name(file: &str) -> bool {
    let name = file.to_lowercase().replace(|c: char| !c.is_alphanumeric(), "");
    HELPER_WORDS.iter().any(|w| name.contains(w))
}

/// `programs` (what an installer put in the box of `title`) with the likeliest game first: the one named like its own
/// folder or like the title (or the script a Linux installer writes to start it), then the others as they came, then what
/// is a helper by its name. Only the order changes.
pub fn best_first(mut programs: Vec<String>, title: &str) -> Vec<String> {
    let plain = |s: &str| s.to_lowercase().chars().filter(|c| c.is_alphanumeric()).collect::<String>();
    let title = plain(title);
    programs.sort_by_key(|p| {
        let native = p.starts_with('/');
        let mut parts: Vec<&str> = p.split(if native { '/' } else { '\\' }).collect();
        let file = parts.pop().unwrap_or_default();
        let stem = plain(&if native { linux_stem(file) } else { exe_stem(file) }.unwrap_or_default());
        // (The first part is the drive.)
        if native && matches!(stem.as_str(), "start" | "play" | "launch") {
            0
        } else if !stem.is_empty() && (stem == title || parts.iter().skip(1).any(|folder| plain(folder) == stem)) {
            1
        } else if is_installer_name(file) || is_helper_name(file) {
            3
        } else {
            2
        }
    });
    programs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_game_is_offered_and_what_comes_with_it_is_not() {
        for yes in ["game.exe", "Game.EXE", "pyrogenesis.exe", "Launcher.exe"] {
            assert!(is_program_name(yes), "{yes}");
        }
        for no in ["unins000.exe", "Uninstall.exe", "VC_redist.x64.exe", "UnityCrashHandler64.exe", "dxsetup.exe", "readme.txt", "zts-probe-1.exe"] {
            assert!(!is_program_name(no), "{no}");
        }
        assert!(is_skipped_folder("_CommonRedist") && !is_skipped_folder("bin"));
    }

    /// What comes with every .NET game, and the file checkers that come with a repacked installer, are nothing to play.
    #[test]
    fn dump_writers_and_file_checkers_are_not_offered() {
        for no in ["createdump.exe", "QuickSFV.EXE", "quicksfv_x64.exe", "hashcheck.exe", "7za.exe"] {
            assert!(!is_program_name(no), "{no}");
        }
    }

    /// What a downloaded file is when it is not something to start.
    #[test]
    fn archives_and_unfinished_downloads_are_known_by_their_name() {
        for name in ["Game.zip", "Game.RAR", "game.7z", "game.part01.rar", "game.tar.gz", "game.tgz", "game.tar.zst"] {
            assert_eq!(not_a_program(name), Some(NotAProgram::Archive), "{name}");
        }
        for name in ["Game.iso", "game.BIN.cue", "game.mdf", "game.nrg", "game.img"] {
            assert_eq!(not_a_program(name), Some(NotAProgram::Disc), "{name}");
        }
        for name in ["setup.exe.crdownload", "Game.zip.part", "Game.exe.!qB", "setup-2.bin.!ut", "game.iso.aria2", "x.download", "x.opdownload"] {
            assert_eq!(not_a_program(name), Some(NotAProgram::Unfinished), "{name}");
        }
        assert_eq!(not_a_program("game.torrent"), Some(NotAProgram::Torrent));
        for name in ["game.deb", "game.rpm", "game.flatpakref", "game.apk", "game.dmg", "game.msix", "Game.appx"] {
            assert_eq!(not_a_program(name), Some(NotAProgram::Package), "{name}");
        }
        for name in ["Game.lnk", "Game.url", "game.desktop"] {
            assert_eq!(not_a_program(name), Some(NotAProgram::Shortcut), "{name}");
        }
        for name in ["Game.exe", "game", "game.x86_64", "Game.AppImage", "setup.sh", "data.pak", "part", "setup-1.bin"] {
            assert_eq!(not_a_program(name), None, "{name}");
        }
    }

    /// `setup-1.bin, setup-3.bin`: the second part was not downloaded, and the installer only says so half-way.
    #[test]
    fn a_missing_part_of_an_installer_is_seen_from_the_numbers_of_the_others() {
        let gaps = |names: &[&str]| missing_parts(&names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        assert_eq!(gaps(&["setup-1.bin", "setup-3.bin"]), ["setup-2.bin"]);
        assert_eq!(gaps(&["fg-02.bin", "fg-03.bin", "fg-05.bin"]), ["fg-01.bin", "fg-04.bin"]);
        assert_eq!(gaps(&["data1.cab", "data2.cab", "data1.hdr"]), Vec::<String>::new());
        // One number alone says nothing (a version, a selective part), nor does a big jump.
        assert_eq!(gaps(&["fg-selective-french.bin", "game-1998.bin"]), Vec::<String>::new());
        assert_eq!(gaps(&["map-5.bin", "map-900.bin"]), Vec::<String>::new());
        assert_eq!(gaps(&["setup-0.bin", "setup-1.bin", "setup-2.bin"]), Vec::<String>::new());
    }

    /// Many programs come as an .msi, and older games are started by a script.
    #[test]
    fn windows_starts_more_than_exe_files() {
        for (name, what) in [("Game.exe", WindowsFile::Program), ("Tool-1.2-x64.MSI", WindowsFile::Installer), ("play.bat", WindowsFile::Script), ("run.CMD", WindowsFile::Script)] {
            assert_eq!(windows_file(name), Some(what), "{name}");
        }
        for name in ["game", "exe", "readme.txt", "x.ps1", "x.lnk", "x.dll"] {
            assert_eq!(windows_file(name), None, "{name}");
        }
        assert!(is_installer_name("Tool-1.2-x64.msi") && !is_installer_name("vc_redist.msi"));
        assert_eq!(installed_name("Tool-1.2-x64.msi"), "tool-1-2");
        assert!(is_installer_part("Tool.msi", "Data1.cab") && !is_installer_part("Tool.msi", "Tool.exe") && !is_installer_part("Tool.msi", "Other.msi"));
        // What an installer put in the box: a script or an .msi there is not the game.
        assert!(!is_program_name("play.bat") && !is_program_name("Tool.msi"));
    }

    #[test]
    fn an_installer_is_known_by_its_name() {
        for yes in ["setup.exe", "Setup.EXE", "INSTALL.exe", "autorun.exe", "setup_some_game_1.6.exe", "Some-Game-Setup.exe", "SomeGameInstaller.exe"] {
            assert!(is_installer_name(yes), "{yes}");
        }
        for no in ["game.exe", "unins000.exe", "Uninstall.exe", "setup.bin", "QuickSFV.EXE", "dxwebsetup.exe", "vcredist_setup.exe"] {
            assert!(!is_installer_name(no), "{no}");
        }
    }

    /// Games for Linux come as one big script (GOG: `name_1_2_3_12345.sh`) or a `.run` file that installs them.
    #[test]
    fn a_linux_installer_is_known_by_its_name() {
        for yes in ["game-1.2.run", "Game.RUN", "setup.sh", "install.sh", "INSTALL", "some_game_installer.sh", "some-game-setup.x86_64", "itch-setup", "some_game_1_6_8_72964.sh", "gog_some_game_2.0.0.1.sh"] {
            assert!(is_installer_name(yes), "{yes}");
        }
        for no in ["start.sh", "game.sh", "game.x86_64", "uninstall.sh", "uninstall-Some Game.sh", "setup.bin", "game_1998.sh", "game", "setup.txt", "install.log"] {
            assert!(!is_installer_name(no), "{no}");
        }
        assert_eq!(installed_name("some-game-setup.x86_64"), "some-game");
        assert_eq!(installed_name("some_game_1_6_8_72964.sh"), "some-game-1-6-8-72964");
        assert_eq!(installed_name("install.sh"), "");
        assert!(!is_installer_part("game.run", "game.bin") && !is_installer_part("install.sh", "data.bin"));
    }

    #[test]
    fn what_a_linux_installer_put_in_place_is_offered_with_the_game_first() {
        for yes in ["start.sh", "Game.x86_64", "game", "Game.AppImage", "Game.bin.x86"] {
            assert!(is_linux_program_name(yes), "{yes}");
        }
        for no in ["libfoo.so", "libfoo.so.6", "uninstall-Some Game.sh", "uninstall", "UnityCrashHandler", "xdg-open", "game.dll", "Setup.exe", "data.pak", "chrome-sandbox", "chrome_crashpad_handler", "createdump", "readme.txt", "logo.png"] {
            assert!(!is_linux_program_name(no), "{no}");
        }
        let found = ["/home/zts/GOG Games/Some Game/game/server.x86_64", "/home/zts/GOG Games/Some Game/game/Other.x86_64", "/home/zts/GOG Games/Some Game/game/SomeGame.bin.x86_64", "/home/zts/GOG Games/Some Game/start.sh"];
        assert_eq!(best_first(found.map(str::to_string).to_vec(), "some-game-1-6"), [found[3], found[2], found[1], found[0]]);
    }

    /// The archives an installer unpacks lie next to it. In a folder that holds other things too, only they belong to it.
    #[test]
    fn the_data_files_of_an_installer_are_told_from_its_neighbours() {
        for yes in ["fg-01.bin", "setup-1.bin", "data1.cab", "data1.hdr", "game.msi", "disc.001", "setup.ini", "Setup.dat", "layout.BIN"] {
            assert!(is_installer_part("setup.exe", yes), "{yes}");
        }
        for no in ["setup.exe", "other.exe", "notes.txt", "photo.jpg", "movie.mkv", "archive.zip", "report.pdf", "setup guide.pdf", "Verify BIN files.bat"] {
            assert!(!is_installer_part("setup.exe", no), "{no}");
        }
        // A named installer in a downloads folder takes only the parts that carry its name.
        let gog = "setup_some_game_1.6_(64bit).exe";
        assert!(is_installer_part(gog, "setup_some_game_1.6_(64bit)-1.bin"));
        assert!(!is_installer_part(gog, "setup_other_game_2.0-1.bin"));
        assert!(!is_installer_part(gog, "fg-01.bin"));
        assert!(!is_installer_part("game.exe", "fg-01.bin"), "not an installer");
    }

    fn ordered(title: &str, programs: &[&str]) -> Vec<String> {
        best_first(programs.iter().map(|p| p.to_string()).collect(), title)
    }

    /// The first program is the one the launcher suggests after an installation.
    #[test]
    fn the_game_itself_comes_first() {
        let installed = ["C:\\Games\\Some Game\\Editor.exe", "C:\\Games\\Some Game\\Some Game.exe", "C:\\Games\\Some Game\\GameServer.exe"];
        assert_eq!(ordered("setup", &installed)[0], installed[1], "named like its folder");
        assert_eq!(ordered("some-game", &["C:\\G\\a.exe", "C:\\G\\bin\\SomeGame.exe"])[0], "C:\\G\\bin\\SomeGame.exe", "named like the title");
        // A config tool or a server next to the game is not the game; nothing is lost from the list.
        let more = ordered("x", &["C:\\G\\Config.exe", "C:\\G\\G.Server.exe", "C:\\G\\setup.exe", "C:\\G\\bin\\play.exe"]);
        assert_eq!(more[0], "C:\\G\\bin\\play.exe");
        assert_eq!(more.len(), 4);
        // With nothing to tell them apart the order stays: nearest to the drive root first.
        let same = ["C:\\G\\a.exe", "C:\\G\\b.exe", "C:\\G\\deep\\c.exe"];
        assert_eq!(ordered("x", &same), same);
        assert_eq!(ordered("مرحبا", &same), same, "a title without latin letters matches nothing by accident");
    }
}
