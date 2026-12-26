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
    windows_file(name) == Some(WindowsFile::Program) && !SKIPPED_STARTS.iter().any(|s| n.starts_with(s)) && !SKIPPED_PARTS.iter().any(|s| n.contains(s))
}

/// Whether a script called `name` looks after an app instead of starting it.
pub(crate) fn cleans_up(name: &str) -> bool {
    let name = name.to_lowercase();
    ["uninstall", "remove", "delete", "clean", "verify", "check", "backup", "redist", "driver", "directx"].iter().any(|w| name.contains(w))
}

/// Whether a file called `name` that an installer put in the box may be what starts the app: a program, or a script like
/// `Play Game.bat`.
pub fn is_offered(name: &str) -> bool {
    is_program_name(name) || windows_file(name) == Some(WindowsFile::Script) && !cleans_up(name)
}

/// Whether a folder called `name` is left out wherever it is.
pub fn is_skipped_folder(name: &str) -> bool {
    SKIPPED_FOLDERS.contains(&name.to_lowercase().as_str())
}

/// The part of a program's name before its `.exe`, in lower case.
fn exe_stem(name: &str) -> Option<String> {
    (windows_file(name) == Some(WindowsFile::Program)).then(|| name[..name.len() - 4].to_lowercase())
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

/// What a file called `name` (or at this path) is to Windows, or `None` for one that cannot be started.
pub fn windows_file(name: &str) -> Option<WindowsFile> {
    let (stem, ending) = name.rsplit(['/', '\\']).next()?.rsplit_once('.')?;
    match ending.to_lowercase().as_str() {
        "exe" => Some(WindowsFile::Program),
        // A program for DOS has a short name; `www.site.com` is what a download came from.
        "com" if (1..=8).contains(&stem.len()) && !stem.contains('.') => Some(WindowsFile::Program),
        "msi" => Some(WindowsFile::Installer),
        "bat" | "cmd" => Some(WindowsFile::Script),
        _ => None,
    }
}

/// Whether the file `name` holds entries for the registry of Windows (`fix.reg`). Play cannot start it; it can be imported
/// into the registry of the app's sandbox, once.
pub fn is_registry_file(name: &str) -> bool {
    name.to_lowercase().rsplit_once('.').is_some_and(|(_, ending)| ending == "reg")
}

/// Whether `zts run --once` can do something with a file called `name` on Windows.
pub fn runs_once(name: &str) -> bool {
    windows_file(name).is_some() || is_registry_file(name)
}

/// `typed`, the path of a program inside an app's folder, as zts stores it. Windows writes `\\` between folders, and
/// shells complete a name to `.\\game.exe` or `./game`.
pub fn inside(typed: &str, kind: crate::profile::AppKind) -> String {
    let path = if kind == crate::profile::AppKind::Windows { typed.replace('\\', "/") } else { typed.to_string() };
    path.strip_prefix("./").map(str::to_string).unwrap_or(path)
}

/// Whether `program` names a place in an app's box (`C:\\Games\\game.exe`, `/home/player/game`), and not one of its added files.
pub fn is_in_the_box(program: &str) -> bool {
    let b = program.as_bytes();
    program.starts_with(['/', '\\']) || (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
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

/// Whether another program of a Linux system opens a file called `name` as an app: Java, or LÖVE for games made with it.
pub fn is_opened_by_a_program(name: &str) -> bool {
    let name = name.to_lowercase();
    name.ends_with(".jar") || name.ends_with(".love")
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
        Some(WindowsFile::Script) => is_installing_script(name),
        None => is_linux_installer_name(name),
    }
}

/// `setup.bat`, `install game.cmd`, `Extract_me.bat`; not one that sets up something else than the app.
fn is_installing_script(name: &str) -> bool {
    let name = name.to_lowercase();
    let stem = name.rsplit_once('.').map_or(name.as_str(), |(stem, _)| stem);
    let word = |w: &str| matches!(w, "setup" | "install" | "installer" | "unpack" | "extract");
    let other = ["redist", "directx", "driver", "dotnet", "service"];
    stem.split(|c: char| !c.is_alphanumeric()).any(word) && !other.iter().any(|o| stem.contains(o))
}

/// Whether starting the file `name` sets something up: an installer, an uninstaller, or the setup of a runtime.
pub fn sets_something_up(name: &str) -> bool {
    match windows_file(name) {
        Some(WindowsFile::Program) => is_installer_name(name) || !is_program_name(name),
        Some(WindowsFile::Installer) => true,
        _ => is_installer_name(name) || is_registry_file(name),
    }
}

/// What is left of an installer's name without the words that only say what it is: nothing for `setup.exe`.
pub fn installed_name(installer: &str) -> String {
    let stem = exe_stem(installer)
        .or_else(|| installer.to_lowercase().strip_suffix(".msi").map(str::to_string))
        .or_else(|| linux_stem(installer))
        .or_else(|| windows_file(installer).map(|_| installer[..installer.len() - 4].to_lowercase()))
        .unwrap_or_else(|| installer.to_lowercase());
    stem.split(|c: char| !c.is_alphanumeric()).filter(|w| !matches!(*w, "" | "setup" | "install" | "installer" | "autorun" | "unpack" | "extract" | "x64" | "x86" | "64" | "32" | "64bit" | "32bit" | "win" | "windows" | "linux" | "gog")).collect::<Vec<_>>().join("-")
}

/// Kinds of file an installer unpacks (its archives), by their ending.
const PART_ENDINGS: &[&str] = &["bin", "cab", "hdr", "inx", "msi", "mst", "msp", "arc", "doi"];

/// Whether the file `name` next to the installer `exe` is one of its data files. An installer with a name of its own
/// (`setup_some_game.exe`) has only the parts that start with that name; for a plain `setup.exe` every archive counts.
pub fn is_installer_part(exe: &str, name: &str) -> bool {
    // (An installer for Linux is one file, and what a script unpacks is known to nobody else.)
    if !is_installer_name(exe) || matches!(windows_file(exe), None | Some(WindowsFile::Script)) {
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

impl NotAProgram {
    /// What to do instead of adding it (on `windows`, or on Linux).
    pub fn instead(self, windows: bool) -> &'static str {
        match self {
            NotAProgram::Archive if windows => "zts cannot unpack this kind of archive. Extract it first (7-Zip can open most of them), then add the extracted folder.",
            NotAProgram::Archive => "zts cannot unpack this kind of archive. Extract it first, then add the extracted folder.",
            NotAProgram::Disc if windows => "This is a disc image of a kind that zts cannot open. If Windows opens it as a drive with a double-click, add the setup.exe on that drive.",
            NotAProgram::Disc => "This is a disc image of a kind that zts cannot open. Extract it first, then add the extracted folder.",
            NotAProgram::Unfinished => "This download is not finished. Wait until it is complete, or download it again.",
            NotAProgram::Torrent => "This is only the torrent file. Download the app with it first, then add what was downloaded.",
            NotAProgram::Package if windows => "zts cannot open this kind of package. Look for a version of the app that comes as an .exe file.",
            NotAProgram::Package => "zts cannot open this kind of package. Look for a version of the app that comes as an AppImage or an archive, or for its Windows .exe file.",
            NotAProgram::Shortcut if windows => "This is only a shortcut to an app. Right-click it, choose Open file location, and add the app's .exe file from there, or its whole folder.",
            NotAProgram::Shortcut => "This is only a shortcut to an app. Add the app's own file, or its whole folder.",
        }
    }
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
    HELPER_WORDS.iter().any(|w| name.contains(w)) || is_unpacker(file) || exe_stem(file).is_some_and(|stem| DOS_HELPERS.contains(&stem.as_str()))
}

/// What comes with a DOS game: programs that give it more memory, and the one that asks for the sound card.
const DOS_HELPERS: &[&str] = &["dos4gw", "dos32a", "cwsdpmi", "cwsdpr0", "pmodew", "rtm", "32rtm", "dpmi16bi", "emm386", "setsound", "sndsetup", "univbe"];

/// Programs that a script of an installer unpacks and patches with, without the number at the end of their names.
const UNPACKERS: &[&str] = &["7z", "7za", "7zr", "rar", "unrar", "winrar", "zip", "unzip", "arc", "unarc", "freearc", "xdelta", "bspatch", "hpatchz", "jptch", "precomp", "srep", "xtool", "lzma", "zstd", "oggdec", "flac", "quickbms", "hjsplit"];

/// Whether the program `file` only unpacks what lies next to it, by its name (`arc.exe`, `xdelta3.exe`).
pub fn is_unpacker(file: &str) -> bool {
    exe_stem(file).is_some_and(|stem| UNPACKERS.contains(&stem.trim_end_matches(|c: char| c.is_ascii_digit())))
}

/// `programs` (what an installer put in the box of `title`) with the likeliest game first: the one named like its own
/// folder or like the title (or the script a Linux installer writes to start it), then the others as they came, then what
/// is a helper by its name or a script. Only the order changes.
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
        } else if is_installer_name(file) || is_helper_name(file) || windows_file(file) == Some(WindowsFile::Script) {
            3
        } else {
            2
        }
    });
    programs
}

/// `line` cut at its spaces, but for what is between quotation marks. A backslash is a letter: Windows' paths have them.
pub fn words(line: &str) -> crate::Result<Vec<String>> {
    let (mut all, mut word, mut quote) = (Vec::new(), None::<String>, None);
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            None if c.is_whitespace() => all.extend(word.take()),
            _ => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err(crate::ZtsError::Usage(format!("a quotation mark is missing in {}", crate::quoted(line))));
    }
    all.extend(word);
    Ok(all)
}

/// `args` as they are typed on one line: [`words`] takes it apart again.
pub fn as_typed(args: &[String]) -> String {
    let piece = |text: &str| if text.contains('"') { format!("'{text}'") } else { format!("\"{text}\"") };
    let quoted = |arg: &String| match arg {
        arg if !arg.is_empty() && !arg.contains(|c: char| c.is_whitespace() || c == '"' || c == '\'') => arg.clone(),
        // (One with both kinds of quotation marks is put together from pieces.)
        arg if arg.contains('"') && arg.contains('\'') => arg.split_inclusive('"').map(|part| part.strip_suffix('"').map_or_else(|| piece(part), |before| format!("{}'\"'", piece(before)))).collect(),
        arg => piece(arg),
    };
    args.iter().map(quoted).collect::<Vec<_>>().join(" ")
}

/// How many running programs are named.
const MAX_NAMED: usize = 20;
/// What makes an app run on Linux, by its name.
const MACHINERY: &[&str] = &["bwrap", "zts", "zts-init", "wine", "wine64", "wine-preloader", "wine64-preloader", "wineserver", "gamescope", "gamescope-wl", "gamescopereaper", "xwayland", "pw-cat", "pacat", "sh", "bash", "dash", "env"];
/// Parts of Windows (and of Wine) that are started next to every app, by their name in `C:\Windows\System32`.
const WINDOWS_SERVICES: &[&str] =
    &["services", "winedevice", "plugplay", "svchost", "rpcss", "explorer", "conhost", "start", "wineboot", "winemenubuilder", "tabtip", "dllhost", "ctfmon", "winedbg", "taskhostw"];

/// The programs among `processes` (each with its command line, the program first), each once: without what makes them
/// run (Wine and Sandboxie, their services, the shell a start script needs).
pub fn names_of_running(processes: impl IntoIterator<Item = Vec<String>>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in processes {
        let Some(name) = name_of_running(&line) else { continue };
        if names.len() < MAX_NAMED && !names.iter().any(|n| n.eq_ignore_ascii_case(&name)) {
            names.push(name);
        }
    }
    names
}

fn name_of_running(line: &[String]) -> Option<String> {
    let last = |path: &str| path.rsplit(['/', '\\']).next().unwrap_or_default().to_string();
    let path = line.first()?;
    let mut name = last(path);
    if matches!(name.as_str(), "sh" | "bash" | "dash") {
        name = last(line.get(1).filter(|script| !script.starts_with('-'))?);
    }
    let (low, folder) = (name.to_lowercase(), path[..path.len() - last(path).len()].to_lowercase());
    let service = low.strip_suffix(".exe").is_some_and(|stem| WINDOWS_SERVICES.contains(&stem)) && matches!(folder.as_str(), "c:\\windows\\system32\\" | "c:\\windows\\syswow64\\" | "c:\\windows\\");
    let sandboxie = (folder.ends_with("\\sandboxie-plus\\") || folder.ends_with("\\sandboxie\\")) && (low.starts_with("sandboxie") || low == "start.exe");
    let sandbox = folder == "/run/zts/" || sandboxie || low.starts_with("zts-probe");
    let service = service || (low == "rundll32.exe" && line.get(1).is_some_and(|what| what == "setupapi,InstallHinfSection"));
    let name = crate::report::plain(&name);
    (!name.is_empty() && !service && !sandbox && !MACHINERY.contains(&low.as_str())).then_some(name)
}

/// The one of `programs` (whole paths) that `typed` is the end of: `update.exe`, or `Game\update.exe` where there are
/// two. `None`: there is none, so `typed` is taken as it is.
pub fn by_name(programs: &[String], typed: &str) -> crate::Result<Option<String>> {
    let plain = |path: &str| path.replace('\\', "/");
    let typed = plain(typed);
    let ends_so = |path: &str, wanted: &str| path.strip_suffix(wanted).is_some_and(|before| before.is_empty() || before.ends_with('/'));
    if typed.is_empty() || programs.iter().any(|p| plain(p) == typed) {
        return Ok(None);
    }
    let mut found: Vec<&String> = programs.iter().filter(|p| ends_so(&plain(p), &typed)).collect();
    if found.is_empty() {
        found = programs.iter().filter(|p| ends_so(&plain(p).to_lowercase(), &typed.to_lowercase())).collect();
    }
    match found[..] {
        [] => Ok(None),
        [one] => Ok(Some(one.clone())),
        _ => Err(crate::ZtsError::Usage(format!("there is more than one {typed}; take one of these:\n{}", found.iter().map(|p| format!("  {p}")).collect::<Vec<_>>().join("\n")))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_found_by_the_end_of_its_path() {
        let all = ["C:\\Games\\G\\Game.exe", "C:\\Games\\G\\bin\\update.exe", "Z:\\app\\b\\t9.exe", "tools/patch.exe", "old/tools/patch.exe", "bin/start", "bin/Start"].map(String::from);
        let one = |typed: &str| by_name(&all, typed).unwrap();
        assert_eq!(one("t9.exe").as_deref(), Some("Z:\\app\\b\\t9.exe"));
        assert_eq!(one("BIN/Update.exe").as_deref(), Some("C:\\Games\\G\\bin\\update.exe"));
        assert_eq!(one("old\\tools\\patch.exe"), None, "that is the whole path already");
        assert_eq!(one("Start").as_deref(), Some("bin/Start"), "as it was typed, before any other spelling");
        for none in ["pdate.exe", "gone.exe", "", "C:\\Games\\H\\Game.exe"] {
            assert_eq!(one(none), None, "{none}");
        }
        assert_eq!(one("tools/patch.exe"), None, "a whole path is meant as such, though another one ends like it");
        let e = by_name(&all, "patch.exe").unwrap_err().to_string();
        assert!(e.contains("  tools/patch.exe\n  old/tools/patch.exe"), "{e}");
    }

    /// The names are for someone who wonders what is still going on in there: the programs, without what makes them run.
    #[test]
    fn the_running_programs_are_named_without_what_makes_them_run() {
        let names = |processes: &[&[&str]]| names_of_running(processes.iter().map(|p| p.iter().map(|a| a.to_string()).collect()));
        let wine: &[&[&str]] = &[
            &["/usr/bin/bwrap", "--unshare-user"],
            &["/run/zts/init", "--ctl", "/run/zts/ctl.sock"],
            &["/usr/lib/wine/../../bin/wineserver"],
            &["C:\\windows\\system32\\services.exe"],
            &["C:\\windows\\system32\\explorer.exe", "/desktop"],
            &["C:\\windows\\system32\\winedevice.exe"],
            // Wine setting itself up.
            &["C:\\windows\\syswow64\\rundll32.exe", "setupapi,InstallHinfSection", "Wow64Install", "128"],
            &["Z:\\app\\setup.exe", "/VERYSILENT"],
            &["C:\\users\\player\\Temp\\is-1.tmp\\setup.tmp", "/SL5=..."],
            &["C:\\Games\\Space Valley\\svhelper.exe", "run"],
            &["C:\\Games\\Space Valley\\SVHelper.exe"],
        ];
        assert_eq!(names(wine), ["setup.exe", "setup.tmp", "svhelper.exe"]);
        let native: &[&[&str]] = &[&["/bin/sh", "./start.sh"], &["/app/game.x86_64", "-windowed"], &["sh", "-c", "sleep 1"], &["/usr/bin/gamescope"], &["Xwayland", ":1"], &["/usr/bin/pw-cat"], &[]];
        assert_eq!(names(native), ["start.sh", "game.x86_64"]);
        let windows: &[&[&str]] = &[
            &["C:\\Program Files\\Sandboxie-Plus\\SandboxieRpcSs.exe"],
            &["C:\\Program Files\\Sandboxie-Plus\\SandboxieDcomLaunch.exe"],
            &["C:\\Windows\\System32\\conhost.exe"],
            &["C:\\Windows\\System32\\cmd.exe"],
            // What only calls itself like a part of Windows is named.
            &["C:\\Games\\x\\svchost.exe"],
        ];
        assert_eq!(names(windows), ["cmd.exe", "svchost.exe"]);
    }

    /// A program writes its own command line, and the names end up in a terminal.
    #[test]
    fn a_running_program_cannot_write_into_the_terminal_with_its_name() {
        let name = names_of_running([vec!["/app/ga\x1b[2Jme".to_string()]]);
        assert_eq!(name, ["ga[2Jme"]);
        assert_eq!(names_of_running((0..500).map(|i| vec![format!("/app/{i}")])).len(), MAX_NAMED);
    }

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
        // What a DOS game brings along to use more memory is not the game.
        for helper in ["DOS4GW.EXE", "cwsdpmi.exe", "RTM.EXE", "32rtm.exe", "SETSOUND.EXE"] {
            assert!(is_helper_name(helper), "{helper}");
        }
        assert!(!is_helper_name("tyrian2.exe") && !is_helper_name("rtmaster.exe"));
        // DOS games; and what downloads have in them that only looks like one.
        for path in ["GAME.COM", "My Old Game v1.2/GAME.COM", "C:\\My Old Games\\GAME.COM"] {
            assert_eq!(windows_file(path), Some(WindowsFile::Program), "{path}");
        }
        assert!(is_program_name("START.COM") && is_installer_name("INSTALL.COM"));
        for name in ["game", "exe", "readme.txt", "x.ps1", "x.lnk", "x.dll", "www.site.com", "free-games.com", ".com"] {
            assert_eq!(windows_file(name), None, "{name}");
        }
        assert!(is_installer_name("Tool-1.2-x64.msi") && !is_installer_name("vc_redist.msi"));
        assert_eq!(installed_name("Tool-1.2-x64.msi"), "tool-1-2");
        assert!(is_installer_part("Tool.msi", "Data1.cab") && !is_installer_part("Tool.msi", "Tool.exe") && !is_installer_part("Tool.msi", "Other.msi"));
        // What an installer put in the box: a script or an .msi there is not the game.
        assert!(!is_program_name("play.bat") && !is_program_name("Tool.msi"));
        // Entries for the registry are no program, and zts can import them.
        assert!(windows_file("fix.reg").is_none() && is_registry_file("My Fix.REG") && !is_registry_file("reg") && !is_registry_file("fix.reg.txt"));
        assert!(runs_once("fix.reg") && runs_once("a.bat") && !runs_once("a.txt"));
        assert!(sets_something_up("fix.reg"), "it may name a program to start with Windows");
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

    /// Small repacks unpack themselves with a script.
    #[test]
    fn a_script_that_installs_is_known_by_its_name() {
        for yes in ["setup.bat", "Install.cmd", "install game.bat", "1-Setup.BAT", "UNPACK.bat", "Extract_me.bat", "Game Installer.cmd"] {
            assert!(is_installer_name(yes), "{yes}");
        }
        for no in ["play.bat", "uninstall.bat", "Verify BIN files.bat", "install_vcredist.bat", "install directx.cmd", "setup driver.bat", "installed.bat"] {
            assert!(!is_installer_name(no), "{no}");
        }
        assert_eq!(installed_name("setup.bat"), "");
        assert_eq!(installed_name("install some game.cmd"), "some-game");
        // What it unpacks is known to nobody but the script.
        assert!(!is_installer_part("setup.bat", "data.bin") && !is_installer_part("setup.bat", "data1.cab"));
        for yes in ["arc.exe", "UnRAR.exe", "7z.exe", "xdelta3.exe", "srep64.exe"] {
            assert!(is_unpacker(yes) && is_helper_name(yes), "{yes}");
        }
        for no in ["Arcade.exe", "arc.dll", "game.exe", "rarity.exe"] {
            assert!(!is_unpacker(no), "{no}");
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

    #[test]
    fn a_script_from_an_installer_is_offered_after_the_programs() {
        assert!(is_offered("Game.exe") && is_offered("Play Game.bat") && is_offered("run.CMD"));
        assert!(!is_offered("unins000.exe") && !is_offered("Uninstall.bat") && !is_offered("notes.txt") && !is_offered("runtime.msi"));
        assert_eq!(ordered("other", &["C:\\Games\\G\\G.bat", "C:\\Games\\G\\engine.exe"])[0], "C:\\Games\\G\\engine.exe");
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

    #[test]
    fn options_are_split_like_a_command_line_and_backslashes_are_letters() {
        let words = |line: &str| words(line).unwrap();
        assert_eq!(words("  -windowed   -w 1280 "), ["-windowed", "-w", "1280"]);
        assert_eq!(words(r#"-config "C:\My Games\a.ini" -name='a "b"' "" "#), ["-config", r"C:\My Games\a.ini", r#"-name=a "b""#, ""]);
        assert!(words("").is_empty());
        assert!(super::words("-name \"a").unwrap_err().to_string().contains("quotation mark"));
    }

    #[test]
    fn options_are_shown_the_way_they_can_be_typed_again() {
        let args = ["-windowed", "two words", "", "it's", "a \"b\" c", "both ' and \"", "\"'", "-path=C:\\Games\\"].map(String::from);
        assert_eq!(words(&as_typed(&args)).unwrap(), args, "{}", as_typed(&args));
        assert_eq!(as_typed(&args[..2]), "-windowed \"two words\"");
    }
}
