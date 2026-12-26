//! Why a Windows program did not start: which of the `.dll` files it names are not there, and which setup brings them.
//!
//! Windows says "a .dll is missing" with a number (0xC0000135), and often in a window that names one file and no way
//! out. Most games need a runtime of Microsoft's that this PC may not have, and most bring its setup along in a folder
//! that nobody looks into (`_CommonRedist`).

use std::collections::{BTreeSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::preflight::read_pe_image;
use crate::report::plain;

/// Where Windows finds a `.dll` that a program names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// Next to the program: what it needs itself is looked at too.
    WithTheApp(PathBuf),
    InWindows,
    Nowhere,
}

/// What a program cannot start without.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Missing {
    /// The files that are nowhere.
    pub dlls: Vec<String>,
    /// Files next to the program that are made for the other kind of program (32-bit, 64-bit).
    pub other_kind: Vec<String>,
    /// Whether the program is a 64-bit one.
    pub is_64: bool,
}

/// How many files one look reads.
const MAX_IMAGES: usize = 200;
/// The largest file it reads; Windows' own loader has no such limit, a look after a crash does.
const MAX_IMAGE: u64 = 256 * 1024 * 1024;

/// A Windows program or library: its kind, and the libraries Windows loads before it starts.
fn image(path: &Path) -> Option<(bool, Vec<String>)> {
    let len = std::fs::metadata(path).ok().filter(|m| m.is_file() && m.len() <= MAX_IMAGE)?.len();
    let bytes = read_pe_image(path, len).ok()??;
    let mut opts = goblin::pe::options::ParseOptions::default().with_parse_resources(false);
    opts.parse_attribute_certificates = false;
    let pe = goblin::pe::PE::parse_with_opts(&bytes, &opts)
        .or_else(|_| goblin::pe::PE::parse_with_opts(&bytes, &opts.with_parse_mode(goblin::options::ParseMode::Permissive)))
        .ok()?;
    Some((pe.is_64, pe.libraries.iter().map(|l| l.to_string()).collect()))
}

/// What `program` cannot start without. `find` says where Windows would find a file by its name (in lower case), for a
/// 64-bit program (`true`) or a 32-bit one: each has a system folder of its own.
pub fn missing(program: &Path, find: &mut dyn FnMut(&str, bool) -> Found) -> Missing {
    let Some((is_64, first)) = image(program) else { return Missing::default() };
    let mut out = Missing::default();
    let mut perhaps = Vec::new();
    let mut seen = BTreeSet::new();
    let mut queue: VecDeque<String> = first.into();
    let mut read = 1;
    while let Some(dll) = queue.pop_front() {
        let name = dll.to_ascii_lowercase();
        // (Windows makes the api-ms-… names up itself.)
        if name.starts_with("api-ms-") || name.starts_with("ext-ms-") || name.contains(['\\', '/', ':']) || !seen.insert(name.clone()) {
            continue;
        }
        match find(&name, is_64) {
            Found::InWindows => {}
            Found::Nowhere if in_a_folder_of_its_own(&name) => perhaps.push(dll),
            Found::Nowhere => out.dlls.push(dll),
            Found::WithTheApp(path) => {
                if read == MAX_IMAGES {
                    continue;
                }
                read += 1;
                match image(&path) {
                    Some((kind, needs)) if kind == is_64 => queue.extend(needs),
                    Some(_) => out.other_kind.push(dll),
                    None => {}
                }
            }
        }
    }
    if out.dlls.is_empty() && out.other_kind.is_empty() {
        out.dlls = perhaps;
    }
    out.is_64 = is_64 && out != Missing::default();
    out
}

/// [`Missing`] of a `program` whose loader said itself that `dlls` are not there.
pub fn named(program: &Path, dlls: Vec<String>) -> Missing {
    Missing { is_64: is_64(program).unwrap_or_default(), dlls, other_kind: Vec::new() }
}

/// Visual C++ 2005 and 2008: Windows keeps them side by side, where only the manifest of a program leads to.
fn in_a_folder_of_its_own(dll: &str) -> bool {
    matches!(runtime(dll), Some(Runtime { setup: Setup::VisualC(&["2005"] | &["2008"]), .. }))
}

/// Something a game expects on the PC and that has a setup of its own.
struct Runtime {
    name: &'static str,
    setup: Setup,
}

#[derive(PartialEq)]
enum Setup {
    /// Microsoft's Visual C++ of one of these years; there is one per kind of program.
    VisualC(&'static [&'static str]),
    /// The setup's file name starts with one of these.
    File(&'static [&'static str]),
    /// A part of Windows that some editions leave out.
    Feature,
    /// Not offered any more.
    None,
}

fn runtime(dll: &str) -> Option<Runtime> {
    const VISUAL_C: &[(&str, &str, &[&str])] = &[
        ("140", "Microsoft Visual C++ Redistributable 2015-2022", &["2022", "2019", "2017", "2015"]),
        ("120", "Microsoft Visual C++ Redistributable 2013", &["2013"]),
        ("110", "Microsoft Visual C++ Redistributable 2012", &["2012"]),
        ("100", "Microsoft Visual C++ Redistributable 2010", &["2010"]),
        ("90", "Microsoft Visual C++ Redistributable 2008", &["2008"]),
        ("80", "Microsoft Visual C++ Redistributable 2005", &["2005"]),
    ];
    let dll = dll.to_ascii_lowercase();
    let stem = dll.strip_suffix(".dll")?;
    let starts = |with: &[&str]| with.iter().any(|w| stem.starts_with(w));
    for part in ["vcruntime", "msvcp", "msvcr", "concrt", "vcomp", "vccorlib", "vcamp", "mfcm", "mfc"] {
        if let Some((_, name, years)) = stem.strip_prefix(part).and_then(|version| VISUAL_C.iter().find(|(number, ..)| version.starts_with(number))) {
            return Some(Runtime { name, setup: Setup::VisualC(years) });
        }
    }
    if starts(&["d3dx9_", "d3dx10_", "d3dx11_", "d3dcompiler_", "d3dcsx_", "xinput1_", "xapofx1_", "x3daudio1_", "xactengine", "xaudio2_"]) {
        return Some(Runtime { name: "Microsoft DirectX End-User Runtimes (June 2010)", setup: Setup::File(&["dxsetup", "dxwebsetup", "directx"]) });
    }
    if starts(&["physx", "nxcooking"]) {
        return Some(Runtime { name: "NVIDIA PhysX System Software", setup: Setup::File(&["physx"]) });
    }
    match stem {
        "openal32" | "wrap_oal" => Some(Runtime { name: "OpenAL", setup: Setup::File(&["oalinst", "openal"]) }),
        "mf" | "mfplat" | "mfreadwrite" | "mfplay" | "mfcore" | "wmvcore" | "wmasf" | "evr" | "msdmo" => {
            Some(Runtime { name: "the Media Feature Pack of Windows (editions with an N in their name come without it: Settings, Optional features)", setup: Setup::Feature })
        }
        "xlive" => Some(Runtime { name: "Games for Windows - LIVE, which Microsoft does not offer any more", setup: Setup::None }),
        _ => None,
    }
}

/// The file name in `path`, for a comparison.
fn file_name(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or_default().to_lowercase()
}

/// The setup among the files an app brought whose name starts with one of `starts`.
pub(crate) fn setup_among<'a>(brought: &'a [String], starts: &[&str]) -> Option<&'a String> {
    brought.iter().find(|path| starts.iter().any(|start| file_name(path).starts_with(start)))
}

/// What goes on "The app needs …": how that gets to it. `setup`: the app brings it along; `from`: the website it is
/// otherwise to be had from.
pub(crate) fn how_to_get(setup: Option<&String>, from: &str, on_windows: bool) -> String {
    match setup {
        Some(setup) => format!(", and brings its setup along: press Programs, choose {setup}, and press Run it once to install it"),
        None if on_windows => format!(": install that on this PC from {from}"),
        // (Wine has no place of its own for all apps: a setup works for the app it is started in.)
        None => format!(": get its setup from {from}, put it into the app with Add files, and run it there once"),
    }
}

/// Whether the program at `path` is a 64-bit one. `None`: it is no Windows program.
pub fn is_64(path: &Path) -> Option<bool> {
    image(path).map(|(is_64, _)| is_64)
}

impl Setup {
    /// The file among `brought` that is this setup, for a 64-bit program or a 32-bit one.
    fn among<'a>(&self, brought: &'a [String], is_64: bool) -> Option<&'a String> {
        match self {
            Setup::File(starts) => setup_among(brought, starts),
            Setup::VisualC(years) => brought.iter().find(|p| {
                let (file, path) = (file_name(p), p.to_lowercase());
                let kind = if is_64 { ["x64", "amd64"] } else { ["x86", "32"] };
                let newest = file.starts_with("vc_redist") && years.contains(&"2022");
                (file.starts_with("vc") && file.contains("redist")) && kind.iter().any(|k| file.contains(k)) && (newest || years.iter().any(|y| path.contains(y)))
            }),
            Setup::Feature | Setup::None => None,
        }
    }
}

/// `a.dll is missing`, `a.dll and b.dll are missing`.
pub(crate) fn are_missing(names: &[String]) -> String {
    format!("{} {} missing", list(names), if names.len() == 1 { "is" } else { "are" })
}

/// `a`, `a and b`, `a, b and c`, `a, b, c and 4 more`.
fn list(names: &[String]) -> String {
    const NAMED: usize = 3;
    let mut parts: Vec<String> = names.iter().take(NAMED).map(|n| plain(n)).collect();
    if names.len() > NAMED {
        parts.push(format!("{} more", names.len() - NAMED));
    }
    match parts.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, others)) => format!("{} and {last}", others.join(", ")),
        None => String::new(),
    }
}

/// Why the program did not start and what helps, for its user. `brought` are the files of the app that Windows can start
/// (relative to its folder): the setup of a runtime may be among them. `None`: nothing is missing.
pub fn why(missing: &Missing, brought: &[String]) -> Option<String> {
    told(missing, brought, cfg!(windows))
}

fn told(missing: &Missing, brought: &[String], on_windows: bool) -> Option<String> {
    let bits = |is_64: bool| if is_64 { "64-bit" } else { "32-bit" };
    if missing.dlls.is_empty() {
        let first = missing.other_kind.first()?;
        return Some(format!(
            "{} next to the program is made for {} programs and this one is {}: the app's files do not fit together",
            plain(first),
            bits(!missing.is_64),
            bits(missing.is_64)
        ));
    }
    let what = are_missing(&missing.dlls);
    // One setup at a time: the first runtime that is needed. Without it the next start tells about the rest.
    let Some(runtime) = missing.dlls.iter().find_map(|dll| runtime(dll)) else {
        return Some(format!("{what}: the app's own files are not complete. An antivirus may have taken it away, or the download was cut off"));
    };
    let name = match runtime.setup {
        Setup::VisualC(_) => format!("{} ({})", runtime.name, bits(missing.is_64)),
        _ => runtime.name.to_string(),
    };
    Some(match (&runtime.setup, runtime.setup.among(brought, missing.is_64)) {
        (Setup::Feature | Setup::None, None) => format!("{what}. The app needs {name}"),
        (_, setup) => {
            let from = if name.starts_with("Microsoft") { "microsoft.com" } else { "its maker's website" };
            format!("{what}. The app needs {name}{}", how_to_get(setup, from, on_windows))
        }
    })
}

/// The files among `names` (relative to `root`) that are drivers for Windows itself, by what is in them: a `.sys` can be
/// any other file of a game too.
pub fn drivers<'a>(root: &Path, names: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    names.into_iter().filter(|name| is_driver(&root.join(name))).map(str::to_string).collect()
}

/// Whether `path` is a `.sys` that runs inside Windows itself (its header asks for the "native" subsystem).
pub(crate) fn is_driver(path: &Path) -> bool {
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("sys")) {
        return false;
    }
    let mut head = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(4096).read_to_end(&mut head));
    let at = |from: usize, len: usize| from.checked_add(len).and_then(|to| head.get(from..to));
    let pe = at(0x3c, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    read.is_ok() && head.starts_with(b"MZ") && pe.is_some_and(|pe| at(pe, 4) == Some(b"PE\0\0") && at(pe.saturating_add(24 + 68), 2) == Some(&[1, 0]))
}

/// What to say about [`drivers`] that an app brings.
pub fn driver_note(drivers: &[String]) -> Option<String> {
    let (first, rest) = drivers.split_first()?;
    let are = if rest.is_empty() { format!("{} is a driver", plain(first)) } else { format!("{} are drivers", list(drivers)) };
    Some(format!("{are} for Windows itself. That works in no sandbox, and a driver that is loaded can do anything on the PC: never start it outside zts, whatever a readme says. If the app needs it, get another version of the app"))
}

/// What the app expects that no sandbox without the internet can give it, by the names of the files it brings. `None`:
/// nothing of the kind is known.
pub fn outside<'a>(files: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let (mut anti_cheat, mut launcher, mut steam) = (None, None, false);
    for path in files {
        let path = path.to_lowercase().replace('\\', "/");
        let mut parts = path.rsplit('/');
        let file = parts.next().unwrap_or_default();
        let in_folder = |name: &str| parts.clone().any(|p| p == name);
        anti_cheat = anti_cheat.or(match file {
            f if f.starts_with("easyanticheat") || f == "start_protected_game.exe" || in_folder("easyanticheat") => Some("Easy Anti-Cheat"),
            f if f.starts_with("beservice") || in_folder("battleye") => Some("BattlEye"),
            f if f.starts_with("eaanticheat") => Some("EA anticheat"),
            f if f.starts_with("denuvo-anti-cheat") => Some("Denuvo Anti-Cheat"),
            f if f.starts_with("mhyprot") => Some("the maker's anti-cheat"),
            f if f == "gameguard.des" || in_folder("gameguard") => Some("GameGuard"),
            f if f == "x3.xem" || in_folder("xigncode") => Some("XIGNCODE"),
            f if f.starts_with("ace-base") || in_folder("anticheatexpert") => Some("Anti-Cheat Expert"),
            _ => None,
        });
        launcher = launcher.or(match file {
            f if f.starts_with("uplay_r") || f.starts_with("upc_r") || f.starts_with("ubisoftconnect") => Some("Ubisoft Connect"),
            f if f == "socialclub.dll" || f.starts_with("rockstar-games-launcher") => Some("the Rockstar Games Launcher"),
            "ealink.exe" | "eadesktop.exe" | "originthinsetup.exe" => Some("the EA app"),
            _ => None,
        });
        steam |= matches!(file, "steam_api.dll" | "steam_api64.dll" | "libsteam_api.so");
    }
    if let Some(name) = anti_cheat {
        return Some(format!("it uses {name}, which needs the internet and a driver of its own in the system; a sandbox has neither, so its online modes do not work here. If it has an offline mode, press Programs and choose the game's own program instead of the one that starts {name}"));
    }
    if let Some(name) = launcher {
        return Some(format!("it starts through {name}, which needs the internet and your account; a sandbox has neither"));
    }
    steam.then(|| "it is a copy for Steam, and Steam is not in the sandbox; many of them close at once without it. A copy that needs no store (from GOG, itch.io or the maker) works".to_string())
}

#[cfg(test)]
#[path = "../tests/support/pe.rs"]
pub(crate) mod sample;

#[cfg(test)]
mod tests {
    use super::sample::{driver, pe};
    use super::*;

    struct Dir(PathBuf);
    impl Dir {
        fn with(files: &[(&str, Vec<u8>)]) -> Self {
            let d = std::env::temp_dir().join(format!("zts-needs-{}", crate::canary::random_token()));
            std::fs::create_dir_all(&d).unwrap();
            for (name, bytes) in files {
                std::fs::create_dir_all(d.join(name).parent().unwrap()).unwrap();
                std::fs::write(d.join(name), bytes).unwrap();
            }
            Dir(d)
        }
        /// What Windows finds: files here, and `kernel32.dll`.
        fn missing(&self, program: &str) -> Missing {
            missing(&self.0.join(program), &mut |dll, _| {
                let own = self.0.join(dll);
                if own.is_file() {
                    Found::WithTheApp(own)
                } else if ["kernel32.dll", "user32.dll"].contains(&dll) {
                    Found::InWindows
                } else {
                    Found::Nowhere
                }
            })
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Nothing can be done about these in a sandbox, and the user should not have to find that out.
    #[test]
    fn what_a_sandbox_cannot_give_is_named() {
        for (files, says) in [
            (vec!["Game/start_protected_game.exe", "Game/game.exe"], "Easy Anti-Cheat"),
            (vec!["C:\\Games\\X\\EasyAntiCheat\\Setup.exe"], "Easy Anti-Cheat"),
            (vec!["BattlEye/BEService_x64.exe", "steam_api64.dll"], "BattlEye"),
            (vec!["uplay_r1_loader64.dll", "steam_api64.dll"], "Ubisoft Connect"),
            (vec!["bin/steam_api64.dll"], "Steam"),
            (vec!["lib/libsteam_api.so"], "Steam"),
        ] {
            let told = outside(files.iter().copied()).unwrap_or_default();
            assert!(told.contains(says) && told.contains("sandbox"), "{files:?}: {told}");
        }
        assert_eq!(outside(["game.exe", "data/easy.pak", "beservice/readme.txt", "SDL2.dll"]), None);
    }

    /// Some cracks load a driver of their own into Windows. No sandbox can hold one, and a readme asks for it all the same.
    #[test]
    fn a_driver_for_windows_itself_is_named() {
        let d = Dir::with(&[("game.exe", pe(true, &[])), ("Crack/Bypass.SYS", driver(true)), ("old.sys", driver(false)), ("config.sys", b"DEVICE=HIMEM.SYS".to_vec()), ("data.sys", pe(true, &[])), ("tool.exe", driver(true))]);
        let found = drivers(&d.0, ["game.exe", "Crack/Bypass.SYS", "old.sys", "config.sys", "data.sys", "tool.exe", "gone.sys"]);
        assert_eq!(found, ["Crack/Bypass.SYS", "old.sys"]);
        let note = driver_note(&found[..1]).unwrap();
        assert!(note.contains("Crack/Bypass.SYS is a driver") && note.contains("no sandbox") && note.contains("never start it outside zts"), "{note}");
        assert!(driver_note(&found).unwrap().contains("Crack/Bypass.SYS and old.sys are drivers"));
        assert_eq!(driver_note(&[]), None);
    }

    #[test]
    fn the_files_that_are_nowhere_are_named() {
        let d = Dir::with(&[
            ("game.exe", pe(true, &["KERNEL32.dll", "VCRUNTIME140.dll", "engine.dll", "api-ms-win-crt-runtime-l1-1-0.dll"])),
            // The library that comes with the game needs another one, and the program again.
            ("engine.dll", pe(true, &["USER32.dll", "D3DX9_43.dll", "engine.dll", "vcruntime140.dll"])),
        ]);
        assert_eq!(d.missing("game.exe"), Missing { dlls: vec!["VCRUNTIME140.dll".into(), "D3DX9_43.dll".into()], other_kind: vec![], is_64: true });
        let whole = Dir::with(&[("game.exe", pe(false, &["KERNEL32.dll"]))]);
        assert_eq!(whole.missing("game.exe"), Missing::default());
        // A name is a name: one that leads elsewhere is not looked up.
        let odd = Dir::with(&[("game.exe", pe(true, &["..\\..\\x.dll", "c:/x.dll"]))]);
        assert_eq!(odd.missing("game.exe"), Missing::default());
        // What is no program has nothing to tell.
        let text = Dir::with(&[("game.exe", b"#!/bin/sh".to_vec())]);
        assert_eq!(text.missing("game.exe"), Missing::default());
        assert_eq!(text.missing("nothing.exe"), Missing::default());
    }

    #[test]
    fn a_library_of_the_other_kind_is_named() {
        let d = Dir::with(&[("game.exe", pe(false, &["steam_api.dll"])), ("steam_api.dll", pe(true, &["nowhere.dll"]))]);
        assert_eq!(d.missing("game.exe"), Missing { dlls: vec![], other_kind: vec!["steam_api.dll".into()], is_64: false });
    }

    /// Visual C++ 2005 and 2008 live in a folder of Windows that only a program's manifest leads to: not finding them
    /// proves nothing, so they are only named when nothing else is missing.
    #[test]
    fn what_may_be_there_after_all_is_named_last() {
        let d = Dir::with(&[("a.exe", pe(false, &["MSVCR90.dll", "d3dx9_30.dll"])), ("b.exe", pe(false, &["MSVCR90.dll"]))]);
        assert_eq!(d.missing("a.exe").dlls, ["d3dx9_30.dll"]);
        assert_eq!(d.missing("b.exe").dlls, ["MSVCR90.dll"]);
    }

    fn told(dlls: &[&str], is_64: bool, brought: &[&str]) -> String {
        let m = Missing { dlls: dlls.iter().map(|d| d.to_string()).collect(), other_kind: vec![], is_64 };
        super::told(&m, &brought.iter().map(|b| b.to_string()).collect::<Vec<_>>(), true).unwrap()
    }

    /// Wine says itself what it did not find; a runtime cannot be installed for all of its apps at once.
    #[test]
    fn under_wine_the_setup_goes_into_the_app() {
        let d = Dir::with(&[("game.exe", pe(false, &["mfc110.dll"]))]);
        let m = named(&d.0.join("game.exe"), vec!["mfc110.dll".into()]);
        assert_eq!(m, Missing { dlls: vec!["mfc110.dll".into()], other_kind: vec![], is_64: false });
        let says = super::told(&m, &[], false).unwrap();
        assert!(says.contains("2012 (32-bit)") && says.contains("put it into the app") && !says.contains("on this PC"), "{says}");
    }

    #[test]
    fn the_setup_that_brings_the_missing_file_is_named() {
        let brought = [
            "game.exe",
            "_CommonRedist/vcredist/2013/vcredist_x64.exe",
            "_CommonRedist/vcredist/2013/vcredist_x86.exe",
            "_CommonRedist/vcredist/2022/VC_redist.x64.exe",
            "_CommonRedist/vcredist/2022/VC_redist.x86.exe",
            "_CommonRedist/DirectX/Jun2010/DXSETUP.exe",
        ];
        for (dll, is_64, file) in [
            ("VCRUNTIME140_1.dll", true, "_CommonRedist/vcredist/2022/VC_redist.x64.exe"),
            ("MSVCP140.dll", false, "_CommonRedist/vcredist/2022/VC_redist.x86.exe"),
            ("MSVCR120.dll", true, "_CommonRedist/vcredist/2013/vcredist_x64.exe"),
            ("d3dx9_43.dll", true, "_CommonRedist/DirectX/Jun2010/DXSETUP.exe"),
            ("XINPUT1_3.dll", false, "_CommonRedist/DirectX/Jun2010/DXSETUP.exe"),
        ] {
            let says = told(&[dll], is_64, &brought);
            assert!(says.starts_with(&format!("{dll} is missing")) && says.contains(file) && says.contains("Programs"), "{says}");
        }
        // The app brings another year's setup only: it is not offered as the one.
        let says = told(&["MSVCR110.dll"], true, &brought);
        assert!(says.contains("Visual C++ Redistributable 2012 (64-bit)") && !says.contains("_CommonRedist") && says.contains("microsoft.com"), "{says}");
    }

    #[test]
    fn a_file_of_the_game_itself_is_told_from_a_runtime() {
        let says = told(&["steam_api64.dll"], true, &[]);
        assert!(says.contains("steam_api64.dll is missing") && says.contains("antivirus") && !says.contains("microsoft.com"), "{says}");
        let says = told(&["engine.dll", "VCRUNTIME140.dll"], true, &[]);
        assert!(says.contains("engine.dll and VCRUNTIME140.dll are missing") && says.contains("Visual C++"), "{says}");
        let says = told(&["MFPlat.DLL"], true, &[]);
        assert!(says.contains("Media Feature Pack"), "{says}");
    }

    #[test]
    fn a_name_from_a_file_is_plain_and_the_text_short() {
        let many: Vec<String> = (0..50).map(|n| format!("part{n}\u{1b}[31m{}.dll", "x".repeat(200))).collect();
        let says = why(&Missing { dlls: many, other_kind: vec![], is_64: true }, &[]).unwrap();
        assert!(!says.contains('\u{1b}') && says.chars().count() < 600, "{says}");
        assert_eq!(why(&Missing::default(), &["a.exe".into()]), None);
        let says = why(&Missing { dlls: vec![], other_kind: vec!["steam_api.dll".into()], is_64: false }, &[]).unwrap();
        assert!(says.contains("steam_api.dll") && says.contains("64-bit") && says.contains("32-bit"), "{says}");
    }
}
