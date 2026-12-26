//! `zts edit`: the settings files of an app that are plain text (`steam_emu.ini`, `config.json`). A readme often asks to
//! change one (the language, the name of the player), and it lies in the sandbox. What the user wrote goes there like any
//! file of [`crate::put`], so it can be taken back.

use std::path::Path;

use crate::notes::{of_windows, wide};
use crate::put::Place;
use crate::{Result, ZtsError};

/// A longer file is data, not settings.
pub const LONGEST: u64 = 512 << 10;
/// How many are offered, how far down they are looked for, and among how many files.
pub const MOST: usize = 60;
const DEEPEST: usize = 5;
const LOOKED_AT: usize = 20_000;

/// How the letters of a file are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    Utf8 { mark: bool },
    Utf16 { little: bool },
    /// Code page 1252: what an old program writes without saying so.
    Western,
}

/// What is in a text file, with what it takes to write it again as it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Text {
    /// Its lines, each ending with `\n`.
    pub text: String,
    way: Way,
    /// Its lines end the way Windows writes them.
    returns: bool,
}

impl Text {
    /// `None`: this is no text, or none that could be written back without changing something else in it.
    pub fn read(bytes: &[u8]) -> Option<Text> {
        let (way, all) = match bytes {
            [0xEF, 0xBB, 0xBF, rest @ ..] => (Way::Utf8 { mark: true }, std::str::from_utf8(rest).ok()?.to_string()),
            [0xFF, 0xFE, rest @ ..] => (Way::Utf16 { little: true }, wide(rest, u16::from_le_bytes)),
            [0xFE, 0xFF, rest @ ..] => (Way::Utf16 { little: false }, wide(rest, u16::from_be_bytes)),
            _ => match std::str::from_utf8(bytes) {
                Ok(text) => (Way::Utf8 { mark: false }, text.to_string()),
                Err(_) => (Way::Western, bytes.iter().map(|b| of_windows(*b)).collect()),
            },
        };
        if all.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\u{1a}' | '\u{c}')) {
            return None;
        }
        let lines = all.matches('\n').count();
        let returns = all.matches("\r\n").count() * 2 > lines;
        let this = Text { text: all.replace("\r\n", "\n"), way, returns };
        // (Only the ends of its lines may become alike.)
        (encoded(&all, way).as_deref() == Some(bytes)).then_some(this)
    }

    /// The bytes of the file with `text` in it.
    pub fn with(&self, text: &str) -> Result<Vec<u8>> {
        let text = text.replace("\r\n", "\n");
        let text = if self.returns { text.replace('\n', "\r\n") } else { text };
        encoded(&text, self.way).ok_or_else(|| ZtsError::Usage("this file is written in an old way that has only Western letters: write it with those".into()))
    }
}

fn encoded(text: &str, way: Way) -> Option<Vec<u8>> {
    let units = |mark: char, bytes: fn(u16) -> [u8; 2]| std::iter::once(mark).chain(text.chars()).collect::<String>().encode_utf16().flat_map(bytes).collect();
    Some(match way {
        Way::Utf8 { mark } => [if mark { &b"\xEF\xBB\xBF"[..] } else { b"" }, text.as_bytes()].concat(),
        Way::Utf16 { little: true } => units('\u{feff}', u16::to_le_bytes),
        Way::Utf16 { little: false } => units('\u{feff}', u16::to_be_bytes),
        Way::Western => text.chars().map(|c| if c.is_ascii() { Some(c as u8) } else { (0x80..=0xFF).find(|b| of_windows(*b) == c) }).collect::<Option<_>>()?,
    })
}

/// Whether the file at `path` (the names from the app's folder down) probably holds settings.
pub fn is_setting(path: &[String]) -> bool {
    const WORDS: &[&str] = &[
        "setting", "config", "option", "user", "account", "language", "lang", "profile", "player", "name", "launch", "steam", "emu", "online", "video", "graphic", "control", "input", "prefs", "server",
    ];
    let Some((name, folders)) = path.split_last() else { return false };
    let name = name.to_lowercase();
    let Some((stem, ending)) = name.rsplit_once('.') else { return false };
    let says = |name: &str| WORDS.iter().any(|word| name.contains(word));
    match ending {
        "ini" | "cfg" | "conf" | "config" | "properties" | "toml" => !matches!(name.as_str(), "desktop.ini" | "layout.ini"),
        "json" | "xml" | "yaml" | "yml" | "txt" => says(stem) || folders.last().is_some_and(|folder| says(&folder.to_lowercase())),
        _ => false,
    }
}

/// The settings files of the app around [`Place::folder`], the folder of its program, as the app calls them: the ones the
/// user most likely looks for first.
pub fn around(place: &Place) -> Result<Vec<String>> {
    // (`C:\Games` holds many apps, `C:\Games\X` one.)
    let top = if place.floor == 1 { 2 } else { place.floor }.min(place.folder.len());
    let mut found: Vec<Vec<String>> = place
        .files_below(&place.folder[..top], DEEPEST, LOOKED_AT, &crate::programs::is_skipped_folder)?
        .into_iter()
        .filter(|(path, bytes)| *bytes <= LONGEST && is_setting(&path[top..]))
        .map(|(path, _)| path)
        .collect();
    let steps = |path: &[String]| {
        let folders = &path[..path.len() - 1];
        let common = folders.iter().zip(&place.folder).take_while(|(a, b)| a == b).count();
        folders.len() + place.folder.len() - 2 * common
    };
    let by_ending = |path: &[String]| !path[path.len() - 1].to_lowercase().ends_with(".ini");
    found.sort_by_cached_key(|path| (steps(path), by_ending(path), path.join("/").to_lowercase()));
    found.truncate(MOST);
    Ok(found.iter().map(|path| place.name_of(path)).collect())
}

/// The text in the file at `path`.
pub fn open(path: &Path) -> Result<Text> {
    let reading = |e| ZtsError::io(format!("reading {}", path.display()), e);
    let bytes = std::fs::metadata(path).map_err(reading)?.len();
    let text = if bytes <= LONGEST { Text::read(&std::fs::read(path).map_err(reading)?) } else { None };
    text.ok_or_else(|| ZtsError::Unsupported(format!("{} is not a text that zts can change", path.file_name().unwrap_or_default().to_string_lossy())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::AppKind;
    use std::fs;

    #[test]
    fn a_text_is_written_back_the_way_it_was_written() {
        let utf16 = |text: &str, bytes: fn(u16) -> [u8; 2]| format!("\u{feff}{text}").encode_utf16().flat_map(bytes).collect::<Vec<u8>>();
        for (bytes, shown) in [
            (b"[a]\r\nLanguage=english\r\n".to_vec(), "[a]\nLanguage=english\n"),
            (b"a=1\nb=2".to_vec(), "a=1\nb=2"),
            ("name=لاعب\n".as_bytes().to_vec(), "name=لاعب\n"),
            (b"\xEF\xBB\xBFa=1\r\n".to_vec(), "a=1\n"),
            (utf16("a=1\r\n", u16::to_le_bytes), "a=1\n"),
            (utf16("ы=1\n", u16::to_be_bytes), "ы=1\n"),
            (b"name=Ren\xE9\r\n".to_vec(), "name=René\n"),
            (Vec::new(), ""),
        ] {
            let text = Text::read(&bytes).unwrap_or_else(|| panic!("{shown}"));
            assert_eq!(text.text, shown);
            assert_eq!(text.with(shown).unwrap(), bytes, "{shown}");
        }
        let old = Text::read(b"name=Ren\xE9\r\n").unwrap();
        assert_eq!(old.with("name=Zoë\nb=1\n").unwrap(), b"name=Zo\xEB\r\nb=1\r\n");
        assert!(old.with("name=لاعب").unwrap_err().to_string().contains("Western"));
        // A plain file takes any letters.
        assert_eq!(Text::read(b"name=a\n").unwrap().with("name=لاعب\n").unwrap(), "name=لاعب\n".as_bytes());
        // A browser sends its own line ends.
        assert_eq!(Text::read(b"a\nb").unwrap().with("a\r\nc").unwrap(), b"a\nc");
        for no in [&b"MZ\x90\x00\x03"[..], b"a\x00b", b"\xFF\xFEa", b"\xFF\xFE\x00\xD8a\x00", b"\x81\xE9"] {
            assert_eq!(Text::read(no), None, "{no:?}");
        }
    }

    #[test]
    fn settings_are_told_from_the_data_of_a_game() {
        let is = |path: &str| is_setting(&path.split('/').map(String::from).collect::<Vec<_>>());
        for yes in ["steam_emu.ini", "engine.cfg", "Game.exe.config", "steam_settings/force_language.txt", "steam_settings/configs.user.ini", "settings.json", "Data/userprefs.xml", "language.txt", "server.properties"] {
            assert!(is(yes), "{yes}");
        }
        for no in ["game.exe", "readme.txt", "levels/level1.json", "data.pak", "desktop.ini", "ini", "manifest.xml"] {
            assert!(!is(no), "{no}");
        }
    }

    /// The program is in `bin`; what it reads can lie next to it, above it, or below. The added files are seen through.
    #[test]
    fn the_settings_around_a_program_are_found_the_nearest_first() {
        let dir = std::env::temp_dir().join(format!("zts-texts-{}", crate::canary::random_token()));
        for (path, text) in [
            ("own/Games/X/bin/game.exe", "MZ"),
            ("own/Games/X/bin/steam_emu.ini", "[a]"),
            ("own/Games/X/config/video.cfg", "a=1"),
            ("own/Games/X/_Redist/setup.ini", "a=1"),
            ("own/Games/Other/other.ini", "a=1"),
            ("own/Games/X/bin/big.ini", &"a".repeat(LONGEST as usize + 1)),
            ("added/Games/X/bin/steam_emu.ini", "old"),
            ("added/Games/X/engine.ini", "a=1"),
        ] {
            fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
            fs::write(dir.join(path), text).unwrap();
        }
        let place = Place {
            named: "C:".into(),
            root: dir.join("own"),
            folder: ["Games", "X", "bin"].map(String::from).to_vec(),
            floor: 1,
            under: Some(dir.join("added")),
            kind: AppKind::Windows,
            kept: dir.join("kept"),
        };
        assert_eq!(around(&place).unwrap(), ["C:\\Games\\X\\bin\\steam_emu.ini", "C:\\Games\\X\\engine.ini", "C:\\Games\\X\\config\\video.cfg"]);
        assert_eq!(open(&place.file("steam_emu.ini").unwrap().unwrap()).unwrap().text, "[a]");
        assert!(open(&dir.join("own/Games/X/bin/big.ini")).unwrap_err().to_string().contains("big.ini is not a text"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", dir.join("own/Games/X/etc")).unwrap();
            std::os::unix::fs::symlink("/etc/hosts", dir.join("own/Games/X/hosts.ini")).unwrap();
            assert_eq!(around(&place).unwrap().len(), 3, "no link of the app is followed");
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
