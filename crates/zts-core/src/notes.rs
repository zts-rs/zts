//! What the maker of a download wrote for whoever gets it: a readme, an `.nfo`. zts unpacks archives itself, so nobody would
//! see them otherwise. They are shown as text and nothing else.

use std::fs::File;
use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::store::Store;
use crate::Result;

/// How many texts are shown, how much of each (in bytes), and how many folders down one is looked for.
const MOST: usize = 12;
const LONGEST: usize = 64 << 10;
const DEEPEST: usize = 2;
/// So many other texts next to the program are notes, too; more are data of a game.
const FEW: usize = 3;

/// What such a file is usually called.
const WORDS: [&str; 24] = [
    "readme", "read me", "read_me", "read-me", "read.me", "install", "how to", "howto", "how_to", "instruction", "important", "note", "password", "crack", "fix", "update", "patch", "start here",
    "leeme", "liesmich", "leggimi", "прочти", "читай", "اقرأ",
];
/// What says nothing about how to play.
const LEGAL: [&str; 6] = ["license", "licence", "eula", "copying", "credits", "steam_appid"];

/// A text that came with an app.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// Where it lies in the added files.
    pub name: String,
    pub text: String,
}

/// The `paths` (with `/`) of files that somebody wrote for the user, the ones next to the program first.
pub fn worth_reading<'a>(paths: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let (mut found, mut others) = (Vec::new(), Vec::new());
    for path in paths {
        let depth = path.matches('/').count();
        let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();
        let (stem, ending) = name.rsplit_once('.').unwrap_or((&name, ""));
        let is_text = matches!(ending, "txt" | "md" | "1st" | "me") || ending.is_empty();
        if depth > DEEPEST || LEGAL.iter().any(|word| stem.contains(word)) {
            continue;
        }
        if matches!(ending, "nfo" | "diz") || (is_text && WORDS.iter().any(|word| name.contains(word))) {
            found.push((depth, path));
        } else if depth == 0 && ending == "txt" {
            others.push((depth, path));
        }
    }
    if others.len() <= FEW {
        found.append(&mut others);
    }
    found.sort();
    found.into_iter().map(|(_, path)| path).take(MOST).collect()
}

/// What the file `name` says, `bytes` being its beginning (at least [`LONGEST`] of them and one more, if it has more).
pub fn text_of(name: &str, bytes: &[u8]) -> String {
    let whole = bytes.len() <= LONGEST;
    let bytes = &bytes[..bytes.len().min(LONGEST)];
    let text = match (bytes, std::str::from_utf8(bytes)) {
        ([0xFF, 0xFE, ..], _) => wide(&bytes[2..], u16::from_le_bytes),
        ([0xFE, 0xFF, ..], _) => wide(&bytes[2..], u16::from_be_bytes),
        (_, Ok(text)) => text.to_string(),
        // (Cut in the middle of a letter.)
        (_, Err(e)) if !whole && e.valid_up_to() + 4 > bytes.len() => String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned(),
        _ if [".nfo", ".diz"].iter().any(|ending| name.to_lowercase().ends_with(ending)) => bytes.iter().map(|b| of_dos(*b)).collect(),
        _ => bytes.iter().map(|b| of_windows(*b)).collect(),
    };
    let shown = |c: &char| matches!(c, '\n' | '\t') || !(c.is_control() || crate::turns_text(*c) || *c == '\u{feff}');
    let text: String = text.chars().filter(shown).collect();
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let text = lines.join("\n");
    if whole { text.trim_end().to_string() } else { format!("{}\n…", text.trim_end()) }
}

/// UTF-16; `read` makes a unit of two bytes.
pub(crate) fn wide(bytes: &[u8], read: fn([u8; 2]) -> u16) -> String {
    char::decode_utf16(bytes.as_chunks::<2>().0.iter().map(|two| read(*two))).map(|c| c.unwrap_or('\u{fffd}')).collect()
}

/// A letter of code page 437, which the drawings in an `.nfo` are made of.
fn of_dos(byte: u8) -> char {
    const UPPER: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";
    byte.checked_sub(0x80).map_or(byte as char, |upper| UPPER.chars().nth(upper.into()).unwrap_or(' '))
}

/// A letter of code page 1252, the one of a Windows in Western Europe.
pub(crate) fn of_windows(byte: u8) -> char {
    const MIDDLE: &str = "€ ‚ƒ„…†‡ˆ‰Š‹Œ Ž  ‘’“”•–—˜™š›œ žŸ";
    if (0x80..0xA0).contains(&byte) { MIDDLE.chars().nth((byte - 0x80).into()).unwrap_or(' ') } else { byte as char }
}

impl Store {
    /// The names of the texts that came with the title for the user to read.
    pub fn note_names(&self, app: &str) -> Result<Vec<String>> {
        let files = self.added_files(app)?;
        Ok(worth_reading(files.iter().map(String::as_str)).into_iter().map(str::to_string).collect())
    }

    /// These texts. (One that cannot be read is left out.)
    pub fn notes(&self, app: &str) -> Result<Vec<Note>> {
        let folder = self.files_dir(app)?;
        let read = |name: String| {
            let mut bytes = Vec::new();
            File::open(folder.join(&name)).ok()?.take(LONGEST as u64 + 1).read_to_end(&mut bytes).ok()?;
            Some(Note { text: text_of(&name, &bytes), name }).filter(|note| !note.text.is_empty())
        };
        Ok(self.note_names(app)?.into_iter().filter_map(read).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_readme_is_told_from_the_texts_of_a_game() {
        let paths = [
            "READ ME.txt", "Game.nfo", "FILE_ID.DIZ", "readme", "Crack/HOW TO INSTALL.txt", "_Redist/readme.txt", "notes.md", "password.txt", "اقرأني.txt",
            "steam_appid.txt", "data/dialogs/readme_01/text.txt", "Game/data/lang/readme.txt", "license.txt", "EULA.txt", "readme.exe", "credits.txt", "setup.exe", "texts/en.txt", "readme.html",
        ];
        assert_eq!(
            worth_reading(paths),
            ["FILE_ID.DIZ", "Game.nfo", "READ ME.txt", "notes.md", "password.txt", "readme", "اقرأني.txt", "Crack/HOW TO INSTALL.txt", "_Redist/readme.txt"]
        );
        // One text next to the setup is worth a look whatever its name; twenty are data.
        assert_eq!(worth_reading(["setup.exe", "1. Start here.txt"]), ["1. Start here.txt"]);
        let many: Vec<String> = (0..20).map(|n| format!("level{n}.txt")).collect();
        assert!(worth_reading(many.iter().map(String::as_str)).is_empty());
        let readmes: Vec<String> = (0..50).map(|n| format!("readme{n}.txt")).collect();
        assert_eq!(worth_reading(readmes.iter().map(String::as_str)).len(), MOST);
    }

    #[test]
    fn old_and_new_ways_to_write_a_text_are_read() {
        assert_eq!(text_of("a.txt", "سطر\r\nline\r\n\r\n\r\n".as_bytes()), "سطر\nline");
        assert_eq!(text_of("a.txt", b"\xEF\xBB\xBFwith a mark"), "with a mark");
        let wide: Vec<u8> = [0xFEFF].into_iter().chain("Привет".encode_utf16()).flat_map(u16::to_le_bytes).collect();
        assert_eq!(text_of("a.txt", &wide), "Привет");
        let wide: Vec<u8> = [0xFEFF].into_iter().chain("hi".encode_utf16()).flat_map(u16::to_be_bytes).collect();
        assert_eq!(text_of("a.txt", &wide), "hi");
        // The drawings of an .nfo are in the letters of DOS, a text of an old Windows is not.
        assert_eq!(text_of("a.NFO", b"\xDB\xB0 Caf\x82 \xDB"), "█░ Café █");
        assert_eq!(text_of("a.txt", b"Caf\xE9 \x96 na\xEFve"), "Café – naïve");
    }

    #[test]
    fn nothing_in_a_text_is_an_order_to_what_shows_it() {
        let text = text_of("a.txt", "a\x1b[2J\x07b\tc\u{202e}exe.\u{202c}d\0\u{9b}31m".as_bytes());
        assert_eq!(text, "a[2Jb\tcexe.d31m");
        let long = "x".repeat(LONGEST * 2);
        let text = text_of("a.txt", long.as_bytes());
        assert!(text.len() < LONGEST + 100 && text.ends_with('…'), "{}", text.len());
        // (Cut in the middle of a letter.)
        assert!(text_of("a.txt", "é".repeat(LONGEST).as_bytes()).trim_end_matches(['…', '\n']).ends_with('é'));
    }

    #[test]
    fn the_notes_of_a_title_are_read_from_what_was_added() {
        let root = std::env::temp_dir().join(format!("zts-notes-{}", crate::canary::random_token()));
        let src = root.join("src");
        std::fs::create_dir_all(src.join("Crack")).unwrap();
        for (name, text) in [("setup.exe", "MZ"), ("Read Me.txt", "1. Install\r\n2. Play"), ("Crack/readme.txt", "copy these"), ("notes.txt", " \r\n")] {
            std::fs::write(src.join(name), text).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some("setup.exe"), crate::profile::AppKind::Windows).unwrap();
        assert_eq!(store.note_names("demo").unwrap(), ["Read Me.txt", "notes.txt", "Crack/readme.txt"]);
        let note = |name: &str, text: &str| Note { name: name.into(), text: text.into() };
        assert_eq!(store.notes("demo").unwrap(), [note("Read Me.txt", "1. Install\n2. Play"), note("Crack/readme.txt", "copy these")]);
        assert!(store.notes("other").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
