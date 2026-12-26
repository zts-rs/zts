//! The language of the Windows that a title finds. Programs from before Unicode write their text in the letters of the
//! Windows they were made for, and show rubbish on any other: a Japanese game needs a Japanese Windows.

use crate::{Result, ZtsError};

#[derive(Debug, PartialEq, Eq)]
pub struct Language {
    /// As Linux writes it, and Wine reads it: `ja_JP`.
    pub id: &'static str,
    pub name: &'static str,
    /// What fontconfig calls it, where the usual fonts do not have its letters.
    pub own_letters: Option<&'static str>,
}

/// The one a title finds if nothing was chosen.
pub const USUAL: &str = "en_US";

const fn language(id: &'static str, name: &'static str) -> Language {
    Language { id, name, own_letters: None }
}

const fn own_letters(id: &'static str, name: &'static str, font: &'static str) -> Language {
    Language { id, name, own_letters: Some(font) }
}

pub const LANGUAGES: &[Language] = &[
    language(USUAL, "English"),
    own_letters("ar_SA", "Arabic", "ar"),
    own_letters("zh_CN", "Chinese (simplified)", "zh-cn"),
    own_letters("zh_TW", "Chinese (traditional)", "zh-tw"),
    language("cs_CZ", "Czech"),
    language("fr_FR", "French"),
    language("de_DE", "German"),
    language("el_GR", "Greek"),
    own_letters("he_IL", "Hebrew", "he"),
    language("hu_HU", "Hungarian"),
    language("it_IT", "Italian"),
    own_letters("ja_JP", "Japanese", "ja"),
    own_letters("ko_KR", "Korean", "ko"),
    language("pl_PL", "Polish"),
    language("pt_BR", "Portuguese (Brazil)"),
    language("ro_RO", "Romanian"),
    language("ru_RU", "Russian"),
    language("es_ES", "Spanish"),
    own_letters("th_TH", "Thai", "th"),
    language("tr_TR", "Turkish"),
    language("uk_UA", "Ukrainian"),
    language("vi_VN", "Vietnamese"),
];

/// The one that `text` names: `ja_JP`, `ja` (where that is only one), `ja_JP.UTF-8` or `Japanese`.
pub fn find(text: &str) -> Option<&'static Language> {
    let id = text.strip_suffix(".UTF-8").unwrap_or(text).replace('-', "_");
    if let Some(l) = LANGUAGES.iter().find(|l| l.id.eq_ignore_ascii_case(&id) || l.name.eq_ignore_ascii_case(text)) {
        return Some(l);
    }
    let mut of_it = LANGUAGES.iter().filter(|l| l.id.split_once('_').is_some_and(|(language, _)| language.eq_ignore_ascii_case(&id)));
    of_it.next().filter(|_| of_it.next().is_none())
}

/// [`find`], or what there is to choose from.
pub fn named(text: &str) -> Result<&'static Language> {
    find(text).ok_or_else(|| {
        let known: Vec<_> = LANGUAGES.iter().map(|l| format!("{} ({})", l.id, l.name)).collect();
        ZtsError::Usage(format!("{text:?} is not a language zts knows: use one of {}", known.join(", ")))
    })
}

/// The language that the names of a game's own files are in, where the letters tell it. (Chinese letters do not: they are
/// Japanese ones, too.)
pub fn of_names<'a>(files: impl Iterator<Item = &'a str>) -> Option<&'static Language> {
    let is_note = |file: &str| file.rsplit_once('.').is_some_and(|(_, ending)| ["txt", "url", "htm", "html", "pdf", "doc", "rtf", "nfo", "diz", "lnk"].iter().any(|known| ending.eq_ignore_ascii_case(known)));
    let mut of = std::collections::BTreeMap::new();
    for file in files.filter(|file| !file.is_ascii() && !is_note(file)) {
        *of.entry(file.chars().filter_map(letter_of).max_by_key(|id| *id != CHINESE).unwrap_or_default()).or_insert(0) += 1;
    }
    let all: usize = of.values().sum();
    let chinese = of.remove(CHINESE).unwrap_or_default();
    let (id, files) = of.into_iter().max_by_key(|(_, files)| *files)?;
    let files = files + if id == "ja_JP" { chinese } else { 0 };
    LANGUAGES.iter().find(|l| l.id == id).filter(|_| files * 2 > all)
}

const CHINESE: &str = "Chinese or Japanese";

/// The language that a letter is of, as far as it tells.
fn letter_of(c: char) -> Option<&'static str> {
    Some(match c {
        '\u{3041}'..='\u{30ff}' => "ja_JP",
        '\u{4e00}'..='\u{9fff}' => CHINESE,
        '\u{ac00}'..='\u{d7a3}' => "ko_KR",
        '\u{400}'..='\u{4ff}' => "ru_RU",
        '\u{600}'..='\u{6ff}' => "ar_SA",
        '\u{590}'..='\u{5ff}' => "he_IL",
        '\u{e00}'..='\u{e7f}' => "th_TH",
        '\u{370}'..='\u{3ff}' => "el_GR",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_names_of_its_files_tell_what_a_game_was_made_for() {
        let of = |files: &[&str]| of_names(files.iter().copied()).map(|l| l.id);
        assert_eq!(of(&["ゲーム.exe", "data/01.ogg", "セーブ/a.sav", "画像/背景.bmp"]), Some("ja_JP"));
        assert_eq!(of(&["game.exe", "데이터/지도.dat"]), Some("ko_KR"));
        assert_eq!(of(&["Игра.exe"]), Some("ru_RU"));
        assert_eq!(of(&["لعبة/a.exe"]), Some("ar_SA"));
        // A note of the one who packed it says nothing about the game, nor do the many languages of a program.
        for files in [&["game.exe", "Прочти меня.txt", "はじめに.url"][..], &["a.exe", "lang/日本語.lng", "lang/にほんご.lng", "lang/Русский.lng", "lang/한국어.lng", "lang/Español.lng"], &["游戏.exe"], &["Müller.exe"], &["game.exe"], &[]] {
            assert_eq!(of(files), None, "{files:?}");
        }
    }

    #[test]
    fn a_language_is_found_by_the_ways_people_write_it() {
        for text in ["ja_JP", "ja", "ja-jp", "ja_JP.UTF-8", "Japanese", "JAPANESE"] {
            assert_eq!(find(text).map(|l| l.id), Some("ja_JP"), "{text}");
        }
        assert_eq!(find("en").map(|l| l.id), Some(USUAL));
        assert_eq!(find("Chinese (simplified)").map(|l| l.id), Some("zh_CN"));
        for text in ["", "zh", "xx", "xx_YY", "ja_XX", "../ja_JP", "ja_JP/..", "jap"] {
            assert_eq!(find(text), None, "{text}");
        }
        let e = named("klingon").unwrap_err().to_string();
        assert!(e.contains("klingon") && e.contains("ja_JP (Japanese)") && e.contains("zh_TW"), "{e}");
        assert!(named("zh").unwrap_err().to_string().contains("zh_CN"));
    }

    #[test]
    fn the_list_is_one_that_can_be_shown_and_told_to_wine() {
        assert_eq!(LANGUAGES[0].id, USUAL, "the usual one comes first");
        assert!(LANGUAGES[1..].is_sorted_by_key(|l| l.name));
        for l in LANGUAGES {
            let (language, country) = l.id.split_once('_').unwrap();
            assert!(language.len() == 2 && country.len() == 2 && language.bytes().all(|b| b.is_ascii_lowercase()) && country.bytes().all(|b| b.is_ascii_uppercase()), "{}", l.id);
            assert_eq!(LANGUAGES.iter().filter(|other| other.id == l.id || other.name == l.name).count(), 1, "{}", l.id);
        }
        assert_eq!(find("ja").unwrap().own_letters, Some("ja"));
        assert_eq!(find("de").unwrap().own_letters, None);
    }
}
