//! Names of files in the letters of another Windows. A zip from before Unicode, and many a new one, holds the bytes that the
//! Windows of its maker used for them, and does not say which Windows that was. Read wrongly, a game does not find its own
//! files, and zts finds no program. So the language is told by the names themselves.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use encoding_rs::Encoding;

/// The letters that a Windows writes names with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Letters {
    /// As Windows counts them, and 7-Zip: 932 is the Japanese one.
    pub page: u16,
    /// `None`: [`WESTERN`].
    how: Option<&'static Encoding>,
}

/// The page that is no page: Unicode.
pub const UNICODE: u16 = 65001;

/// The upper half of code page 850, with which zip files were written in Western Europe and America.
const WESTERN: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}";

/// What the languages of zip files are written with, and what these are called on Windows.
const PAGES: [(&Encoding, u16); 9] = [
    (encoding_rs::SHIFT_JIS, 932),
    (encoding_rs::GBK, 936),
    (encoding_rs::EUC_KR, 949),
    (encoding_rs::BIG5, 950),
    (encoding_rs::IBM866, 866),
    (encoding_rs::WINDOWS_1251, 1251),
    (encoding_rs::WINDOWS_1253, 1253),
    (encoding_rs::WINDOWS_1255, 1255),
    (encoding_rs::WINDOWS_1256, 1256),
];

/// What all the `names` together are written with. `None`: they have only plain letters.
pub fn letters_of(names: &[Vec<u8>]) -> Option<Letters> {
    let all = names.join(&b'\n');
    if all.is_ascii() {
        return None;
    }
    if std::str::from_utf8(&all).is_ok() {
        return Some(Letters { page: UNICODE, how: Some(encoding_rs::UTF_8) });
    }
    let western = Letters { page: 850, how: None };
    if is_western(&western.read(&all)) {
        return Some(western);
    }
    let of = |how: &'static Encoding| PAGES.iter().find(|(known, _)| *known == how).map(|(_, page)| Letters { page: *page, how: Some(how) });
    let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Deny);
    detector.feed(&all, true);
    let told = of(detector.guess(None, chardetng::Utf8Detection::Deny)).filter(|letters| letters.fit(&all));
    // (It knows web pages, where the Windows of other countries are more usual than here. A few letters are too little for it.)
    let sure = told.filter(|letters| letters.page < 1000);
    let japanese = || of(encoding_rs::SHIFT_JIS).filter(|letters| letters.fit(&all) && letters.read(&all).chars().all(|c| c.is_ascii() || is_japanese(c)));
    Some(sure.or_else(japanese).or(told).unwrap_or(western))
}

fn is_japanese(c: char) -> bool {
    matches!(c, '\u{3000}'..='\u{30ff}' | '\u{4e00}'..='\u{9fff}' | '\u{ff01}'..='\u{ff5e}')
}

/// Whether the letters that are not plain ones stand in words as they do in French or German: next to a small plain letter.
/// (Other languages, read this way, are full of signs, and of small letters next to big ones.)
fn is_western(text: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let small = |at: Option<usize>| at.and_then(|at| text.get(at)).is_some_and(|c| c.is_ascii_lowercase());
    let special: Vec<_> = (0..text.len()).filter(|at| !text[*at].is_ascii()).collect();
    let in_words = special.iter().filter(|at| text[**at].is_alphabetic() && (small(at.checked_sub(1)) || small(Some(*at + 1)))).count();
    in_words * 5 >= special.len() * 4
}

impl Letters {
    fn fit(self, name: &[u8]) -> bool {
        self.how.is_none_or(|how| how.decode_without_bom_handling_and_without_replacement(name).is_some())
    }

    /// `name` in Unicode. What does not fit the letters is read as Western, where everything fits.
    pub fn read(self, name: &[u8]) -> String {
        if let Some(text) = self.how.and_then(|how| how.decode_without_bom_handling_and_without_replacement(name)) {
            return text.into_owned();
        }
        let western = |b: u8| WESTERN.chars().nth(usize::from(b & 127)).unwrap_or('_');
        name.iter().map(|b| if b.is_ascii() { *b as char } else { western(*b) }).collect()
    }
}

/// Gives every file and folder in `dir` whose name is not Unicode one that is. Linux takes any bytes for a name, and so
/// there are the ones that 7-Zip cannot read (`-mcp` is only for Windows).
#[cfg(unix)]
pub fn make_readable(dir: &Path) -> std::io::Result<()> {
    let mut old = Vec::new();
    each_old_name(dir, &mut |_, name| {
        old.push(name.to_vec());
        Ok(())
    })?;
    let Some(letters) = letters_of(&old) else { return Ok(()) };
    each_old_name(dir, &mut |path, name| {
        let mut to = path.with_file_name(letters.read(name));
        while std::fs::symlink_metadata(&to).is_ok() {
            to.as_mut_os_string().push("_");
        }
        // (Some letters take more room in Unicode: a very long name can become too long, and stays what it is.)
        std::fs::rename(path, &to).or_else(|e| if e.kind() == std::io::ErrorKind::InvalidFilename { Ok(()) } else { Err(e) })
    })
}

/// Tells `then` of everything below `dir` whose name is not Unicode, of a folder after what is in it.
#[cfg(unix)]
fn each_old_name(dir: &Path, then: &mut dyn FnMut(&Path, &[u8]) -> std::io::Result<()>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()? {
        if entry.file_type()?.is_dir() {
            each_old_name(&entry.path(), then)?;
        }
        let name = entry.file_name();
        if name.to_str().is_none() {
            then(&entry.path(), std::os::unix::ffi::OsStrExt::as_bytes(name.as_os_str()))?;
        }
    }
    Ok(())
}

/// The names in the list of a zip that are not marked as Unicode and have more than plain letters. `file`: the last one of
/// the zip, where the list is.
pub fn names_in_zip(file: &Path) -> Vec<Vec<u8>> {
    list_of(file).map(|list| names_in(&list)).unwrap_or_default()
}

/// The list at the end of a zip; `None`: it has none that can be read.
fn list_of(file: &Path) -> Option<Vec<u8>> {
    let mut file = File::open(file).ok()?;
    let len = file.seek(SeekFrom::End(0)).ok()?;
    let mut piece = |from: u64, len: u64| {
        let mut bytes = vec![0; usize::try_from(len).ok()?];
        file.seek(SeekFrom::Start(from)).ok()?;
        file.read_exact(&mut bytes).ok()?;
        Some(bytes)
    };
    let number = |bytes: &[u8]| bytes.iter().rev().fold(0u64, |n, b| n << 8 | u64::from(*b));
    // The list lies right before what says how long it is; behind that there can be a comment.
    let tail_at = len.saturating_sub(END_LEN + u64::from(u16::MAX));
    let tail = piece(tail_at, len - tail_at)?;
    let end = tail.windows(END_LEN as usize).rposition(|w| w.starts_with(b"PK\x05\x06"))?;
    let (mut size, mut behind) = (number(&tail[end + 12..end + 16]), tail_at + end as u64);
    if size == u64::from(u32::MAX) {
        behind = behind.checked_sub(BIG_END_LEN + 20)?;
        let big = piece(behind, BIG_END_LEN)?;
        size = number(&big.starts_with(b"PK\x06\x06").then_some(big)?[40..48]);
    }
    piece(behind.checked_sub(size).filter(|_| size <= LIST_MAX)?, size)
}

/// How long the end of a zip is without its comment, and what a big one has before that.
const END_LEN: u64 = 22;
const BIG_END_LEN: u64 = 56;
/// (Half a million names.)
const LIST_MAX: u64 = 64 << 20;

fn names_in(mut list: &[u8]) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    let number = |at: usize, list: &[u8]| usize::from(u16::from_le_bytes([list[at], list[at + 1]]));
    while list.len() >= 46 && list.starts_with(b"PK\x01\x02") {
        let (name, more) = (number(28, list), number(30, list) + number(32, list));
        let Some(bytes) = list.get(46..46 + name) else { break };
        if number(8, list) & 0x800 == 0 && !bytes.is_ascii() {
            names.push(bytes.to_vec());
        }
        list = list.get(46 + name + more..).unwrap_or_default();
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(page: u16, name: &str) -> Vec<u8> {
        match page {
            65001 => name.into(),
            850 => name.chars().map(|c| if c.is_ascii() { c as u8 } else { 128 + WESTERN.chars().position(|w| w == c).unwrap_or_else(|| panic!("{c}")) as u8 }).collect(),
            _ => {
                let how = match page { 932 => encoding_rs::SHIFT_JIS, 936 => encoding_rs::GBK, 949 => encoding_rs::EUC_KR, 950 => encoding_rs::BIG5, 866 => encoding_rs::IBM866, _ => encoding_rs::WINDOWS_1251 };
                let (bytes, _, wrong) = how.encode(name);
                assert!(!wrong, "{name}");
                bytes.into_owned()
            }
        }
    }

    #[test]
    fn a_download_from_anywhere_has_its_names() {
        assert_eq!(WESTERN.chars().count(), 128);
        for (page, names) in [
            (932, &["ゲーム/データ.dat", "ゲーム/日本語のゲーム.exe"][..]),
            // (Letters with a `\\` in their second byte.)
            (932, &["ソフト/表示.dll", "ソフト/十.exe"]),
            (932, &["データ.dat"]),
            (932, &["説明書.txt", "game.exe"]),
            (932, &["東方紅魔郷/th06.exe", "東方紅魔郷/bgm/01.wav"]),
            (932, &["月姫/月姫.exe"]),
            (932, &["画像/背景.bmp", "効果音/01.ogg"]),
            (932, &["最初に読んで.txt"]),
            (866, &["Игра/данные.dat", "Игра/игра.exe"]),
            (866, &["Прочти меня.txt"]),
            (866, &["Лекарство/crack.exe"]),
            (1251, &["Игра/данные.dat", "Игра/сохранения/первое.sav"]),
            (936, &["游戏/数据.dat", "游戏/开始.exe"]),
            (936, &["中文补丁/汉化说明.txt"]),
            (936, &["仙剑奇侠传.exe"]),
            (950, &["遊戲/資料.dat", "遊戲/安裝說明.txt"]),
            (950, &["金庸群俠傳.exe"]),
            (949, &["게임/데이터.dat"]),
            (949, &["한글패치.exe", "설명서.txt"]),
            (850, &["Spiel/Grüße.dat"]),
            (850, &["Pokémon.exe"]),
            (850, &["Lésé moi.txt", "Désinstaller.exe"]),
            (850, &["Müller/Schlüssel.txt", "Müller/für.dll"]),
            (850, &["Configuración.ini", "Léeme.txt"]),
            (850, &["Português.lng", "Français.lng", "Türkçe.lng"]),
            (850, &["À lire.txt"]),
            (850, &["é.txt"]),
            (65001, &["ゲーム/データ.dat", "Pokémon.exe"]),
        ] {
            let raw: Vec<_> = names.iter().map(|n| bytes(page, n)).collect();
            let letters = letters_of(&raw).unwrap_or_else(|| panic!("{names:?}"));
            assert_eq!(raw.iter().map(|n| letters.read(n)).collect::<Vec<_>>(), names, "{page}");
            assert_eq!(letters.page, page, "{names:?}");
        }
        assert_eq!(letters_of(&[b"game.exe".to_vec()]), None);
        assert_eq!(letters_of(&[]), None);
    }

    /// Whatever it is, something readable comes out, and nothing that leads to another folder.
    #[test]
    fn any_bytes_become_a_name() {
        for name in [&b"\xff\xfe\x80.exe"[..], b"\x83", b"a\x81", b"\x81\x5c", b"\xef\xbc\x8f.\xff", b"\x80..\xff"] {
            let read = letters_of(&[name.to_vec()]).unwrap().read(name);
            assert!(!read.is_empty() && !read.contains(['/', '\0', char::REPLACEMENT_CHARACTER]), "{name:?} {read:?}");
        }
    }

    #[test]
    fn the_list_of_a_zip_says_which_names_need_reading() {
        let entry = |flags: u16, name: &[u8]| {
            let mut e = b"PK\x01\x02".to_vec();
            e.extend([0; 4]);
            e.extend(flags.to_le_bytes());
            e.extend([0; 18]);
            e.extend((name.len() as u16).to_le_bytes());
            e.extend(3u16.to_le_bytes());
            e.extend(2u16.to_le_bytes());
            e.extend([0; 12]);
            e.extend(name);
            e.extend(b"abcde");
            e
        };
        let list = [entry(0, b"plain.txt"), entry(0, b"\x83f.dat"), entry(0x800, "é".as_bytes()), entry(1, b"\x82.exe")].concat();
        let end = |size: u32| [&b"PK\x05\x06\0\0\0\0\x04\0\x04\0"[..], &size.to_le_bytes(), &[9; 4], b"\x03\0", b"hi!"].concat();
        let path = std::env::temp_dir().join(format!("zts-oldnames-{}.zip", crate::canary::random_token()));
        let of = |file: Vec<u8>| {
            std::fs::write(&path, file).unwrap();
            let names = names_in_zip(&path);
            std::fs::remove_file(&path).unwrap();
            names
        };
        let both = vec![b"\x83f.dat".to_vec(), b"\x82.exe".to_vec()];
        let size = list.len() as u32;
        assert_eq!(of([b"PK..the files..", &list[..], &end(size)].concat()), both);
        // A big one says how long its list is in a second place, right behind the list.
        let mut big = b"PK\x06\x06".to_vec();
        big.extend(44u64.to_le_bytes());
        big.extend([0; 28]);
        big.extend((size as u64).to_le_bytes());
        big.extend([0; 8]);
        let at = (15 + list.len()) as u64;
        let locator = [&b"PK\x06\x07\0\0\0\0"[..], &at.to_le_bytes(), &[1, 0, 0, 0]].concat();
        assert_eq!(of([b"PK..the files..", &list[..], &big, &locator, &end(u32::MAX)].concat()), both);
        // One that is damaged, or made to be read wrongly, has no names, or some of them.
        for bad in [vec![], b"PK".to_vec(), end(size), end(u32::MAX), [&list[..40], &end(40)].concat(), [&list[..], &end(size + 1)].concat()] {
            assert!(of(bad.clone()).len() < 2, "{bad:?}");
        }
    }
}
