//! What tells Wine the language of a title, and whether this computer has letters for it.

use std::path::{Path, PathBuf};
use std::process::Command;

use zts_core::language::Language;

/// Where the title finds the data of its language.
pub const LOCALES_IN_SANDBOX: &str = "/run/zts/locale";

/// What the C library knows about text in UTF-8 without a language, which every system has. It stands in for the data of
/// the language itself, which most systems do not have: Wine asks only for the letters there, and reads names of files as
/// plain ASCII when it finds nothing.
const PLAIN: [&str; 2] = ["usr/lib/locale/C.utf8", "usr/lib/locale/C.UTF-8"];

pub fn plain_under(root: &Path) -> Option<PathBuf> {
    PLAIN.iter().map(|folder| root.join(folder)).find(|folder| folder.join("LC_CTYPE").is_file())
}

/// The name that Wine, and the C library in [`LOCALES_IN_SANDBOX`], look for.
pub fn locale(language: &Language) -> String {
    format!("{}.UTF-8", language.id)
}

/// The font files that have the letters of `code`, as fontconfig calls the language. `None`: it is not there to ask.
pub fn fonts_for(code: &str) -> Option<Vec<PathBuf>> {
    let said = Command::new("/usr/bin/fc-list").args([&format!(":lang={code}"), "file"]).output().ok().filter(|o| o.status.success())?;
    Some(String::from_utf8_lossy(&said.stdout).lines().map(|line| PathBuf::from(line.trim_end().trim_end_matches(':'))).collect())
}

/// What the user should know if the title would show boxes for letters. `own`: the folder for the fonts of its Windows.
pub fn missing_letters(language: &Language, fonts: impl Fn(&str) -> Option<Vec<PathBuf>>, own: &Path) -> Option<String> {
    let everywhere = fonts(language.own_letters?)?;
    let is_font = |file: &Path| file.extension().is_some_and(|e| ["ttf", "ttc", "otf"].iter().any(|known| e.eq_ignore_ascii_case(known)));
    let in_the_app = || std::fs::read_dir(own).is_ok_and(|mut files| files.any(|f| f.is_ok_and(|f| is_font(&f.path()))));
    // (The sandbox has the fonts of the computer, not the ones in the user's home.)
    if everywhere.iter().any(|font| font.starts_with("/usr")) || in_the_app() {
        return None;
    }
    let what = if ["ar", "he", "th"].contains(&language.own_letters?) { format!("Noto Sans {}", language.name) } else { "Noto Sans CJK".into() };
    Some(format!(
        "no font with the letters of {} was found, so the app may show boxes instead: install one for the whole computer ({what}, for example), or put a font file into the app: zts put <app> <font file> --into 'C:\\windows\\Fonts'",
        language.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn the_data_of_every_system_stands_in_for_the_language() {
        let root = std::env::temp_dir().join(format!("zts-locale-{}", zts_core::canary::random_token()));
        assert_eq!(plain_under(&root), None);
        fs::create_dir_all(root.join("usr/lib/locale/C.utf8")).unwrap();
        assert_eq!(plain_under(&root), None, "an empty folder is none");
        fs::create_dir_all(root.join("usr/lib/locale/C.UTF-8")).unwrap();
        fs::write(root.join("usr/lib/locale/C.UTF-8/LC_CTYPE"), "x").unwrap();
        assert_eq!(plain_under(&root), Some(root.join("usr/lib/locale/C.UTF-8")), "as older ones call it");
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(locale(zts_core::language::find("ja").unwrap()), "ja_JP.UTF-8");
    }

    #[test]
    fn a_language_without_letters_is_told() {
        let own = std::env::temp_dir().join(format!("zts-fonts-{}", zts_core::canary::random_token()));
        let ja = zts_core::language::find("ja").unwrap();
        let with = |files: &'static [&'static str]| move |code: &str| { assert_eq!(code, "ja"); Some(files.iter().map(PathBuf::from).collect()) };
        assert_eq!(missing_letters(ja, with(&["/usr/share/fonts/a.otf"]), &own), None);
        // (The title cannot see the fonts in the user's home.)
        for files in [&[][..], &["/home/u/.local/share/fonts/a.otf"]] {
            let hint = missing_letters(ja, with(files), &own).unwrap();
            assert!(hint.contains("Japanese") && hint.contains("Noto Sans CJK"), "{hint}");
        }
        assert_eq!(missing_letters(ja, |_| None, &own), None, "nothing is claimed that was not looked at");
        assert_eq!(missing_letters(zts_core::language::find("ru").unwrap(), |_| panic!("the usual fonts have them"), &own), None);
        fs::create_dir_all(&own).unwrap();
        fs::write(own.join("readme.txt"), "x").unwrap();
        assert!(missing_letters(ja, with(&[]), &own).is_some());
        fs::write(own.join("GOTHIC.TTC"), "x").unwrap();
        assert_eq!(missing_letters(ja, with(&[]), &own), None, "the user put one into the app");
        fs::remove_dir_all(&own).unwrap();
    }
}
