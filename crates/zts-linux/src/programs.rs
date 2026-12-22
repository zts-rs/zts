//! Programs that a Windows title's own installer put inside its Wine prefix (`<home>/.wine/drive_c`): finding them and
//! checking the one the user chose. The title sees them as `C:\…`, and that is how they are named here.
//!
//! The prefix is the title's to write, so its links are never followed: a program is a plain file reached through real
//! folders. (A title that swaps one afterwards only changes what runs inside its own sandbox.)

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use zts_core::programs::{is_program_name, is_skipped_folder, MAX_DEPTH, MAX_ENTRIES, MAX_FOUND};

/// The prefix's drive C, below the title's home.
pub const DRIVE_C: &str = ".wine/drive_c";

/// Programs Wine itself puts in every prefix, below `Program Files` and `Program Files (x86)`.
const WINE_OWN: &[&str] = &["internet explorer", "windows media player", "windows nt"];

/// Folders (their names from the drive root down) that are not searched.
fn skips(folder: &[String]) -> bool {
    let f: Vec<String> = folder.iter().map(|p| p.to_lowercase()).collect();
    let f: Vec<&str> = f.iter().map(String::as_str).collect();
    match f.as_slice() {
        ["windows"] => true,
        ["program files" | "program files (x86)", own] if WINE_OWN.contains(own) => true,
        ["users", _, "temp"] | ["users", _, "appdata", "local", "temp"] => true,
        _ => folder.last().is_some_and(|name| is_skipped_folder(name)),
    }
}

/// The programs in the prefix, nearest to the drive root first. A folder that cannot be listed, and a name that is not
/// UTF-8, is passed over: this is a list to choose from, and [`check`] judges the choice.
pub fn find(home: &Path) -> Vec<String> {
    let mut found: Vec<Vec<String>> = Vec::new();
    let mut looked = 0usize;
    let mut queue: VecDeque<(PathBuf, Vec<String>)> = VecDeque::new();
    if real_folder(home, DRIVE_C) {
        queue.push_back((home.join(DRIVE_C), Vec::new()));
    }
    'search: while let Some((dir, seen)) = queue.pop_front() {
        for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
            looked += 1;
            if looked > MAX_ENTRIES || found.len() >= MAX_FOUND {
                break 'search;
            }
            // `file_type` does not follow a link.
            let (Ok(name), Ok(kind)) = (e.file_name().into_string(), e.file_type()) else { continue };
            let mut path = seen.clone();
            path.push(name.clone());
            if kind.is_dir() {
                if path.len() < MAX_DEPTH && !skips(&path) {
                    queue.push_back((e.path(), path));
                }
            } else if kind.is_file() && is_program_name(&name) {
                found.push(path);
            }
        }
    }
    found.sort_by_key(|p| (p.len(), p.join("\\").to_lowercase()));
    // A name Windows could not have (Wine shows it mangled) cannot be chosen, so it is not offered either.
    found.into_iter().map(|p| format!("C:\\{}", p.join("\\"))).filter(|p| zts_core::profile::validate_windows_program(p).is_ok()).collect()
}

/// Every part of `below` under `root` is a real folder (no link).
fn real_folder(root: &Path, below: &str) -> bool {
    let mut at = root.to_path_buf();
    Path::new(below).components().all(|c| {
        at.push(c);
        fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir())
    })
}

/// Whether `program` can be started from the prefix: a plain file there, reached through real folders only. Answers the
/// path below the title's home. Names are compared as Wine does, without case, if there is no exact one.
pub fn check(home: &Path, program: &str) -> Result<PathBuf, String> {
    zts_core::profile::validate_windows_program(program).map_err(|e| format!("{program}: {e}"))?;
    let gone = || format!("{program} is not in this app's box");
    let below = match program.split_at(3) {
        (drive, rest) if drive.eq_ignore_ascii_case("c:\\") => rest,
        _ => return Err(gone()),
    };
    if !real_folder(home, DRIVE_C) {
        return Err(gone());
    }
    let mut rel = PathBuf::from(DRIVE_C);
    let parts: Vec<&str> = below.split('\\').collect();
    for (i, part) in parts.iter().enumerate() {
        let dir = home.join(&rel);
        let name = match fs::symlink_metadata(dir.join(part)) {
            Ok(_) => part.to_string(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => same_name(&dir, part).ok_or_else(gone)?,
            Err(e) => return Err(format!("{program}: {e}")),
        };
        rel.push(name);
        let m = fs::symlink_metadata(home.join(&rel)).map_err(|e| format!("{program}: {e}"))?;
        if m.is_symlink() {
            return Err(format!("{program} is reached through a link in the box"));
        }
        if i + 1 < parts.len() {
            if !m.is_dir() {
                return Err(gone());
            }
        } else if !m.is_file() {
            return Err(format!("{program} is not a file"));
        }
    }
    Ok(rel)
}

/// The entry of `dir` that differs from `name` only in case.
fn same_name(dir: &Path, name: &str) -> Option<String> {
    let want = name.to_lowercase();
    fs::read_dir(dir).ok()?.flatten().filter_map(|e| e.file_name().into_string().ok()).find(|n| n.to_lowercase() == want)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Home(PathBuf);

    impl Home {
        fn with(files: &[&str]) -> Home {
            let h = Home(std::env::temp_dir().join(format!("zts-programs-{}", zts_core::canary::random_token())));
            fs::create_dir_all(h.0.join(DRIVE_C)).unwrap();
            for f in files {
                h.file(f);
            }
            h
        }
        fn at(&self, below: &str) -> PathBuf {
            self.0.join(DRIVE_C).join(below)
        }
        fn file(&self, below: &str) {
            fs::create_dir_all(self.at(below).parent().unwrap()).unwrap();
            fs::write(self.at(below), b"MZ").unwrap();
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn finds_what_an_installer_put_in_the_prefix() {
        let h = Home::with(&[
            "Program Files (x86)/Game/bin/Game.exe",
            "Games/Other/other.EXE",
            "users/player/AppData/Local/Programs/Tool/tool.exe",
            "Games/Other/data.pak",
        ]);
        assert_eq!(
            find(&h.0),
            [
                "C:\\Games\\Other\\other.EXE",
                "C:\\Program Files (x86)\\Game\\bin\\Game.exe",
                "C:\\users\\player\\AppData\\Local\\Programs\\Tool\\tool.exe",
            ]
        );
    }

    /// Wine's own programs are in every prefix: none of them is something the user installed.
    #[test]
    fn leaves_out_wines_own_programs_temporary_files_and_runtimes() {
        let h = Home::with(&[
            "windows/system32/notepad.exe",
            "Program Files/Internet Explorer/iexplore.exe",
            "Program Files (x86)/Windows Media Player/wmplayer.exe",
            "Program Files/Windows NT/Accessories/wordpad.exe",
            "users/player/Temp/is-1.tmp/setup.exe",
            "users/player/AppData/Local/Temp/is-1.tmp/setup.exe",
            "Games/G/unins000.exe",
            "Games/G/_CommonRedist/any.exe",
        ]);
        assert_eq!(find(&h.0), Vec::<String>::new());
    }

    #[test]
    fn a_link_in_the_prefix_is_never_followed_or_offered() {
        let h = Home::with(&["Games/real.exe"]);
        std::os::unix::fs::symlink("/usr/bin", h.at("Games/link")).unwrap();
        std::os::unix::fs::symlink(h.at("Games/real.exe"), h.at("Games/alias.exe")).unwrap();
        assert_eq!(find(&h.0), ["C:\\Games\\real.exe"]);
        for p in ["C:\\Games\\link\\x.exe", "C:\\Games\\alias.exe"] {
            assert!(check(&h.0, p).unwrap_err().contains("link"), "{p}");
        }
    }

    #[test]
    fn a_prefix_that_is_missing_or_is_a_link_has_no_programs() {
        let h = Home::with(&["Games/real.exe"]);
        let other = Home::with(&[]);
        fs::remove_dir_all(other.0.join(".wine")).unwrap();
        assert_eq!(find(&other.0), Vec::<String>::new());
        std::os::unix::fs::symlink(h.0.join(".wine"), other.0.join(".wine")).unwrap();
        assert_eq!(find(&other.0), Vec::<String>::new());
        assert!(check(&other.0, "C:\\Games\\real.exe").is_err());
    }

    #[test]
    fn only_a_program_that_is_in_the_prefix_can_be_chosen() {
        let h = Home::with(&["Games/G/game.exe", "Games/G/readme.txt"]);
        fs::create_dir_all(h.at("Games/folder.exe")).unwrap();
        assert_eq!(check(&h.0, "C:\\Games\\G\\game.exe"), Ok(PathBuf::from(".wine/drive_c/Games/G/game.exe")));
        // Wine finds a name whatever its case, so the choice does too, and answers the name on disk.
        assert_eq!(check(&h.0, "c:\\games\\g\\GAME.EXE"), Ok(PathBuf::from(".wine/drive_c/Games/G/game.exe")));
        for (bad, why) in [
            ("D:\\Games\\G\\game.exe", "is not in this app's box"),
            ("C:\\Games\\G\\gone.exe", "is not in this app's box"),
            ("C:\\Games\\folder.exe", "not a file"),
            ("C:\\Games\\G\\readme.txt", ".exe"),
            ("C:\\Games\\..\\x.exe", ".."),
            ("game.exe", "absolute"),
        ] {
            let e = check(&h.0, bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
