//! Programs that a Windows title's own installer put inside its Wine prefix (`<home>/.wine/drive_c`), or unpacked into the
//! title's own folder: finding them and checking the one the user chose. The title sees them as `C:\…` and `Z:\app\…`, and
//! that is how they are named here.
//!
//! Both places are the title's to write, so its links are never followed: a program is a plain file reached through real
//! folders. (A title that swaps one afterwards only changes what runs inside its own sandbox.)

use std::collections::VecDeque;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use zts_core::programs::{is_offered, is_skipped_folder, MAX_DEPTH, MAX_ENTRIES, MAX_FOUND};

/// The prefix's drive C, below the title's home.
pub const DRIVE_C: &str = ".wine/drive_c";
/// The title's own folder as Wine names it: `/app` in the sandbox.
pub const APP_FOLDER: &str = "Z:\\app";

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
    if real_folder(home, DRIVE_C) {
        find_below(&home.join(DRIVE_C), "C:", skips)
    } else {
        Vec::new()
    }
}

/// [`find`], and what the title added to its own folder (`changes`, seen by Wine as [`APP_FOLDER`]): a self-extracting
/// archive unpacks next to itself.
pub fn find_all(home: &Path, changes: &Path) -> Vec<String> {
    let mut found = find(home);
    if fs::symlink_metadata(changes).is_ok_and(|m| m.is_dir()) {
        found.extend(find_below(changes, APP_FOLDER, |f| f.last().is_some_and(|name| is_skipped_folder(name))));
    }
    found
}

/// `named`: what the title calls `root`.
fn find_below(root: &Path, named: &str, skips: impl Fn(&[String]) -> bool) -> Vec<String> {
    let found = walk(root, skips, |_, name| is_offered(name));
    // A name Windows could not have (Wine shows it mangled) cannot be chosen, so it is not offered either.
    found.into_iter().map(|p| format!("{named}\\{}", p.join("\\"))).filter(|p| zts_core::profile::validate_windows_program(p).is_ok()).collect()
}

/// The plain files below `root` that are `wanted` (by their path and name), nearest to the root first, each as its names
/// from there down. No link is followed.
pub(crate) fn walk(root: &Path, skips: impl Fn(&[String]) -> bool, wanted: impl Fn(&Path, &str) -> bool) -> Vec<Vec<String>> {
    let mut found: Vec<Vec<String>> = Vec::new();
    let mut looked = 0usize;
    let mut queue: VecDeque<(PathBuf, Vec<String>)> = VecDeque::from([(root.to_path_buf(), Vec::new())]);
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
            } else if kind.is_file() && wanted(&e.path(), &name) {
                found.push(path);
            }
        }
    }
    found.sort_by_key(|p| (p.len(), p.join("\\").to_lowercase()));
    found
}

/// Every part of `below` under `root` is a real folder (no link).
pub(crate) fn real_folder(root: &Path, below: &str) -> bool {
    let mut at = root.to_path_buf();
    Path::new(below).components().all(|c| {
        at.push(c);
        fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir())
    })
}

/// The part of `program` below `folder` (`C:`, `Z:\\app`), compared as Windows does.
fn below<'a>(program: &'a str, folder: &str) -> Option<&'a str> {
    let (head, rest) = program.split_at_checked(folder.len())?;
    rest.strip_prefix('\\').filter(|r| !r.is_empty() && head.eq_ignore_ascii_case(folder))
}

/// Where the sandbox finds `program`: in the prefix (`C:\\…`) or among what the title added to its own folder.
pub fn place(home: &Path, changes: &Path, program: &str) -> Result<String, String> {
    match below(program, APP_FOLDER) {
        Some(rest) => {
            zts_core::profile::validate_windows_program(program).map_err(|e| format!("{program}: {e}"))?;
            Ok(format!("/app/{}", check_below(changes, rest, program)?.display()))
        }
        None => Ok(format!("/home/zts/{}", check(home, program)?.display())),
    }
}

/// Whether `program` can be started from the prefix: a plain file there, reached through real folders only. Answers the
/// path below the title's home. Names are compared as Wine does, without case, if there is no exact one.
pub fn check(home: &Path, program: &str) -> Result<PathBuf, String> {
    zts_core::profile::validate_windows_program(program).map_err(|e| format!("{program}: {e}"))?;
    let rest = below(program, "C:").filter(|_| real_folder(home, DRIVE_C)).ok_or_else(|| gone(program))?;
    check_below(&home.join(DRIVE_C), rest, program).map(|p| Path::new(DRIVE_C).join(p))
}

pub(crate) fn gone(program: &str) -> String {
    format!("{program} is not in this app's box")
}

fn check_below(root: &Path, below: &str, program: &str) -> Result<PathBuf, String> {
    if !fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        return Err(gone(program));
    }
    let mut rel = PathBuf::new();
    let parts: Vec<&str> = below.split('\\').collect();
    for (i, part) in parts.iter().enumerate() {
        let dir = root.join(&rel);
        let name = match fs::symlink_metadata(dir.join(part)) {
            Ok(_) => part.to_string(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => same_name(&dir, part).ok_or_else(|| gone(program))?,
            Err(e) => return Err(format!("{program}: {e}")),
        };
        rel.push(name);
        let m = fs::symlink_metadata(root.join(&rel)).map_err(|e| format!("{program}: {e}"))?;
        if m.is_symlink() {
            return Err(format!("{program} is reached through a link in the box"));
        }
        if i + 1 < parts.len() {
            if !m.is_dir() {
                return Err(gone(program));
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

    /// A self-extracting archive unpacks next to itself: Wine calls that folder `Z:\\app`, and what it holds beyond the
    /// added files is in the title's changes.
    #[test]
    fn finds_what_an_archive_unpacked_next_to_itself() {
        let h = Home::with(&["Games/G/game.exe"]);
        let changes = Home::with(&[]);
        let unpacked = changes.0.join("My Game/bin");
        fs::create_dir_all(&unpacked).unwrap();
        fs::write(unpacked.join("Play.exe"), b"MZ").unwrap();
        std::os::unix::fs::symlink("/usr/bin", changes.0.join("link")).unwrap();
        assert_eq!(find_all(&h.0, &changes.0), ["C:\\Games\\G\\game.exe", "Z:\\app\\My Game\\bin\\Play.exe"]);
        assert_eq!(place(&h.0, &changes.0, "z:\\app\\my game\\bin\\play.exe"), Ok("/app/My Game/bin/Play.exe".into()));
        assert_eq!(place(&h.0, &changes.0, "C:\\Games\\G\\game.exe"), Ok("/home/zts/.wine/drive_c/Games/G/game.exe".into()));
        for bad in ["Z:\\app\\gone.exe", "Z:\\app\\link\\x.exe", "Z:\\usr\\bin\\x.exe", "Z:\\app", "Z:\\application\\Play.exe"] {
            assert!(place(&h.0, &changes.0, bad).is_err(), "{bad}");
        }
        // Nothing was unpacked, or the title never ran: only the drive is looked at.
        assert_eq!(find_all(&h.0, &changes.0.join("none")), ["C:\\Games\\G\\game.exe"]);
    }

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
            "Games/Other/Play Other.bat",
        ]);
        assert_eq!(
            find(&h.0),
            [
                "C:\\Games\\Other\\other.EXE",
                "C:\\Games\\Other\\Play Other.bat",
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
            "Games/G/Verify files.bat",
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
