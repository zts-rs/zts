//! Programs that a title's own installer put inside its box: finding them and checking the one the user chose.
//!
//! The box keeps what an installer writes in the box copy of `C:\\` (`<box root>\\drive\\C\\…`). Only a file that is
//! there counts: a program of the host that the title never wrote is not offered and not accepted.

use std::io;

use zts_core::programs::{is_offered, is_skipped_folder, MAX_DEPTH, MAX_ENTRIES, MAX_FOUND};

use zts_core::profile::AppChanges;

use crate::host::HostFs;
use crate::winpath;

/// Where a title's box and the parts of the store it can see are.
#[derive(Debug, Clone, Copy)]
pub struct BoxPlace<'a> {
    pub box_root: &'a str,
    pub store_root: &'a str,
    /// The title's home folder, as it sees it. Its `app\\` lies next to it; nothing else of the store is searched.
    pub home: &'a str,
    /// `Refuse`: the box copy of the title's `app\\` is deleted before every launch.
    pub app_changes: AppChanges,
}

impl BoxPlace<'_> {
    /// Folders (as the title sees them) that are not searched.
    fn skips(&self, folder: &str) -> bool {
        let depth = winpath::components(folder).len();
        let name = winpath::fold(&winpath::file_name(folder).unwrap_or_default());
        if (depth == 1 && name == "windows") || is_skipped_folder(&name) {
            return true;
        }
        if winpath::eq(folder, &winpath::join(self.home, "AppData\\Local\\Temp")) {
            return true;
        }
        if self.app_changes == AppChanges::Keep && self.in_app(folder) {
            return false;
        }
        winpath::within(folder, self.store_root) && !winpath::within(folder, self.home) && !winpath::within(self.home, folder)
    }

    fn in_app(&self, path: &str) -> bool {
        winpath::parent(self.home).is_some_and(|own| winpath::within(path, &winpath::join(&own, "app")))
    }
}

/// The programs in the box, nearest to the drive root first. A folder that cannot be listed is passed over: this is a
/// list to choose from, and [`check`] judges the choice.
pub fn find(fs: &dyn HostFs, place: &BoxPlace<'_>) -> Vec<String> {
    let drives = winpath::join(place.box_root, "drive");
    let mut found: Vec<String> = Vec::new();
    let mut looked = 0usize;
    // (folder in the box copy, the same folder as the title sees it), breadth first.
    let mut queue: std::collections::VecDeque<(String, String)> = Default::default();
    for d in fs.list_dir(&drives).unwrap_or_default() {
        if d.is_dir && !d.reparse && d.name.len() == 1 && d.name.as_bytes()[0].is_ascii_alphabetic() {
            queue.push_back((winpath::join(&drives, &d.name), format!("{}:\\", d.name.to_ascii_uppercase())));
        }
    }
    while let Some((copy, seen)) = queue.pop_front() {
        let deeper = winpath::components(&seen).len() < MAX_DEPTH;
        let _ = fs.visit_dir(&copy, &mut |e| {
            looked += 1;
            let path = winpath::join(&seen, &e.name);
            if e.reparse {
                // A link leads out of what the box holds.
            } else if e.is_dir {
                if deeper && !place.skips(&path) {
                    queue.push_back((winpath::join(&copy, &e.name), path));
                }
            } else if is_offered(&e.name) && !(place.in_app(&path) && fs.stat(&path).is_ok()) {
                // (An added program that changed itself is still the added one.)
                found.push(path);
            }
            looked < MAX_ENTRIES && found.len() < MAX_FOUND
        });
        if looked >= MAX_ENTRIES || found.len() >= MAX_FOUND {
            break;
        }
    }
    found.sort_by_key(|p| (winpath::components(p).len(), winpath::fold(p)));
    found
}

/// Whether `program` can be started from the box: a plain file there, reached through real folders only.
pub fn check(fs: &dyn HostFs, place: &BoxPlace<'_>, program: &str) -> Result<(), String> {
    zts_core::profile::validate_windows_program(program).map_err(|e| format!("{program}: {e}"))?;
    if place.app_changes == AppChanges::Refuse && place.in_app(program) {
        return Err(format!("{program} is in the box's copy of the added files, which is deleted before every launch"));
    }
    let gone = || format!("{program} is not in this app's box");
    let letter = winpath::drive_letter(program).ok_or_else(gone)?;
    let mut at = winpath::join(&winpath::join(place.box_root, "drive"), &letter.to_string());
    let parts = winpath::components(program);
    for (i, part) in parts.iter().enumerate() {
        at = winpath::join(&at, part);
        let entry = fs.stat(&at).map_err(|e| if e.kind() == io::ErrorKind::NotFound { gone() } else { format!("{program}: {e}") })?;
        if entry.reparse {
            return Err(format!("{program} is reached through a link in the box"));
        }
        if entry.is_dir != (i + 1 < parts.len()) {
            return Err(if entry.is_dir { format!("{program} is not a file") } else { gone() });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::MockFs;

    const ROOT: &str = "C:\\Sandbox\\alice\\zts_1";
    const STORE: &str = "C:\\zts\\S-1";
    const HOME: &str = "C:\\zts\\S-1\\apps\\1\\home";

    fn place() -> BoxPlace<'static> {
        BoxPlace { box_root: ROOT, store_root: STORE, home: HOME, app_changes: AppChanges::Refuse }
    }

    fn with(files: &[&str]) -> MockFs {
        let fs = MockFs::new();
        for f in files {
            fs.file(&winpath::box_copy_path(ROOT, f).unwrap());
        }
        fs
    }

    #[test]
    fn finds_what_an_installer_put_in_the_usual_places() {
        let fs = with(&[
            "C:\\Program Files (x86)\\Game\\bin\\Game.exe",
            "C:\\Games\\Other\\other.EXE",
            "C:\\zts\\S-1\\apps\\1\\home\\AppData\\Local\\Programs\\Tool\\tool.exe",
            "C:\\Games\\Other\\data.pak",
            "C:\\Games\\Other\\Play Other.cmd",
        ]);
        assert_eq!(
            find(&fs, &place()),
            [
                "C:\\Games\\Other\\other.EXE",
                "C:\\Games\\Other\\Play Other.cmd",
                "C:\\Program Files (x86)\\Game\\bin\\Game.exe",
                "C:\\zts\\S-1\\apps\\1\\home\\AppData\\Local\\Programs\\Tool\\tool.exe",
            ]
        );
    }

    /// What nobody plays: the added file's own copy (deleted before every launch), temporary unpacking folders,
    /// Windows' files, uninstallers and the runtimes installers bring along, and zts's own probe files.
    #[test]
    fn leaves_out_what_is_not_a_program_to_start() {
        let fs = with(&[
            "C:\\zts\\S-1\\apps\\1\\app\\files\\setup.exe",
            "C:\\zts\\S-1\\apps\\1\\home\\AppData\\Local\\Temp\\is-1.tmp\\setup.exe",
            "C:\\Windows\\SysWOW64\\thing.exe",
            "C:\\ProgramData\\Package Cache\\{1}\\VC_redist.x64.exe",
            "C:\\Games\\G\\unins000.exe",
            "C:\\Games\\G\\Uninstall.exe",
            "C:\\Games\\G\\remove.bat",
            "C:\\Games\\G\\UnityCrashHandler64.exe",
            "C:\\Games\\G\\_CommonRedist\\DirectX\\any.exe",
            "C:\\Games\\G\\vcredist_x86.exe",
            "C:\\Games\\G\\dxsetup.exe",
            "C:\\Games\\G\\zts-probe-1.exe",
        ]);
        assert_eq!(find(&fs, &place()), Vec::<String>::new());
    }

    /// A self-extracting archive unpacks next to itself, and that lasts unless the profile refuses it.
    #[test]
    fn finds_what_an_archive_unpacked_next_to_itself() {
        let game = "C:\\zts\\S-1\\apps\\1\\app\\files\\Game\\play.exe";
        let added = "C:\\zts\\S-1\\apps\\1\\app\\files\\unpack.exe";
        let other = "C:\\zts\\S-1\\apps\\2\\app\\files\\other.exe";
        let fs = with(&[game, added, other]);
        fs.file(added);
        let keep = BoxPlace { app_changes: AppChanges::Keep, ..place() };
        assert_eq!(find(&fs, &keep), [game], "neither the added file, which changed itself, nor another title's");
        assert_eq!(check(&fs, &keep, game), Ok(()));
        assert_eq!(find(&fs, &place()), Vec::<String>::new());
    }

    #[test]
    fn a_link_in_the_box_is_never_followed_or_offered() {
        let fs = with(&["C:\\Games\\real.exe"]);
        fs.reparse_dir(&format!("{ROOT}\\drive\\C\\Games\\link"));
        fs.file(&format!("{ROOT}\\drive\\C\\Games\\link\\out.exe"));
        assert_eq!(find(&fs, &place()), ["C:\\Games\\real.exe"]);
        assert!(check(&fs, &place(), "C:\\Games\\link\\out.exe").unwrap_err().contains("link"));
    }

    #[test]
    fn a_box_that_never_ran_has_no_programs() {
        assert_eq!(find(&MockFs::new(), &place()), Vec::<String>::new());
    }

    #[test]
    fn only_a_program_that_is_in_the_box_can_be_chosen() {
        let fs = with(&["C:\\Games\\G\\game.exe", "C:\\Games\\G\\readme.txt", "C:\\zts\\S-1\\apps\\1\\app\\files\\setup.exe"]);
        fs.file("C:\\Windows\\notepad.exe");
        fs.dir(&winpath::box_copy_path(ROOT, "C:\\Games\\folder.exe").unwrap());
        assert_eq!(check(&fs, &place(), "C:\\Games\\G\\game.exe"), Ok(()));
        for (bad, why) in [
            ("C:\\Windows\\notepad.exe", "is not in this app's box"),
            ("C:\\Games\\G\\gone.exe", "is not in this app's box"),
            ("C:\\Games\\folder.exe", "not a file"),
            ("C:\\Games\\G\\readme.txt", ".exe"),
            ("C:\\Games\\..\\x.exe", ".."),
            ("game.exe", "absolute"),
            ("C:\\zts\\S-1\\apps\\1\\app\\files\\setup.exe", "deleted before every launch"),
        ] {
            let e = check(&fs, &place(), bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
