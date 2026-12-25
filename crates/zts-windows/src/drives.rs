//! On which drive zts keeps the apps, their saves and their boxes.
//!
//! The default is the system drive, which is often the small one. An account can choose another fixed NTFS drive
//! (`zts drive D:`): it gets a store of its own there (`D:\zts\<SID>`), and the boxes of its titles lie on the same
//! drive (`D:\Sandbox`), because what an installer unpacks is as big as the game. Each drive has its own apps: nothing
//! is moved. The choice is kept in the private folder of the default store, where no title can read or change it;
//! `ZTS_HOME` wins over it.

use std::io;
use std::path::PathBuf;

use zts_core::disk::readable_size;
use zts_core::private::PrivateCreate;
use zts_core::store::{Store, WIN_PRIVATE};
use zts_core::{Result, ZtsError};

use crate::boxcfg;
use crate::host::{HostFs, HostInfo, Volume, VolumeKind};
use crate::layout::{self, StoreAccess};
use crate::winpath;

/// The file in the default store's `private\` that names the chosen drive.
const CHOICE: &str = "drive";

/// A drive that can hold apps.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Drive {
    /// `D:`
    pub drive: String,
    /// Free bytes for this account.
    pub free: Option<u64>,
    /// How many apps zts keeps there.
    pub apps: usize,
    /// Whether new apps go there.
    pub current: bool,
}

impl std::fmt::Display for Drive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let free = self.free.map_or("free space not known".to_string(), |free| format!("{} free", readable_size(free)));
        write!(f, "{} {}  {free}, {} app{}", if self.current { '*' } else { ' ' }, self.drive, self.apps, if self.apps == 1 { "" } else { "s" })
    }
}

/// The letter of a drive someone typed: `D`, `D:` or `D:\`.
pub fn letter(typed: &str) -> Option<char> {
    let mut chars = typed.strip_suffix('\\').unwrap_or(typed).trim_end_matches(':').chars();
    chars.next().filter(|c| c.is_ascii_alphabetic() && chars.next().is_none()).map(|c| c.to_ascii_uppercase())
}

/// What to do when the drive in use is full: the drive with the most room, if one has more.
pub fn roomier(drives: &[Drive]) -> Option<String> {
    let here = drives.iter().find(|d| d.current).and_then(|d| d.free).unwrap_or(0);
    let best = drives.iter().filter(|d| !d.current && d.free > Some(here)).max_by_key(|d| d.free)?;
    Some(format!("drive {0} has {1} free; `zts drive {0}` keeps your apps there from then on", best.drive, readable_size(best.free?)))
}

/// A folder [`Drives::choose`] makes, by who may use it (always the system and the administrators too).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Folder {
    /// `D:\zts`: every account may make its own folder in it, and change nobody else's.
    OfAllAccounts,
    /// `D:\zts\<SID>`.
    OfThisAccount,
}

/// The store of this account on drive `letter`.
pub fn root_on(host: &HostInfo, letter: char) -> String {
    format!("{}:\\zts\\{}", letter.to_ascii_uppercase(), host.sid)
}

/// Where Sandboxie keeps the boxes of a store: for the store of a drive ([`root_on`]) on that drive, for any other one
/// (a `ZTS_HOME`) on the system drive.
pub fn sandbox_root(host: &HostInfo, store_root: &str) -> String {
    let own = winpath::drive_letter(store_root).filter(|l| winpath::eq(store_root, &root_on(host, *l)));
    format!("{}:\\Sandbox", own.unwrap_or(host.system_drive).to_ascii_uppercase())
}

/// What the choice is read from and made with.
pub struct Drives<'a> {
    pub host: &'a HostInfo,
    pub fs: &'a dyn HostFs,
    /// Where this process finds a drive path.
    pub local: &'a dyn Fn(&str) -> PathBuf,
}

impl Drives<'_> {
    fn default_root(&self) -> String {
        root_on(self.host, self.host.system_drive)
    }

    fn choice_file(&self) -> PathBuf {
        (self.local)(&winpath::join(&winpath::join(&self.default_root(), WIN_PRIVATE), CHOICE))
    }

    /// The store root this account uses: `zts_home` if it is set, the chosen drive, or the default. The choice only
    /// counts in a default store that is this account's own, so nobody else can have made it.
    pub fn store_root(&self, zts_home: Option<&str>) -> Result<String> {
        if let Some(home) = zts_home {
            return Ok(home.to_string());
        }
        let file = self.choice_file();
        let chosen = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(self.default_root()),
            Err(e) => return Err(ZtsError::io(format!("reading {}", file.display()), e)),
        };
        layout::check_root_security_only(self.host, self.fs, &self.default_root())?;
        let system = self.host.system_drive;
        let letter = match chosen.trim().as_bytes() {
            [letter] if letter.is_ascii_alphabetic() => char::from(*letter).to_ascii_uppercase(),
            _ => return Err(refuse(format!("{} names no drive; choose one again with `zts drive {system}:`", file.display()))),
        };
        if self.volume(letter).is_none() {
            return Err(refuse(format!("zts keeps your apps on drive {letter}:, which is not connected: connect it, or use the ones on {system}: with `zts drive {system}:`")));
        }
        let root = root_on(self.host, letter);
        if !(self.local)(&root).exists() {
            return Err(refuse(format!(
                "zts keeps your apps in {root}, and that folder is gone: connect the drive it was on, start with a new one with `zts drive {letter}:`, or use the apps on {system}: with `zts drive {system}:`"
            )));
        }
        Ok(root)
    }

    fn volume(&self, letter: char) -> Option<&Volume> {
        let mounted = format!("{letter}:\\");
        self.host.volumes.iter().find(|v| v.mount_points.iter().any(|m| m.eq_ignore_ascii_case(&mounted)))
    }

    /// The drives that can hold apps, the system drive first. `current` is the store root in use.
    pub fn list(&self, current: &str) -> Vec<Drive> {
        let mut letters: Vec<char> = ('A'..='Z').filter(|l| self.volume(*l).is_some_and(|v| v.kind == VolumeKind::Fixed && v.fs_name.eq_ignore_ascii_case("NTFS"))).collect();
        letters.sort_by_key(|l| *l != self.host.system_drive);
        letters
            .into_iter()
            .map(|l| Drive {
                drive: format!("{l}:"),
                free: zts_core::disk::free_space(&(self.local)(&format!("{l}:\\"))),
                apps: Store::windows(&(self.local)(&root_on(self.host, l))).title_map().map(|titles| titles.len()).unwrap_or(0),
                current: winpath::drive_letter(current).is_some_and(|c| c.eq_ignore_ascii_case(&l)),
            })
            .collect()
    }

    /// Makes drive `letter` the one whose apps are used from now on, and creates its store if it has none.
    /// `private` makes the private files of the default store.
    pub fn choose(&self, letter: char, create: &dyn Fn(&str, Folder) -> io::Result<()>, private: Option<&dyn PrivateCreate>) -> Result<()> {
        let letter = letter.to_ascii_uppercase();
        if self.volume(letter).is_none() {
            return Err(refuse(format!("there is no drive {letter}:")));
        }
        let root = root_on(self.host, letter);
        let top = format!("{letter}:\\zts");
        if letter != self.host.system_drive && !(self.local)(&root).exists() {
            // Judged before anything is made there.
            boxcfg::check_store_volume(self.host, &root)?;
            for (folder, kind) in [(&top, Folder::OfAllAccounts), (&root, Folder::OfThisAccount)] {
                match create(folder, kind) {
                    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(ZtsError::io(format!("creating {folder}"), e)),
                    _ => {}
                }
            }
        }
        boxcfg::check_store_root(self.host, self.fs, &root)?;
        layout::check_store(self.host, self.fs, &root, StoreAccess::ReadOnly)?;

        layout::check_root_security_only(self.host, self.fs, &self.default_root())?;
        let file = self.choice_file();
        let failed = |e| ZtsError::io(format!("writing {}", file.display()), e);
        let folder = file.parent().expect("a file in the store");
        if !zts_core::private::create_dir_all(private, folder).map_err(failed)? {
            std::fs::create_dir_all(folder).map_err(failed)?;
        }
        match std::fs::remove_file(&file) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(failed(e)),
            _ => {}
        }
        if letter == self.host.system_drive {
            return Ok(());
        }
        zts_core::private::create_file(private, &file).map_err(failed)?;
        std::fs::write(&file, letter.to_string()).map_err(failed)
    }
}

fn refuse(message: String) -> ZtsError {
    ZtsError::Unsupported(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::Platform;
    use crate::testplat::{TestPlatform, SID};

    struct Pc(std::sync::Arc<TestPlatform>);

    impl Pc {
        /// A PC with an NTFS drive D: beside C:, a USB stick and an exFAT drive.
        fn new() -> Self {
            let plat = TestPlatform::new();
            plat.with(|s| s.more_drives = true);
            for drive in ["D:\\", "E:\\", "F:\\"] {
                std::fs::create_dir_all(plat.local(drive)).unwrap();
            }
            Pc(plat)
        }
        fn host(&self) -> HostInfo {
            self.0.host().unwrap()
        }
        fn drives<R>(&self, f: impl FnOnce(&Drives<'_>) -> R) -> R {
            f(&Drives { host: &self.host(), fs: self.0.fs(), local: &|p| self.0.local(p) })
        }
        fn root(&self, zts_home: Option<&str>) -> Result<String> {
            self.drives(|d| d.store_root(zts_home))
        }
        fn choose(&self, letter: char) -> Result<()> {
            self.drives(|d| d.choose(letter, &|p, _| std::fs::create_dir(self.0.local(p)), None))
        }
        fn list(&self) -> Vec<Drive> {
            let current = self.root(None).unwrap();
            self.drives(|d| d.list(&current))
        }
    }

    #[test]
    fn apps_go_to_the_drive_that_was_chosen() {
        let pc = Pc::new();
        let (on_c, on_d) = (format!("C:\\zts\\{SID}"), format!("D:\\zts\\{SID}"));
        assert_eq!(pc.root(None).unwrap(), on_c);
        pc.choose('d').unwrap();
        assert_eq!(pc.root(None).unwrap(), on_d);
        assert!(pc.0.local(&on_d).is_dir(), "its store is there");
        assert_eq!(sandbox_root(&pc.host(), &on_d), "D:\\Sandbox");
        assert_eq!(sandbox_root(&pc.host(), &on_c), "C:\\Sandbox");
        // `ZTS_HOME` is a choice too, for whoever sets it.
        assert_eq!(pc.root(Some("D:\\other")).unwrap(), "D:\\other");
        assert_eq!(sandbox_root(&pc.host(), "D:\\other"), "C:\\Sandbox", "where its boxes have always been");
        // Choosing again and going back.
        pc.choose('D').unwrap();
        pc.choose('C').unwrap();
        assert_eq!(pc.root(None).unwrap(), on_c);
    }

    #[test]
    fn only_drives_that_can_hold_a_store_are_offered() {
        let pc = Pc::new();
        let names = |drives: Vec<Drive>| drives.into_iter().map(|d| (d.drive, d.apps, d.current)).collect::<Vec<_>>();
        assert_eq!(names(pc.list()), [("C:".into(), 0, true), ("D:".into(), 0, false)]);
        assert!(pc.list().iter().all(|d| d.free.is_some_and(|free| free > 0)));
        pc.choose('D').unwrap();
        let src = pc.0.root.join("game.exe");
        std::fs::write(&src, b"MZ").unwrap();
        Store::windows(&pc.0.local(&format!("D:\\zts\\{SID}"))).add_app("game", &src, None, zts_core::profile::AppKind::Windows).unwrap();
        assert_eq!(names(pc.list()), [("C:".into(), 0, false), ("D:".into(), 1, true)]);
        for (letter, why) in [('E', "removable"), ('F', "NTFS"), ('X', "no drive")] {
            let e = pc.choose(letter).unwrap_err().to_string();
            assert!(e.contains(why), "{letter}: {e}");
            assert_eq!(pc.root(None).unwrap(), format!("D:\\zts\\{SID}"), "the choice stays");
        }
    }

    #[test]
    fn a_full_drive_is_answered_with_one_that_has_room() {
        let drive = |letter: &str, free, current| Drive { drive: letter.into(), free, apps: 1, current };
        let (c, d, g) = (drive("C:", Some(3_000_000_000), true), drive("D:", Some(5_000_000_000), false), drive("G:", Some(800_000_000_000), false));
        let said = roomier(&[c.clone(), d.clone(), g.clone()]).unwrap();
        assert!(said.contains("G: has 800.0 GB free") && said.contains("`zts drive G:`"), "{said}");
        assert_eq!(roomier(&[c.clone(), drive("D:", Some(1), false), drive("G:", None, false)]), None, "no better");
        assert_eq!(roomier(std::slice::from_ref(&c)), None);
        assert_eq!(c.to_string(), "* C:  3.0 GB free, 1 app");
        assert_eq!(Drive { apps: 0, free: None, ..d }.to_string(), "  D:  free space not known, 0 apps");
    }

    #[test]
    fn a_drive_is_named_as_people_write_it() {
        for typed in ["d", "D:", "D:\\"] {
            assert_eq!(letter(typed), Some('D'), "{typed}");
        }
        for typed in ["", ":", "DD:", "D:\\games", "é", "1:", "D;"] {
            assert_eq!(letter(typed), None, "{typed}");
        }
    }

    /// An external drive that is not connected must not look like an empty library, nor send new apps elsewhere.
    #[test]
    fn a_chosen_drive_that_is_gone_is_said_to_be() {
        let pc = Pc::new();
        pc.choose('D').unwrap();
        pc.0.with(|s| s.more_drives = false);
        let e = pc.root(None).unwrap_err().to_string();
        assert!(e.contains("D:") && e.contains("zts drive C:"), "{e}");
        // Another drive has its letter now, or it was emptied.
        pc.0.with(|s| s.more_drives = true);
        std::fs::remove_dir_all(pc.0.local("D:\\zts")).unwrap();
        let e = pc.root(None).unwrap_err().to_string();
        assert!(e.contains(&format!("D:\\zts\\{SID}")) && e.contains("zts drive D:") && e.contains("zts drive C:"), "{e}");
        pc.choose('D').unwrap();
        assert_eq!(pc.root(None).unwrap(), format!("D:\\zts\\{SID}"));
        pc.choose('C').unwrap();
        assert_eq!(pc.root(None).unwrap(), format!("C:\\zts\\{SID}"));
    }

    #[test]
    fn a_choice_that_is_no_drive_is_refused() {
        let pc = Pc::new();
        pc.choose('D').unwrap();
        let file = pc.0.local(&format!("C:\\zts\\{SID}\\private\\{CHOICE}"));
        for bad in ["", "D:\\evil", "..", "\u{0}"] {
            std::fs::write(&file, bad).unwrap();
            let e = pc.root(None).unwrap_err().to_string();
            assert!(e.contains(CHOICE) && e.contains("zts drive"), "{bad:?}: {e}");
        }
        // Someone else made the default store: nothing in it counts.
        std::fs::write(&file, "D").unwrap();
        pc.0.with(|s| s.foreign_store = true);
        assert!(pc.root(None).is_err());
    }
}
