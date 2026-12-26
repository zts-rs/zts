//! `zts saves`: the saved games and settings of an app, brought into another one (a newer version of the game) or copied
//! out of the sandbox and back.
//!
//! No app says where it saves. What counts is what it wrote where apps keep such things: its folders below the user's own,
//! below the shared ones, and what is called "save" next to the program. Caches, what Windows itself writes, zts's decoys
//! and everything that starts with the system or with the user's session are left out.
//!
//! The folders are the app's own to write, so no link in them is followed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::canary::CanaryCatalog;
use crate::error::{Result, ZtsError};
use crate::ownfile::is_link;
use crate::profile::AppKind;
use crate::put::{copy_new, files_in, Job, Place};

/// The folders of an app that are looked through. (The names are those of the folders of a copy, too.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Spot {
    /// The user's own folder.
    Home,
    /// `C:\Users\Public`.
    Public,
    /// `C:\ProgramData`.
    Shared,
    /// Where the program is.
    Game,
}

impl Spot {
    const ALL: [Spot; 4] = [Spot::Home, Spot::Public, Spot::Shared, Spot::Game];

    fn folder(self) -> &'static str {
        match self {
            Spot::Home => "home",
            Spot::Public => "public",
            Spot::Shared => "shared",
            Spot::Game => "game",
        }
    }

    /// What a user reads for the folder `path` there.
    fn shown(self, path: &[String], sep: &str) -> String {
        let first = match self {
            Spot::Home if path.is_empty() => "the user's folder",
            Spot::Home => return path.join(sep),
            Spot::Public => "Public",
            Spot::Shared => "ProgramData",
            Spot::Game => "the app's folder",
        };
        std::iter::once(first).chain(path.iter().map(String::as_str)).collect::<Vec<_>>().join(sep)
    }

    /// Folders that hold the folders of many apps, `/` between the names, in lower case.
    fn holders(self) -> &'static [&'static str] {
        match self {
            Spot::Home => &["", "appdata", "appdata/roaming", "appdata/local", "appdata/locallow", "documents", "documents/my games", "saved games", ".local", ".local/share", ".local/state", ".config"],
            Spot::Public => &["", "documents"],
            Spot::Shared => &[""],
            Spot::Game => &[],
        }
    }

    /// What is no app's there: the system's own, and caches.
    fn left_out(self) -> &'static [&'static str] {
        match self {
            Spot::Home => &[
                "appdata/local/microsoft", "appdata/roaming/microsoft", "appdata/locallow/microsoft", "appdata/local/packages", "appdata/local/d3dscache", "appdata/local/nvidia",
                "appdata/local/nvidia corporation", "appdata/roaming/nvidia", "appdata/locallow/nvidia", "appdata/local/amd", "appdata/locallow/amd", "appdata/local/intel", "appdata/locallow/intel",
                "appdata/local/connecteddevicesplatform", "desktop", "downloads", "links", "favorites", "searches", "contacts", "public", ".fontconfig", ".nv", ".pki", ".dbus", ".wine", ".zts-tmp", ".asoundrc",
                ".config/pulse", ".config/dconf", ".config/gtk-3.0", ".config/gtk-4.0", ".config/fontconfig", ".local/share/icons", ".local/share/mime", ".local/share/gvfs-metadata", ".local/share/vulkan",
            ],
            Spot::Public => &["desktop", "libraries", "downloads", "accountpictures"],
            Spot::Shared => &["microsoft", "package cache", "packages", "nvidia", "nvidia corporation", "amd", "intel", "ssh", "usoshared", "usoprivate", "softwaredistribution", "start menu", "desktop", "documents", "templates", "application data"],
            Spot::Game => &[],
        }
    }
}

/// Folders and files that hold nothing to keep, wherever they are (lower case).
fn is_junk(name: &str) -> bool {
    const NAMES: &[&str] = &["temp", "tmp", "cache", ".cache", "caches", "code cache", "gpucache", "shadercache", "shader_cache", "crashes", "crashpad", "crashdumps", "crashreports", "desktop.ini", "thumbs.db"];
    NAMES.contains(&name) || name.starts_with("webcache") || name.starts_with("zts-probe-") || name.ends_with(".dmp") || crate::programs::is_skipped_folder(name)
}

/// `save`, `Saves`, `SaveData`, `StoreFix Saves`, `savegames`; or a file `slot1.sav`.
fn says_save(name: &str, folder: bool) -> bool {
    if folder {
        return name.starts_with("save") || ["save", "saves", "savegames", "savedata"].iter().any(|end| name.ends_with(end));
    }
    name.rsplit_once('.').is_some_and(|(_, ending)| ["sav", "save", "rpgsave", "rmmzsave", "rvdata2save"].contains(&ending))
}

/// What opens as a program when somebody double-clicks it. No save is one, and a copy goes to the user's own folders.
fn opens_as_a_program(path: &Path, name: &str) -> bool {
    const ENDINGS: &[&str] = &["exe", "com", "scr", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi", "msp", "cpl", "dll", "lnk", "url", "reg", "jar", "desktop", "appimage", "scf", "chm"];
    name.rsplit_once('.').is_some_and(|(_, ending)| ENDINGS.contains(&ending)) || crate::programs::starts_on_linux(path)
}

/// One folder of saves or settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Save {
    pub spot: Spot,
    /// As a user reads it: `Documents\Space Valley`.
    pub name: String,
    pub files: usize,
    pub bytes: u64,
    /// When the newest of them was written (ms since 1970).
    pub changed: u64,
}

/// What was found in one [`Spot`].
#[derive(Debug, Default)]
pub struct Found {
    pub saves: Vec<Save>,
    /// All files, and where each is from the spot's folder down.
    files: Vec<(PathBuf, Vec<String>)>,
    /// Programs that lay between them. They stay where they are.
    pub programs: usize,
}

/// The saves of an app that does not run. `place` is where the folder of `spot` is.
pub fn find(spot: Spot, place: &Place) -> Result<Found> {
    let Some(folder) = place.own_folder()? else { return Ok(Found::default()) };
    let catalog = CanaryCatalog::standard();
    let mut left_out: Vec<String> = spot.left_out().iter().map(|p| p.to_string()).collect();
    if spot == Spot::Home {
        left_out.extend(catalog.canaries.iter().map(|c| c.rel.to_lowercase()).chain(catalog.persistence.iter().map(|p| p.rel.to_lowercase())));
    }
    let mut files = Vec::new();
    walk(&folder, &mut Vec::new(), spot == Spot::Game, &left_out, &mut files)?;
    let all = files.len();
    files.retain(|(at, path)| !opens_as_a_program(at, &path[path.len() - 1].to_lowercase()));
    let mut groups: BTreeMap<Vec<String>, Save> = BTreeMap::new();
    for (at, path) in &files {
        let Ok(meta) = fs::symlink_metadata(at) else { continue };
        let group = group_of(spot, path);
        let sep = if place.kind == AppKind::Windows { "\\" } else { "/" };
        let save = groups.entry(group.clone()).or_insert_with(|| Save {
            spot,
            name: spot.shown(&group, sep),
            files: 0,
            bytes: 0,
            changed: 0,
        });
        save.files += 1;
        save.bytes += meta.len();
        let changed = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as u64);
        save.changed = save.changed.max(changed);
    }
    Ok(Found { saves: groups.into_values().collect(), programs: all - files.len(), files })
}

/// The folder a file belongs to: the app's own one, below the folders that hold those of many.
fn group_of(spot: Spot, path: &[String]) -> Vec<String> {
    let folders = &path[..path.len() - 1];
    if spot == Spot::Game {
        let last = folders.iter().position(|n| says_save(&n.to_lowercase(), true)).map_or(0, |n| n + 1);
        return folders[..last].to_vec();
    }
    let holds = |n: &usize| spot.holders().contains(&folders[..*n].join("/").to_lowercase().as_str());
    let holder = (0..=folders.len()).rev().find(holds).unwrap_or(0);
    folders[..folders.len().min(holder + 1)].to_vec()
}

const DEEPEST: usize = 40;

/// Adds the files below `dir` that count to `files`. `only_saves`: those that are called one, or lie in a folder that is.
fn walk(dir: &Path, at: &mut Vec<String>, only_saves: bool, left_out: &[String], files: &mut Vec<(PathBuf, Vec<String>)>) -> Result<()> {
    let reading = |e| ZtsError::io(format!("reading {}", dir.display()), e);
    let mut all = fs::read_dir(dir).and_then(|all| all.collect::<std::io::Result<Vec<_>>>()).map_err(reading)?;
    all.sort_by_key(|e| e.file_name());
    for entry in all {
        let (Ok(name), path) = (entry.file_name().into_string(), entry.path()) else { continue };
        let meta = fs::symlink_metadata(&path).map_err(reading)?;
        let low = name.to_lowercase();
        // (Names are shown, also on a terminal.)
        let odd = name.chars().any(char::is_control);
        at.push(name);
        if odd || is_link(&meta) || is_junk(&low) || left_out.contains(&at.join("/").to_lowercase()) {
            // (Nothing to keep.)
        } else if meta.is_dir() {
            if at.len() < DEEPEST {
                walk(&path, at, only_saves && !says_save(&low, true), left_out, files)?;
            }
        } else if meta.is_file() && (!only_saves || says_save(&low, false)) {
            files.push((path, at.clone()));
        }
        at.pop();
    }
    Ok(())
}

/// Files of one [`Spot`]: where each is, and its path from the spot's folder down.
pub type Files = (Spot, Vec<(PathBuf, Vec<String>)>);

/// What to put into an app for what was found: `place_of` answers where the folder of a [`Spot`] is there.
pub fn jobs(found: Vec<Files>, place_of: &dyn Fn(Spot) -> Result<Place>) -> Result<Vec<Job>> {
    found.into_iter().filter(|(_, files)| !files.is_empty()).map(|(spot, files)| Ok(Job { files, place: place_of(spot)? })).collect()
}

impl Found {
    pub fn into_files(self) -> Vec<(PathBuf, Vec<String>)> {
        self.files
    }
}

/// What a copy says about itself.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct About {
    pub app: String,
    pub kind: AppKind,
}
const ABOUT: &str = "zts-saves.json";

/// How a copy went.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Copied {
    pub to: PathBuf,
    pub files: usize,
}

/// Copies what was found into a new folder in `into`, for [`open_copy`].
pub fn copy_out(about: &About, found: Vec<Files>, into: &Path) -> Result<Copied> {
    let what = |path: &Path| { let text = format!("writing {}", path.display()); move |e| ZtsError::io(text, e) };
    let below = |spot: Spot, path: Vec<String>| Path::new(spot.folder()).join(path.iter().collect::<PathBuf>());
    let take: Vec<_> = found.into_iter().flat_map(|(spot, files)| files.into_iter().map(move |(from, path)| (from, below(spot, path)))).collect();
    if take.is_empty() {
        return Err(ZtsError::NotFound(format!("{} has saved nothing that zts could copy", about.app)));
    }
    let need = take.iter().filter_map(|(from, _)| fs::metadata(from).ok()).map(|m| m.len()).sum();
    crate::store::room_for(need, crate::disk::free_space(into))?;
    let name = format!("{} saves", about.app);
    let free = (1..).map(|n| into.join(if n == 1 { name.clone() } else { format!("{name} {n}") }));
    let to = free.into_iter().find(|to| fs::symlink_metadata(to).is_err()).expect("one of the names is free");
    fs::create_dir(&to).map_err(what(&to))?;
    let done = take.iter().try_for_each(|(from, path)| {
        let path = to.join(path);
        fs::create_dir_all(path.parent().expect("it lies in the copy")).map_err(what(&path))?;
        copy_new(from, &path, &mut |_| {}).map_err(what(&path))
    });
    done.and_then(|()| fs::write(to.join(ABOUT), serde_json::to_vec_pretty(about).expect("two names")).map_err(what(&to))).inspect_err(|_| {
        let _ = fs::remove_dir_all(&to);
    })?;
    Ok(Copied { files: take.len(), to })
}

/// What lies in the folder that [`copy_out`] made.
pub fn open_copy(folder: &Path) -> Result<(About, Vec<Files>)> {
    let path = folder.join(ABOUT);
    let text = match fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ZtsError::Usage(format!("{} is no copy that zts made of an app's saves: it has no {ABOUT} in it. Other saved games can be added with `zts put`, into the folder where the app looks for them", folder.display()))),
        text => text.map_err(|e| ZtsError::io(format!("reading {}", path.display()), e))?,
    };
    let about = serde_json::from_slice(&text).map_err(|e| ZtsError::Usage(format!("{} cannot be read: {e}", path.display())))?;
    let mut found = Vec::new();
    for spot in Spot::ALL {
        let dir = folder.join(spot.folder());
        if dir.is_dir() {
            let root = fs::canonicalize(&dir).map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
            let mut files = Vec::new();
            files_in(&dir, &root, &mut Vec::new(), &mut files)?;
            found.push((spot, files));
        }
    }
    Ok((about, found))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::put::{put_all, take_back};

    struct Lab(PathBuf);

    impl Lab {
        fn new() -> Lab {
            let dir = std::env::temp_dir().join(format!("zts-saves-{}", crate::canary::random_token()));
            fs::create_dir_all(&dir).unwrap();
            Lab(dir)
        }
        fn files(&self, all: &[&str]) -> &Lab {
            for path in all {
                let p = self.0.join(path);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, path).unwrap();
            }
            self
        }
        fn read(&self, path: &str) -> String {
            fs::read_to_string(self.0.join(path)).unwrap_or_else(|_| "gone".into())
        }
        /// `C:\<folder>` in the box of `app`.
        fn at(&self, app: &str, folder: &str) -> Place {
            Place {
                named: "C:".into(),
                root: self.0.join(app),
                folder: folder.split('/').filter(|p| !p.is_empty()).map(String::from).collect(),
                floor: 1,
                under: None,
                kind: AppKind::Windows,
                kept: self.0.join(format!("{app}-kept")),
            }
        }
        fn place_of(&self, app: &str, spot: Spot) -> Place {
            self.at(app, match spot { Spot::Home => "users/me", Spot::Public => "users/Public", Spot::Shared => "ProgramData", Spot::Game => "Games/G" })
        }
        fn all(&self, app: &str) -> Vec<(Spot, Found)> {
            Spot::ALL.into_iter().map(|spot| (spot, find(spot, &self.place_of(app, spot)).unwrap())).collect()
        }
        fn names(&self, app: &str) -> Vec<String> {
            self.all(app).into_iter().flat_map(|(_, f)| f.saves).map(|s| s.name).collect()
        }
        fn taken(&self, app: &str) -> Vec<Files> {
            self.all(app).into_iter().map(|(spot, f)| (spot, f.into_files())).collect()
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_folders_an_app_saves_in_are_found_and_nothing_else() {
        let l = Lab::new();
        l.files(&[
            "a/users/me/Documents/G/slot1.dat",
            "a/users/me/Documents/G/old/slot0.dat",
            "a/users/me/Documents/My Games/H/x.ini",
            "a/users/me/Documents/loose.txt",
            "a/users/me/log.txt",
            "a/users/me/AppData/LocalLow/Studio/G/save.json",
            "a/users/me/AppData/Roaming/StoreFix Saves/480/remote/s.bin",
            "a/users/me/Saved Games/G/1.sav",
            "a/users/Public/Documents/Steam/FIX/480/s.bin",
            "a/ProgramData/Steam/FIX/s.bin",
            "a/Games/G/game.exe",
            "a/Games/G/data/a.pak",
            "a/Games/G/www/Save/file1.rpgsave",
            "a/Games/G/quick.sav",
        ]);
        let found = l.names("a");
        assert_eq!(found, [
            "the user's folder", "AppData\\LocalLow\\Studio", "AppData\\Roaming\\StoreFix Saves", "Documents", "Documents\\G", "Documents\\My Games\\H", "Saved Games\\G",
            "Public\\Documents\\Steam", "ProgramData\\Steam", "the app's folder", "the app's folder\\www\\Save",
        ]);
        let documents = &l.all("a")[0].1.saves[4];
        assert_eq!((documents.files, documents.bytes), (2, ("a/users/me/Documents/G/slot1.dat".len() + "a/users/me/Documents/G/old/slot0.dat".len()) as u64));
        assert!(documents.changed > 1_700_000_000_000);

        // The system's, caches, the decoys, what starts with the user's session, and zts's own.
        let n = Lab::new();
        n.files(&[
            "a/users/me/AppData/Local/Temp/is-1.tmp/setup.tmp",
            "a/users/me/AppData/Local/Microsoft/Windows/Explorer/iconcache_16.db",
            "a/users/me/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk",
            "a/users/me/AppData/Local/CrashDumps/g.exe.1.dmp",
            "a/users/me/AppData/Local/D3DSCache/1/x.dxcache",
            "a/users/me/AppData/Local/G/Cache/x",
            "a/users/me/AppData/Roaming/Bitcoin/wallet.dat",
            "a/users/me/AppData/Local/Google/Chrome/User Data/Default/Login Data",
            "a/users/me/.ssh/id_ed25519",
            "a/users/me/.config/autostart/x.desktop",
            "a/users/me/.bashrc",
            "a/users/me/zts-probe-1-home.txt",
            "a/users/Public/Desktop/G.lnk",
            "a/ProgramData/Microsoft/x",
            "a/Games/G/_Redist/save/x.sav",
            "a/ProgramData/Helper/helper.exe",
        ]);
        assert_eq!(n.names("a"), Vec::<String>::new());
        assert_eq!(n.names("not-there"), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_followed_and_leads_to_nothing_of_the_users() {
        let l = Lab::new();
        l.files(&["mine/secret", "a/users/me/Documents/G/1", "b/users/x"]);
        std::os::unix::fs::symlink(l.0.join("mine"), l.0.join("a/users/me/Documents/H")).unwrap();
        std::os::unix::fs::symlink(l.0.join("mine/secret"), l.0.join("a/users/me/Documents/G/2")).unwrap();
        let home = find(Spot::Home, &l.at("a", "users/me")).unwrap();
        l.files(&["a/users/me/Documents/G\x1b[2J/3"]);
        assert_eq!(home.into_files().into_iter().map(|(_, path)| path.join("/")).collect::<Vec<_>>(), ["Documents/G/1"]);
        std::os::unix::fs::symlink(l.0.join("mine"), l.0.join("b/users/me")).unwrap();
        assert!(find(Spot::Home, &l.at("b", "users/me")).unwrap_err().to_string().contains("is a link"));
    }

    #[test]
    fn a_newer_version_gets_them_and_they_can_be_taken_back() {
        let l = Lab::new();
        l.files(&["a/users/me/Documents/G/1.dat", "a/ProgramData/FIX/s.bin", "a/Games/G/save/1", "b/users/me/documents/G/1.dat", "b/Games/G/game.exe"]);
        let jobs = jobs(l.taken("a"), &|spot| Ok(l.place_of("b", spot))).unwrap();
        let done = put_all(jobs, &|_, _| {}).unwrap();
        assert_eq!(done.iter().map(|d| (d.files, d.replaced)).collect::<Vec<_>>(), [(1, 1), (1, 0), (1, 0)]);
        assert_eq!((l.read("b/users/me/documents/G/1.dat"), l.read("b/Games/G/save/1")), ("a/users/me/Documents/G/1.dat".into(), "a/Games/G/save/1".into()));
        let back = take_back(&l.at("b", "").kept, &|_| Ok(l.at("b", ""))).unwrap();
        assert_eq!((back.restored, back.removed), (1, 2));
        assert_eq!((l.read("b/users/me/documents/G/1.dat"), l.read("b/ProgramData/FIX/s.bin")), ("b/users/me/documents/G/1.dat".into(), "gone".into()));
    }

    /// A copy goes to the user's own folders: whatever the app left there must not start when it is clicked.
    #[test]
    fn a_copy_holds_no_programs_and_can_be_brought_back() {
        let l = Lab::new();
        l.files(&["a/users/me/Documents/G/1.dat", "a/users/me/Documents/G/Open Me.EXE", "a/users/me/Documents/G/view.lnk", "a/Games/G/save/1", "out/keep"]);
        fs::write(l.0.join("a/users/me/Documents/G/run"), "#!/bin/sh\n").unwrap();
        let about = || About { app: "g".into(), kind: AppKind::Windows };
        assert_eq!(l.all("a").iter().map(|(_, f)| f.programs).sum::<usize>(), 3);
        let copied = copy_out(&about(), l.taken("a"), &l.0.join("out")).unwrap();
        assert_eq!((copied.to.clone(), copied.files), (l.0.join("out/g saves"), 2));
        assert_eq!((l.read("out/g saves/home/Documents/G/1.dat"), l.read("out/g saves/game/save/1")), ("a/users/me/Documents/G/1.dat".into(), "a/Games/G/save/1".into()));
        assert!(!l.0.join("out/g saves/home/Documents/G/Open Me.EXE").exists() && !l.0.join("out/g saves/home/Documents/G/run").exists());
        assert_eq!(copy_out(&about(), l.taken("a"), &l.0.join("out")).unwrap().to, l.0.join("out/g saves 2"), "an older copy stays");

        let (from, found) = open_copy(&copied.to).unwrap();
        assert_eq!(from, about());
        fs::create_dir_all(l.0.join("b/users")).unwrap();
        put_all(jobs(found, &|spot| Ok(l.place_of("b", spot))).unwrap(), &|_, _| {}).unwrap();
        assert_eq!(l.read("b/users/me/Documents/G/1.dat"), "a/users/me/Documents/G/1.dat");

        assert!(open_copy(&l.0.join("out")).unwrap_err().to_string().contains("zts put"));
        let e = copy_out(&about(), l.taken("nothing"), &l.0.join("out")).unwrap_err().to_string();
        assert!(e.contains("saved nothing"), "{e}");
        assert!(!l.0.join("out/g saves 3").exists());
    }
}
