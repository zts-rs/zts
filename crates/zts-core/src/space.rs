//! How much room an app takes, and giving back what it no longer needs: a game that comes as an installer lies there twice,
//! packed in the added files and installed in its sandbox.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ownfile::is_link;
use crate::preflight::ManifestEntry;
use crate::programs::{is_installer_name, is_installer_part};
use crate::store::Store;
use crate::{Result, ZtsError};

/// The room an app takes, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Room {
    /// zts's copy of what was added.
    pub added: u64,
    /// What it wrote in its sandbox: an installed game, saved games, settings.
    pub written: u64,
    /// The part of `added` that [`Store::free_spare`] gives back.
    pub spare: u64,
}

impl Store {
    /// The room `app` takes. `written_in`: the folders that hold what it wrote.
    pub fn room(&self, app: &str, written_in: &[PathBuf]) -> Result<Room> {
        let manifest = self.manifest_of(app)?;
        let added = manifest.files.values().map(|entry| if let ManifestEntry::File { size, .. } = entry { *size } else { 0 }).sum();
        Ok(Room { added, written: written_in.iter().map(|folder| size_of(folder)).sum(), spare: self.spare(app)? })
    }

    /// The bytes that [`Store::free_spare`] gives back.
    pub fn spare(&self, app: &str) -> Result<u64> {
        Ok(self.spare_files(app)?.iter().map(|(_, size)| size).sum())
    }

    /// The data files of an installer that has done its work: what starts is a program that it installed.
    fn spare_files(&self, app: &str) -> Result<Vec<(String, u64)>> {
        let start = self.load_profile(app)?.app;
        let (folder, setup) = parted(&start.executable);
        if start.program.is_none() || !is_installer_name(setup) {
            return Ok(Vec::new());
        }
        let spare = |(path, entry): (String, ManifestEntry)| match entry {
            ManifestEntry::File { size, .. } => {
                let (its_folder, name) = parted(&path);
                (its_folder == folder && is_installer_part(setup, name)).then_some((path, size))
            }
            _ => None,
        };
        Ok(self.manifest_of(app)?.files.into_iter().filter_map(spare).collect())
    }

    /// Deletes zts's copy of the data files that the installer of `app` no longer needs, and says how many bytes they
    /// were. The installer itself stays (each launch checks it), but it cannot install again without them.
    pub fn free_spare(&self, app: &str) -> Result<u64> {
        let _lock = self.lock_change(app)?;
        self.no_run_recorded(app)?;
        let spare = self.spare_files(app)?;
        if spare.is_empty() {
            return Err(ZtsError::Usage(format!("there is nothing to free: {app} still needs all of its added files")));
        }
        let files = self.files_dir(app)?;
        let mut manifest = self.manifest_of(app)?;
        // (They all lie in one folder.)
        let mut folder = files.clone();
        for name in parted(&spare[0].0).0.split('/').filter(|name| !name.is_empty()) {
            folder.push(name);
            if fs::symlink_metadata(&folder).is_ok_and(|meta| is_link(&meta)) {
                return Err(ZtsError::Usage(format!("{} is a link, and zts deletes nothing behind it", crate::quoted(name))));
            }
        }
        // The list of the files changes last: if this is interrupted, the next one finds them there and goes on.
        for (path, _) in &spare {
            match fs::remove_file(files.join(path)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(ZtsError::io(format!("deleting {}", crate::quoted(path)), e)),
                _ => manifest.files.remove(path),
            };
        }
        manifest.save_with(self.pc(), &self.manifest_path(app)?)?;
        Ok(spare.iter().map(|(_, size)| size).sum())
    }

    fn manifest_of(&self, app: &str) -> Result<crate::preflight::Manifest> {
        self.load_manifest(app)?.ok_or_else(|| ZtsError::NotFound(format!("the manifest of {app:?}")))
    }
}

/// The folder of `path` and the name in it.
fn parted(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

/// The bytes of the files below `folder`. Links are not followed; what cannot be looked at counts nothing.
fn size_of(folder: &Path) -> u64 {
    let size = |entry: fs::DirEntry| match entry.metadata() {
        Ok(meta) if meta.is_dir() => size_of(&entry.path()),
        Ok(meta) if meta.is_file() => meta.len(),
        _ => 0,
    };
    fs::read_dir(folder).into_iter().flatten().flatten().map(size).sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::AppKind;

    fn store_with(files: &[(&str, usize)]) -> (PathBuf, Store) {
        let root = std::env::temp_dir().join(format!("zts-space-{}", crate::canary::random_token()));
        let src = root.join("src");
        for (name, size) in files {
            let file = src.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, vec![7; *size]).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &src, Some(files[0].0), AppKind::Windows).unwrap();
        (root, store)
    }

    const REPACK: &[(&str, usize)] = &[("Game/setup.exe", 10), ("Game/setup-1.bin", 1000), ("Game/setup-2.bin", 500), ("Game/READ ME.txt", 3), ("Game/Crack/game.exe", 20), ("Game/Crack/setup-1.bin", 5), ("other.bin", 7)];

    #[test]
    fn an_installer_keeps_its_data_until_the_game_it_installed_is_what_starts() {
        let (root, store) = store_with(REPACK);
        assert_eq!(store.room("demo", &[]).unwrap(), Room { added: 1545, written: 0, spare: 0 });
        let e = store.free_spare("demo").unwrap_err().to_string();
        assert!(e.contains("nothing"), "{e}");
        store.set_program("demo", Some("C:\\Games\\Demo\\Game.exe")).unwrap();
        assert_eq!(store.room("demo", &[]).unwrap().spare, 1500, "only what lies next to the setup is its data");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn what_is_given_back_is_gone_and_the_rest_still_passes_its_check() {
        let (root, store) = store_with(REPACK);
        store.set_program("demo", Some("C:\\Games\\Demo\\Game.exe")).unwrap();
        let files = store.files_dir("demo").unwrap();
        // (One that was stopped halfway is done by the next.)
        fs::remove_file(files.join("Game/setup-2.bin")).unwrap();
        assert_eq!(store.free_spare("demo").unwrap(), 1500);
        assert!(!files.join("Game/setup-1.bin").exists());
        assert!(files.join("Game/setup.exe").exists() && files.join("Game/Crack/setup-1.bin").exists() && files.join("other.bin").exists());
        assert_eq!(store.room("demo", &[]).unwrap(), Room { added: 45, written: 0, spare: 0 });
        let (profile, manifest) = (store.load_profile("demo").unwrap(), store.load_manifest("demo").unwrap());
        let (mods, seen) = (store.mods_dir("demo").unwrap(), store.load_verified("demo"));
        let check = crate::preflight::PreflightChecker { profile: &profile, app_root: &files, mods_root: &mods, manifest: manifest.as_ref(), verified: seen.as_ref() };
        let report = check.run().unwrap();
        // (The stand-in for the setup is no real program.)
        assert!(!report.problems.iter().any(|p| p.contains("setup-") || p.contains("other")), "{:?}", report.problems);
        fs::remove_dir_all(root).unwrap();
    }

    /// With `app_writable` the added files are the app's to change: it could lead zts to files of the user.
    #[cfg(unix)]
    #[test]
    fn nothing_is_deleted_through_a_link() {
        let (root, store) = store_with(REPACK);
        store.set_program("demo", Some("C:\\Games\\Demo\\Game.exe")).unwrap();
        let (files, mine) = (store.files_dir("demo").unwrap(), root.join("mine"));
        fs::rename(files.join("Game"), &mine).unwrap();
        std::os::unix::fs::symlink(&mine, files.join("Game")).unwrap();
        let e = store.free_spare("demo").unwrap_err().to_string();
        assert!(e.contains("link") && e.contains("Game"), "{e}");
        assert!(mine.join("setup-1.bin").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_game_that_was_added_as_it_is_has_nothing_to_give_back() {
        // Its own file starts, or a program that an update put into its box: the added files are the game.
        let (root, store) = store_with(&[("game.exe", 10), ("data.bin", 1000), ("setup-1.bin", 1000)]);
        assert_eq!(store.room("demo", &[]).unwrap().spare, 0);
        store.set_program("demo", Some("C:\\Games\\Demo\\Game.exe")).unwrap();
        assert_eq!(store.room("demo", &[]).unwrap().spare, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn what_the_app_wrote_is_counted_without_following_its_links() {
        let (root, store) = store_with(REPACK);
        let written = root.join("written");
        fs::create_dir_all(written.join("Games/Demo")).unwrap();
        fs::write(written.join("Games/Demo/data.pak"), vec![1; 4000]).unwrap();
        fs::write(written.join("save.dat"), vec![1; 7]).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&root, written.join("all")).unwrap();
        let places = [written, root.join("not there")];
        assert_eq!(store.room("demo", &places).unwrap(), Room { added: 1545, written: 4007, spare: 0 });
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nothing_is_given_back_while_the_app_runs() {
        let (root, store) = store_with(REPACK);
        store.set_program("demo", Some("C:\\Games\\Demo\\Game.exe")).unwrap();
        let running = store.lock_use("demo").unwrap();
        assert!(store.free_spare("demo").is_err());
        assert!(store.files_dir("demo").unwrap().join("Game/setup-1.bin").exists());
        drop(running);
        store.free_spare("demo").unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
