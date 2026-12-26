//! DXVK and VKD3D-Proton: DirectX 8 to 12 for Windows games on Linux, on top of Vulkan.
//!
//! Wine's own DirectX goes through OpenGL. Games with many objects run several times slower with it, and some do not
//! start. zts downloads nothing, so the user gives it the two archives; it keeps the libraries for all apps.

use std::fs;
use std::path::{Path, PathBuf};

use crate::needs;
use crate::store::Store;
use crate::{Result, ZtsError};

/// The libraries, without `.dll`: the first five are DXVK's, the others VKD3D-Proton's.
pub const PARTS: [&str; 7] = ["d3d8", "d3d9", "d3d10core", "d3d11", "dxgi", "d3d12", "d3d12core"];
/// The folders for 64-bit and for 32-bit programs, as zts keeps them.
pub const KINDS: [&str; 2] = ["x64", "x32"];
pub const DXVK: &str = "github.com/doitsujin/dxvk/releases";
pub const VKD3D: &str = "github.com/HansKristian-Work/vkd3d-proton/releases";

/// How deep in a folder they are looked for (`download/dxvk-2.7/x64`), and among how many folders.
const DEEPEST: usize = 4;
const MOST: usize = 2_000;

/// Which of [`PARTS`] are in `folder` ([`Store::dxvk_dir`]) for one of the [`KINDS`] of program and can be used. (Its
/// DirectX 12 draws through the `dxgi` of DXVK.)
pub fn parts(folder: &Path, kind: &str) -> Vec<&'static str> {
    let there = |part: &str| file(folder, kind, part).is_file();
    PARTS.into_iter().filter(|part| there(part) && (!part.starts_with("d3d12") || there("dxgi"))).collect()
}

/// Whether both are there: `(DirectX 8 to 11, DirectX 12)`.
pub fn there(folder: &Path) -> (bool, bool) {
    let parts = parts(folder, KINDS[0]);
    let all = |wanted: &[&str]| wanted.iter().all(|part| parts.contains(part));
    (all(&["d3d9", "d3d11", "dxgi"]), all(&["d3d12"]))
}

pub fn file(folder: &Path, kind: &str, part: &str) -> PathBuf {
    folder.join(kind).join(format!("{part}.dll"))
}

/// The folders below `from` (and itself) that are named for a kind of program.
fn folders(from: &Path) -> Vec<(&'static str, PathBuf)> {
    let kind = |folder: &Path| match folder.file_name()?.to_str()? {
        "x64" => Some(KINDS[0]),
        "x32" | "x86" => Some(KINDS[1]),
        _ => None,
    };
    let (mut found, mut left) = (Vec::new(), vec![(from.to_path_buf(), 0)]);
    let mut seen = 0;
    while let Some((folder, depth)) = left.pop() {
        seen += 1;
        if let Some(kind) = kind(&folder) {
            found.push((kind, folder.clone()));
        }
        if depth == DEEPEST || seen > MOST {
            continue;
        }
        let entries = fs::read_dir(&folder).into_iter().flatten().flatten();
        // (`file_type` does not follow a link.)
        left.extend(entries.filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| (e.path(), depth + 1)));
    }
    found.sort();
    found
}

/// Copies the libraries that are in `from` (an unpacked download) for all apps; what is there of an older version is
/// replaced. Answers which ones. A run that has them open keeps the old ones.
pub fn bring(store: &Store, from: &Path) -> Result<Vec<&'static str>> {
    let to = store.dxvk_dir();
    let mut found = Vec::new();
    for (kind, folder) in folders(from) {
        for part in PARTS {
            let library = folder.join(format!("{part}.dll"));
            if !fs::symlink_metadata(&library).is_ok_and(|m| m.is_file()) {
                continue;
            }
            if needs::is_64(&library) != Some(kind == KINDS[0]) {
                return Err(ZtsError::Usage(format!("{} is not a {} library: the download is damaged", library.display(), if kind == KINDS[0] { "64-bit" } else { "32-bit" })));
            }
            found.push((kind, part, library));
        }
    }
    if found.is_empty() {
        return Err(ZtsError::Usage(format!("{} is neither DXVK nor VKD3D-Proton: get the file dxvk-….tar.gz from {DXVK}, or vkd3d-proton-….tar.zst from {VKD3D}", from.display())));
    }
    for (kind, part, library) in &found {
        let io = |what: &str, e| ZtsError::io(format!("{what} {}", library.display()), e);
        store.create_private_dirs(&to.join(kind))?;
        let there = file(&to, kind, part);
        let new = there.with_extension(format!("new-{}", std::process::id()));
        fs::copy(library, &new).and_then(|_| fs::rename(&new, &there)).map_err(|e| io("copying", e))?;
    }
    Ok(PARTS.into_iter().filter(|part| found.iter().any(|(_, found, _)| found == part)).collect())
}

/// Takes them away again. `false`: there were none.
pub fn remove(store: &Store) -> Result<bool> {
    let folder = store.dxvk_dir();
    match fs::remove_dir_all(&folder) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        result => result.map(|()| true).map_err(|e| ZtsError::io(format!("deleting {}", folder.display()), e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::needs::sample::pe;

    struct Place(PathBuf, Store);
    impl Place {
        fn new() -> Place {
            let root = std::env::temp_dir().join(format!("zts-dxvk-{}", crate::canary::random_token()));
            Place(root.clone(), Store::under(&root.join("zts")))
        }
        /// An unpacked download with these files.
        fn download(&self, name: &str, files: &[(&str, bool)]) -> PathBuf {
            let folder = self.0.join(name);
            for (file, is_64) in files {
                let file = folder.join(file);
                fs::create_dir_all(file.parent().unwrap()).unwrap();
                fs::write(file, pe(*is_64, &["kernel32.dll", name])).unwrap();
            }
            folder
        }
    }
    impl Drop for Place {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn both_downloads_are_kept_for_all_apps() {
        let place = Place::new();
        let dir = place.1.dxvk_dir();
        assert_eq!(there(&dir), (false, false));
        let dxvk = place.download("one", &[("dxvk-2.7/x64/d3d9.dll", true), ("dxvk-2.7/x64/d3d11.dll", true), ("dxvk-2.7/x64/dxgi.dll", true), ("dxvk-2.7/x32/d3d9.dll", false), ("dxvk-2.7/x64/other.dll", true)]);
        assert_eq!(bring(&place.1, &dxvk).unwrap(), ["d3d9", "d3d11", "dxgi"]);
        assert_eq!((there(&dir), parts(&dir, "x32")), ((true, false), vec!["d3d9"]));
        assert!(!dir.join("x64/other.dll").exists());

        // The 32-bit folder of the other one has another name. What is there already stays.
        let vkd3d = place.download("two", &[("vkd3d-proton-3/x64/d3d12.dll", true), ("vkd3d-proton-3/x64/d3d12core.dll", true), ("vkd3d-proton-3/x86/d3d12.dll", false)]);
        assert_eq!(bring(&place.1, &vkd3d.join("vkd3d-proton-3")).unwrap(), ["d3d12", "d3d12core"]);
        assert_eq!((there(&dir), parts(&dir, "x32")), ((true, true), vec!["d3d9"]), "no DirectX 12 where dxgi is missing");

        let newer = place.download("three", &[("x64/d3d9.dll", true)]);
        bring(&place.1, &newer).unwrap();
        assert_eq!(fs::read(dir.join("x64/d3d9.dll")).unwrap(), fs::read(newer.join("x64/d3d9.dll")).unwrap());
        assert_eq!(fs::read_dir(dir.join("x64")).unwrap().count(), 5, "nothing half-written is left");

        assert!(remove(&place.1).unwrap() && !remove(&place.1).unwrap());
        assert_eq!(there(&dir), (false, false));
    }

    #[test]
    fn anything_else_is_refused_and_changes_nothing() {
        let place = Place::new();
        for (name, files, says) in [
            ("game", &[("game.exe", true), ("bin/d3d9.dll", true)][..], "neither DXVK nor VKD3D-Proton"),
            ("damaged", &[("x64/d3d9.dll", true), ("x64/dxgi.dll", false)][..], "damaged"),
        ] {
            let e = bring(&place.1, &place.download(name, files)).unwrap_err().to_string();
            assert!(e.contains(says), "{e}");
            assert!(!place.1.dxvk_dir().exists());
        }
        #[cfg(unix)]
        {
            let linked = place.download("linked", &[("real/d3d9.dll", true)]);
            fs::create_dir_all(linked.join("x64")).unwrap();
            std::os::unix::fs::symlink(linked.join("real/d3d9.dll"), linked.join("x64/d3d9.dll")).unwrap();
            assert!(bring(&place.1, &linked).is_err());
        }
    }
}
