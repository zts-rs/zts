//! Creating private files and folders with their final access list.
//!
//! On Windows, a new file inherits whatever its folder grants, and only a
//! later step makes its list protected. A [`PrivateCreate`] lets the platform
//! create each new private object with a protected user-and-SYSTEM-only list
//! from its first instant instead. It belongs to one [`crate::store::Store`]
//! (the one opened for modification), not to the process: opening another
//! store, read-only or not, never changes where a store's files are created.
//! Core code asks the store's creator before it creates anything that may live
//! under the store's `private\` folder; the creator says whether the path is
//! one of its own (`Ok(true)` = created) or not (`Ok(false)` = the caller
//! creates it the ordinary way). A store without a creator (Linux) is unchanged.

use std::io;
use std::path::Path;

pub trait PrivateCreate: Send + Sync + std::fmt::Debug {
    /// Create `path` as a new empty file (`CREATE_NEW`, `AlreadyExists` if
    /// present) with a protected access list, if `path` is a private path.
    fn create_file(&self, path: &Path) -> io::Result<bool>;
    /// The same for one new folder (its parent exists).
    fn create_dir(&self, path: &Path) -> io::Result<bool>;
}

/// Create a new empty file with its final list if `c` owns the path.
/// `Ok(true)`: it exists now (the caller opens it without creating).
/// `Err(AlreadyExists)` is the caller's to interpret.
pub fn create_file(c: Option<&dyn PrivateCreate>, path: &Path) -> io::Result<bool> {
    match c {
        Some(c) => c.create_file(path),
        None => Ok(false),
    }
}

/// Create `dir` and any missing parents; each one `c` owns is created with its
/// final list. `Ok(false)` = `c` owns none of it (or there is no creator) and
/// the caller makes the folders the ordinary way. A component that exists but
/// is not a folder is an error, whoever created it.
pub fn create_dir_all(c: Option<&dyn PrivateCreate>, dir: &Path) -> io::Result<bool> {
    let Some(c) = c else { return Ok(false) };
    let mut missing = Vec::new();
    let mut cur = Some(dir);
    while let Some(d) = cur {
        if d.as_os_str().is_empty() {
            break;
        }
        if d.exists() {
            if !d.is_dir() {
                return Err(not_a_folder(d));
            }
            break;
        }
        missing.push(d);
        cur = d.parent();
    }
    let mut owned = false;
    for d in missing.into_iter().rev() {
        match c.create_dir(d) {
            Ok(true) => owned = true,
            Ok(false) => match std::fs::create_dir(d) {
                Ok(()) => {}
                // Another process made it meanwhile: fine if it is a folder.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if !d.is_dir() {
                        return Err(not_a_folder(d));
                    }
                }
                Err(e) => return Err(e),
            },
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // Created by someone else meanwhile: it must be a folder.
                if !d.is_dir() {
                    return Err(not_a_folder(d));
                }
                owned = true;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(owned)
}

fn not_a_folder(d: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, format!("{} exists and is not a folder", d.display()))
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::sync::Mutex;

    /// Creates the file or folder itself (as the platform creator would), and
    /// records what it was asked to create, in order, for paths under `private`.
    #[derive(Default, Debug)]
    pub struct Recorder {
        pub calls: Mutex<Vec<String>>,
    }

    impl Recorder {
        fn private(path: &Path) -> bool {
            path.components().any(|c| c.as_os_str() == "private")
        }
    }

    impl PrivateCreate for Recorder {
        fn create_file(&self, path: &Path) -> io::Result<bool> {
            if !Self::private(path) {
                return Ok(false);
            }
            std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
            self.calls.lock().unwrap().push(format!("file {}", path.file_name().unwrap().to_string_lossy()));
            Ok(true)
        }
        fn create_dir(&self, path: &Path) -> io::Result<bool> {
            if !Self::private(path) {
                return Ok(false);
            }
            std::fs::create_dir(path)?;
            self.calls.lock().unwrap().push(format!("dir {}", path.file_name().unwrap().to_string_lossy()));
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::Recorder;
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("zts-private-{tag}-{}", crate::canary::random_token()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_file_at_an_ancestor_path_is_not_a_folder() {
        let d = tmp("anc");
        let rec = Recorder::default();
        std::fs::write(d.join("private"), b"i am a file").unwrap();
        let e = create_dir_all(Some(&rec), &d.join("private").join("state")).unwrap_err();
        assert!(e.to_string().contains("not a folder"), "{e}");
        assert!(rec.calls.lock().unwrap().is_empty());
        // The same when the file appears as a missing component's racing twin:
        // the creator reports AlreadyExists, the existing entry is a file.
        #[derive(Debug)]
        struct Racy;
        impl PrivateCreate for Racy {
            fn create_file(&self, _: &Path) -> io::Result<bool> {
                Ok(false)
            }
            fn create_dir(&self, p: &Path) -> io::Result<bool> {
                std::fs::write(p, b"raced")?;
                Err(io::Error::from(io::ErrorKind::AlreadyExists))
            }
        }
        let e = create_dir_all(Some(&Racy), &d.join("a").join("b")).unwrap_err();
        assert!(e.to_string().contains("not a folder"), "{e}");
        // The creator declines an ordinary ancestor and somebody else makes it
        // as a folder meanwhile (a mixed chain): that is fine ...
        #[derive(Debug)]
        struct Declines(bool);
        impl PrivateCreate for Declines {
            fn create_file(&self, _: &Path) -> io::Result<bool> {
                Ok(false)
            }
            fn create_dir(&self, p: &Path) -> io::Result<bool> {
                if p.file_name().is_some_and(|n| n == "private") {
                    return Ok(true).and_then(|_| std::fs::create_dir(p).map(|_| true));
                }
                // An ordinary ancestor: made by someone else just before we get to it.
                if self.0 {
                    std::fs::write(p, b"raced")?;
                } else {
                    std::fs::create_dir(p)?;
                }
                Ok(false)
            }
        }
        let e = d.join("ord1").join("private");
        assert!(create_dir_all(Some(&Declines(false)), &e).unwrap(), "a raced ordinary folder is accepted");
        // ... and fails when what appeared is a file.
        let e = create_dir_all(Some(&Declines(true)), &d.join("ord2").join("private")).unwrap_err();
        assert!(e.to_string().contains("not a folder"), "{e}");
        // A real folder in the chain is fine.
        std::fs::create_dir_all(d.join("ok")).unwrap();
        assert!(create_dir_all(Some(&rec), &d.join("ok").join("private").join("x")).unwrap());
        let _ = std::fs::remove_dir_all(&d);
    }
}
