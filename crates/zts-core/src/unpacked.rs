//! The folder of the store where a downloaded archive is taken apart before it is added. The add then moves the files into
//! the app instead of copying them: a big game is on the drive once and not twice.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::alert::create_private_dir;
use crate::archive::{biggest_in, Archive, Kind};
use crate::pick::{candidates, Choice, Role};
use crate::programs::{is_unpacker, windows_file, WindowsFile};
use crate::store::{remove_title_tree, Step, Store};
use crate::unpack::{unpack, Host};
use crate::{disc, Result, ZtsError};

/// What is being unpacked, and what is ready to be added.
const NEW: &str = "new";
const READY: &str = "files";
/// The names of the files in [`READY`], from there down.
const LIST: &str = "list.json";
/// Locked while somebody works in the folder.
const LOCK: &str = "lock";

/// How long unpacked files wait to be added.
const KEPT: Duration = Duration::from_secs(24 * 3600);

/// How many archives may lie in one another (a disc image in an archive in an archive).
const DEEPEST: usize = 4;
/// How many folders down an archive in an archive is looked for.
const SEARCHED: usize = 3;

impl Store {
    /// Unpacks the archive at `path` (any of its parts) and what is packed in it again, and answers the folder to add. Files
    /// that nobody adds are taken away after a day.
    pub fn unpack(&self, path: &Path, password: Option<&str>, host: &dyn Host) -> Result<PathBuf> {
        let archive = Archive::at(path)?.ok_or_else(|| ZtsError::Usage(format!("{} is not an archive that zts can unpack", path.display())))?;
        let place = self.unpacked_dir().join(&crate::canary::random_token()[..8]);
        create_private_dir(&place)?;
        let lock_path = place.join(LOCK);
        let what = |e| ZtsError::io(format!("creating {}", lock_path.display()), e);
        let lock = fs::File::create_new(&lock_path).map_err(what)?;
        lock.try_lock().map_err(|e| what(e.into()))?;
        let done = self.unpack_to(&place, &archive, password, host);
        drop(lock);
        if done.is_err() {
            let _ = remove_title_tree(&place);
            let _ = fs::remove_dir(self.unpacked_dir());
        }
        done
    }

    fn unpack_to(&self, place: &Path, archive: &Archive, password: Option<&str>, host: &dyn Host) -> Result<PathBuf> {
        let new = place.join(NEW);
        let root = new.join(folder_name(archive));
        create_private_dir(&root)?;
        let tell = |percent| self.tell(Step::Unpacking, percent, 100);
        tell(0);
        unpack_discs(archive, &root, password, host, &tell)?;
        for _ in 1..DEEPEST {
            let Some((inner, only_wrapped)) = wrapped(&only_folder(&root)) else { break };
            let beside = inner.first.parent().unwrap_or(&root).to_path_buf();
            let mut into = beside.join(folder_name(&inner));
            while fs::symlink_metadata(&into).is_ok() {
                into.as_mut_os_string().push("_");
            }
            create_private_dir(&into)?;
            tell(0);
            if let Err(e) = unpack_discs(&inner, &into, password, host, &tell) {
                if only_wrapped {
                    return Err(e);
                }
                // There is something to start without it.
                remove_title_tree(&into)?;
                break;
            }
            if !only_wrapped {
                break;
            }
            for volume in inner.files() {
                fs::remove_file(volume).map_err(|e| ZtsError::io(format!("removing {}", volume.display()), e))?;
            }
        }
        let folder = only_folder(&root);
        let ready = place.join(READY);
        let there = ready.join(folder.strip_prefix(&new).expect("lies in it"));
        let mut files = Vec::new();
        names_in(&new, "", &mut files);
        let list = place.join(LIST);
        fs::write(&list, serde_json::json!(files).to_string()).map_err(|e| ZtsError::io(format!("writing {}", list.display()), e))?;
        fs::rename(&new, &ready).map_err(|e| ZtsError::io(format!("renaming {}", new.display()), e))?;
        Ok(there)
    }

    /// The place of `source` under [`Store::unpacked_dir`], when that is where it lies.
    pub fn unpacked_place(&self, source: &Path) -> Option<PathBuf> {
        let all = fs::canonicalize(self.unpacked_dir()).ok()?;
        let source = fs::canonicalize(source).ok()?;
        let mut names = source.strip_prefix(&all).ok()?.components();
        let place = all.join(names.next()?);
        (names.next()?.as_os_str() == READY && names.next().is_some()).then_some(place)
    }

    /// The files that were unpacked into the folder `source` and are not there any more, from it down: an antivirus takes
    /// some away a moment later. None if zts did not unpack it.
    pub fn gone_since_unpacked(&self, source: &Path) -> Vec<String> {
        let known = || {
            let place = self.unpacked_place(source)?;
            let source = fs::canonicalize(source).ok()?;
            let below = source.strip_prefix(place.join(READY)).ok()?.to_str()?.replace('\\', "/") + "/";
            let files: Vec<String> = serde_json::from_slice(&fs::read(place.join(LIST)).ok()?).ok()?;
            let gone = |name: &str| fs::symlink_metadata(source.join(name)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            Some(files.iter().filter_map(|f| f.strip_prefix(&below)).filter(|name| gone(name)).map(String::from).collect())
        };
        known().unwrap_or_default()
    }

    /// Takes away the unpacked files that `source` is one of, now that they have been copied.
    pub fn forget_unpacked(&self, source: &Path) {
        if let Some(place) = self.unpacked_place(source) {
            let _ = remove_title_tree(&place);
            let _ = fs::remove_dir(self.unpacked_dir());
        }
    }

    /// Takes away what was unpacked and not added for as long as `kept`, and what a cut-off unpacking left.
    pub fn tidy_unpacked(&self, kept: Duration) {
        let all = self.unpacked_dir();
        let Ok(places) = fs::read_dir(&all) else { return };
        for place in places.flatten().map(|e| e.path()) {
            let age = fs::symlink_metadata(&place).and_then(|m| m.modified()).ok().and_then(|then| SystemTime::now().duration_since(then).ok()).unwrap_or_default();
            // (Without a lock file it is only just being made.)
            let in_use = fs::File::open(place.join(LOCK)).map_or(age < KEPT, |lock| lock.try_lock().is_err());
            if !in_use && (age >= kept || !place.join(READY).exists()) {
                let _ = remove_title_tree(&place);
            }
        }
        // (Only if it is empty.)
        let _ = fs::remove_dir(&all);
    }

    pub(crate) fn tidy_old_unpacked(&self) {
        self.tidy_unpacked(KEPT);
    }
}

/// [`unpack`]s `archive` into the folder `out`, and the other discs that belong to it. The first one counts: a file of
/// another that is there already comes into a folder that is called like its disc.
fn unpack_discs(archive: &Archive, out: &Path, password: Option<&str>, host: &dyn Host, tell: &dyn Fn(u64)) -> Result<()> {
    unpack(archive, out, password, host, tell)?;
    for disc in &archive.discs {
        // (Beside `out`, so that its files are moved and not copied.)
        let mut apart = out.to_path_buf();
        apart.as_mut_os_string().push(".disc");
        while fs::symlink_metadata(&apart).is_ok() {
            apart.as_mut_os_string().push("_");
        }
        create_private_dir(&apart)?;
        tell(0);
        if let Err(e) = unpack(disc, &apart, password, host, tell) {
            let _ = remove_title_tree(&apart);
            return Err(e);
        }
        if !move_into(&apart, out)? {
            let name = disc.disc_name();
            let mut left = out.join(name.trim().trim_end_matches(['.', ' ']));
            while fs::symlink_metadata(&left).is_ok() {
                left.as_mut_os_string().push("_");
            }
            fs::rename(&apart, &left).map_err(|e| ZtsError::io(format!("renaming {}", apart.display()), e))?;
        }
    }
    if archive.kind == Kind::Disc && !cfg!(windows) {
        disc::keep_label(&archive.first, out).map_err(|e| ZtsError::io(format!("noting what {} is called", archive.name()), e))?;
    }
    Ok(())
}

/// Moves what is in the folder `from` into `to`, but for the files that `to` has already (small letters are as good as big
/// ones). `true`: nothing is left, and `from` is gone.
fn move_into(from: &Path, to: &Path) -> Result<bool> {
    let list = |folder: &Path| {
        let all: std::io::Result<Vec<_>> = fs::read_dir(folder).and_then(Iterator::collect);
        all.map_err(|e| ZtsError::io(format!("reading {}", folder.display()), e))
    };
    let there = list(to)?;
    let is_folder = |entry: &fs::DirEntry| entry.file_type().is_ok_and(|kind| kind.is_dir());
    let mut all = true;
    for entry in list(from)? {
        let name = entry.file_name();
        match there.iter().find(|t| t.file_name().to_string_lossy().to_lowercase() == name.to_string_lossy().to_lowercase()) {
            None => fs::rename(entry.path(), to.join(&name)).map_err(|e| ZtsError::io(format!("renaming {}", entry.path().display()), e))?,
            Some(same) if is_folder(&entry) && is_folder(same) => all &= move_into(&entry.path(), &same.path())?,
            Some(_) => all = false,
        }
    }
    if all {
        fs::remove_dir(from).map_err(|e| ZtsError::io(format!("removing {}", from.display()), e))?;
    }
    Ok(all)
}

/// What to say about files that are [gone](Store::gone_since_unpacked).
pub fn gone_note(gone: &[String]) -> Option<String> {
    let what = match gone {
        [] => return None,
        [one] => format!("{one} was in the archive and is gone"),
        [first, rest @ ..] => format!("{first} and {} more were in the archive and are gone", rest.len()),
    };
    Some(format!("{what}: most likely the {}", crate::error::ANTIVIRUS))
}

/// The archive to take apart for the file or folder `path` that somebody wants to add: the one it belongs to, or, for a
/// folder without any program, the one that lies in it.
pub fn archive_for(path: &Path) -> Result<Option<Archive>> {
    if path.is_dir() {
        return Ok(wrapped(path).filter(|(_, only)| *only).map(|(archive, _)| archive));
    }
    Archive::at(path)
}

/// A folder name for what is in `archive`.
fn folder_name(archive: &Archive) -> String {
    let title = archive.title();
    // (Windows takes no dot or space at the end.)
    let title = title.trim().trim_end_matches(['.', ' ']);
    if title.is_empty() { "app".into() } else { title.into() }
}

/// Adds what lies in `folder` and is no folder to `files`, each named from the first folder down with `/`. (What cannot be
/// read, or has a name no text can hold, is left out.)
fn names_in(folder: &Path, above: &str, files: &mut Vec<String>) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let (Ok(name), Ok(kind)) = (entry.file_name().into_string(), entry.file_type()) else { continue };
        let name = format!("{above}{name}");
        if kind.is_dir() {
            names_in(&entry.path(), &(name + "/"), files);
        } else {
            files.push(name);
        }
    }
}

/// `folder`, or the folder that is all there is in it.
fn only_folder(folder: &Path) -> PathBuf {
    let mut at = folder.to_path_buf();
    for _ in 0..16 {
        let mut all = fs::read_dir(&at).into_iter().flatten().flatten();
        match (all.next(), all.next()) {
            (Some(one), None) if one.file_type().is_ok_and(|t| t.is_dir()) => at = one.path(),
            _ => break,
        }
    }
    at
}

/// The archive in `folder` that holds the app: the biggest one that lies above every program. `true`: there is no program
/// at all without it.
fn wrapped(folder: &Path) -> Option<(Archive, bool)> {
    let mut found = candidates(folder, "");
    found.retain(|c| c.role != Role::Tool);
    let is_script = |c: &Choice| windows_file(&c.path) == Some(WindowsFile::Script);
    let unpacks = |c: &Choice| is_unpacker(c.path.rsplit('/').next().unwrap_or_default());
    // A script that brings the programs to unpack with takes its archives apart itself.
    if found.iter().any(|c| is_script(c) && c.role == Role::Installer) && found.iter().any(unpacks) {
        return None;
    }
    let programs = found.iter().filter(|c| !is_script(c) && !unpacks(c)).map(|c| c.path.matches('/').count()).min();
    let mut level = vec![folder.to_path_buf()];
    for _ in 0..programs.unwrap_or(SEARCHED + 1) {
        if let Some(found) = level.iter().filter_map(|f| biggest_in(f)).max_by_key(Archive::size) {
            return Some((found, programs.is_none()));
        }
        let below = |f: &PathBuf| fs::read_dir(f).into_iter().flatten().flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect::<Vec<_>>();
        level = level.iter().flat_map(below).collect();
    }
    None
}
