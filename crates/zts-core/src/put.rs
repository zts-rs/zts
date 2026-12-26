//! `zts put`: files the user has (an update, a patch, a mod) go into the folder of an app in its sandbox, over the ones that
//! are there. What was there is kept until it is taken back ([`take_back`]) or a few later puts have pushed it out.
//!
//! The folder is the app's own to write, so nothing in it is trusted: every folder on the way must be a real one (a link
//! could lead to the user's own files), and a file is never written through; it is made next to its place and moved there.
//! The caller sees to it that the app does not run meanwhile.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, ZtsError};
use crate::ownfile::is_link;
use crate::profile::{validate_windows_relative_path, AppKind};

/// A folder in an app's sandbox and where it is on this computer.
#[derive(Debug, Clone)]
pub struct Place {
    /// What the app calls `root`: `C:`, `Z:\\app`, `/app`.
    pub named: String,
    /// Up to here the folders are zts's own; below it everything is the app's to write.
    pub root: PathBuf,
    /// The folder, from `root` down.
    pub folder: Vec<String>,
    /// So many of these are never left when the right place is looked for (`C:\\` itself is no app's folder).
    pub floor: usize,
    /// What the app sees through `root` where it changed nothing: its added files.
    pub under: Option<PathBuf>,
    /// Programs for Windows do not care about the case of a name.
    pub kind: AppKind,
    /// Where the files that were replaced are kept: on the drive of `root`, and nowhere the app looks.
    pub kept: PathBuf,
}

/// Something of the user's that goes there.
#[derive(Debug, Clone)]
pub struct Source {
    pub path: PathBuf,
    /// What is in the folder, not the folder itself (an archive that was unpacked).
    pub contents: bool,
}

/// What [`put`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Done {
    /// The folder, as the app calls it.
    pub into: String,
    pub files: usize,
    /// How many of them took the place of another.
    pub replaced: usize,
    /// The programs among them, as the app calls them.
    pub programs: Vec<String>,
    /// What the user should know about it, one sentence each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// What [`take_back`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Back {
    pub into: String,
    /// Files that are as they were.
    pub restored: usize,
    /// Files that were new and are gone.
    pub removed: usize,
}

/// So many puts can be taken back, the last one first.
const KEPT: usize = 3;
const LIST: &str = "list.json";

/// What a put did, for taking it back. It may lie where the app can change it, so it is checked like anything of the app's.
#[derive(Debug, Serialize, Deserialize)]
struct List {
    /// [`Place::named`].
    named: String,
    /// The folder it went to, as the app calls it.
    into: String,
    files: Vec<Entry>,
    /// Folders that were made for them, the outer ones first.
    folders: Vec<Vec<String>>,
    /// The put before this one belongs to it ([`put_all`]).
    #[serde(default)]
    more: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    /// From [`Place::root`] down.
    path: Vec<String>,
    /// There was one: it is kept as `<its number in the list>`.
    old: bool,
}

/// Whether two names mean the same file is Windows' rule for its programs, also where the disk knows better.
fn fold(name: &str, kind: AppKind) -> String {
    if kind == AppKind::Windows { name.to_lowercase() } else { name.to_string() }
}

impl Place {
    fn at(&self, path: &[String]) -> PathBuf {
        below(&self.root, path)
    }

    /// `path` (from [`Place::root`] down) as the app calls it.
    pub fn name_of(&self, path: &[String]) -> String {
        let sep = if self.kind == AppKind::Windows { '\\' } else { '/' };
        let mut name = self.named.clone();
        for part in path {
            name.push(sep);
            name.push_str(part);
        }
        // (`C:` alone is no folder.)
        if name.ends_with(':') { name + "\\" } else { name }
    }

    /// Where [`Place::folder`] is on this computer, as far as the app has it as its own. Refused if a link is on the way.
    pub fn own_folder(&self) -> Result<Option<PathBuf>> {
        let own = Place { under: None, ..self.clone() };
        let (folder, there) = View::new(&own).folder(&self.folder)?;
        Ok(there.then(|| self.at(&folder)).filter(|at| at.is_dir()))
    }

    /// The folder `below` of the app, named from [`Place::folder`] or from an outer one: the nearest that has the first part
    /// of it. If none has, it is one to make in [`Place::folder`].
    pub fn within(mut self, below: &[String]) -> Result<Place> {
        let outermost = self.floor.min(self.folder.len());
        let mut view = View::new(&self);
        let from = below.first().and_then(|first| {
            (outermost..=self.folder.len()).rev().find(|n| matches!(view.folder(&[&self.folder[..*n], std::slice::from_ref(first)].concat()), Ok((_, true))))
        });
        self.folder.truncate(from.unwrap_or(self.folder.len()));
        self.folder.extend_from_slice(below);
        Ok(self)
    }

    /// Where the file `name` in [`Place::folder`] is on this computer: the app's own, else the one that was added. `None`
    /// also for a link; refused if one is on the way.
    pub fn file(&self, name: &str) -> Result<Option<PathBuf>> {
        let mut view = View::new(self);
        let (folder, there) = view.folder(&self.folder)?;
        let found = if there { view.find(&folder, name)? } else { None };
        let Some(found) = found.filter(|f| f.kind == Kind::File) else { return Ok(None) };
        let root = if found.own { Some(&self.root) } else { self.under.as_ref() };
        Ok(root.map(|root| below(root, &folder).join(found.name)))
    }

    /// The files below the folder `at` (from [`Place::root`] down) and their size, the ones nearest to it first: at most
    /// `deep` folders down, among the first `most`. The app's own and the added ones it sees; no link is followed.
    pub fn files_below(&self, at: &[String], deep: usize, most: usize, leave_out: &dyn Fn(&str) -> bool) -> Result<Vec<(Vec<String>, u64)>> {
        let (at, _) = View::new(self).folder(at)?;
        let (mut files, mut looked) = (Vec::new(), 0);
        let mut level = vec![at];
        for _ in 0..=deep {
            let mut below_it = Vec::new();
            for folder in level {
                // (What the app has itself stands before what was added.)
                let mut names: BTreeMap<String, (String, fs::Metadata)> = BTreeMap::new();
                for root in self.under.iter().chain([&self.root]) {
                    for entry in fs::read_dir(below(root, &folder)).into_iter().flatten().flatten() {
                        looked += 1;
                        if looked > most {
                            return Ok(files);
                        }
                        let (Ok(name), Ok(meta)) = (entry.file_name().into_string(), entry.metadata()) else { continue };
                        names.insert(if cfg!(windows) { fold(&name, self.kind) } else { name.clone() }, (name, meta));
                    }
                }
                for (name, meta) in names.into_values() {
                    // (Names are shown, also on a terminal.)
                    if is_link(&meta) || name.chars().any(char::is_control) {
                        continue;
                    }
                    let is_folder = meta.is_dir() && !leave_out(&name);
                    let path = [&folder[..], &[name]].concat();
                    if is_folder {
                        below_it.push(path);
                    } else if meta.is_file() {
                        files.push((path, meta.len()));
                    }
                }
            }
            level = below_it;
        }
        Ok(files)
    }

    fn refuse(&self, path: &[String], why: &str) -> ZtsError {
        ZtsError::Usage(format!("{} {why}", self.name_of(path)))
    }
}

fn below(root: &Path, path: &[String]) -> PathBuf {
    let mut at = root.to_path_buf();
    at.extend(path);
    at
}

/// One name in a folder of the app.
struct Found {
    /// As it is written there.
    name: String,
    kind: Kind,
    /// It is the app's own, and not only seen through to its added files.
    own: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Folder,
    Link,
    File,
    /// The app deleted an added file of this name (overlayfs keeps that as a device).
    Deleted,
}

/// The app's folders as they are before the put.
struct View<'a> {
    place: &'a Place,
    /// The names in a folder by [`fold`], read once.
    names: HashMap<PathBuf, HashMap<String, String>>,
    /// Folders that were looked for already, and what became of them.
    folders: HashMap<Vec<String>, (Vec<String>, bool)>,
}

impl View<'_> {
    fn new(place: &Place) -> View<'_> {
        View { place, names: HashMap::new(), folders: HashMap::new() }
    }

    fn find(&mut self, folder: &[String], name: &str) -> Result<Option<Found>> {
        for (root, own) in [(Some(&self.place.root), true), (self.place.under.as_ref(), false)] {
            let Some(root) = root else { continue };
            let dir = below(root, folder);
            let mut name = name.to_string();
            let mut meta = look(&dir.join(&name))?;
            // (Windows finds it in any letters, but does not say how it is written.)
            if self.place.kind == AppKind::Windows && meta.is_some() == cfg!(windows) {
                if !self.names.contains_key(&dir) {
                    let all = fs::read_dir(&dir).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok());
                    self.names.insert(dir.clone(), all.map(|n| (fold(&n, self.place.kind), n)).collect());
                }
                if let Some(same) = self.names[&dir].get(&fold(&name, self.place.kind)) {
                    name = same.clone();
                    meta = look(&dir.join(&name))?;
                }
            }
            let Some(meta) = meta else { continue };
            let kind = match meta.file_type() {
                _ if is_link(&meta) => Kind::Link,
                t if t.is_dir() => Kind::Folder,
                t if t.is_file() => Kind::File,
                _ => Kind::Deleted,
            };
            return Ok(Some(Found { name, kind, own }));
        }
        Ok(None)
    }

    /// The folder `wanted` with its names as they are written there, and whether all of it is there.
    fn folder(&mut self, wanted: &[String]) -> Result<(Vec<String>, bool)> {
        let Some((last, before)) = wanted.split_last() else { return Ok((Vec::new(), true)) };
        if let Some(known) = self.folders.get(wanted) {
            return Ok(known.clone());
        }
        let (mut at, there) = self.folder(before)?;
        let found = if there { self.find(&at, last)? } else { None };
        at.push(found.as_ref().map_or(last, |f| &f.name).clone());
        match found.as_ref().map(|f| f.kind) {
            None | Some(Kind::Folder) => {}
            Some(Kind::Link) => return Err(self.place.refuse(&at, "is a link, and zts does not follow the links of an app")),
            Some(Kind::File | Kind::Deleted) => return Err(self.place.refuse(&at, "is a file, not a folder")),
        }
        let answer = (at, found.is_some());
        self.folders.insert(wanted.to_vec(), answer.clone());
        Ok(answer)
    }
}

/// What is at `path` itself, if anything.
fn look(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(ZtsError::io(format!("looking at {}", path.display()), e)),
    }
}

/// The files of one [`Source`].
struct Tree {
    /// The name of the folder they are in; `None` for a single file.
    name: Option<String>,
    /// Where each is, and its path from that folder down.
    files: Vec<(PathBuf, Vec<String>)>,
    /// How the files can be laid out: so many names in front of each path are left out, 0 = with the folder itself.
    levels: std::ops::RangeInclusive<usize>,
}

impl Tree {
    fn of(source: &Source) -> Result<Tree> {
        let name = source.path.file_name().and_then(|n| n.to_str()).map(String::from);
        let named = || name.clone().ok_or_else(|| ZtsError::Usage(format!("{} has no name zts can read", source.path.display())));
        let path = crate::store::behind_link(&source.path)?.unwrap_or_else(|| source.path.clone());
        let meta = fs::metadata(&path).map_err(|e| ZtsError::io(format!("reading {}", path.display()), e))?;
        if meta.is_file() {
            return Ok(Tree { name: None, files: vec![(path, vec![named()?])], levels: 1..=1 });
        }
        let root = fs::canonicalize(&path).map_err(|e| ZtsError::io(format!("reading {}", path.display()), e))?;
        let mut files = Vec::new();
        files_in(&path, &root, &mut Vec::new(), &mut files)?;
        let Some((_, first)) = files.first() else { return Err(ZtsError::Usage(format!("{} holds no files", source.path.display()))) };
        // Downloads are often one folder in another: so many are around all files.
        let around = files.iter().fold(first.len() - 1, |n, (_, f)| first.iter().zip(&f[..f.len() - 1]).take(n).take_while(|(a, b)| a == b).count());
        let levels = usize::from(source.contents)..=1 + around;
        Ok(Tree { name: (!source.contents).then(named).transpose()?, files, levels })
    }

    fn laid_out(&self, level: usize) -> impl Iterator<Item = (&PathBuf, Vec<String>)> {
        self.files.iter().map(move |(from, path)| match (&self.name, level) {
            (Some(name), 0) => (from, [std::slice::from_ref(name), path].concat()),
            _ => (from, path[level.saturating_sub(1)..].to_vec()),
        })
    }
}

/// All files below `dir`. A link to a file in the same download is that file; no other one is followed.
pub(crate) fn files_in(dir: &Path, root: &Path, at: &mut Vec<String>, files: &mut Vec<(PathBuf, Vec<String>)>) -> Result<()> {
    let reading = |e| ZtsError::io(format!("reading {}", dir.display()), e);
    let mut all = fs::read_dir(dir).and_then(|all| all.collect::<io::Result<Vec<_>>>()).map_err(reading)?;
    all.sort_by_key(|e| e.file_name());
    for e in all {
        let path = e.path();
        let refuse = |why: &str| ZtsError::Usage(format!("{} {why}", path.display()));
        at.push(e.file_name().into_string().map_err(|_| refuse("has a name zts cannot read"))?);
        let kind = e.file_type().map_err(reading)?;
        if kind.is_symlink() {
            let real = fs::canonicalize(&path).map_err(reading)?;
            if !real.starts_with(root) || !real.is_file() {
                return Err(refuse("is a link that leads out of the folder, or to another folder"));
            }
            files.push((real, at.clone()));
        } else if kind.is_dir() {
            files_in(&path, root, at, files)?;
        } else if kind.is_file() {
            files.push((path.clone(), at.clone()));
        } else {
            return Err(refuse("is not a file"));
        }
        at.pop();
    }
    Ok(())
}

/// Which folder the files belong in, and how each source is laid out there: where the most of them take the place of one
/// that is there. Without any, a folder that is there and is filled up; without that, the folder itself.
fn find_place(trees: &[Tree], place: &Place, view: &mut View<'_>, exact: bool) -> Result<(Vec<String>, Vec<usize>)> {
    let outermost = if exact { place.folder.len() } else { place.floor.min(place.folder.len()) };
    let mut best: Option<(Fit, Vec<String>, Vec<usize>)> = None;
    for n in (outermost..=place.folder.len()).rev() {
        let folder = &place.folder[..n];
        let mut fits: Fit = (0, 0);
        let mut levels = Vec::new();
        for tree in trees {
            let mut fit = ((0, 0), *tree.levels.start());
            for level in tree.levels.clone() {
                let f = fitting(tree.laid_out(level).map(|(_, path)| path), folder, view);
                if f > fit.0 {
                    fit = (f, level);
                }
            }
            fits = (fits.0 + fit.0.0, fits.1 + fit.0.1);
            levels.push(fit.1);
        }
        if best.as_ref().is_none_or(|(b, ..)| fits > *b) {
            best = Some((fits, folder.to_vec(), levels));
        }
    }
    best.map(|(_, folder, levels)| (folder, levels)).ok_or_else(|| ZtsError::Usage("there is nothing to put".into()))
}

/// How many files take the place of one that is there; if none does, how many go into a folder that is there.
type Fit = (usize, usize);

fn fitting(paths: impl Iterator<Item = Vec<String>>, folder: &[String], view: &mut View<'_>) -> Fit {
    let (mut files, mut folders) = (0, 0);
    for path in paths {
        let (name, inner) = path.split_last().expect("a file has a name");
        // (What cannot be used is told when the place has been chosen.)
        let Ok((at, true)) = view.folder(&[folder, inner].concat()) else {
            folders += usize::from(!inner.is_empty() && matches!(view.folder(&[folder, &inner[..1]].concat()), Ok((_, true))));
            continue;
        };
        folders += usize::from(!inner.is_empty());
        files += usize::from(matches!(view.find(&at, name), Ok(Some(f)) if matches!(f.kind, Kind::File | Kind::Link)));
    }
    if files > 0 { (files, 0) } else { (0, folders) }
}

/// One file of a put: from where, to where from [`Place::root`] down, and what is there.
struct Step {
    from: PathBuf,
    to: Vec<String>,
    old: Option<Found>,
}

/// Puts `sources` into `place` (`exact`: into that folder and nowhere else; otherwise into the one of its outer folders
/// where they fit best). `tell` hears how many bytes of how many are copied. Refuses before it changes anything, and takes
/// back what it did if a file cannot be copied.
pub fn put(sources: &[Source], place: &Place, exact: bool, tell: &dyn Fn(u64, u64)) -> Result<Done> {
    let trees = sources.iter().map(Tree::of).collect::<Result<Vec<_>>>()?;
    put_trees(&trees, place, exact, false, tell)
}

/// Files (from where, and the path in the folder of `place`) for one place.
pub struct Job {
    pub files: Vec<(PathBuf, Vec<String>)>,
    pub place: Place,
}

/// Puts files into several places of one app (all with the same [`Place::kept`]). They are taken back together, also when
/// one of them cannot be put.
pub fn put_all(jobs: Vec<Job>, tell: &dyn Fn(u64, u64)) -> Result<Vec<Done>> {
    let mut done: Vec<(Done, Place)> = Vec::new();
    for Job { files, place } in jobs {
        match put_trees(&[Tree { name: None, files, levels: 1..=1 }], &place, true, !done.is_empty(), tell) {
            Ok(what) => done.push((what, place)),
            Err(e) => {
                let places: Vec<Place> = done.into_iter().map(|(_, place)| place).collect();
                let Some(last) = places.last() else { return Err(e) };
                let place_of = |named: &str| places.iter().find(|p| p.named == named).cloned().ok_or_else(|| ZtsError::NotFound(named.into()));
                return Err(match take_back(&last.kept, &place_of) {
                    Ok(_) => e,
                    Err(left) => ZtsError::Usage(format!("{e}; and what was done before that could not be taken back: {left}")),
                });
            }
        }
    }
    Ok(done.into_iter().map(|(what, _)| what).collect())
}

fn put_trees(trees: &[Tree], place: &Place, exact: bool, more: bool, tell: &dyn Fn(u64, u64)) -> Result<Done> {
    let mut view = View::new(place);
    let (folder, levels) = find_place(trees, place, &mut view, exact)?;

    let mut taken = HashSet::new();
    let mut steps = Vec::new();
    for (tree, level) in trees.iter().zip(levels) {
        for (from, path) in tree.laid_out(level) {
            if place.kind == AppKind::Windows {
                for name in &path {
                    validate_windows_relative_path(name).map_err(|e| ZtsError::Usage(format!("Windows programs cannot use the name {}: {e}", crate::quoted(name))))?;
                }
            }
            let (name, inner) = path.split_last().expect("a file has a name");
            let (mut to, there) = view.folder(&[&folder, inner].concat())?;
            let old = if there { view.find(&to, name)? } else { None };
            to.push(old.as_ref().map_or(name, |f| &f.name).clone());
            if old.as_ref().is_some_and(|f| f.kind == Kind::Folder) {
                return Err(place.refuse(&to, "is a folder, and the new file has the same name"));
            }
            if !taken.insert(to.iter().map(|n| fold(n, place.kind)).collect::<Vec<_>>()) {
                return Err(ZtsError::Usage(format!("two files would become {}", place.name_of(&to))));
            }
            steps.push(Step { from: from.clone(), to, old });
        }
    }
    let total = steps.iter().filter_map(|s| fs::metadata(&s.from).ok()).map(|m| m.len()).sum();
    crate::store::room_for(total, crate::disk::free_space(&place.root))?;

    let into = place.name_of(&view.folder(&folder)?.0);
    let list = List {
        named: place.named.clone(),
        into: into.clone(),
        files: steps.iter().map(|s| Entry { path: s.to.clone(), old: s.old.as_ref().is_some_and(|f| f.own) }).collect(),
        folders: folders_to_make(place, &steps)?,
        more,
    };
    let kept = keep(&place.kept, &list)?;
    let mut copied = 0;
    let made = list.folders.iter().try_for_each(|f| private_folder(&place.at(f))).and_then(|()| {
        steps.iter().zip(&list.files).enumerate().try_for_each(|(i, (step, entry))| {
            replace(&step.from, &place.at(&step.to), entry.old.then(|| kept.join(i.to_string())), &mut |bytes| {
                copied += bytes;
                tell(copied, total);
            })
        })
    });
    if let Err(e) = made {
        return Err(match undo(&list, &kept, place) {
            Ok(_) => e,
            Err(left) => ZtsError::Usage(format!("{e}; and what was done before that could not be taken back: {left}")),
        });
    }
    forget_old_ones(&place.kept);

    let is_program = |s: &&Step| match place.kind {
        AppKind::Windows => s.to.last().is_some_and(|n| crate::programs::runs_once(n)),
        AppKind::Linux => crate::programs::starts_on_linux(&place.at(&s.to)),
    };
    let drivers: Vec<String> = match place.kind {
        AppKind::Windows => steps.iter().filter(|s| crate::needs::is_driver(&place.at(&s.to))).map(|s| place.name_of(&s.to)).collect(),
        AppKind::Linux => Vec::new(),
    };
    Ok(Done {
        into,
        files: steps.len(),
        replaced: steps.iter().filter(|s| s.old.as_ref().is_some_and(|f| f.kind != Kind::Deleted)).count(),
        programs: steps.iter().filter(is_program).map(|s| place.name_of(&s.to)).collect(),
        warnings: crate::needs::driver_note(&drivers).into_iter().collect(),
    })
}

/// The folders on the way to the files that the app does not have as its own yet, the outer ones first.
fn folders_to_make(place: &Place, steps: &[Step]) -> Result<Vec<Vec<String>>> {
    let mut known = HashSet::new();
    let mut missing = Vec::new();
    for step in steps {
        for n in 1..step.to.len() {
            let folder = &step.to[..n];
            if known.insert(folder.to_vec()) && look(&place.at(folder))?.is_none() {
                missing.push(folder.to_vec());
            }
        }
    }
    missing.sort_by_key(Vec::len);
    Ok(missing)
}

fn private_folder(path: &Path) -> Result<()> {
    crate::alert::create_private_dir(path)
}

/// Copies `from` next to `to` and moves it there; what was there goes to `kept`.
fn replace(from: &Path, to: &Path, kept: Option<PathBuf>, copied: &mut dyn FnMut(u64)) -> Result<()> {
    let what = |e| ZtsError::io(format!("copying {} to {}", from.display(), to.display()), e);
    let fresh = to.with_file_name(format!(".zts-put-{}", crate::canary::random_token()));
    let made = copy_new(from, &fresh, copied).and_then(|()| {
        if let Some(kept) = &kept {
            fs::rename(to, kept)?;
        }
        fs::rename(&fresh, to)
    });
    made.map_err(|e| {
        let _ = fs::remove_file(&fresh);
        what(e)
    })
}

/// A new file with what is in `from`, its date, and the rights an app needs for its own files.
pub(crate) fn copy_new(from: &Path, to: &Path, copied: &mut dyn FnMut(u64)) -> io::Result<()> {
    const PIECE: u64 = 8 << 20;
    let mut source = fs::File::open(from)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
        let mut head = [0; 4];
        let n = source.read_at(&mut head, 0)?;
        let runs = if head[..n] == *b"\x7fELF" || head[..n].starts_with(b"#!") { 0o111 } else { 0 };
        opts.mode(source.metadata()?.permissions().mode() & 0o777 | 0o600 | runs);
    }
    let mut target = opts.open(to)?;
    loop {
        let n = io::copy(&mut io::Read::take(&mut source, PIECE), &mut target)?;
        if n == 0 {
            break;
        }
        copied(n);
    }
    crate::store::keep_date(&source, &target);
    Ok(())
}

/// The puts that can be taken back, the last one first.
fn all_kept(kept: &Path) -> Result<Vec<(u64, PathBuf)>> {
    match look(kept)? {
        None => return Ok(Vec::new()),
        Some(m) if is_link(&m) || !m.is_dir() => return Err(ZtsError::Usage(format!("{} is not a folder of zts any more", kept.display()))),
        Some(_) => {}
    }
    let all = fs::read_dir(kept).map_err(|e| ZtsError::io(format!("reading {}", kept.display()), e))?;
    let number = |e: fs::DirEntry| e.file_name().to_str()?.parse().ok().filter(|_| e.file_type().is_ok_and(|t| t.is_dir())).map(|n| (n, e.path()));
    let mut found: Vec<(u64, PathBuf)> = all.flatten().filter_map(number).collect();
    found.sort_by(|a, b| b.cmp(a));
    Ok(found)
}

/// A new folder for the files that `list` replaces, with the list in it.
fn keep(kept: &Path, list: &List) -> Result<PathBuf> {
    let next = all_kept(kept)?.first().map_or(1, |(n, _)| n.saturating_add(1));
    private_folder(kept)?;
    let dir = kept.join(next.to_string());
    fs::create_dir(&dir).map_err(|e| ZtsError::io(format!("creating {}", dir.display()), e))?;
    let text = serde_json::to_vec(list).expect("a list of names");
    fs::write(dir.join(LIST), text).map_err(|e| ZtsError::io(format!("writing {}", dir.join(LIST).display()), e))?;
    Ok(dir)
}

fn list_in(dir: &Path) -> Result<List> {
    let path = dir.join(LIST);
    let text = fs::read(&path).map_err(|e| ZtsError::io(format!("reading {}", path.display()), e))?;
    serde_json::from_slice(&text).map_err(|e| ZtsError::Usage(format!("{} cannot be read: {e}", path.display())))
}

fn forget_old_ones(kept: &Path) {
    let mut left = KEPT;
    for (_, dir) in all_kept(kept).unwrap_or_default() {
        if left == 0 {
            let _ = fs::remove_dir_all(dir);
        } else if !list_in(&dir).is_ok_and(|list| list.more) {
            left -= 1;
        }
    }
}

/// Takes the last put back, with the ones that belong to it. `place_of` finds the [`Place`] whose `named` it is given.
pub fn take_back(kept: &Path, place_of: &dyn Fn(&str) -> Result<Place>) -> Result<Back> {
    let mut all: Option<Back> = None;
    for (_, dir) in all_kept(kept)? {
        let list = list_in(&dir)?;
        let back = undo(&list, &dir, &place_of(&list.named)?)?;
        let before = all.take().map_or((0, 0), |b| (b.restored, b.removed));
        let back = Back { restored: back.restored + before.0, removed: back.removed + before.1, ..back };
        if !list.more {
            return Ok(back);
        }
        all = Some(back);
    }
    all.ok_or_else(|| ZtsError::NotFound("nothing was put into this app that could be taken back".into()))
}

/// Makes the files of `list` what they were (as far as the put got), and forgets the put.
fn undo(list: &List, kept: &Path, place: &Place) -> Result<Back> {
    for path in list.files.iter().map(|f| &f.path).chain(&list.folders) {
        let odd = |name: &String| name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) || (place.kind == AppKind::Windows && validate_windows_relative_path(name).is_err());
        if path.is_empty() || path.iter().any(odd) {
            return Err(ZtsError::Usage(format!("{} was changed: it names {}", kept.join(LIST).display(), crate::quoted(path.join("/")))));
        }
    }
    // All folders first: a link in one of them stops this before anything is changed.
    let own = Place { under: None, ..place.clone() };
    let mut view = View::new(&own);
    for file in &list.files {
        let there = view.folder(&file.path[..file.path.len() - 1])?;
        if there.1 && view.find(&there.0, &file.path[file.path.len() - 1])?.is_some_and(|f| f.kind == Kind::Folder) {
            return Err(place.refuse(&file.path, "is a folder now"));
        }
    }
    for folder in &list.folders {
        view.folder(folder)?;
    }
    let mut back = Back { into: list.into.clone(), restored: 0, removed: 0 };
    for (i, file) in list.files.iter().enumerate() {
        let (at, old) = (place.at(&file.path), kept.join(i.to_string()));
        let what = |e| ZtsError::io(format!("taking back {}", place.name_of(&file.path)), e);
        if file.old {
            if look(&old)?.is_some() {
                private_folder(at.parent().expect("it is below the root"))?;
                fs::rename(&old, &at).map_err(what)?;
                back.restored += 1;
            }
        } else if look(&at)?.is_some() {
            fs::remove_file(&at).map_err(what)?;
            match &place.under {
                Some(under) if look(&below(under, &file.path))?.is_some() => back.restored += 1,
                _ => back.removed += 1,
            }
        }
    }
    for folder in list.folders.iter().rev() {
        // (One that holds something else by now stays.)
        let _ = fs::remove_dir(place.at(folder));
    }
    let _ = fs::remove_dir_all(kept);
    let _ = kept.parent().map(fs::remove_dir);
    Ok(back)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::random_token;

    struct Lab(PathBuf);

    impl Lab {
        fn new() -> Lab {
            let dir = std::env::temp_dir().join(format!("zts-put-{}", random_token()));
            fs::create_dir_all(dir.join("box/c")).unwrap();
            Lab(dir)
        }
        fn file(&self, path: &str, text: &str) -> &Lab {
            let p = self.0.join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
            self
        }
        fn read(&self, path: &str) -> String {
            fs::read_to_string(self.0.join(path)).unwrap_or_else(|_| "gone".into())
        }
        /// `C:\\<folder>` in the box.
        fn at(&self, folder: &str) -> Place {
            Place {
                named: "C:".into(),
                root: self.0.join("box/c"),
                folder: folder.split('\\').filter(|p| !p.is_empty()).map(String::from).collect(),
                floor: 1,
                under: None,
                kind: AppKind::Windows,
                kept: self.0.join("box/kept"),
            }
        }
        fn from(&self, path: &str) -> Source {
            Source { path: self.0.join(path), contents: false }
        }
        fn put(&self, what: &[&str], folder: &str) -> Result<Done> {
            put(&what.iter().map(|w| self.from(w)).collect::<Vec<_>>(), &self.at(folder), false, &|_, _| {})
        }
        fn back(&self) -> Result<Back> {
            take_back(&self.at("").kept, &|named| {
                assert_eq!(named, "C:");
                Ok(self.at(""))
            })
        }
        /// Everything in the box, so that a refusal can be shown to have changed nothing.
        fn all(&self) -> Vec<String> {
            fn walk(dir: &Path, into: &mut Vec<String>) {
                for e in fs::read_dir(dir).into_iter().flatten().flatten() {
                    into.push(e.path().display().to_string());
                    if e.file_type().unwrap().is_dir() {
                        walk(&e.path(), into);
                    }
                }
            }
            let mut all = Vec::new();
            walk(&self.0.join("box"), &mut all);
            all.sort();
            all
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_file_of_the_app_is_found_as_the_app_sees_it() {
        let l = Lab::new();
        l.file("box/c/Games/G/Game.exe", "changed").file("added/Games/G/game.exe", "added").file("added/Games/G/Setup.exe", "added").file("added/Games/G/gone.exe", "added");
        let place = Place { under: Some(l.0.join("added")), ..l.at("games\\g") };
        assert_eq!(place.file("GAME.EXE").unwrap(), Some(l.0.join("box/c/Games/G/Game.exe")));
        // (Windows itself finds it in any letters.)
        let below = place.file("setup.exe").unwrap().unwrap();
        assert_eq!(fs::read(below).unwrap(), b"added");
        assert_eq!((place.file("other.exe").unwrap(), l.at("Games\\X").file("Game.exe").unwrap(), l.at("Games").file("G").unwrap()), (None, None, None));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", l.0.join("box/c/Games/G/gone.exe")).unwrap();
            assert_eq!(place.file("gone.exe").unwrap(), None);
        }
    }

    #[test]
    fn a_driver_among_the_files_is_told() {
        let l = Lab::new();
        l.file("box/c/Games/G/game.exe", "old").file("get/Crack/game.exe", "new").file("get/Crack/notes.sys", "no driver");
        assert_eq!(l.put(&["get/Crack"], "Games\\G").unwrap().warnings, Vec::<String>::new());
        fs::write(l.0.join("get/Crack/hook.sys"), crate::needs::sample::driver(true)).unwrap();
        let told = l.put(&["get/Crack"], "Games\\G").unwrap().warnings;
        assert!(told.len() == 1 && told[0].starts_with("C:\\Games\\G\\hook.sys is a driver"), "{told:?}");
    }

    #[test]
    fn files_go_over_the_ones_in_the_apps_folder_and_can_be_taken_back() {
        let l = Lab::new();
        l.file("box/c/Games/G/game.exe", "old").file("box/c/Games/G/data/a.pak", "a").file("get/game.exe", "new").file("get/extra.dll", "x");
        let done = l.put(&["get/game.exe", "get/extra.dll"], "Games\\G").unwrap();
        assert_eq!(done, Done { into: "C:\\Games\\G".into(), files: 2, replaced: 1, programs: vec!["C:\\Games\\G\\game.exe".into()], warnings: Vec::new() });
        assert_eq!((l.read("box/c/Games/G/game.exe"), l.read("box/c/Games/G/extra.dll")), ("new".into(), "x".into()));

        assert_eq!(l.back().unwrap(), Back { into: "C:\\Games\\G".into(), restored: 1, removed: 1 });
        assert_eq!((l.read("box/c/Games/G/game.exe"), l.read("box/c/Games/G/extra.dll")), ("old".into(), "gone".into()));
        assert!(l.back().unwrap_err().to_string().contains("nothing"), "there is no second one");
    }

    #[test]
    fn the_last_puts_are_taken_back_one_after_the_other() {
        let l = Lab::new();
        l.file("box/c/G/v", "0");
        for n in 1..=5 {
            l.file("get/v", &n.to_string());
            l.put(&["get/v"], "G").unwrap();
        }
        for n in [4, 3, 2] {
            l.back().unwrap();
            assert_eq!(l.read("box/c/G/v"), n.to_string());
        }
        assert!(l.back().is_err(), "only a few are kept");
    }

    /// What people download is one folder in another, and the program of a game is often not at its top.
    #[test]
    fn a_folder_finds_its_place_by_the_files_that_are_there_already() {
        let l = Lab::new();
        l.file("box/c/Games/G/Bin/Game.exe", "old").file("box/c/Games/G/Bin/api.dll", "old").file("box/c/Games/G/data/a.pak", "a");
        // As it is laid out in the game's folder, in a folder of its own, and in other letters.
        l.file("get/Fix v2/bin/game.exe", "new").file("get/Fix v2/readme.txt", "hello");
        let done = l.put(&["get/Fix v2"], "Games\\G\\Bin").unwrap();
        assert_eq!((done.into.as_str(), done.files, done.replaced), ("C:\\Games\\G", 2, 1));
        assert_eq!((l.read("box/c/Games/G/Bin/Game.exe"), l.read("box/c/Games/G/readme.txt")), ("new".into(), "hello".into()));
        assert_eq!(done.programs, ["C:\\Games\\G\\Bin\\Game.exe"]);
        let names = fs::read_dir(l.0.join("box/c/Games/G")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
        assert_eq!(names.filter(|n| n.eq_ignore_ascii_case("bin")).collect::<Vec<_>>(), ["Bin"], "not a second folder that differs in case");

        // The files themselves, for a folder further down.
        l.file("get/fix/api.dll", "new");
        let done = l.put(&["get/fix"], "Games\\G\\Bin").unwrap();
        assert_eq!((done.into.as_str(), l.read("box/c/Games/G/Bin/api.dll")), ("C:\\Games\\G\\Bin", "new".into()));

        // Two folders around it, unpacked from an archive.
        l.file("get/un/Update 3/Update/data/a.pak", "b");
        let source = Source { path: l.0.join("get/un"), contents: true };
        assert_eq!(put(&[source], &l.at("Games\\G\\Bin"), false, &|_, _| {}).unwrap().into, "C:\\Games\\G");
        assert_eq!(l.read("box/c/Games/G/data/a.pak"), "b");
    }

    #[test]
    fn a_folder_of_new_files_keeps_its_name_and_one_that_is_there_is_filled_up() {
        let l = Lab::new();
        l.file("box/c/G/game.exe", "g").file("box/c/G/Mods/readme.txt", "r");
        l.file("get/Better Trees/tree.dat", "t").file("get/Mods/Trees/tree.dat", "t").file("get/un/tree.dat", "t");
        l.put(&["get/Better Trees"], "G").unwrap();
        assert_eq!(l.read("box/c/G/Better Trees/tree.dat"), "t");
        l.put(&["get/Mods"], "G").unwrap();
        assert_eq!(l.read("box/c/G/Mods/Trees/tree.dat"), "t");
        // What an archive holds has no folder of its own.
        put(&[Source { path: l.0.join("get/un"), contents: true }], &l.at("G"), false, &|_, _| {}).unwrap();
        assert_eq!(l.read("box/c/G/tree.dat"), "t");
    }

    /// The program often lies deep in its game, and a guide for a mod names folders from the top of it.
    #[test]
    fn a_folder_is_named_from_wherever_its_first_part_is() {
        let l = Lab::new();
        l.file("box/c/G/Game/Bin/Win64/game.exe", "g").file("box/c/G/Game/Content/Paks/a.pak", "a").file("box/c/G/Game/Bin/Win64/data/x", "x").file("box/c/Users/me/x", "x");
        let at = |below: &str| {
            let place = l.at("G\\Game\\Bin\\Win64").within(&below.split('/').map(String::from).collect::<Vec<_>>()).unwrap();
            place.name_of(&place.folder)
        };
        assert_eq!(at("Game/Content/Paks/~mods"), "C:\\G\\Game\\Content\\Paks\\~mods");
        assert_eq!(at("content/Paks"), "C:\\G\\Game\\content\\Paks");
        assert_eq!(at("data"), "C:\\G\\Game\\Bin\\Win64\\data", "the nearest one");
        assert_eq!(at("Mods/New"), "C:\\G\\Game\\Bin\\Win64\\Mods\\New", "none is there: next to the program");
        assert_eq!(at("Users/me"), "C:\\G\\Game\\Bin\\Win64\\Users\\me", "the box is more than the game");
        assert_eq!(at("game.exe/x"), "C:\\G\\Game\\Bin\\Win64\\game.exe\\x", "a file is no folder");
    }

    #[test]
    fn a_folder_that_was_named_is_the_one_even_if_another_fits_better() {
        let l = Lab::new();
        l.file("box/c/G/game.exe", "g").file("get/game.exe", "new");
        let done = put(&[l.from("get/game.exe")], &l.at("G\\Mods\\New"), true, &|_, _| {}).unwrap();
        assert_eq!((done.into.as_str(), done.replaced), ("C:\\G\\Mods\\New", 0));
        assert_eq!((l.read("box/c/G/Mods/New/game.exe"), l.read("box/c/G/game.exe")), ("new".into(), "g".into()));
        l.back().unwrap();
        assert!(!l.0.join("box/c/G/Mods").exists(), "folders that were made for it go too");
    }

    /// Saved games go to several folders of an app at once.
    #[test]
    fn files_for_several_places_belong_together() {
        let l = Lab::new();
        l.file("box/c/G/v", "0").file("box/c/G/save/1", "old").file("get/1", "new").file("get/2", "new").file("get/v", "1");
        l.put(&["get/v"], "G").unwrap();
        let job = |from: &str, to: &str, folder: &str| Job { files: vec![(l.0.join(from), to.split('/').map(String::from).collect())], place: l.at(folder) };
        let done = put_all(vec![job("get/1", "save/1", "G"), job("get/2", "Documents/G/2", "Users\\me")], &|_, _| {}).unwrap();
        assert_eq!(done.iter().map(|d| (d.into.as_str(), d.files, d.replaced)).collect::<Vec<_>>(), [("C:\\G", 1, 1), ("C:\\Users\\me", 1, 0)]);
        assert_eq!((l.read("box/c/G/save/1"), l.read("box/c/Users/me/Documents/G/2")), ("new".into(), "new".into()));

        let back = l.back().unwrap();
        assert_eq!((back.restored, back.removed), (1, 1));
        assert_eq!((l.read("box/c/G/save/1"), l.read("box/c/G/v")), ("old".into(), "1".into()));
        assert!(!l.0.join("box/c/Users").exists());

        // One that cannot be finished is not half done.
        let e = put_all(vec![job("get/1", "save/1", "G"), job("get/2", "save", "G")], &|_, _| {}).unwrap_err().to_string();
        assert!(e.contains("is a folder"), "{e}");
        assert_eq!(l.read("box/c/G/save/1"), "old");

        // They count as one of those that are kept.
        for _ in 0..3 {
            put_all(vec![job("get/1", "save/1", "G"), job("get/2", "2", "G")], &|_, _| {}).unwrap();
        }
        for _ in 0..3 {
            l.back().unwrap();
        }
        assert_eq!((l.read("box/c/G/save/1"), l.read("box/c/G/2")), ("old".into(), "gone".into()));
        assert!(l.back().is_err(), "the first one was pushed out");
    }

    /// The app sees its added files through the folder that takes its changes. Those stay as they were added.
    #[test]
    fn added_files_are_covered_and_not_changed() {
        let l = Lab::new();
        l.file("added/bin/Game.exe", "old").file("get/bin/game.exe", "new");
        fs::create_dir_all(l.0.join("box/app")).unwrap();
        let place = Place { named: "Z:\\app".into(), root: l.0.join("box/app"), folder: vec!["bin".into()], floor: 0, under: Some(l.0.join("added")), ..l.at("") };
        let done = put(&[l.from("get/bin/game.exe")], &place, false, &|_, _| {}).unwrap();
        assert_eq!((done.into.as_str(), done.replaced), ("Z:\\app\\bin", 1));
        assert_eq!((l.read("box/app/bin/Game.exe"), l.read("added/bin/Game.exe")), ("new".into(), "old".into()));
        let back = take_back(&place.kept, &|_| Ok(place.clone())).unwrap();
        assert_eq!((back.restored, back.removed), (1, 0));
        assert!(!l.0.join("box/app/bin").exists(), "the added one is seen again");
    }

    /// An app could leave a link where zts writes next, to have its own files put over the user's.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_box_is_never_written_through() {
        let l = Lab::new();
        l.file("mine/secret", "mine").file("box/c/G/game.exe", "g").file("get/secret", "new").file("get/plugins/secret", "new").file("get/a", "a");
        std::os::unix::fs::symlink(l.0.join("mine"), l.0.join("box/c/G/plugins")).unwrap();
        std::os::unix::fs::symlink(l.0.join("mine"), l.0.join("box/c/L")).unwrap();
        let before = l.all();
        for (what, folder) in [(&["get/a", "get/plugins"][..], "G"), (&["get/secret"][..], "L"), (&["get/secret"][..], "G\\plugins")] {
            let e = l.put(what, folder).unwrap_err().to_string();
            assert!(e.contains("is a link"), "{e}");
        }
        assert_eq!(l.all(), before, "a refusal changes nothing");
        // A file that is a link makes room for the new one; what it leads to stays.
        std::os::unix::fs::symlink(l.0.join("mine/secret"), l.0.join("box/c/G/secret")).unwrap();
        l.put(&["get/secret"], "G").unwrap();
        assert_eq!((l.read("box/c/G/secret"), l.read("mine/secret")), ("new".into(), "mine".into()));
        // The same when it is taken back: the app put a link where the folder was.
        l.file("get/new/f", "f");
        l.put(&["get/new"], "G").unwrap();
        l.file("mine/f", "mine");
        fs::remove_dir_all(l.0.join("box/c/G/new")).unwrap();
        std::os::unix::fs::symlink(l.0.join("mine"), l.0.join("box/c/G/new")).unwrap();
        assert!(l.back().unwrap_err().to_string().contains("is a link"));
        assert_eq!(l.read("mine/f"), "mine");
    }

    #[test]
    fn what_cannot_be_put_there_is_refused_before_anything_is_changed() {
        let l = Lab::new();
        l.file("box/c/G/data/a", "a").file("get/data", "a file").file("get/b", "b").file("get/2/b", "b");
        fs::create_dir_all(l.0.join("get/empty")).unwrap();
        let before = l.all();
        let refused = |what: &[&str], why: &str| {
            let e = l.put(what, "G").unwrap_err().to_string();
            assert!(e.contains(why), "{e}");
        };
        refused(&["get/b", "get/data"], "is a folder");
        refused(&["get/b", "get/2/b"], "two files");
        refused(&["get/empty"], "holds no files");
        refused(&["get/gone"], "get/gone");
        assert!(l.put(&["get/b"], "G\\data\\a").unwrap_err().to_string().contains("is a file"));
        assert_eq!(l.all(), before);
    }

    #[cfg(unix)]
    #[test]
    fn a_put_that_fails_halfway_is_taken_back_at_once() {
        use std::os::unix::fs::PermissionsExt;
        let l = Lab::new();
        l.file("box/c/G/a", "old").file("get/f/a", "new").file("get/f/b", "b").file("get/f/sub/c", "c");
        fs::set_permissions(l.0.join("get/f/sub/c"), fs::Permissions::from_mode(0o000)).unwrap();
        let before = l.all();
        assert!(l.put(&["get/f"], "G").is_err());
        assert_eq!((l.all(), l.read("box/c/G/a")), (before, "old".into()));
        assert!(l.back().is_err(), "nothing of it is left to take back");
    }

    /// The list of what was replaced lies in the box folder on Windows, and names there are the app's to choose.
    #[test]
    fn a_list_that_was_tampered_with_leads_nowhere() {
        let l = Lab::new();
        l.file("box/c/G/a", "old").file("get/a", "new").file("mine", "mine");
        for bad in [r#"["..","..","mine"]"#, r#"["G","..\\..\\mine"]"#, r#"["G/../../../mine"]"#, "[]", r#"[""]"#] {
            l.put(&["get/a"], "G").unwrap();
            let list = fs::read_dir(l.0.join("box/kept")).unwrap().flatten().map(|e| e.path().join(LIST)).max().unwrap();
            let text = fs::read_to_string(&list).unwrap().replace(r#"["G","a"]"#, bad);
            assert!(text.contains(bad), "{text}");
            fs::write(&list, text).unwrap();
            assert!(l.back().is_err(), "{bad}");
            assert_eq!(l.read("mine"), "mine");
            fs::remove_dir_all(l.0.join("box/kept")).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_name_windows_does_not_know_is_refused_for_its_programs_only() {
        let l = Lab::new();
        l.file("box/c/G/game.exe", "g").file("get/what: ever", "x");
        assert!(l.put(&["get/what: ever"], "G").unwrap_err().to_string().contains("what: ever"));
        let native = Place { named: "/app".into(), kind: AppKind::Linux, ..l.at("G") };
        assert_eq!(put(&[l.from("get/what: ever")], &native, false, &|_, _| {}).unwrap().into, "/app/G");
    }

    /// Files from a disc or an archive often are read-only, and a game must be able to change its settings.
    #[cfg(unix)]
    #[test]
    fn what_was_put_can_be_changed_and_started_by_the_app() {
        use std::os::unix::fs::PermissionsExt;
        let l = Lab::new();
        l.file("box/c/G/g", "g").file("get/start", "#!/bin/sh\n").file("get/settings.ini", "x");
        for f in ["get/start", "get/settings.ini"] {
            fs::set_permissions(l.0.join(f), fs::Permissions::from_mode(0o444)).unwrap();
        }
        l.put(&["get/start", "get/settings.ini"], "G").unwrap();
        let mode = |p: &str| fs::metadata(l.0.join(p)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode("box/c/G/start") & 0o700, mode("box/c/G/settings.ini") & 0o700), (0o700, 0o600));
    }
}
