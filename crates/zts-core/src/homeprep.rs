//! Preparing files in a sandbox home the title itself can write (unix).
//!
//! The Linux sandbox home is bind-mounted read-write into the sandbox, so anything in it may be a link the title
//! left there in an earlier run (`.ssh -> /home/<user>/.ssh`). zts writes decoys, rc files and `.asoundrc` into it
//! from the HOST side, where such a link would lead to the user's real files. So every step here is anchored to a
//! directory handle and never follows a link:
//!
//! * the home itself and every folder below it are opened with `O_DIRECTORY | O_NOFOLLOW` through `openat`, one
//!   component at a time, and a missing folder is made with `mkdirat` (0700) and opened the same way. A link or a
//!   non-folder on the way is an error, and nothing is created behind it;
//! * a new file is created with `O_CREAT | O_EXCL | O_NOFOLLOW` (0600): whatever is already at the name, a dangling
//!   link included, refuses the create;
//! * an existing file is replaced only by `renameat` of a new file over its NAME (a rename replaces the entry and
//!   never writes through it), and for a decoy only when the file there is, byte for byte, one zts planted
//!   ([`Anchored::plant`]).

use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// What [`Anchored::plant`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Planted {
    /// Nothing was there; the file was created.
    Created,
    /// The file there was ours; it was replaced by name.
    Replaced,
    /// A plain file that is not ours (the title's own data, or a file with a second name) is there; it was left
    /// exactly as it is.
    Kept,
}

/// The most bytes [`Anchored::plant`] reads to tell whether a file is ours.
const MAX_OURS_BYTES: u64 = 4096;
/// How often a folder that appears or vanishes while it is being made is looked at again.
const MAX_RETRIES: usize = 8;

fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn cname(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a name holds a NUL byte"))
}

/// The plain components of `rel`; anything else (`..`, `.`, a root) is refused.
fn plain_components(rel: &Path) -> io::Result<Vec<&OsStr>> {
    rel.components()
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a plain relative path", rel.display()))),
        })
        .collect()
}

fn stat_at(dir: &OwnedFd, name: &CString) -> io::Result<Option<libc::stat>> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid directory fd, NUL-terminated name, a stat buffer of the right type.
    match cvt(unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) {
        Ok(_) => Ok(Some(st)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

fn kind_of(st: &libc::stat) -> &'static str {
    match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => "a file",
        libc::S_IFDIR => "a folder",
        libc::S_IFLNK => "a link",
        _ => "a special file",
    }
}

/// A folder of the sandbox home, held open.
pub struct Anchored {
    fd: OwnedFd,
    path: PathBuf,
}

impl Anchored {
    /// Open `path` (made first if it is missing) as the anchor. The path itself is trusted up to its parent (the
    /// store's own folders, which the sandbox never sees); its last component must be a real folder, not a link.
    pub fn open(path: &Path) -> io::Result<Self> {
        fs::create_dir_all(path)?;
        let c = cname(path.as_os_str())?;
        // SAFETY: NUL-terminated path; the fd is owned below.
        let fd = cvt(unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) })
            .map_err(|e| io::Error::new(e.kind(), format!("opening {} without following a link: {e}", path.display())))?;
        // SAFETY: a fresh fd we own.
        Ok(Anchored { fd: unsafe { OwnedFd::from_raw_fd(fd) }, path: path.to_path_buf() })
    }

    fn child_dir(&self, parent: &OwnedFd, shown: &Path, name: &OsStr, create: bool) -> io::Result<OwnedFd> {
        let c = cname(name)?;
        let here = shown.join(name);
        for _ in 0..MAX_RETRIES {
            // SAFETY: valid directory fd and NUL-terminated name.
            let r = unsafe { libc::openat(parent.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
            if r >= 0 {
                // SAFETY: a fresh fd we own.
                return Ok(unsafe { OwnedFd::from_raw_fd(r) });
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::ENOENT) if create => {
                    // SAFETY: valid directory fd and NUL-terminated name.
                    match cvt(unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o700) }) {
                        Ok(_) => {}
                        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                        Err(e) => return Err(io::Error::new(e.kind(), format!("making {}: {e}", here.display()))),
                    }
                }
                Some(libc::ELOOP) | Some(libc::ENOTDIR) => {
                    let what = stat_at(parent, &c).ok().flatten().map_or("not a folder", |st| kind_of(&st));
                    return Err(io::Error::other(format!(
                        "{} is {what}, not a folder: zts does not follow it or make anything behind it (remove it from the sandbox home)",
                        here.display()
                    )));
                }
                _ => return Err(io::Error::new(e.kind(), format!("opening {}: {e}", here.display()))),
            }
        }
        Err(io::Error::other(format!("{} kept changing while it was being made", here.display())))
    }

    /// The folder `rel` below the anchor, made (0700) where it is missing; every component is a real folder.
    fn folder(&self, rel: &Path) -> io::Result<OwnedFd> {
        let mut cur = self.fd.try_clone()?;
        let mut shown = self.path.clone();
        for name in plain_components(rel)? {
            let next = self.child_dir(&cur, &shown, name, true)?;
            shown.push(name);
            cur = next;
        }
        Ok(cur)
    }

    /// The folder holding `rel` and the last name of `rel`.
    fn parent_and_name<'a>(&self, rel: &'a Path) -> io::Result<(OwnedFd, &'a OsStr)> {
        let parts = plain_components(rel)?;
        let Some((last, folders)) = parts.split_last() else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "an empty path"));
        };
        let dir = self.folder(&folders.iter().collect::<PathBuf>())?;
        Ok((dir, last))
    }

    /// Make sure the folder `rel` exists, without following a link anywhere on the way.
    pub fn ensure_dir(&self, rel: &Path) -> io::Result<()> {
        self.folder(rel).map(drop)
    }

    /// Make sure a plain file is at `rel`: an empty one (0600) is created if nothing is there, a plain file that is
    /// there is kept as it is; a link, folder or special file there is an error.
    pub fn ensure_file(&self, rel: &Path) -> io::Result<Planted> {
        let (dir, name) = self.parent_and_name(rel)?;
        let c = cname(name)?;
        match stat_at(&dir, &c)? {
            None => create_new(&dir, &c, b"").map(|_| Planted::Created).map_err(|e| self.named(rel, e)),
            Some(st) if st.st_mode & libc::S_IFMT == libc::S_IFREG => Ok(Planted::Kept),
            Some(st) => Err(self.refused(rel, &st)),
        }
    }

    /// Put `body` at `rel` as zts's own decoy. Nothing there: created (0600, exclusively). A plain file with one name
    /// whose bytes `ours` accepts: replaced by name. Any other plain file (the title's data, or one with a second name
    /// somewhere else): kept unchanged. A link, folder or special file: an error, and nothing is written.
    pub fn plant(&self, rel: &Path, body: &[u8], ours: &dyn Fn(&[u8]) -> bool) -> io::Result<Planted> {
        let (dir, name) = self.parent_and_name(rel)?;
        let c = cname(name)?;
        let Some(st) = stat_at(&dir, &c)? else {
            return create_new(&dir, &c, body).map(|_| Planted::Created).map_err(|e| self.named(rel, e));
        };
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(self.refused(rel, &st));
        }
        if st.st_nlink != 1 || st.st_size as u64 > MAX_OURS_BYTES {
            return Ok(Planted::Kept);
        }
        // SAFETY: valid directory fd and NUL-terminated name; O_NONBLOCK so a FIFO swapped in cannot hang the open.
        let fd = cvt(unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) })
            .map_err(|e| self.named(rel, e))?;
        // SAFETY: a fresh fd we own.
        let mut f = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let held = f.metadata()?;
        // `st_dev` / `st_ino` are not u64 on every unix.
        #[allow(clippy::unnecessary_cast)]
        {
            use std::os::unix::fs::MetadataExt;
            if !held.file_type().is_file() || held.dev() != st.st_dev as u64 || held.ino() != st.st_ino as u64 || held.nlink() != 1 {
                return Err(io::Error::other(format!("{} changed while it was being checked; nothing was written", self.path.join(rel).display())));
            }
        }
        let mut bytes = Vec::new();
        (&mut f).take(MAX_OURS_BYTES + 1).read_to_end(&mut bytes)?;
        if !ours(&bytes) {
            return Ok(Planted::Kept);
        }
        replace_at(&dir, &c, body).map(|_| Planted::Replaced).map_err(|e| self.named(rel, e))
    }

    /// Put `body` at `rel`, whatever plain file or link is there (a file zts alone manages, such as `.asoundrc`): a
    /// new file replaces the NAME, so a link there is replaced itself and its target is never written. A folder there
    /// is an error (a rename cannot replace it).
    pub fn replace(&self, rel: &Path, body: &[u8]) -> io::Result<()> {
        let (dir, name) = self.parent_and_name(rel)?;
        let c = cname(name)?;
        replace_at(&dir, &c, body).map_err(|e| self.named(rel, e))
    }

    fn named(&self, rel: &Path, e: io::Error) -> io::Error {
        io::Error::new(e.kind(), format!("{}: {e}", self.path.join(rel).display()))
    }

    fn refused(&self, rel: &Path, st: &libc::stat) -> io::Error {
        io::Error::other(format!(
            "{} is {}, where zts keeps a file of its own: zts does not follow, replace or watch it (remove it from the sandbox home)",
            self.path.join(rel).display(),
            kind_of(st)
        ))
    }
}

/// Create `name` in `dir` exclusively (0600) and write `body` to it.
fn create_new(dir: &OwnedFd, name: &CString, body: &[u8]) -> io::Result<()> {
    // SAFETY: valid directory fd and NUL-terminated name.
    let fd = cvt(unsafe {
        libc::openat(dir.as_raw_fd(), name.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600 as libc::c_uint)
    })?;
    // SAFETY: a fresh fd we own.
    let mut f = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    f.write_all(body)?;
    f.sync_all()
}

/// Write `body` to a new file next to `name` and rename it over `name`.
fn replace_at(dir: &OwnedFd, name: &CString, body: &[u8]) -> io::Result<()> {
    let tmp = CString::new(format!(".zts-new-{}", crate::canary::random_token())).expect("no NUL");
    create_new(dir, &tmp, body)?;
    // SAFETY: valid directory fds and NUL-terminated names.
    if let Err(e) = cvt(unsafe { libc::renameat(dir.as_raw_fd(), tmp.as_ptr(), dir.as_raw_fd(), name.as_ptr()) }) {
        // SAFETY: as above; the temporary file is ours.
        unsafe { libc::unlinkat(dir.as_raw_fd(), tmp.as_ptr(), 0) };
        return Err(e);
    }
    Ok(())
}
