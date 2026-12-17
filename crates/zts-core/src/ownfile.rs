//! Looking at, reading and deleting ONE file through ONE handle, for taking back a file that is verifiably ours.
//!
//! A path is only a name: between "it is a plain file with our bytes" and "delete it" the name can be pointed at
//! something else (a link, a real file renamed over it). So the file is opened once, without following a link at
//! the last component; its type, its number of names and its bytes are read from that handle; and the delete is of
//! that same file.
//!
//! * **Windows**: the handle is opened with only `FILE_SHARE_READ`, so nobody else can write to it, rename it or
//!   delete it while it is open, and the delete is a delete disposition set on the handle itself. What is deleted is
//!   exactly what was read.
//! * **Unix**: there is no delete-by-handle. The path is looked at again just before the unlink and deleted only if
//!   it is still the same file (device and inode, one name, a plain file). A swap in the few instructions between that
//!   look and the unlink is not excluded; the Windows backend is the one that runs this in production.
//!
//! [`check_chain`] checks the folders above the file the same way: every one is a real folder, never a link.

use std::fs;
use std::io;
use std::path::Path;

/// What one open handle says about its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Facts {
    /// A plain file: not a folder, not a link or other reparse point, not a pipe or device.
    pub regular: bool,
    /// How many names (hard links) the file has.
    pub links: u64,
    pub len: u64,
}

/// A link of any kind: a symbolic link, and on Windows a junction, a mount point or another reparse point.
pub fn is_link(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        m.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    }
    #[cfg(not(windows))]
    {
        m.file_type().is_symlink()
    }
}

/// Every folder from `root` down to `last` (both included) must be a real folder, not a link of any kind, so that a
/// file below `last` is inside `root`. `Ok(true)` = all of them are; `Ok(false)` = one of them is missing (nothing
/// below it exists); `Err` = a link, something that is not a folder, `last` outside `root`, or a look that failed.
pub fn check_chain(root: &Path, last: &Path) -> io::Result<bool> {
    let rel = last.strip_prefix(root).map_err(|_| io::Error::other(format!("{} is not inside {}", last.display(), root.display())))?;
    let mut cur = root.to_path_buf();
    let mut parts = rel.components();
    loop {
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io::Error::new(e.kind(), format!("checking {}: {e}", cur.display()))),
            Ok(m) if is_link(&m) => {
                return Err(io::Error::other(format!("{} is a link or other reparse point; nothing was deleted behind it", cur.display())));
            }
            Ok(m) if !m.is_dir() => return Err(io::Error::other(format!("{} is not a folder", cur.display()))),
            Ok(_) => {}
        }
        match parts.next() {
            Some(c) => cur.push(c),
            None => return Ok(true),
        }
    }
}

/// The names of the data streams in the buffer `GetFileInformationByHandleEx(FileStreamInfo)` filled: a
/// chain of `FILE_STREAM_INFO` records (`NextEntryOffset` u32 @0, `StreamNameLength` in bytes u32 @4,
/// two i64 sizes, the UTF-16 name @24; an offset of 0 ends the chain). Anything that does not hold
/// together (a record or name outside the buffer, an odd name length, a chain that does not move
/// forward, more than [`MAX_STREAMS`] records) is an error: what cannot be read is not "no streams".
/// Pure, so it is tested on every platform.
pub fn parse_stream_info(buf: &[u8]) -> std::result::Result<Vec<String>, String> {
    const HEAD: usize = 24;
    let u32_at = |at: usize| -> std::result::Result<usize, String> { buf.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or_else(|| format!("a stream record at {at} is cut off")) };
    let mut names = Vec::new();
    if buf.is_empty() {
        return Ok(names);
    }
    let mut at = 0usize;
    loop {
        if names.len() >= MAX_STREAMS {
            return Err(format!("more than {MAX_STREAMS} streams"));
        }
        let (next, len) = (u32_at(at)?, u32_at(at + 4)?);
        let name_at = at + HEAD;
        let name = buf.get(name_at..name_at.checked_add(len).ok_or("a stream name length overflows")?).ok_or_else(|| format!("the stream name at {name_at} ({len} bytes) is outside the buffer"))?;
        if len % 2 != 0 {
            return Err(format!("the stream name at {name_at} has an odd length ({len})"));
        }
        let units: Vec<u16> = name.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        names.push(String::from_utf16(&units).map_err(|_| format!("the stream name at {name_at} is not valid UTF-16"))?);
        if next == 0 {
            return Ok(names);
        }
        if next < HEAD + len || next % 8 != 0 {
            return Err(format!("the stream record at {at} chains to {next}, which overlaps it or is misaligned"));
        }
        at += next;
    }
}

/// The most stream records [`parse_stream_info`] reads.
pub const MAX_STREAMS: usize = 256;

/// A file zts is about to delete may carry its unnamed data stream (`::$DATA`) and nothing else: any other
/// stream could hold something that is not ours. No record at all is fine (what a file system without
/// streams, and Unix, reports).
pub fn only_the_unnamed_data_stream(names: &[String]) -> std::result::Result<(), String> {
    match names {
        [] => Ok(()),
        [one] if one.eq_ignore_ascii_case("::$DATA") => Ok(()),
        _ => {
            let others: Vec<&str> = names.iter().map(String::as_str).filter(|n| !n.eq_ignore_ascii_case("::$DATA")).collect();
            Err(format!("it carries alternate data streams ({})", if others.is_empty() { "the unnamed stream twice".to_string() } else { others.join(", ") }))
        }
    }
}

/// Whether the place the operating system gave for an open file (`actual`) is `canonical_root` plus the components of
/// `rel`. On Unix the paths must be equal. On Windows the verbatim `\\?\` prefix is only a spelling, and the file system
/// ignores case below the root (the on-disk spelling of a folder the title's app made may be `appdata` where the layout
/// says `AppData`), so the components below the root are compared folded; the ROOT is compared exactly: it was resolved
/// by the same system call that resolves the open file, so the two spellings agree, and a folded root would let a
/// case-variant sibling of it pass for it.
///
/// Known limit, below the root only: a folder marked case-sensitive can hold two names that differ only by case, and
/// the folded comparison would call them one place. The file is then somewhere else INSIDE the root (a case-variant
/// sibling of one of the layout's own folders), never outside it, and it is still deleted only if it is, byte for byte,
/// a decoy of ours (`canary::remove_own_decoy`).
fn same_place(canonical_root: &Path, rel: &[&std::ffi::OsStr], actual: &Path) -> bool {
    #[cfg(windows)]
    {
        let norm = |p: &Path| p.to_string_lossy().trim_start_matches(r"\\?\").to_string();
        let rel: Vec<String> = rel.iter().map(|s| s.to_string_lossy().into_owned()).collect();
        place_matches(&norm(canonical_root), &rel, &norm(actual), '\\', true)
    }
    #[cfg(not(windows))]
    {
        let mut expected = canonical_root.to_path_buf();
        expected.extend(rel);
        expected == actual
    }
}

/// The text comparison behind [`same_place`], pure so that it is tested on every platform: `actual` must be `root`
/// (exact, a trailing separator ignored) followed by one `sep` and each of `rel`, in order; the components below the
/// root are compared case-folded when `fold_below_root` is set.
#[cfg_attr(not(windows), allow(dead_code))]
fn place_matches(root: &str, rel: &[String], actual: &str, sep: char, fold_below_root: bool) -> bool {
    let Some(rest) = actual.strip_prefix(root.trim_end_matches(sep)) else { return false };
    let mut expected = String::new();
    for part in rel {
        expected.push(sep);
        expected.push_str(part);
    }
    if fold_below_root {
        rest.to_lowercase() == expected.to_lowercase()
    } else {
        rest == expected
    }
}

/// An open file, held until it is deleted or dropped. See the module comment.
pub struct Held(imp::Held);

/// Opens the object at `path` itself, a link at the last component is not followed. `None` = nothing is there, or
/// what is there is a link that was not opened (it is not ours, whatever it points at). Any other failure is an `Err`.
pub fn open(path: &Path) -> io::Result<Option<Held>> {
    imp::open(path).map(|h| h.map(Held))
}

impl Held {
    pub fn facts(&self) -> io::Result<Facts> {
        self.0.facts()
    }

    /// At most `max` bytes from the start of the file.
    pub fn read_prefix(&mut self, max: usize) -> io::Result<Vec<u8>> {
        self.0.read_prefix(max)
    }

    /// The names of the file's data streams, read from this handle (`::$DATA` is the unnamed one). Only NTFS has
    /// more than one; on Unix the list is empty. Share modes are per stream, so `FILE_SHARE_READ` on the unnamed
    /// stream does not stop another process from creating `file:name` while this handle lives: the list is a
    /// look, not a lock, and a stream added between it and [`Held::delete`] is not excluded (see
    /// `canary::remove_own_decoy`). `Err` = the list could not be read; that is not "no streams".
    pub fn stream_names(&self) -> io::Result<Vec<String>> {
        self.0.stream_names()
    }

    /// Whether this open file really lives at `rel` below `canonical_root`: the place the operating system says the
    /// handle is at (every link on the way resolved) must be `canonical_root` plus the components of `rel`.
    /// [`check_chain`] looks at the folders by name and the file is opened by name after that; a folder swapped for
    /// a link in between makes the file open somewhere else, and this is what notices. A file that is not where
    /// it was meant to be must not be deleted.
    ///
    /// `canonical_root` must have been resolved ([`fs::canonicalize`]) BEFORE the chain was checked and the file
    /// opened: resolved afterwards, a root swapped for a link to another tree would resolve to that tree, the file
    /// opened there would match it, and the delete would reach outside. `Err` = `rel` is not a plain relative path,
    /// or a place could not be read.
    pub fn is_at(&self, canonical_root: &Path, rel: &Path) -> io::Result<bool> {
        let mut parts = Vec::new();
        for part in rel.components() {
            match part {
                std::path::Component::Normal(name) => parts.push(name),
                _ => return Err(io::Error::other(format!("{} is not a plain path below {}", rel.display(), canonical_root.display()))),
            }
        }
        let actual = self.0.resolved_path()?;
        Ok(same_place(canonical_root, &parts, &actual))
    }

    /// Deletes the file this handle is on (`path` is only the name to look again at on Unix). `Ok(false)` = it was not
    /// deleted because it is no longer the file that was read.
    pub fn delete(self, path: &Path) -> io::Result<bool> {
        self.0.delete(path)
    }
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    pub struct Held {
        file: fs::File,
        dev: u64,
        ino: u64,
    }

    pub fn open(path: &Path) -> io::Result<Option<Held>> {
        // O_NOFOLLOW: a link at the last component is refused (ELOOP); O_NONBLOCK: opening a pipe where a file is
        // expected must not wait for a writer.
        let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC).open(path);
        match file {
            Ok(file) => {
                let m = file.metadata()?;
                Ok(Some(Held { dev: m.dev(), ino: m.ino(), file }))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ELOOP) => Ok(None),
            Err(e) => Err(e),
        }
    }

    impl Held {
        pub fn facts(&self) -> io::Result<Facts> {
            let m = self.file.metadata()?;
            Ok(Facts { regular: m.is_file(), links: m.nlink(), len: m.len() })
        }

        pub fn read_prefix(&mut self, max: usize) -> io::Result<Vec<u8>> {
            let mut body = Vec::new();
            (&self.file).take(max as u64).read_to_end(&mut body)?;
            Ok(body)
        }

        /// No alternate data streams outside NTFS.
        pub fn stream_names(&self) -> io::Result<Vec<String>> {
            Ok(Vec::new())
        }

        /// Where the kernel says the open file is, every link resolved (Linux: `/proc/self/fd/<fd>`).
        pub fn resolved_path(&self) -> io::Result<std::path::PathBuf> {
            use std::os::fd::AsRawFd;
            fs::read_link(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
        }

        pub fn delete(self, path: &Path) -> io::Result<bool> {
            match fs::symlink_metadata(path) {
                Ok(m) if m.is_file() && m.dev() == self.dev && m.ino() == self.ino && m.nlink() == 1 => {
                    fs::remove_file(path)?;
                    Ok(true)
                }
                Ok(_) => Ok(false),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }
    }
}

// Also compiled by the Windows type-check on other hosts (`--cfg zts_win_typecheck`).
#[cfg(any(windows, zts_win_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileDispositionInfo, FileStreamInfo, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW, ReadFile, SetFileInformationByHandle,
        BY_HANDLE_FILE_INFORMATION, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED,
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_READ, OPEN_EXISTING, VOLUME_NAME_DOS,
    };

    pub struct Held {
        handle: HANDLE,
    }

    // SAFETY: a Win32 file handle is owned by exactly one `Held` and used from one thread at a time.
    unsafe impl Send for Held {}

    impl Drop for Held {
        fn drop(&mut self) {
            // SAFETY: our own open handle, closed once.
            unsafe { CloseHandle(self.handle) };
        }
    }

    fn last_error(what: &str) -> io::Error {
        // SAFETY: no arguments.
        let code = unsafe { GetLastError() };
        io::Error::new(io::Error::from_raw_os_error(code as i32).kind(), format!("{what}: Windows error {code}"))
    }

    pub fn open(path: &Path) -> io::Result<Option<Held>> {
        let text = path.to_str().ok_or_else(|| io::Error::other(format!("{} is not valid text", path.display())))?;
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        // Others may only READ while this handle lives: nobody can write to the file, rename it or delete it between
        // the check and the delete. The link itself is opened (not its target); a folder opens too, so it can be refused.
        // SAFETY: a NUL-terminated path; no security attributes or template.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | DELETE,
                FILE_SHARE_READ,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            // SAFETY: no arguments.
            let code = unsafe { GetLastError() };
            if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                return Ok(None);
            }
            return Err(last_error(&format!("opening {}", path.display())));
        }
        Ok(Some(Held { handle }))
    }

    impl Held {
        fn info(&self) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
            // SAFETY: zeroed POD out-parameter.
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: a valid handle and buffer.
            if unsafe { GetFileInformationByHandle(self.handle, &mut info) } == 0 {
                return Err(last_error("GetFileInformationByHandle"));
            }
            Ok(info)
        }

        pub fn facts(&self) -> io::Result<Facts> {
            let info = self.info()?;
            Ok(Facts {
                regular: info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                links: u64::from(info.nNumberOfLinks),
                len: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
            })
        }

        pub fn read_prefix(&mut self, max: usize) -> io::Result<Vec<u8>> {
            let mut buf = vec![0u8; max];
            let mut got = 0usize;
            while got < buf.len() {
                let mut n = 0u32;
                // SAFETY: a valid handle; the pointer and length stay inside `buf`.
                let ok = unsafe { ReadFile(self.handle, buf[got..].as_mut_ptr(), (buf.len() - got) as u32, &mut n, null_mut()) };
                if ok == 0 {
                    return Err(last_error("ReadFile"));
                }
                if n == 0 {
                    break;
                }
                got += n as usize;
            }
            buf.truncate(got);
            Ok(buf)
        }

        /// The names of the data streams of the file on this handle (`FileStreamInfo`; the buffer grows on
        /// ERROR_MORE_DATA up to 1 MiB, then it is an error). ERROR_HANDLE_EOF = no stream records at all.
        pub fn stream_names(&self) -> io::Result<Vec<String>> {
            const MAX_BUF: usize = 1 << 20;
            let mut cap = 4096usize;
            loop {
                // u64 elements: the records inside want 8-byte alignment.
                let mut buf = vec![0u64; cap / 8];
                // SAFETY: a valid handle; the buffer holds `cap` bytes.
                let ok = unsafe { GetFileInformationByHandleEx(self.handle, FileStreamInfo, buf.as_mut_ptr() as *mut c_void, cap as u32) };
                if ok != 0 {
                    // SAFETY: `buf` owns `cap` initialised bytes.
                    let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, cap) };
                    return parse_stream_info(bytes).map_err(|e| io::Error::other(format!("its streams could not be read ({e})")));
                }
                // SAFETY: no arguments.
                match unsafe { GetLastError() } {
                    ERROR_HANDLE_EOF => return Ok(Vec::new()),
                    ERROR_MORE_DATA if cap < MAX_BUF => cap *= 4,
                    _ => return Err(last_error("FileStreamInfo")),
                }
            }
        }

        /// Where the system says the open file is: `GetFinalPathNameByHandleW`, every link on the way resolved.
        pub fn resolved_path(&self) -> io::Result<std::path::PathBuf> {
            let mut buf = vec![0u16; 1024];
            loop {
                // SAFETY: a valid handle; the pointer and length are those of `buf`.
                let n = unsafe { GetFinalPathNameByHandleW(self.handle, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
                if n == 0 {
                    return Err(last_error("GetFinalPathNameByHandleW"));
                }
                if n < buf.len() {
                    // A name that is not valid UTF-16 cannot be compared with the expected one: refused, not guessed.
                    return String::from_utf16(&buf[..n]).map(Into::into).map_err(|_| io::Error::other("the file's resolved path is not valid text"));
                }
                // too small: `n` is the size needed, terminator included
                buf.resize(n + 1, 0);
            }
        }

        pub fn delete(self, _path: &Path) -> io::Result<bool> {
            let disposition = FILE_DISPOSITION_INFO { DeleteFile: 1 };
            // SAFETY: a valid handle opened with DELETE access; the buffer is a FILE_DISPOSITION_INFO of its size.
            let ok = unsafe { SetFileInformationByHandle(self.handle, FileDispositionInfo, &disposition as *const FILE_DISPOSITION_INFO as *const c_void, std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32) };
            if ok == 0 {
                return Err(last_error("deleting through the handle"));
            }
            // The file goes when this handle (the only one with a say over it) is closed, at the end of this call.
            Ok(true)
        }
    }
}

#[cfg(windows)]
use win as imp;

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    /// The root part of a place is compared exactly: only what is BELOW the root may differ in case (the on-disk spelling of a
    /// folder the title's app made, `AppData` or `appdata`). A folded comparison of the whole path would let a case-variant
    /// SIBLING of the root (two names that differ only by case, possible in a case-sensitive folder) pass for the root itself.
    #[test]
    fn only_what_is_below_the_root_may_differ_in_case() {
        let root = r"C:\Sandbox\zts\zts_ab12";
        let actual = r"C:\Sandbox\zts\zts_ab12\drive\C\Zts\Login Data";
        let want = rel(&["drive", "C", "zts", "Login Data"]);
        assert!(place_matches(root, &want, actual, '\\', true), "case below the root is only a spelling");
        assert!(!place_matches(root, &want, actual, '\\', false), "without folding it is a different name");
        // a root that differs in case is another folder: refused even with folding
        assert!(!place_matches(root, &want, r"C:\SANDBOX\zts\zts_ab12\drive\C\zts\Login Data", '\\', true));
        assert!(!place_matches(root, &want, r"C:\Sandbox\ZTS\zts_ab12\drive\C\zts\Login Data", '\\', true));
        // a longer name that starts with the root is not below it
        assert!(!place_matches(root, &want, r"C:\Sandbox\zts\zts_ab12x\drive\C\zts\Login Data", '\\', true));
        // fewer or more components than expected
        assert!(!place_matches(root, &want, r"C:\Sandbox\zts\zts_ab12\drive\C\zts", '\\', true));
        assert!(!place_matches(root, &want, r"C:\Sandbox\zts\zts_ab12\drive\C\zts\Login Data\x", '\\', true));
        assert!(!place_matches(root, &want, r"C:\Sandbox\zts\zts_ab12\drive\zts\Login Data", '\\', true));
    }

    #[test]
    fn a_root_that_ends_in_a_separator_or_is_a_whole_drive_works() {
        let want = rel(&["a", "b"]);
        assert!(place_matches(r"C:\", &want, r"C:\a\B", '\\', true));
        assert!(place_matches("/", &want, "/a/b", '/', false));
        assert!(place_matches("/tmp/x/", &want, "/tmp/x/a/b", '/', false));
        assert!(!place_matches("/tmp/x", &want, "/tmp/xa/b", '/', false));
        assert!(!place_matches("/tmp/x", &want, "/tmp/x/a/B", '/', false), "unix names are case-sensitive");
        assert!(place_matches("/tmp/x", &[], "/tmp/x", '/', false), "no components: the root itself");
    }
}
