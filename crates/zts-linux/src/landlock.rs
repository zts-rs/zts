//! One use of the kernel's Landlock: a program that may read the game controllers may not write to them. What is written
//! to an event device is sent to everyone who reads it, as if the controller had done it, and a Steam that runs outside
//! the sandbox turns a controller into a mouse and a keyboard.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::sys::cvt;

const CREATE_RULESET: libc::c_long = 444;
const ADD_RULE: libc::c_long = 445;
const RESTRICT_SELF: libc::c_long = 446;
const RULESET_VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;
const ACCESS_WRITE_FILE: u64 = 1 << 1;

#[repr(C, packed)]
struct PathBeneath {
    allowed_access: u64,
    parent_fd: i32,
}

/// Whether this kernel can do it.
pub fn is_there() -> bool {
    // SAFETY: with this flag it only answers its version.
    unsafe { libc::syscall(CREATE_RULESET, std::ptr::null::<u8>(), 0usize, RULESET_VERSION) > 0 }
}

/// From now on, neither this thread nor any program it starts can open a file in `folder` for writing. (The kernel knows
/// only what is allowed, so everything next to the way to `folder` is: what is made there later is not.)
pub fn read_only(folder: &Path) -> io::Result<()> {
    let folder = folder.canonicalize()?;
    let handled = ACCESS_WRITE_FILE;
    // SAFETY: the attributes are one 64-bit number, which outlives the call; the answer is a new descriptor.
    let rules = unsafe {
        let fd = cvt(libc::syscall(CREATE_RULESET, &handled as *const u64, std::mem::size_of::<u64>(), 0) as libc::c_int)?;
        OwnedFd::from_raw_fd(fd)
    };
    let mut on_the_way = Path::new("/").to_path_buf();
    for next in folder.components().skip(1) {
        for entry in std::fs::read_dir(&on_the_way)? {
            let entry = entry?;
            if entry.file_name() != next.as_os_str() && !entry.file_type()?.is_symlink() {
                allow(&rules, &entry.path())?;
            }
        }
        on_the_way.push(next);
    }
    // SAFETY: plain system calls on an open descriptor.
    unsafe {
        cvt(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        cvt(libc::syscall(RESTRICT_SELF, rules.as_raw_fd(), 0) as libc::c_int)?;
    }
    Ok(())
}

fn allow(rules: &OwnedFd, path: &Path) -> io::Result<()> {
    let name = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: opens only the name; the rule is read during the call.
    unsafe {
        let there = match cvt(libc::open(name.as_ptr(), libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)) {
            Ok(fd) => OwnedFd::from_raw_fd(fd),
            // (Gone meanwhile, or not for this user: nothing to allow.)
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => return Ok(()),
            Err(e) => return Err(e),
        };
        let rule = PathBeneath { allowed_access: ACCESS_WRITE_FILE, parent_fd: there.as_raw_fd() };
        cvt(libc::syscall(ADD_RULE, rules.as_raw_fd(), RULE_PATH_BENEATH, &rule as *const PathBeneath, 0) as libc::c_int)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{File, OpenOptions};

    #[test]
    fn a_folder_can_be_read_and_not_written_by_the_thread_and_what_it_starts() {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("zts-landlock-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(dir.join("input")).unwrap();
        std::fs::create_dir_all(dir.join("other/deep")).unwrap();
        for f in ["input/event1", "file", "other/deep/file"] {
            std::fs::write(dir.join(f), "x").unwrap();
        }
        let write = |f: std::path::PathBuf| OpenOptions::new().write(true).open(f).map(|_| ());
        std::thread::scope(|s| {
            s.spawn(|| {
                assert!(is_there(), "the kernel of this computer has no Landlock");
                read_only(&dir.join("input")).unwrap();
                assert_eq!(write(dir.join("input/event1")).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                let open = File::open(dir.join("input/event1")).unwrap();
                assert_eq!(write(format!("/proc/thread-self/fd/{}", open.as_raw_fd()).into()).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                for f in [dir.join("file"), dir.join("other/deep/file"), "/dev/null".into()] {
                    write(f).unwrap();
                }
                std::fs::write(dir.join("other/new"), "x").unwrap();
                let shell = |script: &str| std::process::Command::new("/bin/sh").current_dir(&dir).args(["-c", script]).stderr(std::process::Stdio::null()).status().unwrap().success();
                assert!(!shell("echo y > input/event1") && shell("cat input/event1 > /dev/null; echo y > file"));
            });
        });
        // Only that thread.
        write(dir.join("input/event1")).unwrap();
        assert!(read_only(&dir.join("nowhere")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
