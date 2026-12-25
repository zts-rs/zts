//! Programs that a Linux title's own installer put in place: below its private home (GOG's `~/GOG Games/…`), or in its own
//! folder (`/app`, what it added there is among the title's changes).
//!
//! Both places are the title's to write, so its links are never followed (see [`crate::programs`]).

use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use zts_core::programs::{is_linux_program_name, is_skipped_folder};

use crate::backend::{APP_IN_SANDBOX, HOME_IN_SANDBOX};
use crate::programs::{gone, walk};

/// Folders of the home that hold settings, keys and downloads, never a game.
const NOT_SEARCHED: &[&str] = &[".cache", ".config", ".gnupg", ".mozilla", ".ssh", ".wine", ".zts-tmp"];

/// The programs in both places, nearest to the top first. A folder that cannot be listed is passed over: this is a list to
/// choose from, and [`place`] judges the choice.
pub fn find_all(home: &Path, changes: &Path) -> Vec<String> {
    // (GOG puts the scripts of the installation itself into `support`.)
    let skips = |f: &[String]| f.last().is_some_and(|name| is_skipped_folder(name) || name == "support") || (f.len() == 1 && NOT_SEARCHED.contains(&f[0].as_str()));
    let below = |root: &Path, named: &str| -> Vec<String> {
        let found = walk(root, skips, |path, name| is_linux_program_name(name) && is_program(path).unwrap_or(false));
        found.into_iter().map(|p| format!("{named}/{}", p.join("/"))).filter(|p| zts_core::profile::validate_absolute_path(p).is_ok()).collect()
    };
    let mut found = below(home, HOME_IN_SANDBOX);
    found.extend(below(changes, APP_IN_SANDBOX));
    found
}

/// The file on this computer that the title calls `program`: one it may run, in its home or among what it added to its own
/// folder, reached through real folders only.
pub fn place(home: &Path, changes: &Path, program: &str) -> Result<PathBuf, String> {
    zts_core::profile::validate_absolute_path(program).map_err(|e| format!("{program}: {e}"))?;
    let below = |folder: &str| program.strip_prefix(folder).and_then(|rest| rest.strip_prefix('/'));
    let (root, rest) = match (below(HOME_IN_SANDBOX), below(APP_IN_SANDBOX)) {
        (Some(rest), _) => (home, rest),
        (_, Some(rest)) => (changes, rest),
        _ => return Err(gone(program)),
    };
    let mut at = root.to_path_buf();
    let parts: Vec<&OsStr> = Path::new(rest).iter().collect();
    for (i, part) in parts.iter().enumerate() {
        if !fs::symlink_metadata(&at).is_ok_and(|m| m.is_dir()) {
            return Err(gone(program));
        }
        at.push(part);
        let m = fs::symlink_metadata(&at).map_err(|_| gone(program))?;
        if m.is_symlink() {
            return Err(format!("{program} is reached through a link in the box"));
        }
        if i + 1 == parts.len() && !m.is_file() {
            return Err(format!("{program} is not a file"));
        }
    }
    match is_program(&at) {
        Ok(true) => Ok(at),
        Ok(false) => Err(format!("{program} is not a program that can be started")),
        Err(e) => Err(format!("{program}: {e}")),
    }
}

/// Whether the plain file `path` is something the kernel starts: a script that names its interpreter, or an ELF program (not
/// a library). Only a file with the right to run is opened: the title's decoys have none, and opening one is an alarm.
fn is_program(path: &Path) -> std::io::Result<bool> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.mode() & 0o111 == 0 {
        return Ok(false);
    }
    let mut head = Vec::with_capacity(4096);
    fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?.take(4096).read_to_end(&mut head)?;
    Ok(head.starts_with(b"#!") || is_elf_program(&head))
}

/// An ELF file at a fixed address, or one that asks for a loader; a library is neither. `head`: how the file begins.
fn is_elf_program(head: &[u8]) -> bool {
    const PT_INTERP: u32 = 3;
    if head.len() < 64 || !head.starts_with(b"\x7fELF") {
        return false;
    }
    let half = |at: usize| head.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
    // Where the program headers are, and how long each one and how many there are.
    let (first, size, count) = match head[4] {
        1 => (u32::from_le_bytes([head[28], head[29], head[30], head[31]]) as usize, half(42), half(44)),
        _ => (u64::from_le_bytes(head[32..40].try_into().expect("8 bytes")) as usize, half(54), half(56)),
    };
    let has_loader = || (0..count as usize).any(|i| {
        let at = first.saturating_add(i * size as usize);
        head.get(at..at.saturating_add(4)).is_some_and(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) == PT_INTERP)
    });
    match half(16) {
        2 => true,
        3 => has_loader(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Dirs(PathBuf);

    impl Dirs {
        fn new() -> Self {
            let d = Dirs(std::env::temp_dir().join(format!("zts-native-{}", zts_core::canary::random_token())));
            fs::create_dir_all(d.home()).unwrap();
            fs::create_dir_all(d.changes()).unwrap();
            d
        }
        fn home(&self) -> PathBuf {
            self.0.join("home")
        }
        fn changes(&self) -> PathBuf {
            self.0.join("changes")
        }
        fn put(&self, at: &str, holds: &[u8], mode: u32) {
            let at = self.0.join(at);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            fs::write(&at, holds).unwrap();
            fs::set_permissions(&at, fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// An ELF file with a loader (a program) or without one (a library).
    fn elf(program: bool) -> Vec<u8> {
        let mut b = vec![0u8; 64 + 56];
        b[..4].copy_from_slice(b"\x7fELF");
        (b[4], b[5], b[16], b[18]) = (2, 1, 3, 62);
        b[32] = 64; // the program headers follow the file header
        b[54] = 56;
        b[56] = 1;
        b[64] = if program { 3 } else { 1 };
        b
    }

    #[test]
    fn finds_the_programs_of_an_installed_game_and_nothing_else() {
        let d = Dirs::new();
        d.put("home/GOG Games/Game/start.sh", b"#!/bin/bash\n", 0o755);
        d.put("home/GOG Games/Game/uninstall-Game.sh", b"#!/bin/bash\n", 0o755);
        d.put("home/GOG Games/Game/game/Game.bin.x86_64", &elf(true), 0o755);
        d.put("home/GOG Games/Game/game/libengine.so.1", &elf(false), 0o755);
        d.put("home/GOG Games/Game/game/plugin", &elf(false), 0o755);
        d.put("home/GOG Games/Game/game/notes.md", b"#!/bin/sh\n", 0o644);
        d.put("home/GOG Games/Game/game/level", b"data", 0o755);
        d.put("home/GOG Games/Game/support/postinst.sh", b"#!/bin/sh\n", 0o755);
        d.put("home/.cache/x/tool", &elf(true), 0o755);
        d.put("home/.local/bin/Other", &elf(true), 0o755);
        d.put("changes/unpacked/Play", &elf(true), 0o755);
        symlink("/usr/bin", d.home().join("bin")).unwrap();
        symlink("/usr/bin/true", d.home().join("true")).unwrap();
        assert_eq!(
            find_all(&d.home(), &d.changes()),
            ["/home/zts/.local/bin/Other", "/home/zts/GOG Games/Game/start.sh", "/home/zts/GOG Games/Game/game/Game.bin.x86_64", "/app/unpacked/Play"]
        );
    }

    /// The title's own decoys lie in its home; looking for programs must not open them.
    #[test]
    fn only_a_file_that_may_be_run_is_opened() {
        let d = Dirs::new();
        let key = CString::new(d.home().join("start.sh").as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path. Opening a FIFO to read would block for ever.
        assert_eq!(unsafe { libc::mkfifo(key.as_ptr(), 0o755) }, 0);
        assert_eq!(find_all(&d.home(), &d.changes()), Vec::<String>::new());
    }

    #[test]
    fn a_choice_is_a_runnable_file_in_the_title_s_own_places() {
        let d = Dirs::new();
        d.put("home/G/start.sh", b"#!/bin/sh\n", 0o755);
        d.put("home/G/data", b"data", 0o755);
        d.put("home/G/off.sh", b"#!/bin/sh\n", 0o644);
        d.put("changes/G/play", &elf(true), 0o755);
        symlink("/usr/bin", d.home().join("bin")).unwrap();
        assert_eq!(place(&d.home(), &d.changes(), "/home/zts/G/start.sh"), Ok(d.home().join("G/start.sh")));
        assert_eq!(place(&d.home(), &d.changes(), "/app/G/play"), Ok(d.changes().join("G/play")));
        for bad in ["/home/zts/G/gone.sh", "/home/zts/G/data", "/home/zts/G/off.sh", "/home/zts/G", "/home/zts/bin/true", "/usr/bin/true", "/home/zts/../../usr/bin/true", "/home/ztsG/start.sh", "/app", "G/start.sh"] {
            assert!(place(&d.home(), &d.changes(), bad).is_err(), "{bad}");
        }
    }
}
