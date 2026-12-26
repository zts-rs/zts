//! Programs from before Windows 95: what they are, told from their first bytes. Wine still runs the ones for 16-bit Windows,
//! and DOSBox the ones for DOS; 64-bit Windows starts neither, and says so about a file that looks fine.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::policy::Severity;
use crate::preflight::Finding;
use crate::programs::{windows_file, WindowsFile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Old {
    Dos,
    /// Windows 1 to 3; many a game for Windows 95 still comes with such a setup.
    Windows16,
}

/// How much of a file [`old`] looks at: these programs name no place farther in.
const HEAD: u64 = 128 * 1024;

/// What the file called `name` is, if it is that old: `bytes` are its first ones, of `size`. Half a download is none.
fn old(name: &str, bytes: &[u8], size: u64) -> Option<Old> {
    let number = |at: usize, len: usize| bytes.get(at..at + len).map(|b| b.iter().rev().fold(0usize, |n, b| n << 8 | usize::from(*b)));
    if !bytes.starts_with(b"MZ") {
        // Bare code, which fits into one segment of memory.
        let is_code = !bytes.is_empty() && size < 0xff00 && std::str::from_utf8(bytes).map_or(true, |t| t.chars().any(|c| c.is_control() && !c.is_whitespace()));
        return (name.to_lowercase().ends_with(".com") && is_code).then_some(Old::Dos);
    }
    let (last, blocks, header) = (number(2, 2)?, number(4, 2)?, number(8, 2)? * 16);
    let len = blocks * 512 - if last == 0 { 0 } else { 512 - last.min(512) };
    let whole = len >= header.max(0x1c) && len as u64 <= size;
    // Only a program that is more than a DOS one says where the rest of it begins.
    let new = number(0x3c, 4).filter(|at| *at != 0 && number(0x18, 2).is_some_and(|table| table >= 0x40));
    let Some(new) = new else { return whole.then_some(Old::Dos) };
    match bytes.get(new..new + 2)? {
        b"PE" => None,
        b"NE" => match bytes.get(new + 0x36)? {
            0 | 2 | 4 => Some(Old::Windows16),
            _ => Some(Old::Dos),
        },
        _ => whole.then_some(Old::Dos),
    }
}

/// [`old`] of the plain file at `path`; another kind of file could keep zts waiting.
pub fn of_file(path: &Path) -> Option<Old> {
    let size = std::fs::symlink_metadata(path).ok().filter(|m| m.is_file())?.len();
    let mut head = Vec::new();
    File::open(path).ok()?.take(HEAD).read_to_end(&mut head).ok()?;
    old(&path.file_name()?.to_string_lossy(), &head, size)
}

/// Whether `file` is for DOS: a program, or a script that has only such programs next to it.
pub fn is_for_dos(file: &Path) -> bool {
    match windows_file(&file.file_name().unwrap_or_default().to_string_lossy()) {
        Some(WindowsFile::Program) => of_file(file) == Some(Old::Dos),
        // It says nothing itself: the programs next to it do.
        Some(WindowsFile::Script) => {
            let beside = file.parent().and_then(|folder| folder.read_dir().ok()).into_iter().flatten().flatten().map(|entry| entry.path());
            let mut programs = beside.filter(|p| windows_file(&p.file_name().unwrap_or_default().to_string_lossy()) == Some(WindowsFile::Program)).peekable();
            programs.peek().is_some() && programs.all(|p| of_file(&p) == Some(Old::Dos))
        }
        _ => false,
    }
}

impl Old {
    /// What the check of an app's program says about it; `windows`: it would run on Windows, not in Wine.
    pub(crate) fn finding(self, windows: bool) -> Finding {
        let (code, here) = match self {
            Old::Dos => ("pe.dos", "this is a program for DOS: it runs in DOSBox"),
            Old::Windows16 => ("pe.windows16", "this is a program for 16-bit Windows: Wine runs it"),
        };
        if windows { Finding::new(Severity::Critical, code, self.not_on_windows()) } else { Finding::new(Severity::Info, code, here) }
    }

    /// Why Windows does not start it, and what to do.
    pub fn not_on_windows(self) -> &'static str {
        match self {
            Old::Dos => "this is a program for DOS, which Windows cannot start by itself. Add a folder that holds DOSBox and this app, choose DOSBox.exe as the program, and give it the path of this one as its option",
            Old::Windows16 => "this is a program for 16-bit Windows (3.1 and before), which 64-bit Windows cannot start. zts on Linux runs it with Wine. If it is only the setup of a newer game, look for a copy of the game that is already installed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn old(name: &str, bytes: &[u8]) -> Option<Old> {
        super::old(name, bytes, bytes.len() as u64)
    }

    /// A DOS program of `len` bytes; `new`: what lies at the place its header names (`at`).
    fn mz(len: usize, at: u32, new: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; len];
        b[..2].copy_from_slice(b"MZ");
        b[2..4].copy_from_slice(&((len % 512) as u16).to_le_bytes());
        b[4..6].copy_from_slice(&(len.div_ceil(512) as u16).to_le_bytes());
        b[8..10].copy_from_slice(&4u16.to_le_bytes());
        b[0x18..0x1a].copy_from_slice(&0x40u16.to_le_bytes());
        b[0x3c..0x40].copy_from_slice(&at.to_le_bytes());
        b[at as usize..at as usize + new.len()].copy_from_slice(new);
        b
    }

    fn ne(system: u8) -> Vec<u8> {
        let mut header = vec![0u8; 0x40];
        header[..2].copy_from_slice(b"NE");
        header[0x36] = system;
        mz(0x800, 0x400, &header)
    }

    #[test]
    fn a_program_from_before_windows_95_is_known_by_its_header() {
        let is = |b: &[u8]| old("game.exe", b);
        assert_eq!(is(&mz(0x800, 0, b"MZ")), Some(Old::Dos));
        assert_eq!(is(&ne(2)), Some(Old::Windows16));
        assert_eq!(is(&ne(4)), Some(Old::Windows16), "for its 386 mode");
        assert_eq!(is(&ne(0)), Some(Old::Windows16), "Windows 1 and 2 did not say it");
        assert_eq!(is(&ne(1)), Some(Old::Dos), "Borland's way to use more memory in DOS");
        assert_eq!(is(&mz(0x800, 0x400, b"LE")), Some(Old::Dos), "DOS/4GW");
        // An old header has no such place: whatever is there means nothing.
        let mut short = mz(0x800, 0x400, b"NE");
        short[0x18] = 0x1c;
        assert_eq!(is(&short), Some(Old::Dos));
        // More than the program says it is (a DOS extender's program lies behind it) is whole; less is not.
        let mut more = mz(0x800, 0, b"MZ");
        more.extend([1; 5000]);
        assert_eq!(is(&more), Some(Old::Dos));
        assert_eq!(is(&more[..0x7ff]), None, "half a download");
    }

    #[test]
    fn a_newer_program_or_half_of_one_is_none() {
        assert_eq!(old("game.exe", &mz(0x800, 0x80, b"PE\0\0")), None);
        // Cut off before the place its header names.
        let whole = mz(0x800, 0x400, b"PE\0\0");
        let mut cut = whole[..0x300].to_vec();
        cut[2..6].copy_from_slice(&[0x90, 0, 1, 0]);
        assert_eq!(old("game.exe", &cut), None);
        for b in [&b"MZ"[..], b"", b"<!DOCTYPE html>", b"MZ garbage"] {
            assert_eq!(old("game.exe", b), None);
        }
    }

    /// A `.com` file is bare code; nothing in it says so.
    #[test]
    fn a_com_file_is_dos_unless_it_is_a_text_or_too_large() {
        let code = [0xb4, 0x4c, 0xcd, 0x21];
        assert_eq!(old("GAME.COM", &code), Some(Old::Dos));
        assert_eq!(old("game.exe", &code), None);
        assert_eq!(old("game.com", b"<!DOCTYPE html>\n<html>"), None);
        assert_eq!(old("game.com", b""), None);
        assert_eq!(old("game.com", &vec![0xb4; 70_000]), None);
        assert_eq!(old("game.com", &mz(0x800, 0, b"MZ")), Some(Old::Dos), "or it is an .exe in truth");
        assert_eq!(old("more.com", &mz(0x800, 0x80, b"PE\0\0")), None);
    }

    #[test]
    fn what_cannot_run_here_is_refused_with_a_way_out() {
        for old in [Old::Dos, Old::Windows16] {
            let (here, there) = (old.finding(false), old.finding(true));
            assert_eq!((here.severity, there.severity), (Severity::Info, Severity::Critical), "{old:?}");
            assert_eq!(here.code, there.code);
            assert!(there.message.contains("cannot start"), "{}", there.message);
        }
        assert!(Old::Dos.finding(false).message.contains("DOSBox") && Old::Dos.finding(true).message.contains("DOSBox"));
        assert!(Old::Windows16.finding(true).message.contains("Linux"));
    }
}
