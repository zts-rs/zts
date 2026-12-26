//! What it takes to start a file on Linux, and why it cannot be started here.
//!
//! The kernel starts two kinds of files: programs for this processor whose loader is on this computer, and scripts whose
//! first line names an interpreter that is. For anything else it says "Exec format error" or "No such file or directory",
//! about a file that is plainly there. This looks before the start and says what is meant, and it starts what a file
//! manager or a terminal would start all the same: a script without that first line, a Java game, a LÖVE game.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use zts_core::tools::install;

/// What the file asks of this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// The kernel starts it.
    Itself,
    /// This command of the computer starts it: its words come before the file's path.
    With(Vec<String>),
}

/// The computer, as far as starting a file goes.
pub struct Pc<'a> {
    /// The processor's name in Rust (`x86_64`, `aarch64`).
    pub arch: &'a str,
    /// Whether this absolute path is a file in the sandbox.
    pub has: &'a dyn Fn(&str) -> bool,
    /// Whether something here (QEMU, box64) is set up to start programs of other processors.
    pub emulates: bool,
}

impl Pc<'_> {
    pub(crate) fn command(&self, name: &str) -> Option<String> {
        ["/usr/bin", "/usr/sbin"].iter().map(|dir| format!("{dir}/{name}")).find(|path| (self.has)(path))
    }
}

/// Where the sandbox sees the computer's programs and their loader.
const VISIBLE: [&str; 7] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"];

/// How to start `file` on this computer.
pub fn start_here(file: &Path) -> Result<Start, String> {
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    on_this_computer(|pc| start(file, &name, pc))
}

pub(crate) fn on_this_computer<T>(judge: impl FnOnce(&Pc<'_>) -> T) -> T {
    let has = |path: &str| std::fs::canonicalize(path).is_ok_and(|p| p.is_file() && VISIBLE.iter().any(|v| p.starts_with(v)));
    let emulates = std::fs::read_dir("/proc/sys/fs/binfmt_misc").is_ok_and(|d| {
        d.flatten().any(|e| ["qemu-", "box", "FEX"].iter().any(|s| e.file_name().to_string_lossy().starts_with(s)))
    });
    judge(&Pc { arch: std::env::consts::ARCH, has: &has, emulates })
}

/// The loader and the C library for 32-bit programs.
const GLIBC_32: [&str; 4] = ["lib32-glibc", "libc6:i386", "glibc.i686", "glibc-32bit"];

/// How much of a file is looked at: more than any first line or program header needs.
const HEAD: u64 = 64 * 1024;

/// How to start `file`, called `name`, on `pc`; or why that does not work, for the user.
pub fn start(file: &Path, name: &str, pc: &Pc<'_>) -> Result<Start, String> {
    let mut head = Vec::new();
    File::open(file).and_then(|f| f.take(HEAD).read_to_end(&mut head)).map_err(|e| format!("{name}: {e}"))?;
    let named = |ending: &str| name.to_lowercase().ends_with(ending);
    let by = |command: &str, args: &[&str], what: &str, packages: [&str; 4]| match pc.command(command) {
        Some(path) => Ok(Start::With(std::iter::once(path).chain(args.iter().map(|a| a.to_string())).collect())),
        None => Err(format!("{name} is {what}, and {command} is not on this computer. To install it: {}", install(packages))),
    };
    if head.is_empty() {
        return Err(format!("{name} is empty: the download or the copy of it is not complete"));
    }
    if head.starts_with(b"\x7fELF") {
        return program(&head, name, pc).map(|_| Start::Itself);
    }
    if head.starts_with(b"#!") {
        return script(&head, name, pc).map(|_| Start::Itself);
    }
    if named(".jar") {
        return by("java", &["-jar"], "a Java program", ["jre-openjdk", "default-jre", "java-latest-openjdk", "java-21-openjdk"]);
    }
    if named(".love") {
        return by("love", &[], "a game for LÖVE", ["love"; 4]);
    }
    if named(".desktop") {
        return Err(format!("{name} is only a shortcut: add the program it starts (the text after Exec= in it)"));
    }
    if head.starts_with(b"MZ") {
        return Err(format!("{name} is a program for Windows: add it as one (zts add … --kind windows), it runs with Wine then"));
    }
    if is_for_mac(&head) {
        return Err(format!("{name} is a program for Mac computers: download the version for Linux, or the one for Windows"));
    }
    let text = is_text(&head);
    if text && named(".py") {
        return by("python3", &[], "a Python program", ["python", "python3", "python3", "python3"]);
    }
    if text && zts_core::programs::is_named_like_a_linux_program(name) {
        // What a terminal does with a script that does not say what runs it.
        return by(if pc.command("bash").is_some() { "bash" } else { "sh" }, &[], "a script", ["bash"; 4]);
    }
    Err(format!("{name} is not a program that Linux can start"))
}

/// The bytes at `at` as a number.
fn number(head: &[u8], at: usize, bytes: usize) -> Option<usize> {
    let b = head.get(at..at.checked_add(bytes)?)?;
    b.iter().rev().try_fold(0u64, |n, x| Some((n << 8) | u64::from(*x))).and_then(|n| usize::try_from(n).ok())
}

/// The loader that an ELF program names, if it names one.
fn loader(head: &[u8]) -> Option<String> {
    let is_64 = head.get(4) == Some(&2);
    let (first, size, count) = if is_64 { (number(head, 32, 8)?, number(head, 54, 2)?, number(head, 56, 2)?) } else { (number(head, 28, 4)?, number(head, 42, 2)?, number(head, 44, 2)?) };
    (0..count).find_map(|i| {
        let at = i.checked_mul(size)?.checked_add(first)?;
        if number(head, at, 4)? != 3 {
            return None;
        }
        let (place, len) = if is_64 { (number(head, at + 8, 8)?, number(head, at + 32, 8)?) } else { (number(head, at + 4, 4)?, number(head, at + 16, 4)?) };
        let text = head.get(place..place.checked_add(len)?)?;
        Some(String::from_utf8_lossy(text).trim_end_matches('\0').to_string())
    })
}

/// Whether the computer can start an ELF program.
fn program(head: &[u8], name: &str, pc: &Pc<'_>) -> Result<(), String> {
    const X86_32: usize = 3;
    let machine = number(head, 18, 2).filter(|_| head.get(5) == Some(&1));
    let mine: &[usize] = match pc.arch {
        "x86_64" => &[62, X86_32],
        "x86" => &[X86_32],
        "aarch64" => &[183, 40],
        "riscv64" => &[243],
        _ => return Ok(()),
    };
    if pc.emulates {
        return Ok(());
    }
    if !machine.is_some_and(|m| mine.contains(&m)) {
        let made_for = match machine {
            Some(40 | 183) => "ARM processors",
            Some(243) => "RISC-V processors",
            Some(62) => "64-bit Intel and AMD processors",
            Some(X86_32) => "32-bit Intel and AMD processors",
            _ => "another kind of processor",
        };
        return Err(format!("{name} is made for {made_for}, and this computer's is {}: download the version for {0}{}", pc.arch, if pc.arch == "x86_64" { " (also called amd64 or x64)" } else { "" }));
    }
    // (One that is not a full path is the app's own business.)
    let Some(loader) = loader(head).filter(|l| l.starts_with('/') && !(pc.has)(l)) else { return Ok(()) };
    Err(if machine == Some(X86_32) && pc.arch == "x86_64" {
        format!("{name} is a 32-bit program, and this computer has no 32-bit system files. To install them: {} (many games need the 32-bit graphics driver too)", install(GLIBC_32))
    } else if loader.contains("ld-musl") {
        format!("{name} is made for Linux systems with musl (such as Alpine): download the version for glibc, or install that: {}", install(["musl", "musl", "musl-libc", "musl"]))
    } else {
        format!("{name} asks for {}, which is not on this computer: it is made for another Linux system", plain(&loader))
    })
}

/// Whether the interpreter that a script names is there.
fn script(head: &[u8], name: &str, pc: &Pc<'_>) -> Result<(), String> {
    let line = head[2..].split(|b| *b == b'\n').next().unwrap_or_default();
    if line.ends_with(b"\r") {
        return Err(format!("{name} was saved with the line ends of Windows, which Linux takes for a part of every command. Repair it (sed -i 's/\\r$//' {name}) and add it again"));
    }
    let line = String::from_utf8_lossy(line);
    let mut words = line.split_whitespace();
    let Some(interpreter) = words.next().filter(|w| w.starts_with('/')) else { return Ok(()) };
    let missing = |what: &str| Err(format!("{name} is a script for {}, which is not on this computer. Install it and try again", plain(what)));
    if !(pc.has)(interpreter) {
        return missing(interpreter);
    }
    if interpreter.ends_with("/env") {
        // `env` starts the first word that is neither an option nor a setting (which says nothing about the rest).
        if let Some(program) = words.find(|w| !w.starts_with('-')).filter(|w| !w.contains('=')) {
            let there = if program.contains('/') { (pc.has)(program) } else { pc.command(program).is_some() };
            if !there {
                return missing(program);
            }
        }
    }
    Ok(())
}

/// A program for macOS: for one processor, or for several in one file (a Java class begins the same, then says 45 or more).
fn is_for_mac(head: &[u8]) -> bool {
    head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) || head.starts_with(&[0xce, 0xfa, 0xed, 0xfe]) || (head.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) && head.get(4..8).is_some_and(|n| n[..3] == [0; 3] && n[3] < 30))
}

/// Whether this is the beginning of a text.
fn is_text(head: &[u8]) -> bool {
    // (The last character may be cut in two.)
    let whole = match std::str::from_utf8(head) {
        Ok(t) => t,
        Err(e) if e.error_len().is_none() => std::str::from_utf8(&head[..e.valid_up_to()]).unwrap_or_default(),
        Err(_) => return false,
    };
    !whole.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\x0c' | '\x1b'))
}

/// `text` from a file as it can be shown.
fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program that only has what is asked of it: its processor and its loader.
    fn elf(machine: u16, bits: u8, loader: Option<&str>) -> Vec<u8> {
        let (header, entry) = if bits == 64 { (64usize, 56usize) } else { (52, 32) };
        let mut b = vec![0u8; header + entry];
        b[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if bits == 64 { 2 } else { 1 }, 1, 1]);
        let mut put = |at: usize, bytes: &[u8]| b[at..at + bytes.len()].copy_from_slice(bytes);
        put(16, &2u16.to_le_bytes());
        put(18, &machine.to_le_bytes());
        let at = (header + entry) as u32;
        let len = loader.map_or(0, |l| l.len() as u32 + 1);
        // The program headers' place, size and number; then the one that names the loader: kind, place in the file, length.
        if bits == 64 {
            put(32, &(header as u64).to_le_bytes());
            put(54, &(entry as u16).to_le_bytes());
            put(56, &1u16.to_le_bytes());
            put(header + 8, &u64::from(at).to_le_bytes());
            put(header + 32, &u64::from(len).to_le_bytes());
        } else {
            put(28, &(header as u32).to_le_bytes());
            put(42, &(entry as u16).to_le_bytes());
            put(44, &1u16.to_le_bytes());
            put(header + 4, &at.to_le_bytes());
            put(header + 16, &len.to_le_bytes());
        }
        put(header, &(if loader.is_some() { 3u32 } else { 1 }).to_le_bytes());
        if let Some(l) = loader {
            b.extend(l.as_bytes());
            b.push(0);
        }
        b
    }

    /// Judges a file with these contents on a computer that has `there`.
    fn judged(name: &str, holds: &[u8], there: &[&str]) -> Result<Start, String> {
        let dir = std::env::temp_dir().join(format!("zts-starter-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(name);
        std::fs::write(&file, holds).unwrap();
        let r = start(&file, name, &Pc { arch: "x86_64", has: &|p| there.contains(&p), emulates: false });
        std::fs::remove_dir_all(&dir).unwrap();
        r
    }

    fn with(words: &[&str]) -> Result<Start, String> {
        Ok(Start::With(words.iter().map(|w| w.to_string()).collect()))
    }

    const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

    #[test]
    fn a_program_of_this_computer_and_a_script_start_by_themselves() {
        assert_eq!(judged("game", &elf(62, 64, Some(LOADER)), &[LOADER]), Ok(Start::Itself));
        assert_eq!(judged("static", &elf(62, 64, None), &[]), Ok(Start::Itself));
        assert_eq!(judged("old", &elf(3, 32, Some("/lib/ld-linux.so.2")), &["/lib/ld-linux.so.2"]), Ok(Start::Itself));
        assert_eq!(judged("start.sh", b"#!/bin/sh\ntrue\n", &["/bin/sh"]), Ok(Start::Itself));
        assert_eq!(judged("a.py", b"#! /usr/bin/env  python3\n", &["/usr/bin/env", "/usr/bin/python3"]), Ok(Start::Itself));
        assert_eq!(judged("a.py", b"#!/usr/bin/env -S python3 -u\n", &["/usr/bin/env", "/usr/bin/python3"]), Ok(Start::Itself));
        // `env` with a setting before the program: nothing is claimed about it.
        assert_eq!(judged("a", b"#!/usr/bin/env A=b x\n", &["/usr/bin/env"]), Ok(Start::Itself));
    }

    #[test]
    fn a_program_for_another_processor_says_which_one_to_download() {
        let e = judged("Game.arm64", &elf(183, 64, Some("/lib/ld-linux-aarch64.so.1")), &[]).unwrap_err();
        assert!(e.contains("Game.arm64") && e.contains("ARM") && e.contains("x86_64"), "{e}");
        assert!(judged("g", &elf(40, 32, None), &[]).unwrap_err().contains("ARM"));
        assert!(judged("g", &elf(243, 64, None), &[]).unwrap_err().contains("RISC-V"));
        assert!(judged("g", &elf(9999, 64, None), &[]).unwrap_err().contains("another kind of processor"));
        // A program for Apple's computers.
        assert!(judged("Game", &[0xcf, 0xfa, 0xed, 0xfe, 7, 0, 0, 1], &[]).unwrap_err().contains("Mac"));
        assert!(judged("Game", &[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2], &[]).unwrap_err().contains("Mac"));
        // One for Windows that was added as a Linux one.
        assert!(judged("Game", b"MZ\x90\0", &[]).unwrap_err().contains("--kind windows"));
    }

    #[test]
    fn a_missing_loader_is_named_by_what_brings_it() {
        let e = judged("old", &elf(3, 32, Some("/lib/ld-linux.so.2")), &[]).unwrap_err();
        assert!(e.contains("32-bit") && e.contains(&install(GLIBC_32)), "{e}");
        let e = judged("alpine", &elf(62, 64, Some("/lib/ld-musl-x86_64.so.1")), &[]).unwrap_err();
        assert!(e.contains("musl"), "{e}");
        let e = judged("nix", &elf(62, 64, Some("/nix/store/x/ld.so")), &[]).unwrap_err();
        assert!(e.contains("/nix/store/x/ld.so"), "{e}");
        // The name comes from the file: control characters in it do not reach the terminal.
        assert!(!judged("nix", &elf(62, 64, Some("/a\x1b[31m")), &[]).unwrap_err().contains('\x1b'));
    }

    #[test]
    fn a_script_without_its_first_line_is_started_by_the_shell() {
        // A terminal does the same.
        assert_eq!(judged("start.sh", b"cd bin\n./game\n", &["/usr/bin/bash", "/usr/bin/sh"]), with(&["/usr/bin/bash"]));
        assert_eq!(judged("start", "# Grüße\n./game\n".as_bytes(), &["/usr/bin/sh"]), with(&["/usr/bin/sh"]));
        assert_eq!(judged("game.py", b"print(1)\n", &["/usr/bin/python3"]), with(&["/usr/bin/python3"]));
        assert!(judged("game.py", b"print(1)\n", &["/usr/bin/sh"]).unwrap_err().contains("Python"));
    }

    #[test]
    fn a_script_whose_interpreter_is_missing_names_it() {
        let e = judged("a.py", b"#!/usr/bin/env python2\n", &["/usr/bin/env"]).unwrap_err();
        assert!(e.contains("python2") && e.contains("is not on this computer"), "{e}");
        let e = judged("a.sh", b"#!/usr/local/bin/fish\n", &[]).unwrap_err();
        assert!(e.contains("/usr/local/bin/fish"), "{e}");
        // Saved on Windows: the interpreter's name ends in a character nobody sees.
        let e = judged("a.sh", b"#!/bin/sh\r\necho\r\n", &["/bin/sh"]).unwrap_err();
        assert!(e.contains("line ends of Windows") && e.contains("sed -i"), "{e}");
        assert!(!e.contains('\r'));
    }

    #[test]
    fn a_game_for_a_runtime_is_started_by_it() {
        let zip = b"PK\x03\x04abc";
        assert_eq!(judged("game.jar", zip, &["/usr/bin/java"]), with(&["/usr/bin/java", "-jar"]));
        assert!(judged("game.jar", zip, &[]).unwrap_err().contains("Java"));
        assert_eq!(judged("Game.LOVE", zip, &["/usr/bin/love"]), with(&["/usr/bin/love"]));
        assert!(judged("game.love", zip, &[]).unwrap_err().contains("LÖVE"));
    }

    #[test]
    fn what_is_no_program_is_said_to_be_none() {
        let e = judged("Game.desktop", b"[Desktop Entry]\nExec=/opt/game/run %U\n", &["/usr/bin/sh"]).unwrap_err();
        assert!(e.contains("shortcut"), "{e}");
        assert!(judged("empty", b"", &["/usr/bin/sh"]).unwrap_err().contains("empty"));
        for (name, holds) in [("readme.txt", b"hello".as_slice()), ("save.dat", b"\x01\x02\0\x03"), ("pic.png", b"\x89PNG\r\n"), ("data", b"a\0b")] {
            assert!(judged(name, holds, &["/usr/bin/sh"]).unwrap_err().contains("not a program"), "{name}");
        }
        // A file that cannot be read says so.
        let gone = start(Path::new("/nonexistent/x"), "x", &Pc { arch: "x86_64", has: &|_| true, emulates: false }).unwrap_err();
        assert!(gone.contains("No such file"), "{gone}");
    }
}
