//! Unpacking an archive with other programs, and what the store does with it. (A process that is just being started holds
//! the locks of this one for a moment. So these tests are in a program of their own, and run one after another.)
#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

use zts_core::canary::random_token;
use zts_core::unpack::{Host, Program};
use zts_core::{Result, ZtsError};

static ALONE: Mutex<()> = Mutex::new(());

fn alone() -> MutexGuard<'static, ()> {
    ALONE.lock().unwrap_or_else(|p| p.into_inner())
}

/// Deletes the folder of a test, also with folders in it that nobody may open.
fn delete(dir: &Path) {
    assert!(Command::new("chmod").arg("-R").arg("u+rwX").arg(dir).status().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

mod programs {
    use super::*;
    use std::cell::RefCell;
    use std::time::Duration;
    use zts_core::archive::Archive;
    use zts_core::unpack::{unpack, ROOM_TO_KEEP};

    /// Shell scripts in the place of the programs: `$1` is the archive, `$2` the folder.
    struct Fake {
        scripts: Vec<(Program, &'static str)>,
        started: RefCell<Vec<Program>>,
    }

    fn fake(scripts: &[(Program, &'static str)]) -> Fake {
        Fake { scripts: scripts.to_vec(), started: Default::default() }
    }

    impl Host for Fake {
        fn find(&self, program: Program) -> Option<PathBuf> {
            self.scripts.iter().position(|(p, _)| *p == program).map(|n| PathBuf::from(n.to_string()))
        }
        fn command(&self, tool: &Path, _: &[OsString], archive: &[PathBuf], out: &Path) -> Result<Command> {
            let (program, script) = self.scripts[tool.to_str().unwrap().parse::<usize>().unwrap()];
            self.started.borrow_mut().push(program);
            let mut c = Command::new("/bin/sh");
            c.args(["-c", script, "sh"]).arg(&archive[0]).arg(out);
            Ok(c)
        }
        fn names_of(&self, file: &Path) -> io::Result<u64> {
            fs::symlink_metadata(file).map(|m| std::os::unix::fs::MetadataExt::nlink(&m))
        }
    }

    /// The same on a drive that is as good as full.
    struct Full(Fake);
    impl Host for Full {
        fn find(&self, program: Program) -> Option<PathBuf> {
            self.0.find(program)
        }
        fn command(&self, tool: &Path, arguments: &[OsString], archive: &[PathBuf], out: &Path) -> Result<Command> {
            self.0.command(tool, arguments, archive, out)
        }
        fn free_space(&self, _: &Path) -> Option<u64> {
            Some(ROOM_TO_KEEP - 1)
        }
        fn names_of(&self, file: &Path) -> io::Result<u64> {
            self.0.names_of(file)
        }
    }

    struct Dir(PathBuf, #[allow(dead_code)] MutexGuard<'static, ()>);
    impl Drop for Dir {
        fn drop(&mut self) {
            delete(&self.0);
        }
    }
    fn dir() -> (Dir, Archive, PathBuf) {
        let d = std::env::temp_dir().join(format!("zts-unpack-{}", random_token()));
        fs::create_dir_all(d.join("out")).unwrap();
        fs::write(d.join("a.rar"), "Rar!").unwrap();
        let archive = Archive::at(&d.join("a.rar")).unwrap().unwrap();
        let out = d.join("out");
        (Dir(d, alone()), archive, out)
    }
    fn quiet(_: u64) {}

    #[test]
    fn a_program_that_cannot_is_followed_by_one_that_can_and_leaves_nothing_behind() {
        let (_d, archive, out) = dir();
        let host = fake(&[(Program::SevenZip, "echo half > \"$2/half\"; echo 'ERROR: Unsupported Method : a' >&2; exit 2"), (Program::Bsdtar, "echo whole > \"$2/whole\"")]);
        unpack(&archive, &out, None, &host, &quiet).unwrap();
        assert_eq!(*host.started.borrow(), [Program::SevenZip, Program::Bsdtar]);
        assert!(out.join("whole").exists() && !out.join("half").exists());
    }

    /// 7-Zip leaves the names of a Japanese zip as they are in it, and nothing on Linux can read them so.
    #[test]
    fn names_in_the_letters_of_another_windows_become_readable() {
        let (_d, archive, out) = dir();
        // (Two of them come out the same.)
        let host = fake(&[(Program::SevenZip, r#"cd "$2" && g=$(printf '\203Q\201[\203\200') && mkdir -p "$g/$g" "$g/plain" && for f in "$g/$g/"$(printf '\203f\201[\203^.dat') "$g/plain/"$(printf '\203\134.txt') "$g/ソ.dat" "$g/"$(printf '\203\134.dat'); do printf x > "$f"; done"#)]);
        unpack(&archive, &out, None, &host, &quiet).unwrap();
        for name in ["ゲーム/ゲーム/データ.dat", "ゲーム/plain/ソ.txt", "ゲーム/ソ.dat", "ゲーム/ソ.dat_"] {
            assert_eq!(fs::read_to_string(out.join(name)).unwrap(), "x", "{name}");
        }
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
    }

    #[test]
    fn a_password_is_asked_for_and_a_wrong_one_is_said_to_be_wrong() {
        let (_d, archive, out) = dir();
        let host = fake(&[(Program::SevenZip, "echo 'Wrong password?' >&2; exit 2"), (Program::Bsdtar, "exit 0")]);
        let without = unpack(&archive, &out, None, &host, &quiet).unwrap_err();
        assert!(matches!(&without, ZtsError::Password { wrong: false, .. }), "{without}");
        let with = unpack(&archive, &out, Some("nope"), &host, &quiet).unwrap_err();
        assert!(matches!(&with, ZtsError::Password { wrong: true, .. }) && with.to_string().contains("a.rar"), "{with}");
        assert_eq!(*host.started.borrow(), [Program::SevenZip, Program::SevenZip], "one that knows better than the next");
    }

    #[test]
    fn what_only_an_encryption_stops_names_the_program_to_install() {
        let (_d, archive, out) = dir();
        let e = unpack(&archive, &out, Some("pw"), &fake(&[(Program::Bsdtar, "echo 'bsdtar: RAR encryption support unavailable.' >&2; exit 1")]), &quiet).unwrap_err();
        assert!(matches!(&e, ZtsError::Unsupported(m) if m.contains("7") && m.contains("a.rar")), "{e}");
        let none = unpack(&archive, &out, None, &fake(&[]), &quiet).unwrap_err();
        assert_eq!(none.exit_code(), zts_core::EX_UNAVAILABLE, "{none}");
        // One that was not asked for any archive of this kind.
        assert!(unpack(&archive, &out, None, &fake(&[(Program::Unzip, "exit 0")]), &quiet).is_err());
    }

    #[test]
    fn a_missing_part_and_damage_are_told_apart() {
        let (_d, mut archive, out) = dir();
        let e = unpack(&archive, &out, None, &fake(&[(Program::SevenZip, "echo 'ERROR: Missing volume : a.r00' >&2; exit 2")]), &quiet).unwrap_err().to_string();
        assert!(e.contains("a.r00") && e.contains("part"), "{e}");
        let e = unpack(&archive, &out, None, &fake(&[(Program::SevenZip, "echo 'ERROR: CRC Failed : a' >&2; exit 2")]), &quiet).unwrap_err().to_string();
        assert!(e.contains("damaged") && e.contains("download"), "{e}");
        archive.missing = vec!["a.r01".into()];
        let host = fake(&[(Program::SevenZip, "exit 0")]);
        let e = unpack(&archive, &out, None, &host, &quiet).unwrap_err().to_string();
        assert!(e.contains("a.r01") && host.started.borrow().is_empty(), "{e}");
    }

    #[test]
    fn the_progress_is_told_and_an_ended_program_is_waited_for() {
        let (_d, archive, out) = dir();
        let seen = RefCell::new(Vec::new());
        unpack(&archive, &out, None, &fake(&[(Program::SevenZip, "printf ' 10%%'; sleep 0.4; printf '\\b\\b\\b\\b 60%%'; sleep 0.4")]), &|n| seen.borrow_mut().push(n)).unwrap();
        assert_eq!(seen.borrow().iter().filter(|n| [10, 60].contains(n)).count(), 2, "{:?}", seen.borrow());
    }

    /// A link that has run out gives a web page, which the browser saves under the name of the game.
    #[test]
    fn what_only_has_the_name_of_an_archive_is_said_to_be_none() {
        let (d, _, out) = dir();
        let host = fake(&[(Program::SevenZip, "echo 'ERROR: a : Cannot open the file as archive' >&2; exit 2")]);
        let says = |name: &str, holds: &[u8]| {
            fs::write(d.0.join(name), holds).unwrap();
            unpack(&Archive::at(&d.0.join(name)).unwrap().unwrap(), &out, None, &host, &quiet).unwrap_err().to_string()
        };
        for page in [&b"\r\n<!DOCTYPE html><html>"[..], b"<HTML><head>", b"\xEF\xBB\xBF<!doctype html>"] {
            let e = says("page.zip", page);
            assert!(e.contains("page.zip is a web page") && e.contains("download"), "{e}");
        }
        for (name, holds) in [("x.zip", &b"garbage"[..]), ("x.rar", b"{\"error\":404}"), ("x.7z", b"")] {
            let e = says(name, holds);
            assert!(e.contains(&format!("{name} is not an archive")) && !e.contains("install"), "{e}");
        }
        // It is one, and only the program does not know its kind (the 7-Zip of Debian and .rar).
        for (name, holds) in [("y.rar", &b"Rar!\x1a\x07\x01\x00"[..]), ("y.zip", b"PK\x03\x04"), ("y.7z", b"7z\xBC\xAF\x27\x1C"), ("y.arj", b"\x60\xEA")] {
            let e = says(name, holds);
            assert!(e.contains("install"), "{e}");
        }
    }

    /// `.bin` with a `.cue`: no program that takes archives apart reads the sectors as they lie on a disc.
    #[test]
    fn an_image_of_a_disc_is_handed_on_without_what_only_a_drive_needs() {
        let (d, _, out) = dir();
        let mut image = Vec::new();
        for i in 0..20u8 {
            let mut data = [i; 2048];
            if i == 16 {
                data[..6].copy_from_slice(b"\x01CD001");
            }
            image.extend([&[0xAA; 16][..], &data, &[0xEE; 288]].concat());
        }
        fs::write(d.0.join("Old Game.bin"), &image).unwrap();
        fs::write(d.0.join("Old Game.cue"), "FILE \"Old Game.bin\" BINARY").unwrap();
        let archive = Archive::at(&d.0.join("Old Game.cue")).unwrap().unwrap();
        let copy = "cp \"$1\" \"$2/got\"; echo \"$1\" > \"$2/name\"";
        unpack(&archive, &out, None, &fake(&[(Program::SevenZip, copy)]), &quiet).unwrap();
        let got = fs::read(out.join("got")).unwrap();
        assert!(got.len() == 20 * 2048 && got[0] == 0 && got[19 * 2048..].iter().all(|b| *b == 19));
        let given = fs::read_to_string(out.join("name")).unwrap();
        assert!(given.trim().ends_with("/Old Game.bin") && !Path::new(given.trim()).exists(), "{given}");
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 4, "nothing else is left next to it");
        // One that is plain already is opened where it is.
        fs::write(d.0.join("Plain.mdf"), &got).unwrap();
        let archive = Archive::at(&d.0.join("Plain.mdf")).unwrap().unwrap();
        unpack(&archive, &out, None, &fake(&[(Program::SevenZip, copy)]), &quiet).unwrap();
        assert_eq!(fs::read_to_string(out.join("name")).unwrap().trim(), d.0.join("Plain.mdf").to_str().unwrap());
        // Its plain copy needs room, too.
        let archive = Archive::at(&d.0.join("Old Game.bin")).unwrap().unwrap();
        let e = unpack(&archive, &out, None, &Full(fake(&[(Program::SevenZip, "exit 0")])), &quiet).unwrap_err().to_string();
        assert!(e.contains("Old Game.bin does not fit on the drive"), "{e}");
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 5);
    }

    #[test]
    fn one_that_would_fill_the_drive_is_stopped() {
        let (_d, archive, out) = dir();
        let began = std::time::Instant::now();
        let e = unpack(&archive, &out, None, &Full(fake(&[(Program::SevenZip, "exec sleep 30")])), &quiet).unwrap_err().to_string();
        assert!(e.contains("drive") && began.elapsed() < Duration::from_secs(10), "{e}");
    }

    #[test]
    fn only_plain_files_and_folders_with_ordinary_rights_are_left() {
        use std::os::unix::fs::PermissionsExt;
        let (d, archive, out) = dir();
        fs::write(d.0.join("outside"), "mine").unwrap();
        let host = fake(&[(Program::SevenZip, "cd \"$2\"; mkdir locked; echo a > locked/a; chmod 0 locked/a locked; echo s > suid; chmod 6777 suid; mkfifo pipe; ln ../outside hard; ln -s a.so.1 a.so")]);
        unpack(&archive, &out, None, &host, &quiet).unwrap();
        assert_eq!(fs::read_to_string(out.join("locked/a")).unwrap(), "a\n");
        assert_eq!(fs::metadata(out.join("suid")).unwrap().permissions().mode() & 0o7777, 0o755);
        assert!(fs::symlink_metadata(out.join("pipe")).is_err());
        fs::write(out.join("hard"), "changed").unwrap();
        assert_eq!(fs::read_to_string(d.0.join("outside")).unwrap(), "mine", "a hard link became a file of its own");
        assert_eq!(fs::read_link(out.join("a.so")).unwrap(), Path::new("a.so.1"), "a Linux app needs those");
    }
}

mod stores {
    use super::*;
    use std::time::Duration;
    use zts_core::archive::Archive;
    use zts_core::pick::likeliest;
    use zts_core::profile::AppKind;
    use zts_core::store::Store;
    use zts_core::unpacked::{archive_for, gone_note};

    /// An "archive" of these tests is a file that holds the name of the folder with what is in it.
    struct Copier;
    impl Host for Copier {
        fn find(&self, program: Program) -> Option<PathBuf> {
            (program == Program::SevenZip).then(|| "cp".into())
        }
        fn command(&self, _: &Path, arguments: &[OsString], archive: &[PathBuf], out: &Path) -> Result<Command> {
            let mut c = Command::new("/bin/sh");
            let locked = "if [ -e \"$1/needs-password\" ] && ! echo \"$3\" | grep -q -- -psecret; then echo 'Wrong password?' >&2; exit 2; fi";
            c.args(["-c", &format!("set -- \"$(head -n 1 \"$1\" | tr -d '\\0')\" \"$2\" \"$3\"; {locked}; cp -R \"$1\"/. \"$2\""), "sh"]);
            c.arg(&archive[0]).arg(out).arg(arguments.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>().join(" "));
            Ok(c)
        }
        fn names_of(&self, _: &Path) -> std::io::Result<u64> {
            Ok(1)
        }
    }

    struct Lab {
        dir: PathBuf,
        store: Store,
        _alone: MutexGuard<'static, ()>,
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            delete(&self.dir);
        }
    }
    impl Lab {
        fn new(windows: bool) -> Lab {
            let dir = std::env::temp_dir().join(format!("zts-unpacked-{}", random_token()));
            fs::create_dir_all(dir.join("dl")).unwrap();
            let store = if windows { Store::windows(&dir.join("store")) } else { Store::under(&dir.join("store")) };
            Lab { dir, store, _alone: alone() }
        }
        /// Makes the archive `name` with `files` in the downloads folder or in the archive content `inside`.
        fn archive(&self, name: &str, files: &[&str]) -> PathBuf {
            self.archive_in(&self.dir.join("dl"), name, files)
        }
        fn archive_in(&self, folder: &Path, name: &str, files: &[&str]) -> PathBuf {
            let content = self.dir.join(format!("content-{}", random_token()));
            fs::create_dir_all(&content).unwrap();
            for file in files {
                fs::create_dir_all(content.join(file).parent().unwrap()).unwrap();
                fs::write(content.join(file), file.repeat(100)).unwrap();
            }
            fs::create_dir_all(folder).unwrap();
            fs::write(folder.join(name), content.to_str().unwrap()).unwrap();
            folder.join(name)
        }
        fn content_of(&self, archive: &Path) -> PathBuf {
            String::from_utf8_lossy(&fs::read(archive).unwrap()).lines().next().unwrap().into()
        }
        /// Has the disc image `iso` say what it is called.
        fn call(&self, iso: &Path, label: &str) {
            let mut bytes = fs::read(iso).unwrap();
            bytes.push(b'\n');
            bytes.resize(17 * 2048, 0);
            bytes[16 * 2048..][..6].copy_from_slice(b"\x01CD001");
            bytes[16 * 2048 + 40..][..label.len()].copy_from_slice(label.as_bytes());
            fs::write(iso, bytes).unwrap();
        }
        fn unpacked(&self) -> usize {
            fs::read_dir(self.store.unpacked_dir()).map_or(0, |all| all.count())
        }
    }

    #[test]
    fn the_folder_with_the_app_is_answered_and_the_add_moves_it() {
        for windows in [false, true] {
            let lab = Lab::new(windows);
            let folder = lab.store.unpack(&lab.archive("Space Valley (v1).7z", &["Space Valley/Valley.exe", "Space Valley/data/a.bin"]), None, &Copier).unwrap();
            assert!(folder.ends_with("Space Valley") && folder.join("Valley.exe").is_file(), "{folder:?}");
            let one = fs::metadata(folder.join("data/a.bin")).unwrap();
            let profile = lab.store.add_app("valley", &folder, Some("Valley.exe"), AppKind::Windows).unwrap();
            assert_eq!(profile.app.executable, "Valley.exe");
            let now = fs::metadata(lab.store.files_dir("valley").unwrap().join("data/a.bin")).unwrap();
            assert_eq!(std::os::unix::fs::MetadataExt::ino(&one), std::os::unix::fs::MetadataExt::ino(&now), "moved, not copied");
            assert_eq!(lab.unpacked(), 0, "nothing is left of it");
            assert_eq!(lab.store.load_manifest("valley").unwrap().unwrap().files.len(), 2 + 1, "two files and a folder");
        }
    }

    #[test]
    fn files_without_a_folder_of_their_own_are_named_after_the_archive() {
        let lab = Lab::new(false);
        let folder = lab.store.unpack(&lab.archive("Rocks .zip", &["rocks.exe", "readme.txt"]), None, &Copier).unwrap();
        assert!(folder.ends_with("Rocks") && folder.join("rocks.exe").is_file(), "{folder:?}");
    }

    #[test]
    fn an_add_that_is_refused_gives_the_unpacked_files_back() {
        let lab = Lab::new(false);
        let folder = lab.store.unpack(&lab.archive("a.7z", &["a.exe", "b.exe"]), None, &Copier).unwrap();
        assert!(lab.store.add_app("a", &folder, Some("gone.exe"), AppKind::Windows).is_err());
        assert!(folder.join("a.exe").is_file(), "the next try needs them");
        lab.store.add_app("a", &folder, Some("a.exe"), AppKind::Windows).unwrap();
    }

    #[test]
    fn an_archive_in_the_archive_is_opened_too_until_there_is_a_program() {
        let lab = Lab::new(false);
        let outer = lab.archive("outer.rar", &["READ ME.txt"]);
        let middle = lab.archive_in(&lab.content_of(&outer), "Valley.zip", &["note.txt"]);
        lab.archive_in(&lab.content_of(&middle).join("Disc 1"), "valley.iso", &["setup.exe", "data1.cab"]);
        let folder = lab.store.unpack(&outer, None, &Copier).unwrap();
        let picked = likeliest(&folder, "valley", None).unwrap();
        assert!(picked.path.ends_with("setup.exe"), "{picked:?}");
        let all = format!("{:?}", Command::new("find").arg(&folder).output().unwrap());
        assert!(all.contains("READ ME.txt") && all.contains("note.txt") && !all.contains(".iso") && !all.contains(".zip"), "{all}");
        // What an app brings for itself stays as it is.
        let emulator = lab.archive("emulator.zip", &["emu.exe"]);
        lab.archive_in(&lab.content_of(&emulator).join("games"), "disc.iso", &["setup.exe"]);
        let folder = lab.store.unpack(&emulator, None, &Copier).unwrap();
        assert!(folder.join("games/disc.iso").is_file() && !folder.join("games/disc").exists());
    }

    /// Old games come on several discs. Their installer asks for the next one, and finds its files next to it.
    #[test]
    fn the_discs_of_a_game_are_unpacked_into_one_folder() {
        for apart in [false, true] {
            let lab = Lab::new(false);
            let dl = lab.dir.join("dl");
            let place = |disc: u32| if apart { (dl.join(format!("CD{disc}")), "x.iso".to_string()) } else { (dl.clone(), format!("Old Game CD{disc}.iso")) };
            let disc = |n: u32, files: &[&str]| lab.archive_in(&place(n).0, &place(n).1, files);
            let one = disc(1, &["setup.exe", "Data/one.cab", "readme.txt"]);
            let two = disc(2, &["DATA/two.cab", "readme.txt"]);
            let three = disc(3, &["three.cab"]);
            fs::write(lab.content_of(&two).join("readme.txt"), "the second").unwrap();
            lab.archive("Another.iso", &["a.exe"]);
            for chosen in [&one, &three] {
                let archive = Archive::at(chosen).unwrap().unwrap();
                assert_eq!((&archive.first, archive.files().count()), (&one, 3));
                let folder = lab.store.unpack(chosen, None, &Copier).unwrap();
                for file in ["setup.exe", "Data/one.cab", "Data/two.cab", "three.cab"] {
                    assert!(folder.join(file).is_file(), "{file}");
                }
                assert!(!folder.join("DATA").exists() && !folder.join("a.exe").exists());
                // What two of them have is not lost.
                assert_ne!(fs::read_to_string(folder.join("readme.txt")).unwrap(), "the second");
                let second = if apart { "CD2" } else { "Old Game CD2" };
                assert_eq!(fs::read_to_string(folder.join(second).join("readme.txt")).unwrap(), "the second");
                assert_eq!(fs::read_dir(&folder).unwrap().count(), 5);
                assert_eq!(likeliest(&folder, "old-game", None).unwrap().path, "setup.exe");
            }
        }
    }

    /// Wine shows a folder with such a file as a drive of that name: what an old game looks for before it starts.
    #[test]
    fn a_disc_keeps_its_name() {
        let lab = Lab::new(false);
        let outer = lab.archive("Old Game.rar", &["READ ME.txt"]);
        for (n, file) in [(1, "og/setup.exe"), (2, "og/two.cab")] {
            lab.call(&lab.archive_in(&lab.content_of(&outer), &format!("og-cd{n}.iso"), &[file]), &format!("OLD_GAME_{n}"));
        }
        let folder = lab.store.unpack(&outer, None, &Copier).unwrap();
        let picked = likeliest(&folder, "old-game", None).unwrap().path;
        let disc = zts_core::disc::root_above(&folder.join(&picked), &folder).unwrap();
        assert!(picked.ends_with("og/setup.exe") && disc.join("og/two.cab").is_file(), "{picked} {disc:?}");
        assert_eq!(fs::read_to_string(disc.join(".windows-label")).unwrap(), "OLD_GAME_1\n");
        // One without a name, or that holds a file like that, stays as it is.
        let own = lab.archive("b.iso", &["setup.exe", ".windows-label"]);
        lab.call(&own, "NO");
        assert_eq!(fs::read_to_string(lab.store.unpack(&own, None, &Copier).unwrap().join(".windows-label")).unwrap(), ".windows-label".repeat(100));
        let plain = lab.store.unpack(&lab.archive("c.iso", &["setup.exe"]), None, &Copier).unwrap();
        assert!(!plain.join(".windows-label").exists());
    }

    /// The same in one archive, and as a folder that was chosen.
    #[test]
    fn discs_in_an_archive_and_in_a_folder_belong_together_too() {
        let lab = Lab::new(false);
        let outer = lab.archive("Old Game.rar", &["READ ME.txt"]);
        for (n, file) in [(1, "setup.exe"), (2, "two.cab")] {
            lab.archive_in(&lab.content_of(&outer), &format!("og-cd{n}.iso"), &[file]);
        }
        let folder = lab.store.unpack(&outer, None, &Copier).unwrap();
        assert!(folder.join("og/setup.exe").is_file() && folder.join("og/two.cab").is_file());
        let left = format!("{:?}", Command::new("find").arg(&folder).output().unwrap());
        assert!(!left.contains(".iso"), "{left}");
        let chosen = archive_for(&lab.content_of(&outer)).unwrap().unwrap();
        assert_eq!((chosen.name(), chosen.files().count()), ("og-cd1.iso".to_string(), 2));
    }

    /// The disc of a game with a folder of extras beside it: the extras are not the game.
    #[test]
    fn a_disc_above_the_programs_is_opened_and_stays() {
        let lab = Lab::new(false);
        let outer = lab.archive("outer.rar", &["Fix/valley.exe"]);
        lab.archive_in(&lab.content_of(&outer), "valley.iso", &["setup.exe", "data1.cab"]);
        let folder = lab.store.unpack(&outer, None, &Copier).unwrap();
        assert!(folder.join("valley.iso").is_file());
        assert_eq!(likeliest(&folder, "outer", None).unwrap().path, "valley/setup.exe");
    }

    #[test]
    fn a_password_opens_what_is_inside_too_and_a_refusal_leaves_nothing() {
        let lab = Lab::new(false);
        let outer = lab.archive("outer.7z", &["a.txt"]);
        lab.archive_in(&lab.content_of(&outer), "inner.7z", &["a.exe", "needs-password"]);
        let e = lab.store.unpack(&outer, None, &Copier).unwrap_err();
        assert!(matches!(&e, ZtsError::Password { archive, wrong: false } if archive == "inner.7z"), "{e}");
        assert_eq!(lab.unpacked(), 0);
        assert!(lab.store.unpack(&outer, Some("secret"), &Copier).unwrap().join("inner/a.exe").is_file());
        assert!(matches!(lab.store.unpack(&lab.dir.join("dl/none.txt"), None, &Copier).unwrap_err(), ZtsError::Usage(_)));
    }

    /// Files that go into the folder of an app that is there already are copied, not moved.
    #[test]
    fn what_was_put_into_an_app_does_not_stay_unpacked() {
        let lab = Lab::new(false);
        let (one, two) = (lab.archive("one.zip", &["a.dll"]), lab.archive("two.zip", &["b.dll"]));
        let (one, two) = (lab.store.unpack(&one, None, &Copier).unwrap(), lab.store.unpack(&two, None, &Copier).unwrap());
        assert_eq!(lab.unpacked(), 2);
        lab.store.forget_unpacked(&one);
        assert!(!one.exists() && two.exists());
        lab.store.forget_unpacked(&lab.dir);
        assert!(lab.dir.exists(), "only what zts unpacked");
    }

    /// An antivirus takes a file away some seconds after it was unpacked, and nobody would know.
    #[test]
    fn what_is_gone_since_it_was_unpacked_is_told() {
        let lab = Lab::new(false);
        let folder = lab.store.unpack(&lab.archive("a.7z", &["Game/a.exe", "Game/Fix/fix.dll", "Game/Fix/readme.txt"]), None, &Copier).unwrap();
        assert!(lab.store.gone_since_unpacked(&folder).is_empty());
        fs::remove_file(folder.join("Fix/fix.dll")).unwrap();
        assert_eq!(lab.store.gone_since_unpacked(&folder), ["Fix/fix.dll"]);
        assert_eq!(lab.store.gone_since_unpacked(&folder.join("Fix")), ["fix.dll"], "of the folder that is asked about");
        assert!(lab.store.gone_since_unpacked(&folder.join("a.exe")).is_empty());
        assert!(lab.store.gone_since_unpacked(&lab.dir.join("dl")).is_empty(), "zts did not unpack this");
        lab.store.add_app("a", &folder, Some("a.exe"), AppKind::Windows).unwrap();
        assert_eq!(lab.unpacked(), 0, "nothing is left of it");

        assert_eq!(gone_note(&[]), None);
        let note = |names: &[&str]| gone_note(&names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
        assert!(note(&["Fix/fix.dll"]).starts_with("Fix/fix.dll was in the archive and is gone: most likely the antivirus"), "{}", note(&["Fix/fix.dll"]));
        assert!(note(&["a", "b", "c"]).starts_with("a and 2 more were in the archive and are gone: most likely the antivirus"));
    }

    #[test]
    fn a_folder_with_nothing_but_an_archive_is_that_archive() {
        let lab = Lab::new(false);
        let one = lab.archive_in(&lab.dir.join("dl/game"), "game.part1.rar", &[]);
        fs::copy(&one, one.with_file_name("game.part2.rar")).unwrap();
        let found = |path: &Path| archive_for(path).unwrap().map(|a| a.name());
        assert_eq!(found(one.parent().unwrap()).as_deref(), Some("game.part1.rar"));
        assert_eq!(found(&one.with_file_name("game.part2.rar")).as_deref(), Some("game.part1.rar"));
        fs::write(one.with_file_name("game.exe"), "").unwrap();
        assert_eq!(found(one.parent().unwrap()), None, "the program is what is added");
        assert_eq!(found(&one.with_file_name("game.exe")), None);
    }

    #[test]
    fn a_folder_that_a_script_unpacks_is_left_to_the_script() {
        let lab = Lab::new(false);
        let one = lab.archive_in(&lab.dir.join("dl/game"), "data.rar", &[]);
        let folder = one.parent().unwrap();
        let found = || archive_for(folder).unwrap().map(|a| a.name());
        // A script alone may be a wish of the uploader; an archive is an archive.
        fs::write(folder.join("extract.bat"), "").unwrap();
        fs::write(folder.join("read this first.bat"), "").unwrap();
        assert_eq!(found().as_deref(), Some("data.rar"));
        fs::write(folder.join("unrar.exe"), "MZ").unwrap();
        assert_eq!(found(), None, "it brings what it unpacks with");
        fs::remove_file(folder.join("extract.bat")).unwrap();
        assert_eq!(found().as_deref(), Some("data.rar"), "an unpacker is not the game");
    }

    #[test]
    fn numbered_files_are_an_archive_only_if_they_are_one() {
        let lab = Lab::new(false);
        let folder = lab.dir.join("dl/game");
        fs::create_dir_all(&folder).unwrap();
        let found = || archive_for(&folder).unwrap().map(|a| a.name());
        fs::write(folder.join("pak.001"), "a level of the game").unwrap();
        fs::write(folder.join("pak.002"), "another").unwrap();
        assert_eq!(found(), None);
        fs::write(folder.join("Game.001"), b"7z\xBC\xAF\x27\x1C and more").unwrap();
        assert_eq!(found().as_deref(), Some("Game.001"));
        // The name says it too.
        fs::remove_file(folder.join("Game.001")).unwrap();
        fs::write(folder.join("Game.iso.001"), "the start of a disc is empty").unwrap();
        assert_eq!(found().as_deref(), Some("Game.iso.001"));
    }

    #[test]
    fn what_nobody_adds_is_taken_away_later_and_what_is_in_use_is_not() {
        let lab = Lab::new(false);
        let folder = lab.store.unpack(&lab.archive("a.7z", &["a.exe"]), None, &Copier).unwrap();
        lab.store.tidy();
        assert!(folder.exists(), "the user is still choosing");
        // One that was cut off, and one that is being made.
        let (cut, busy) = (lab.store.unpacked_dir().join("cut"), lab.store.unpacked_dir().join("busy"));
        for dir in [&cut, &busy] {
            fs::create_dir_all(dir.join("new")).unwrap();
        }
        fs::write(cut.join("lock"), "").unwrap();
        let held = fs::File::create(busy.join("lock")).unwrap();
        held.try_lock().unwrap();
        lab.store.tidy();
        assert!(!cut.exists() && busy.exists() && folder.exists());
        lab.store.tidy_unpacked(Duration::ZERO);
        assert!(!folder.exists() && busy.exists());
        drop(held);
        lab.store.tidy();
        assert!(!lab.store.unpacked_dir().exists(), "an older zts knows no such folder");
    }
}
