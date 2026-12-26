//! Wine's own folder in the sandbox home (its "prefix"), set up as a whole before the app starts.
//!
//! Wine makes it at the first start, and again after an update of itself: thousands of registry entries, which its server
//! saves every half a minute and at its end. It notes that it did so BEFORE it does it. An app that is closed in these
//! seconds would be left with half of Windows for good: no `TEMP`, no installer that works.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zts_core::{dxvk, needs};

/// Wine's note: which version of itself the folder is for.
const BEGUN: &str = ".update-timestamp";
/// The same, written by `zts-init` once all of it is there and saved.
const WHOLE: &str = ".zts-set-up";
/// What someone writes into Wine's note to have it leave the folder alone.
const NEVER: &str = "disable";

fn note(folder: &Path, name: &str) -> Option<String> {
    Some(fs::read_to_string(folder.join(name)).ok()?.trim().to_string()).filter(|text| !text.is_empty())
}

/// Whether Wine's last work on the folder was finished.
pub fn is_whole(folder: &Path) -> bool {
    let begun = note(folder, BEGUN);
    begun.as_deref() == Some(NEVER) || (begun.is_some() && begun == note(folder, WHOLE))
}

/// To be called when Wine has worked in the folder and its server has saved everything and ended.
pub fn note_whole(folder: &Path) -> io::Result<()> {
    match note(folder, BEGUN) {
        Some(begun) if !is_whole(folder) => fs::write(folder.join(WHOLE), begun),
        _ => Ok(()),
    }
}

/// Has `make` set the folder up, unless that was done before. Wine begins anew where its own note is missing.
pub fn set_up(folder: &Path, make: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    if is_whole(folder) {
        return Ok(());
    }
    match fs::remove_file(folder.join(BEGUN)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    make()?;
    note_whole(folder)
}

/// What Wine's own library is called while another one is in its place.
fn wines_own(library: &Path) -> PathBuf {
    let mut name = library.as_os_str().to_owned();
    name.push(".zts-wine");
    name.into()
}

/// Has DirectX in the folder drawn by the libraries in `dxvk` (links to them take the place of Wine's own), or by Wine
/// again (`None`). An app that brought its own in the meantime keeps them.
pub fn draw_with(folder: &Path, dxvk: Option<&Path>) -> io::Result<()> {
    for windows in ["system32", "syswow64"].map(|name| folder.join("drive_c/windows").join(name)) {
        // (Which of the two has the 64-bit ones depends on the kind of folder.)
        let Some(is_64) = needs::is_64(&windows.join("kernel32.dll")) else { continue };
        let kind = dxvk::KINDS[usize::from(!is_64)];
        let to_be = dxvk.map(|from| dxvk::parts(from, kind)).unwrap_or_default();
        for part in dxvk::PARTS {
            let library = windows.join(format!("{part}.dll"));
            let own = wines_own(&library);
            let is_link = fs::symlink_metadata(&library).is_ok_and(|m| m.is_symlink());
            match dxvk.filter(|_| to_be.contains(&part)).map(|from| dxvk::file(from, kind, part)) {
                Some(there) if is_link && fs::read_link(&library)? == there => {}
                Some(there) => {
                    if is_link {
                        fs::remove_file(&library)?;
                    } else if library.exists() {
                        fs::rename(&library, &own)?;
                    }
                    std::os::unix::fs::symlink(there, &library)?;
                }
                None if is_link => {
                    fs::remove_file(&library)?;
                    if own.exists() {
                        fs::rename(&own, &library)?;
                    }
                }
                None => {}
            }
        }
    }
    Ok(())
}

/// Has Windows programs find the folder `disc` in a disc drive, at the letter it got the first time: games look for the disc
/// they came on before they start. To be called while Wine's server does not run (it writes the registry anew).
pub fn show_disc(folder: &Path, disc: &Path) -> io::Result<()> {
    let drives = folder.join("dosdevices");
    let at = |letter: char, colons: &str| drives.join(format!("{letter}{colons}"));
    let mut letters = 'd'..='y';
    if letters.clone().any(|letter| fs::read_link(at(letter, ":")).is_ok_and(|there| there == disc)) {
        return Ok(());
    }
    fs::read_dir(&drives)?;
    let is_free = |letter: &char| [":", "::"].iter().all(|colons| fs::symlink_metadata(at(*letter, colons)).is_err());
    let letter = letters.find(is_free).ok_or_else(|| io::Error::other("no letter is free for the disc"))?;
    let mut registry = fs::OpenOptions::new().append(true).open(folder.join("system.reg"))?;
    write!(registry, "\n[Software\\\\Wine\\\\Drives] 0\n\"{letter}:\"=\"cdrom\"\n")?;
    std::os::unix::fs::symlink(disc, at(letter, ":"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn temporary(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("zts-prefix-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_folder_is_set_up_until_it_was_finished_once() {
        let folder = temporary("new").join(".wine");
        let version = Cell::new("1");
        let times = Cell::new(0);
        // Like Wine: nothing to do where its note is up to date, and the note comes first.
        let wine = |ends_well: bool| {
            fs::create_dir_all(&folder).unwrap();
            if note(&folder, BEGUN).as_deref() != Some(version.get()) {
                fs::write(folder.join(BEGUN), version.get()).unwrap();
                times.set(times.get() + 1);
            }
            if ends_well { Ok(()) } else { Err(io::Error::other("closed")) }
        };
        assert!(set_up(&folder, || wine(false)).is_err());
        assert!(!is_whole(&folder));
        set_up(&folder, || wine(true)).unwrap();
        assert!(is_whole(&folder) && times.get() == 2, "begun anew after the one that was cut off");
        set_up(&folder, || panic!("nothing to do")).unwrap();

        // An update of Wine works on it when the app starts: cut off, or seen to its end.
        version.set("2");
        wine(true).unwrap();
        assert!(!is_whole(&folder));
        set_up(&folder, || wine(true)).unwrap();
        assert!(is_whole(&folder) && times.get() == 4);
        version.set("3");
        wine(true).unwrap();
        note_whole(&folder).unwrap();
        assert!(is_whole(&folder));
    }

    #[test]
    fn directx_is_drawn_by_the_other_libraries_and_by_wines_again() {
        let folder = temporary("dxvk");
        let windows = folder.join("drive_c/windows");
        let put = |file: PathBuf, text: &str| {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        };
        let kernel = |folder: &str, is_64| {
            fs::create_dir_all(windows.join(folder)).unwrap();
            // (Headers without a section: enough to tell the kind.)
            let mut bytes = vec![0u8; 1024];
            let mut at = |place: usize, what: &[u8]| bytes[place..place + what.len()].copy_from_slice(what);
            at(0, b"MZ");
            at(0x3c, &[0x80]);
            at(0x80, b"PE\0\0");
            at(0x84, if is_64 { &[0x64, 0x86] } else { &[0x4c, 0x01] });
            at(0x94, if is_64 { &[0xf0] } else { &[0xe0] });
            at(0x98, if is_64 { &[0x0b, 0x02] } else { &[0x0b, 0x01] });
            fs::write(windows.join(folder).join("kernel32.dll"), bytes).unwrap();
            assert_eq!(needs::is_64(&windows.join(folder).join("kernel32.dll")), Some(is_64));
        };
        kernel("system32", true);
        kernel("syswow64", false);
        for library in ["system32/d3d11.dll", "system32/dxgi.dll", "system32/d3d12.dll", "syswow64/d3d9.dll", "syswow64/d3d11.dll"] {
            put(windows.join(library), "wine");
        }
        let from = folder.join("there");
        for library in ["x64/d3d11.dll", "x64/dxgi.dll", "x64/d3d9.dll", "x32/d3d9.dll"] {
            put(from.join(library), library);
        }
        let read = |library: &str| fs::read_to_string(windows.join(library)).ok();
        let all = || ["system32/d3d11.dll", "system32/d3d9.dll", "system32/d3d12.dll", "syswow64/d3d9.dll", "syswow64/d3d11.dll"].map(read);
        let s = |text: &str| Some(text.to_string());

        for _ in 0..2 {
            draw_with(&folder, Some(&from)).unwrap();
            assert_eq!(all(), [s("x64/d3d11.dll"), s("x64/d3d9.dll"), s("wine"), s("x32/d3d9.dll"), s("wine")]);
        }
        // One that is not there any more, and one that an installer in the box put there itself.
        fs::remove_file(from.join("x32/d3d9.dll")).unwrap();
        draw_with(&folder, Some(&from)).unwrap();
        assert_eq!(read("syswow64/d3d9.dll"), s("wine"));
        fs::remove_file(windows.join("system32/dxgi.dll")).unwrap();
        put(windows.join("system32/dxgi.dll"), "the app's");
        for _ in 0..2 {
            draw_with(&folder, None).unwrap();
            assert_eq!(all(), [s("wine"), None, s("wine"), s("wine"), s("wine")]);
            assert_eq!(read("system32/dxgi.dll"), s("the app's"));
        }
        draw_with(&folder.join("nowhere"), Some(&from)).unwrap();
        fs::remove_dir_all(&folder).unwrap();
    }

    /// Of an older zts, or one that Wine is told to leave alone.
    #[test]
    fn a_disc_is_a_drive_of_its_own_kind_and_keeps_its_letter() {
        use std::os::unix::fs::symlink;
        let folder = temporary("disc");
        let drives = folder.join("dosdevices");
        fs::create_dir_all(&drives).unwrap();
        for (drive, there) in [("c:", "../drive_c"), ("z:", "/"), ("d:", "/mnt/mine"), ("e::", "/dev/sr0"), ("com1", "/dev/ttyS0")] {
            symlink(there, drives.join(drive)).unwrap();
        }
        let registry = folder.join("system.reg");
        let before = "WINE REGISTRY Version 2\n\n[Software\\\\Other] 1\n\"f:\"=\"hd\"\n";
        fs::write(&registry, before).unwrap();
        let now = |letter: &str| {
            assert_eq!(fs::read_link(drives.join(letter)).unwrap(), Path::new("/app/Old Game"));
            assert_eq!(fs::read_dir(&drives).unwrap().count(), 6);
            fs::read_to_string(&registry).unwrap()
        };
        show_disc(&folder, Path::new("/app/Old Game")).unwrap();
        // (`d:` was chosen by someone, and `e::` says that there is a device.)
        let after = now("f:");
        assert_eq!(after.strip_prefix(before).unwrap(), "\n[Software\\\\Wine\\\\Drives] 0\n\"f:\"=\"cdrom\"\n");
        show_disc(&folder, Path::new("/app/Old Game")).unwrap();
        assert_eq!(now("f:"), after, "once is enough");
        fs::remove_dir_all(&folder).unwrap();
    }

    /// An app can write to its folder what it likes, and another program may have made it.
    #[test]
    fn a_disc_for_which_there_is_no_letter_is_left_out() {
        let folder = temporary("letters");
        let drives = folder.join("dosdevices");
        assert!(show_disc(&folder, Path::new("/app")).is_err(), "Wine did not make the folder");
        fs::create_dir_all(&drives).unwrap();
        for letter in 'd'..='z' {
            fs::write(drives.join(format!("{letter}:")), "").unwrap();
        }
        assert!(show_disc(&folder, Path::new("/app")).is_err());
        assert_eq!(fs::read_dir(&folder).unwrap().count(), 1, "nothing was written");
        fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_folder_without_our_note_is_looked_at_once() {
        let folder = temporary("old");
        fs::write(folder.join(BEGUN), "1795850420\n").unwrap();
        assert!(!is_whole(&folder));
        fs::write(folder.join(BEGUN), "disable\n").unwrap();
        assert!(is_whole(&folder));
        fs::write(folder.join(BEGUN), "").unwrap();
        assert!(!is_whole(&folder), "cut off while it wrote the note");
    }
}
