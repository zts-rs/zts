//! What a folder's drive is: how much room it has, and whether it is a disc.

use std::path::Path;

/// The free space, in bytes, for this user on the drive that holds the existing folder `dir`. `None`: it is not known.
#[cfg(unix)]
pub fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut now: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a struct of the type the call fills in.
    (unsafe { libc::statvfs(path.as_ptr(), &mut now) } == 0).then(|| (now.f_bavail as u64).saturating_mul(now.f_frsize as u64))
}

/// Whether a copy on the drive of `dir` can share its data with the original, so its size says nothing about the room
/// it takes (Btrfs, XFS, bcachefs, ZFS).
#[cfg(target_os = "linux")]
pub fn copies_share_data(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else { return false };
    let mut now: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    unsafe { libc::statfs(path.as_ptr(), &mut now) == 0 && [0x9123_683E, 0x5846_5342, 0xCA45_1A4E, 0x2FC1_2FC1].contains(&(now.f_type as u64 & 0xFFFF_FFFF)) }
}

#[cfg(not(target_os = "linux"))]
pub fn copies_share_data(_: &Path) -> bool {
    false
}

/// The path with a NUL at its end, and with a `\` before it: the calls below want a folder.
#[cfg(any(windows, zts_win_typecheck))]
fn wide_folder(dir: &Path) -> Vec<u16> {
    let mut path: Vec<u16> = dir.to_string_lossy().encode_utf16().collect();
    if path.last() != Some(&u16::from(b'\\')) {
        path.push(b'\\'.into());
    }
    path.push(0);
    path
}

#[cfg(windows)]
pub fn free_space(dir: &Path) -> Option<u64> {
    windows_free_space(dir)
}

#[cfg(any(windows, zts_win_typecheck))]
pub fn windows_free_space(dir: &Path) -> Option<u64> {
    let mut free = 0u64;
    // SAFETY: a NUL-terminated path, one number to fill in, and two that are not wanted.
    let ok = unsafe { windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(wide_folder(dir).as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
    (ok != 0).then_some(free)
}

/// Whether the drive root `root` is a CD/DVD drive: a disc, or the image of one that was opened as a drive.
#[cfg(any(windows, zts_win_typecheck))]
pub fn windows_is_disc_drive(root: &Path) -> bool {
    const DRIVE_CDROM: u32 = 5;
    // SAFETY: a NUL-terminated path.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(wide_folder(root).as_ptr()) == DRIVE_CDROM }
}

pub fn is_disc_drive(root: &Path) -> bool {
    #[cfg(windows)]
    return windows_is_disc_drive(root);
    #[cfg(not(windows))]
    {
        let _ = root;
        false
    }
}

/// What the disc (or the image of one) is called that is open as the folder `folder` itself.
#[cfg(target_os = "linux")]
pub fn disc_label(folder: &Path) -> Option<String> {
    let folder = std::fs::canonicalize(folder).ok()?;
    let device = disc_device(&std::fs::read_to_string("/proc/self/mountinfo").ok()?, &folder)?;
    label_of(Path::new(&device), Path::new("/dev/disk/by-label"))
}

#[cfg(not(target_os = "linux"))]
pub fn disc_label(_: &Path) -> Option<String> {
    None
}

/// The device of the disc at `folder`, by the kernel's list of what is mounted where.
#[cfg(target_os = "linux")]
fn disc_device(mounts: &str, folder: &Path) -> Option<String> {
    let one = |line: &str| {
        let (before, after) = line.split_once(" - ")?;
        let (at, mut on) = (before.split(' ').nth(4)?, after.split(' '));
        (matches!(on.next()?, "iso9660" | "udf") && Path::new(&at.replace("\\040", " ")) == folder).then(|| on.next().map(String::from))?
    };
    mounts.lines().find_map(one)
}

/// The name of the link in `labels` that leads to `device`. (What cannot be in such a name is written `\x20`.)
#[cfg(target_os = "linux")]
fn label_of(device: &Path, labels: &Path) -> Option<String> {
    let device = std::fs::canonicalize(device).ok()?;
    let link = std::fs::read_dir(labels).ok()?.flatten().find(|link| std::fs::canonicalize(link.path()).is_ok_and(|to| to == device))?;
    let name = link.file_name().into_string().ok()?;
    let mut parts = name.split("\\x");
    let mut label = parts.next()?.as_bytes().to_vec();
    for part in parts {
        let (code, rest) = part.split_at_checked(2)?;
        label.push(u8::from_str_radix(code, 16).ok()?);
        label.extend(rest.as_bytes());
    }
    String::from_utf8(label).ok()
}

/// `bytes` for a person: `734 MB`, `45.2 GB`.
pub fn readable_size(bytes: u64) -> String {
    const GB: u64 = 1_000_000_000;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else {
        // (What is there at all is not nothing.)
        format!("{} MB", ((bytes + 500_000) / 1_000_000).max(u64::from(bytes > 0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An .iso that was opened in a file manager, or a disc in its drive.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_disc_that_is_open_as_a_folder_has_a_name() {
        let mounts = "29 1 0:26 / / rw,relatime shared:1 - btrfs /dev/nvme0n1p2 rw\n\
            71 29 7:0 / /run/media/me/Space\\040Valley\\0402 ro,nosuid shared:9 - iso9660 /dev/loop0 ro\n\
            72 29 11:0 / /media/dvd ro - udf /dev/sr0 ro\n\
            73 29 8:1 / /media/stick rw - vfat /dev/sda1 rw\n";
        assert_eq!(disc_device(mounts, Path::new("/run/media/me/Space Valley 2")).as_deref(), Some("/dev/loop0"));
        assert_eq!(disc_device(mounts, Path::new("/media/dvd")).as_deref(), Some("/dev/sr0"));
        for other in ["/", "/media/stick", "/media/dvd/sub", "/run/media/me"] {
            assert_eq!(disc_device(mounts, Path::new(other)), None, "{other}");
        }
        // What udev calls the disc: a link with that name to the device.
        let dir = std::env::temp_dir().join(format!("zts-labels-{}", crate::canary::random_token()));
        std::fs::create_dir_all(dir.join("by-label")).unwrap();
        for device in ["loop0", "sr0"] {
            std::fs::write(dir.join(device), "").unwrap();
        }
        std::os::unix::fs::symlink("../loop0", dir.join(r"by-label/Space\x20V\xc3\xa4lley")).unwrap();
        assert_eq!(label_of(&dir.join("loop0"), &dir.join("by-label")).as_deref(), Some("Space Välley"));
        assert_eq!(label_of(&dir.join("sr0"), &dir.join("by-label")), None);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(disc_label(&std::env::temp_dir()), None);
    }

    #[test]
    fn the_room_on_a_drive_is_known_and_a_folder_that_is_not_there_has_none() {
        let here = std::env::temp_dir();
        assert!(free_space(&here).is_some_and(|free| free > 0));
        assert_eq!(free_space(&here.join("zts-not-there").join("x")), None);
        assert!(!is_disc_drive(&here));
    }

    #[test]
    fn sizes_are_readable() {
        assert_eq!(readable_size(1), "1 MB");
        assert_eq!(readable_size(734_000_000), "734 MB");
        // As the launcher says it.
        assert_eq!((readable_size(136_314_880), readable_size(136_500_000), readable_size(0)), ("136 MB".into(), "137 MB".into(), "0 MB".into()));
        assert_eq!(readable_size(45_240_000_000), "45.2 GB");
    }
}
