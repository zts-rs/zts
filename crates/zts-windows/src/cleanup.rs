//! Pre-launch cleanup of the box root.
//!
//! If the profile keeps the title's own `app\` read-only, exactly one subtree is deleted: the box's copy of it, so the
//! title runs from the files preflight checked. Otherwise that copy holds what the title changed next to its program
//! (settings, saves, mods) and stays. The box's copy of `home\` is never touched. A box copy under
//! `private\` or a sibling title would mean a closed path leaked: the launch
//! is refused and nothing is deleted, so it can be investigated.
//!
//! # The probe's write-check files are never deleted
//!
//! Each launch's probe creates one file in the box copy of the title's home (`home\zts-probe-<tag>-home.txt`,
//! the allowed write check) and, only if that write is wrongly allowed, one for each denied write check: in the box
//! copy of `private\` (which refuses every later launch, see above) and, with a read-only `app\`, in that of
//! `app\files\` (deleted by [`prelaunch_cleanup`] at the next launch). zts
//! checks such a file through one read-only, no-follow handle (a single-link regular file holding the probe's
//! text, with no data stream but its unnamed one: anything else is a gate problem) and then LEAVES it there.
//!
//! Deleting it safely would need the list of its streams to be final at the moment of the delete. NTFS share
//! modes are per stream, so no share mode on the unnamed stream keeps anyone from adding `file:name` after the
//! last listing; the only thing that does is a delete disposition already set on the file (no new open succeeds
//! once it is delete-pending). Checking after setting it means that a crash, or a cancel that fails, deletes a
//! file that has a stream zts never saw. So zts does not delete at all: a probe file is retained whenever its
//! safe deletion would depend on undoing a delete disposition that was already issued, which is always.
//!
//! Cost: one file of a few dozen bytes per launch in the box copy of the title's home, visible to the title.
//! They are harmless and may be deleted by hand while the title is not running (`zts-probe-*-home.txt` in the
//! box copy of `home\`, under the box root `C:\Sandbox\<user>\zts_<tid>\drive\…`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use zts_core::profile::AppChanges;
use zts_core::store::WIN_APPS;
use zts_core::{Result, ZtsError};

pub struct CleanupInput<'a> {
    /// The box root, e.g. `C:\Sandbox\alice\zts_<tid>`. Everything below it is
    /// writable by the box, so no folder on the way down is trusted.
    pub box_root: &'a Path,
    /// The box's copy of the store root, e.g. `C:\Sandbox\alice\zts_<tid>\drive\C\zts\<SID>`.
    pub store_in_box: &'a Path,
    pub tid: &'a str,
    /// `AutoDelete` as the driver applies it for this box.
    pub auto_delete: Option<&'a str>,
    pub app_changes: AppChanges,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    /// The deleted box copy of `app\`, if there was one.
    pub deleted: Option<PathBuf>,
    pub entries_deleted: usize,
}

fn refuse(msg: String) -> ZtsError {
    ZtsError::Unsupported(msg)
}

fn entries(dir: &Path) -> Result<Vec<String>> {
    match fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<io::Result<Vec<_>>>()
            .map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(ZtsError::io(format!("reading {}", dir.display()), e)),
    }
}

/// A reparse point of any kind: symlink, junction, mount point, or another tag.
pub(crate) fn is_reparse(m: &fs::Metadata) -> bool {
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

/// Every folder from `box_root` down to `last` (inclusive) must be a real
/// folder, not a link of any kind, so a host-side read or delete below it
/// stays inside the box root. A missing folder ends the walk (nothing below
/// it exists); any other error refuses.
pub(crate) fn check_chain(box_root: &Path, last: &Path) -> Result<()> {
    let rel = last
        .strip_prefix(box_root)
        .map_err(|_| refuse(format!("{} is not inside the box root {}", last.display(), box_root.display())))?;
    let mut cur = box_root.to_path_buf();
    let mut parts = rel.components();
    loop {
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(ZtsError::io(format!("checking {}", cur.display()), e)),
            Ok(m) if is_reparse(&m) => {
                return Err(refuse(format!(
                    "{} in the box root is a link or other reparse point; nothing was deleted and the launch is refused — investigate before running anything",
                    cur.display()
                )))
            }
            Ok(m) if !m.is_dir() => return Err(refuse(format!("{} in the box root is not a folder; refusing to launch", cur.display()))),
            Ok(_) => {}
        }
        match parts.next() {
            Some(c) => cur.push(c),
            None => return Ok(()),
        }
    }
}

/// Takes back, from the box's copy of the title's `home\`, the decoys of the program's own store that an older
/// build planted (see [`zts_core::canary::CanaryCatalog::own_decoys`]). The host copy is dealt with when the decoys
/// are planted; a copy Sandboxie made in the box (the program opened its own decoy for writing) would still be what
/// the program reads at its live path. Only a file that is, byte for byte, one of our decoys goes
/// ([`zts_core::canary::remove_own_decoy`]); a real save, or a decoy the program has added to, stays. Every folder
/// on the way down is checked first (the box can plant links), exactly as for the copy of `app\`.
/// Returns the files that were deleted.
pub fn retire_decoy_copies(input: &CleanupInput<'_>, own: &[&zts_core::canary::CanarySpec]) -> Result<Vec<PathBuf>> {
    let home = input.store_in_box.join(WIN_APPS).join(input.tid).join("home");
    let mut gone = Vec::new();
    for spec in own {
        let path = zts_core::canary::CanaryCatalog::resolve(&home, spec.scope, spec.rel);
        // The folders above the file; the file itself is checked by `remove_own_decoy` (a link or folder there is left).
        check_chain(input.box_root, path.parent().unwrap_or(&home))?;
        // Rooted at the box root, like the check above: the file is opened once, without following a link, and the
        // delete goes through that same handle ([`zts_core::ownfile`]); a hard-linked or changed file is left.
        if zts_core::canary::remove_own_decoy(input.box_root, &path, spec).map_err(|e| ZtsError::io(format!("checking the box copy {}", path.display()), e))? {
            gone.push(path);
        }
    }
    Ok(gone)
}

pub fn prelaunch_cleanup(input: &CleanupInput<'_>) -> Result<CleanupReport> {
    match input.auto_delete {
        Some(v) if v.eq_ignore_ascii_case("n") => {}
        other => {
            return Err(refuse(format!(
                "AutoDelete for the box is {other:?}, not n: Sandboxie would delete the title's saves; refusing to launch"
            )))
        }
    }
    // Nothing below is read or deleted until every folder on the way down is
    // known to be a real folder inside the box root.
    let own = input.store_in_box.join(WIN_APPS).join(input.tid);
    check_chain(input.box_root, &own)?;
    // Leak check first: nothing is deleted if anything else is there.
    let mut leaks = Vec::new();
    for top in entries(input.store_in_box)? {
        if top != WIN_APPS {
            leaks.push(input.store_in_box.join(&top));
            continue;
        }
        for t in entries(&input.store_in_box.join(WIN_APPS))? {
            if t != input.tid {
                leaks.push(input.store_in_box.join(WIN_APPS).join(&t));
            }
        }
    }
    if !leaks.is_empty() {
        let list: Vec<String> = leaks.iter().map(|p| p.display().to_string()).collect();
        return Err(refuse(format!(
            "the box holds copies of closed store paths ({}); this should be impossible, so nothing was deleted and the launch is refused — investigate before running anything",
            list.join(", ")
        )));
    }
    if input.app_changes == AppChanges::Keep {
        return Ok(CleanupReport { deleted: None, entries_deleted: 0 });
    }
    let app = own.join("app");
    match fs::symlink_metadata(&app) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(CleanupReport { deleted: None, entries_deleted: 0 }),
        Err(e) => return Err(ZtsError::io(format!("checking the box copy {}", app.display()), e)),
        Ok(_) => {}
    }
    let n = remove_no_follow(&app).map_err(|e| ZtsError::io(format!("deleting the box copy {}", app.display()), e))?;
    if fs::symlink_metadata(&app).is_ok() {
        return Err(refuse(format!("the box copy {} is still present after deleting it", app.display())));
    }
    Ok(CleanupReport { deleted: Some(app), entries_deleted: n })
}

/// Deletes a removed title's whole box (`C:\\Sandbox\\<user>\\zts_<tid>`: its saves and whatever its installer put there).
/// Links in it are removed, never entered. Only a real folder of that very name, in a real folder, is touched. Nothing may
/// run in the box; Sandboxie lets go of the box's registry file a moment after the last process, so a file in use is
/// tried again (`tries` times, `pause` apart). `false`: there was no box.
pub fn delete_box(box_root: &Path, tid: &str, tries: u32, pause: std::time::Duration) -> Result<bool> {
    let named = box_root.file_name().and_then(|n| n.to_str()).is_some_and(|n| n == crate::boxcfg::box_name(tid));
    let parent = box_root.parent().filter(|_| named && !tid.is_empty()).ok_or_else(|| refuse(format!("{} is not the box of title {tid}", box_root.display())))?;
    check_chain(parent, box_root)?;
    for left in (0..tries.max(1)).rev() {
        match remove_no_follow(box_root) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound && fs::symlink_metadata(box_root).is_err() => return Ok(false),
            Err(e) if left == 0 => return Err(ZtsError::io(format!("deleting the box folder {}", box_root.display()), e)),
            Err(_) => std::thread::sleep(pause),
        }
    }
    unreachable!("the last try returns")
}

/// Delete a tree without following links (a link is removed, never entered)
/// and clearing read-only attributes, which block deletion on Windows.
fn remove_no_follow(p: &Path) -> io::Result<usize> {
    let m = fs::symlink_metadata(p)?;
    if is_reparse(&m) {
        return fs::remove_file(p).or_else(|_| fs::remove_dir(p)).map(|_| 1);
    }
    let mut perm = m.permissions();
    if perm.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        fs::set_permissions(p, perm)?;
    }
    if m.is_dir() {
        let mut n = 0;
        for e in fs::read_dir(p)? {
            n += remove_no_follow(&e?.path())?;
        }
        fs::remove_dir(p)?;
        return Ok(n + 1);
    }
    fs::remove_file(p).map(|_| 1)
}

// The stream-list parser and the "unnamed stream only" rule live in `zts_core::ownfile`, next to the
// handle code that deletes an old decoy; the probe-file check (`sys/fsx.rs`) uses the same ones.
pub use zts_core::ownfile::{only_the_unnamed_data_stream, parse_stream_info, MAX_STREAMS};

#[cfg(test)]
mod tests {
    use super::*;
    use zts_core::canary::random_token;

    const TID: &str = "0123456789abcdef";

    struct BoxRoot {
        root: PathBuf,
        store: PathBuf,
    }

    /// A mock box root holding copies of app\, home\ and the box registry.
    fn mock_box() -> BoxRoot {
        let root = std::env::temp_dir().join(format!("zts-box-{}", random_token()));
        let store = root.join("drive/C/zts/S-1-5-21-1000");
        let own = store.join("apps").join(TID);
        fs::create_dir_all(own.join("app/files/bin")).unwrap();
        fs::write(own.join("app/files/bin/dropped.dll"), b"written by the game").unwrap();
        let ro = own.join("app/files/bin/readonly.dat");
        fs::write(&ro, b"ro").unwrap();
        let mut perm = fs::metadata(&ro).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&ro, perm).unwrap();
        fs::create_dir_all(own.join("home/AppData/Roaming/Game")).unwrap();
        fs::write(own.join("home/AppData/Roaming/Game/save1.dat"), b"save-token-123").unwrap();
        fs::write(root.join("RegHive"), b"\x00regf-bytes\xff").unwrap();
        BoxRoot { root, store }
    }

    fn input<'a>(b: &'a BoxRoot, auto_delete: Option<&'a str>) -> CleanupInput<'a> {
        CleanupInput { box_root: &b.root, store_in_box: &b.store, tid: TID, auto_delete, app_changes: AppChanges::Refuse }
    }

    /// One FILE_STREAM_INFO record (name UTF-16LE), `next` = the offset to the next one (0 = last).
    fn rec(name: &str, next: u32) -> Vec<u8> {
        let units: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let mut v = Vec::new();
        v.extend(next.to_le_bytes());
        v.extend((units.len() as u32).to_le_bytes());
        v.extend(0i64.to_le_bytes());
        v.extend(0i64.to_le_bytes());
        v.extend(units);
        while v.len() % 8 != 0 {
            v.push(0);
        }
        v
    }

    fn chain(names: &[&str]) -> Vec<u8> {
        let recs: Vec<Vec<u8>> = names.iter().map(|n| rec(n, 0)).collect();
        let mut out = Vec::new();
        for (i, r) in recs.iter().enumerate() {
            let mut r = r.clone();
            if i + 1 < recs.len() {
                let n = r.len() as u32;
                r[..4].copy_from_slice(&n.to_le_bytes());
            }
            out.extend(r);
        }
        out
    }

    const NOW: std::time::Duration = std::time::Duration::ZERO;

    /// Removing a title takes its whole box: saves, the installed game, read-only files and folders. What a link in the
    /// box points at stays.
    #[test]
    fn a_removed_titles_box_goes_whole_and_what_its_links_point_at_stays() {
        let sandbox = std::env::temp_dir().join(format!("zts-sandbox-{}", random_token()));
        let (own, sibling) = (sandbox.join(format!("zts_{TID}")), sandbox.join("zts_fedcba9876543210"));
        for b in [&own, &sibling] {
            fs::create_dir_all(b.join("drive/C/Games/G")).unwrap();
            fs::write(b.join("drive/C/Games/G/game.exe"), b"MZ").unwrap();
        }
        for p in [own.join("drive/C/Games/G/game.exe"), own.join("drive/C/Games/G")] {
            let mut perm = fs::metadata(&p).unwrap().permissions();
            perm.set_readonly(true);
            fs::set_permissions(&p, perm).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&sibling, own.join("drive/C/link")).unwrap();

        assert!(delete_box(&own, TID, 1, NOW).unwrap());
        assert!(!own.exists() && sibling.join("drive/C/Games/G/game.exe").exists());
        assert!(!delete_box(&own, TID, 1, NOW).unwrap(), "a title that never ran has no box");
        // Never another title's box, and never a box root that is itself a link.
        assert!(delete_box(&sibling, TID, 1, NOW).is_err() && delete_box(&sandbox, "", 1, NOW).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&sibling, &own).unwrap();
            assert!(delete_box(&own, TID, 1, NOW).is_err());
        }
        assert!(sibling.join("drive/C/Games/G/game.exe").exists());
        fs::remove_dir_all(&sandbox).unwrap();
    }

    #[test]
    fn a_probe_file_may_carry_only_its_unnamed_data_stream() {
        let ok = |b: &[u8]| parse_stream_info(b).and_then(|n| only_the_unnamed_data_stream(&n));
        assert_eq!(ok(&[]), Ok(()), "no record at all");
        assert_eq!(ok(&chain(&["::$DATA"])), Ok(()));
        assert_eq!(ok(&chain(&["::$data"])), Ok(()), "case does not matter");
        let e = ok(&chain(&["::$DATA", ":secret:$DATA"])).unwrap_err();
        assert!(e.contains("alternate data streams") && e.contains(":secret:$DATA"), "{e}");
        assert!(ok(&chain(&[":secret:$DATA"])).is_err(), "a named stream alone");
        assert!(ok(&chain(&["::$DATA", "::$DATA"])).unwrap_err().contains("twice"));
        assert!(ok(&chain(&["::$DATA", ":a:$DATA", ":b:$DATA"])).unwrap_err().contains(":a:$DATA, :b:$DATA"));
        // The records are read, not guessed at: names come out in order.
        assert_eq!(parse_stream_info(&chain(&["::$DATA", ":x:$DATA"])).unwrap(), ["::$DATA", ":x:$DATA"]);
    }

    #[test]
    fn a_stream_buffer_that_does_not_hold_together_is_an_error_never_no_streams() {
        let good = chain(&["::$DATA", ":x:$DATA"]);
        // Cut off in the header, in the name, and in the second record.
        for cut in [3usize, 10, 26, good.len() - 6] {
            assert!(parse_stream_info(&good[..cut]).is_err(), "cut at {cut}");
        }
        // A name that runs past the buffer; an odd name length; a chain that does not move forward or loops;
        // a next offset past the end; a misaligned one.
        let mut v = rec("::$DATA", 0);
        v[4..8].copy_from_slice(&1000u32.to_le_bytes());
        assert!(parse_stream_info(&v).unwrap_err().contains("outside the buffer"));
        let mut v = rec("::$DATA", 0);
        v[4..8].copy_from_slice(&13u32.to_le_bytes());
        assert!(parse_stream_info(&v).unwrap_err().contains("odd length"));
        let mut v = rec("::$DATA", 0);
        v[..4].copy_from_slice(&8u32.to_le_bytes());
        assert!(parse_stream_info(&v).unwrap_err().contains("overlaps"));
        let mut v = rec("::$DATA", 0);
        let l = v.len() as u32;
        v[..4].copy_from_slice(&(l + 4).to_le_bytes());
        assert!(parse_stream_info(&v).unwrap_err().contains("misaligned"));
        let mut v = rec("::$DATA", 0);
        let l = v.len() as u32;
        v[..4].copy_from_slice(&(l + 64).to_le_bytes());
        assert!(parse_stream_info(&v).is_err(), "a next offset past the end");
        // A name that is not UTF-16.
        let mut v = rec("ab", 0);
        v[24..26].copy_from_slice(&0xD800u16.to_le_bytes());
        assert!(parse_stream_info(&v).unwrap_err().contains("not valid UTF-16"));
        // Too many records are refused instead of read forever.
        let many: Vec<&str> = std::iter::repeat_n(":s:$DATA", MAX_STREAMS + 1).collect();
        assert!(parse_stream_info(&chain(&many)).unwrap_err().contains("more than"));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_above_the_app_copy_refuses_and_deletes_nothing() {
        // The box replaced a folder on the way to app\ with a link to a host
        // folder that also has an app\: the host must not be touched.
        for at in ["drive", "drive/C/zts", "drive/C/zts/S-1-5-21-1000/apps", "drive/C/zts/S-1-5-21-1000/apps/0123456789abcdef"] {
            let b = mock_box();
            let victim = b.root.with_extension("victim");
            let target = victim.join(at.replace('/', "_"));
            // Same shape below the link as the real path, ending in app\.
            let rel_below = Path::new("drive/C/zts/S-1-5-21-1000/apps/0123456789abcdef/app").strip_prefix(at).unwrap().to_path_buf();
            fs::create_dir_all(target.join(&rel_below).join("files")).unwrap();
            fs::write(target.join(&rel_below).join("files/host.txt"), b"host").unwrap();
            let link = b.root.join(at);
            make_writable(&b.root);
            fs::remove_dir_all(&link).unwrap();
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let e = prelaunch_cleanup(&input(&b, Some("n"))).unwrap_err();
            assert!(e.to_string().contains("link"), "{at}: {e}");
            assert_eq!(fs::read(target.join(&rel_below).join("files/host.txt")).unwrap(), b"host", "{at}");
            fs::remove_dir_all(&b.root).unwrap();
            fs::remove_dir_all(&victim).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_app_copy_refuses_instead_of_counting_as_absent() {
        use std::os::unix::fs::PermissionsExt;
        let b = mock_box();
        let own = b.store.join("apps").join(TID);
        fs::set_permissions(&own, fs::Permissions::from_mode(0o000)).unwrap();
        let r = prelaunch_cleanup(&input(&b, Some("n")));
        fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).unwrap();
        if nix_is_root() {
            return; // root ignores the permission bits
        }
        assert!(r.is_err(), "{r:?}");
        assert!(own.join("app/files/bin/dropped.dll").exists());
        make_writable(&b.root);
        fs::remove_dir_all(&b.root).unwrap();
    }

    #[cfg(unix)]
    fn nix_is_root() -> bool {
        fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0).unwrap_or(false)
    }

    #[test]
    fn deletes_only_the_app_copy() {
        let b = mock_box();
        let own = b.store.join("apps").join(TID);
        let r = prelaunch_cleanup(&input(&b, Some("n"))).unwrap();
        assert_eq!(r.deleted.as_deref(), Some(own.join("app").as_path()));
        assert!(r.entries_deleted >= 3);
        assert!(!own.join("app").exists());
        assert_eq!(fs::read(own.join("home/AppData/Roaming/Game/save1.dat")).unwrap(), b"save-token-123");
        assert_eq!(fs::read(b.root.join("RegHive")).unwrap(), b"\x00regf-bytes\xff");
        // A second launch with nothing to delete is fine.
        assert_eq!(prelaunch_cleanup(&input(&b, Some("N"))).unwrap().deleted, None);
        fs::remove_dir_all(&b.root).unwrap();
    }

    /// Saves next to the program stay; the checks for links and leaked copies stay too.
    #[test]
    fn what_a_title_changed_in_its_own_folder_stays() {
        let b = mock_box();
        let keep = |b: &BoxRoot| prelaunch_cleanup(&CleanupInput { app_changes: AppChanges::Keep, ..input(b, Some("n")) });
        assert_eq!(keep(&b).unwrap().deleted, None);
        assert!(b.store.join("apps").join(TID).join("app/files/bin/dropped.dll").exists());
        fs::create_dir_all(b.store.join("private")).unwrap();
        assert!(keep(&b).unwrap_err().to_string().contains("copies of closed store paths"));
        make_writable(&b.root);
        fs::remove_dir_all(&b.root).unwrap();
    }

    #[test]
    fn leaked_copies_refuse_the_launch_and_delete_nothing() {
        for leak in ["private/state/alerts.jsonl", "apps/fedcba9876543210/home/x.sav", "notes.txt"] {
            let b = mock_box();
            let p = b.store.join(leak);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, b"leak").unwrap();
            let e = prelaunch_cleanup(&input(&b, Some("n"))).unwrap_err();
            assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE, "{leak}");
            assert!(b.store.join("apps").join(TID).join("app/files/bin/dropped.dll").exists(), "{leak}: nothing deleted");
            assert!(p.exists());
            make_writable(&b.root);
            fs::remove_dir_all(&b.root).unwrap();
        }
    }

    #[test]
    fn auto_delete_on_or_unknown_refuses() {
        for ad in [Some("y"), Some(""), None] {
            let b = mock_box();
            let e = prelaunch_cleanup(&input(&b, ad)).unwrap_err();
            assert_eq!(e.exit_code(), zts_core::EX_UNAVAILABLE);
            assert!(e.to_string().contains("AutoDelete"));
            make_writable(&b.root);
            fs::remove_dir_all(&b.root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_in_the_app_copy_are_removed_not_followed() {
        let b = mock_box();
        let outside = b.root.join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, b.store.join("apps").join(TID).join("app/link")).unwrap();
        prelaunch_cleanup(&input(&b, Some("n"))).unwrap();
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep");
        fs::remove_dir_all(&b.root).unwrap();
    }

    /// An older build's decoy of the program's own store that the program opened for writing leaves a copy in the
    /// box's `home\`. It is taken back, byte for byte only: a real save beside it, a copy the program has changed,
    /// and a link planted on the way (a file elsewhere that looks like a decoy) are all left alone.
    #[test]
    fn a_box_copy_of_an_old_own_decoy_is_taken_back_and_nothing_else() {
        use zts_core::canary::{CanaryCatalog, CanaryScope};
        let cat = CanaryCatalog::standard();
        let own = cat.own_decoys("Telegram.exe");
        assert_eq!(own.len(), 2, "key_datas and map0");
        let b = mock_box();
        let home = b.store.join("apps").join(TID).join("home");
        // What the host would have planted, copied into the box: one still exactly ours, one the program rewrote.
        let planted = cat.plant_private_home(&home, "tok").unwrap();
        let key = planted.iter().find(|c| c.id == "telegram-ph").unwrap().path.clone();
        let map = planted.iter().find(|c| c.id == "telegram-map-ph").unwrap().path.clone();
        fs::write(&map, b"TDF$\x01real session map").unwrap();
        let save = home.join("AppData/Roaming/Game/save1.dat");

        let gone = retire_decoy_copies(&input(&b, Some("n")), &own).unwrap();
        assert_eq!(gone, vec![key.clone()]);
        assert!(!key.exists(), "our copy is gone");
        assert!(map.exists() && fs::read(&map).unwrap().starts_with(b"TDF$"), "the program's own data stays");
        assert_eq!(fs::read(&save).unwrap(), b"save-token-123", "so does every save");
        // Nothing to do (and nothing to fail) when the copies are not there.
        assert!(retire_decoy_copies(&input(&b, Some("n")), &own).unwrap().is_empty());
        // The other programs' decoys are not in `own`, so they would never be touched.
        assert!(!own.iter().any(|s| s.scope != CanaryScope::PrivateHome || s.id.starts_with("chrome")));
        fs::remove_dir_all(&b.root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_on_the_way_to_a_box_copy_refuses_and_deletes_nothing() {
        use zts_core::canary::CanaryCatalog;
        let cat = CanaryCatalog::standard();
        let own = cat.own_decoys("telegram.exe");
        let b = mock_box();
        let home = b.store.join("apps").join(TID).join("home");
        // The box makes `...\AppData\Roaming\Telegram Desktop` a link to a folder holding an exact decoy.
        let outside = b.root.join("elsewhere");
        let decoy_there = cat.plant_private_home(&outside, "tok").unwrap().into_iter().find(|c| c.id == "telegram-ph").unwrap();
        fs::create_dir_all(home.join("AppData/Roaming")).unwrap();
        std::os::unix::fs::symlink(outside.join("AppData/Roaming/Telegram Desktop"), home.join("AppData/Roaming/Telegram Desktop")).unwrap();
        let e = retire_decoy_copies(&input(&b, Some("n")), &own).unwrap_err().to_string();
        assert!(e.contains("link"), "{e}");
        assert!(decoy_there.path.exists(), "nothing behind the link was deleted");
        fs::remove_dir_all(&b.root).unwrap();
    }

    fn make_writable(p: &Path) {
        if let Ok(m) = fs::symlink_metadata(p) {
            if m.is_dir() {
                for e in fs::read_dir(p).unwrap().flatten() {
                    make_writable(&e.path());
                }
            } else if m.is_file() {
                let mut perm = m.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perm.set_readonly(false);
                let _ = fs::set_permissions(p, perm);
            }
        }
    }
}
