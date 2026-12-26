//! The Windows store: root ownership checks and the store audit.

use std::fs;
use std::path::Path;

use zts_core::store::{is_title_id, Store, WIN_APPS, WIN_APP_ENTRIES, WIN_PRIVATE, WIN_TITLE_ENTRIES, WIN_UNPACKED};
use zts_core::{Result, ZtsError};

use crate::host::{Ace, HostFs, HostInfo, SecurityInfo, SID_ADMINISTRATORS, SID_CREATOR_OWNER, SID_SYSTEM};

/// `INHERIT_ONLY_ACE`: the entry only reaches children, not the object itself.
const INHERIT_ONLY: u8 = 0x08;

/// What is wrong with an access list zts relies on: grants to anyone but the
/// user, SYSTEM and Administrators (inherit-only entries included, they reach
/// the children), `CREATOR OWNER` other than inherit-only, a NULL list, or an
/// entry type zts does not check. Deny entries only take access away.
fn dacl_problems(host: &HostInfo, dacl: &Option<Vec<Ace>>) -> Vec<String> {
    let Some(dacl) = dacl else {
        return vec!["a NULL access list (everyone has full access)".into()];
    };
    let mut bad = Vec::new();
    for ace in dacl {
        match ace {
            Ace::Deny { .. } => {}
            Ace::Allow { sid, flags, .. } if sid == SID_CREATOR_OWNER && flags & INHERIT_ONLY != 0 => {}
            Ace::Allow { sid, .. } if [host.sid.as_str(), SID_SYSTEM, SID_ADMINISTRATORS].contains(&sid.as_str()) => {}
            Ace::Allow { sid, mask, flags } => bad.push(format!("a grant to {sid} (access mask {mask:#x}, flags {flags:#x})")),
            Ace::Other(t) => bad.push(format!("an entry of type {t} zts does not check")),
        }
    }
    bad
}

/// The root must be owned by the user or Administrators and have a protected
/// access list, so another user cannot have created it first, and that list
/// may grant access only to the user, SYSTEM and Administrators (protection
/// only stops inheritance; it says nothing about explicit grants). Then every
/// object under `private\` is checked the same way: an object keeps
/// its own explicit entries whatever the root says.
pub fn check_root_security(host: &HostInfo, fs: &dyn HostFs, store_root: &str) -> Result<()> {
    check_root_security_only(host, fs, store_root)?;
    check_private_security(host, fs, store_root, Private::Strict)
}

/// What a read-only command (`zts run --dry-run`, `zts doctor`) checks: the
/// same as [`secure_store`], except that objects under `private\` which
/// `secure_store` would repair (they inherit, or grant Administrators) are
/// accepted as they are, and nothing is ever changed. Foreign grants, owners,
/// NULL lists and links still refuse.
pub fn check_store_read_only(host: &HostInfo, fs: &dyn HostFs, store_root: &str) -> Result<()> {
    check_root_security_only(host, fs, store_root)?;
    check_private_security(host, fs, store_root, Private::Pending)
}

/// Whether `path` is the store's `private\` folder or inside it (what the
/// creation hook protects; everything else is created the ordinary way).
pub fn is_private_path(store_root: &str, path: &str) -> bool {
    crate::winpath::within(&crate::winpath::norm(&path.replace('/', "\\")), &crate::winpath::join(store_root, WIN_PRIVATE))
}

/// What a command may do to the store when it opens it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreAccess {
    /// Changes nothing (`zts run --dry-run`, `zts doctor`): [`check_store_read_only`].
    ReadOnly,
    /// May repair permissions: [`secure_store`].
    Mutating,
}

/// Open-time check for `access`.
pub fn check_store(host: &HostInfo, fs: &dyn HostFs, store_root: &str, access: StoreAccess) -> Result<()> {
    match access {
        StoreAccess::ReadOnly => check_store_read_only(host, fs, store_root),
        StoreAccess::Mutating => secure_store(host, fs, store_root),
    }
}

/// How `check_private_security` treats an object that only lacks the private access list.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Private {
    /// A problem.
    Strict,
    /// Fine (a later `secure_store` repairs it); nothing is changed.
    Pending,
    /// Repair it, then check it again completely.
    Fix,
}

pub(crate) fn check_root_security_only(host: &HostInfo, fs: &dyn HostFs, store_root: &str) -> Result<()> {
    let sec = fs.security(store_root).map_err(|e| {
        ZtsError::Unsupported(format!(
            "store root {store_root}: {e}; the zts installer creates it"
        ))
    })?;
    if sec.owner_sid != host.sid && sec.owner_sid != SID_ADMINISTRATORS {
        return Err(ZtsError::Unsupported(format!(
            "store root {store_root} has owner {}, not you ({}) or Administrators; refusing to use a folder someone else created",
            sec.owner_sid, host.sid
        )));
    }
    if !sec.dacl_protected {
        return Err(ZtsError::Unsupported(format!(
            "store root {store_root} does not have a protected access list (it inherits permissions); run the zts installer again"
        )));
    }
    let bad = dacl_problems(host, &sec.dacl);
    if !bad.is_empty() {
        return Err(ZtsError::Unsupported(format!(
            "store root {store_root} has an access list with {}; only you, SYSTEM and Administrators may have access — run the zts installer again",
            bad.join(", ")
        )));
    }
    Ok(())
}

/// [`check_root_security`], after giving every clean object under `private\`
/// that is not yet protected (it inherits, or grants Administrators) the required
/// access list: protected, full access for the user and SYSTEM only. A foreign grant
/// or owner is never "fixed": it refuses, and the object is left as found.
/// Run when the store is opened and before each launch (not for a dry run).
pub fn secure_store(host: &HostInfo, fs: &dyn HostFs, store_root: &str) -> Result<()> {
    check_root_security_only(host, fs, store_root)?;
    check_private_security(host, fs, store_root, Private::Fix)
}

/// How many objects under `private\` the check looks at before refusing.
const PRIVATE_BUDGET: usize = 10_000;

/// What keeps an object under `private\` from the private access list (protected,
/// grants to the user and SYSTEM only) that `secure_store` may set: the list
/// is inherited, or it also grants Administrators or CREATOR OWNER. Anything
/// worse is a [`dacl_problems`] problem and is never fixed.
fn not_yet_private(host: &HostInfo, sec: &SecurityInfo) -> Vec<String> {
    let mut v = Vec::new();
    if !sec.dacl_protected {
        v.push("its access list is not protected (it inherits from above)".to_string());
    }
    for ace in sec.dacl.iter().flatten() {
        if let Ace::Allow { sid, .. } = ace {
            if sid != &host.sid && sid != SID_SYSTEM {
                v.push(format!("it also grants {sid}{}", if sid == SID_ADMINISTRATORS { " (Administrators)" } else { "" }));
            }
        }
    }
    v
}

/// Every object under `<store>\private` (the folder included): owned by the
/// user, SYSTEM or Administrators, not a link, and with the private access list
/// (protected, the user and SYSTEM only). In `Fix` mode a clean object that
/// does not have that list yet gets it first.
fn check_private_security(host: &HostInfo, fs: &dyn HostFs, store_root: &str, mode: Private) -> Result<()> {
    let private = crate::winpath::join(store_root, WIN_PRIVATE);
    match fs.stat(&private) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(ZtsError::io(format!("checking {private}"), e)),
        Ok(_) => {}
    }
    let mut bad: Vec<String> = Vec::new();
    // Owner and access-list problems that are never repaired (anyone else's
    // grant, a foreign owner, a NULL list).
    let hard = |sec: &SecurityInfo| -> Vec<String> {
        let mut v = Vec::new();
        if ![host.sid.as_str(), SID_SYSTEM, SID_ADMINISTRATORS].contains(&sec.owner_sid.as_str()) {
            v.push(format!("owner {} (an owner can change the access list)", sec.owner_sid));
        }
        v.extend(dacl_problems(host, &sec.dacl));
        v
    };
    // An entry the listing showed may be gone by the time it is looked at: another zts process (a concurrent
    // `zts kill`, a launch) renames an atomic write's `.tmp-*` into place or removes a helper journal entry
    // while this walk runs. Such an entry is skipped, but only when the call that failed said NotFound AND a
    // fresh look agrees that nothing is there now; an entry that is still there (its list unreadable, access
    // denied, anything else) is a problem as before.
    let vanished = |p: &str, e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound && fs.stat(p).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    let check = |p: &str, is_dir: bool, bad: &mut Vec<String>| {
        let sec = match fs.security(p) {
            Err(e) if vanished(p, &e) => return,
            Err(e) => return bad.push(format!("{p}: cannot read its access list ({e})")),
            Ok(s) => s,
        };
        let h = hard(&sec);
        if !h.is_empty() {
            return bad.extend(h.into_iter().map(|b| format!("{p}: {b}")));
        }
        let soft = not_yet_private(host, &sec);
        if soft.is_empty() || mode == Private::Pending {
            return;
        }
        if mode == Private::Strict {
            return bad.extend(soft.into_iter().map(|b| format!("{p}: {b}")));
        }
        match fs.protect_private(p, &host.sid, is_dir) {
            Err(e) if vanished(p, &e) => return,
            Err(e) => return bad.push(format!("{p}: cannot set its protected access list ({e})")),
            Ok(()) => {}
        }
        // Read it back and run every check again: the repair is only believed
        // if the object now passes all of them (owner, grants, NULL list,
        // protection) and is still not a link.
        match (fs.stat(p), fs.security(p)) {
            (Ok(e), _) if e.reparse => bad.push(format!("{p}: became a link or other reparse point while its list was being set")),
            (Ok(_), Ok(after)) => {
                let again: Vec<String> = hard(&after).into_iter().chain(not_yet_private(host, &after)).collect();
                bad.extend(again.into_iter().map(|b| format!("{p}: after setting its list, {b}")));
            }
            (Err(e), _) | (_, Err(e)) if vanished(p, &e) => {}
            (Err(e), _) | (_, Err(e)) => bad.push(format!("{p}: cannot re-read it after setting its list ({e})")),
        }
    };
    let mut seen = 0usize;
    let mut stack = vec![private.clone()];
    while let Some(d) = stack.pop() {
        match fs.stat(&d) {
            Ok(e) if e.reparse => {
                bad.push(format!("{d} is a link or other reparse point"));
                continue;
            }
            Ok(_) => check(&d, true, &mut bad),
            // A folder found by the listing that is gone now (the `private\` folder itself was confirmed above).
            Err(e) if d != private && vanished(&d, &e) => continue,
            Err(e) => {
                bad.push(format!("{d}: {e}"));
                continue;
            }
        }
        let entries = match fs.list_dir(&d) {
            Ok(v) => v,
            // A listing that says NotFound is not an empty folder: it is skipped only when a fresh stat agrees that the
            // folder is gone (a concurrent zts removed it after its check). One that is still there was not looked
            // into, so it is refused; `private\` itself is never skipped.
            Err(e) if d != private && vanished(&d, &e) => continue,
            Err(e) => {
                bad.push(format!("{d}: cannot list it ({e})"));
                continue;
            }
        };
        for e in entries {
            seen += 1;
            if seen > PRIVATE_BUDGET {
                return Err(ZtsError::Unsupported(format!("{private} holds more than {PRIVATE_BUDGET} entries; refusing to use a store that cannot be checked")));
            }
            let p = crate::winpath::join(&d, &e.name);
            if e.is_dir || e.reparse {
                stack.push(p);
                continue;
            }
            check(&p, false, &mut bad);
            // The listing said "file", but the path may have become a folder (deleted and re-created) before or while
            // it was checked: as a file, its contents would never be looked at. A fresh look AFTER the check decides;
            // a folder (or a link) is walked as a folder (checked again there, and listed). A later swap is a folder
            // that appeared after the walk passed by, like any folder created after its parent was listed.
            if fs.stat(&p).is_ok_and(|x| x.is_dir || x.reparse) {
                stack.push(p);
            }
        }
    }
    if !bad.is_empty() {
        return Err(ZtsError::Unsupported(format!(
            "private store files must have a protected access list for you and SYSTEM only: {}; reset their permissions",
            bad.join("; ")
        )));
    }
    Ok(())
}

/// Every problem with the store's structure (empty = ok): the top level holds
/// only `private\`, `apps\` and `unpacked\` (archives that are taken apart), every `apps\` folder is a known title id, each
/// title folder holds only `app\{files,mods}` and `home\`, and no title name
/// appears in a structural path.
pub fn audit_store(store: &Store) -> Result<Vec<String>> {
    let root = store.windows_root().ok_or_else(|| ZtsError::Usage("not a Windows-layout store".into()))?;
    let mut p = Vec::new();
    for n in names(root)? {
        if n != WIN_PRIVATE && n != WIN_APPS && !(n == WIN_UNPACKED && root.join(&n).is_dir()) {
            p.push(format!("unexpected entry {n:?} at the top of the store {}", root.display()));
        }
    }
    let map = store.title_map()?;
    let apps = root.join(WIN_APPS);
    if !apps.exists() {
        return Ok(p);
    }
    for tid in names(&apps)? {
        let dir = apps.join(&tid);
        if map.contains_key(&tid) {
            p.push(format!("apps\\{tid} carries a title name instead of a title id"));
            continue;
        }
        if !is_title_id(&tid) || !map.values().any(|t| *t == tid) || !dir.is_dir() {
            p.push(format!("apps\\{tid} is not a title in private\\titles"));
            continue;
        }
        for n in names(&dir)? {
            if !WIN_TITLE_ENTRIES.contains(&n.as_str()) {
                p.push(format!("unexpected entry apps\\{tid}\\{n}"));
            }
        }
        let app = dir.join("app");
        if app.is_dir() {
            for n in names(&app)? {
                if !WIN_APP_ENTRIES.contains(&n.as_str()) {
                    p.push(format!("unexpected entry apps\\{tid}\\app\\{n}"));
                }
            }
        }
    }
    Ok(p)
}

/// [`audit_store`] for `zts doctor`, which may look while `zts add` is still copying into a folder it registers last
/// (or a remove is half done): `None` then, because nothing in it can be judged yet. Problems found with nobody
/// changing the store are real. The launch gate does not use this: it holds the store's lock already.
pub fn audit_at_rest(store: &Store) -> Result<Option<Vec<String>>> {
    match audit_store(store) {
        Ok(p) if p.is_empty() => Ok(Some(p)),
        _ => match store.lock_for_look()? {
            Some(_lock) => audit_store(store).map(Some),
            None => Ok(None),
        },
    }
}

fn names(dir: &Path) -> Result<Vec<String>> {
    let rd = fs::read_dir(dir).map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
    let mut v = Vec::new();
    for e in rd {
        let e = e.map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
        v.push(e.file_name().to_string_lossy().into_owned());
    }
    v.sort();
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boxcfg::tests::{host, mock_fs, SID};
    use crate::host::{Ace, SecurityInfo, SID_CREATOR_OWNER};
    use zts_core::canary::random_token;
    use zts_core::profile::AppKind;

    fn store() -> (std::path::PathBuf, Store) {
        let root = std::env::temp_dir().join(format!("zts-layout-{}", random_token()));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("Game.exe"), b"MZ").unwrap();
        let st = Store::windows(&root.join("store"));
        st.add_app("alpha", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        st.add_app("beta", &src, Some("Game.exe"), AppKind::Windows).unwrap();
        (root, st)
    }

    #[test]
    fn clean_store_passes() {
        let (root, st) = store();
        assert!(audit_store(&st).unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unexpected_top_level_entry_is_refused() {
        let (root, st) = store();
        fs::write(root.join("store/notes.txt"), b"x").unwrap();
        let p = audit_store(&st).unwrap();
        assert!(p.iter().any(|m| m.contains("notes.txt")), "{p:?}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_folder_where_archives_are_taken_apart_belongs_to_the_store() {
        let (root, st) = store();
        fs::write(root.join("store/unpacked"), b"x").unwrap();
        assert_eq!(audit_store(&st).unwrap().len(), 1, "a file is none");
        fs::remove_file(root.join("store/unpacked")).unwrap();
        fs::create_dir_all(st.unpacked_dir().join("ab12/new")).unwrap();
        assert!(audit_store(&st).unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apps_folder_not_in_title_map_is_refused() {
        let (root, st) = store();
        fs::create_dir_all(root.join("store/apps/0000000000000000/home")).unwrap();
        let p = audit_store(&st).unwrap();
        assert!(p.iter().any(|m| m.contains("0000000000000000")), "{p:?}");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn title_name_in_a_path_under_apps_is_refused() {
        let (root, st) = store();
        fs::create_dir_all(root.join("store/apps/alpha")).unwrap();
        let p = audit_store(&st).unwrap();
        assert!(p.iter().any(|m| m.contains("alpha")), "{p:?}");
        fs::remove_dir_all(root.join("store/apps/alpha")).unwrap();

        let tid = st.title_id("beta").unwrap();
        fs::create_dir_all(root.join(format!("store/apps/{tid}/beta-saves"))).unwrap();
        let p = audit_store(&st).unwrap();
        assert!(p.iter().any(|m| m.contains("beta-saves")), "{p:?}");
        fs::remove_dir_all(root.join(format!("store/apps/{tid}/beta-saves"))).unwrap();

        fs::create_dir_all(root.join(format!("store/apps/{tid}/app/alpha.cfg"))).unwrap();
        assert!(!audit_store(&st).unwrap().is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    /// The mock store with private access lists on the root and on every
    /// object under `private\`.
    fn secured_fs() -> crate::host::MockFs {
        let fs = mock_fs();
        let root = format!("C:\\zts\\{SID}");
        fs.set_security(&root, SecurityInfo::private_to(SID));
        for p in [format!("{root}\\private"), format!("{root}\\private\\state")] {
            fs.set_security(&p, SecurityInfo::user_and_system(SID));
        }
        fs
    }

    #[test]
    fn provisioning_gives_private_objects_a_protected_user_and_system_list() {
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let fs = secured_fs();
        let log = format!("{root}\\private\\state\\alerts.jsonl");
        fs.file(&log);
        // What a rev-4 store has: lists inherited from the root, Administrators included.
        let inherited = SecurityInfo { dacl_protected: false, ..SecurityInfo::private_to(SID) };
        for p in [format!("{root}\\private"), format!("{root}\\private\\state"), log.clone()] {
            fs.set_security(&p, inherited.clone());
        }
        let e = check_root_security(&h, &fs, &root).unwrap_err().to_string();
        assert!(e.contains("protected") && e.contains(SID_ADMINISTRATORS), "the check alone refuses: {e}");
        secure_store(&h, &fs, &root).unwrap();
        for p in [format!("{root}\\private"), format!("{root}\\private\\state"), log.clone()] {
            assert_eq!(fs.security(&p).unwrap(), SecurityInfo::user_and_system(SID), "{p}");
        }
        assert_eq!(fs.security(&root).unwrap(), SecurityInfo::private_to(SID), "the root keeps Administrators");
        check_root_security(&h, &fs, &root).unwrap();
    }

    #[test]
    fn only_paths_inside_private_are_created_with_the_protected_list() {
        let root = format!("C:\\zts\\{SID}");
        assert!(is_private_path(&root, &format!("{root}\\private")));
        assert!(is_private_path(&root, &format!("{root}\\PRIVATE\\run\\instances\\x.tmp-1")));
        assert!(is_private_path(&root, &format!("{}/private/state/alerts.jsonl", root.replace('\\', "/"))));
        for outside in [format!("{root}\\apps\\t\\app\\files\\a.exe"), format!("{root}\\privateX\\a"), root.clone(), "C:\\other\\private\\a".to_string()] {
            assert!(!is_private_path(&root, &outside), "{outside}");
        }
    }

    #[test]
    fn the_read_only_check_accepts_a_store_provisioning_would_fix_and_changes_nothing() {
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let fs = secured_fs();
        let log = format!("{root}\\private\\state\\alerts.jsonl");
        fs.file(&log);
        let inherited = SecurityInfo { dacl_protected: false, ..SecurityInfo::private_to(SID) };
        for p in [format!("{root}\\private"), format!("{root}\\private\\state"), log.clone()] {
            fs.set_security(&p, inherited.clone());
        }
        check_store_read_only(&h, &fs, &root).unwrap();
        for p in [format!("{root}\\private"), format!("{root}\\private\\state"), log.clone()] {
            assert_eq!(fs.security(&p).unwrap(), inherited, "{p} is untouched");
        }
        // Real problems still refuse, read-only or not.
        let mut grant = inherited.clone();
        grant.dacl.as_mut().unwrap().push(Ace::Allow { sid: "S-1-5-32-545".into(), mask: 0x0012_0089, flags: 0 });
        fs.set_security(&log, grant);
        assert!(check_store_read_only(&h, &fs, &root).unwrap_err().to_string().contains("S-1-5-32-545"));
        fs.set_security(&log, SecurityInfo { dacl: None, ..inherited });
        assert!(check_store_read_only(&h, &fs, &root).unwrap_err().to_string().contains("NULL"));
    }

    #[test]
    fn the_reread_after_a_repair_enforces_every_check() {
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let state = format!("{root}\\private\\state");
        let inherited = SecurityInfo { dacl_protected: false, ..SecurityInfo::user_and_system(SID) };
        let mut extra = SecurityInfo::user_and_system(SID);
        extra.dacl.as_mut().unwrap().push(Ace::Allow { sid: "S-1-5-32-545".into(), mask: 0x0012_0089, flags: 0 });
        let cases = [
            (SecurityInfo { dacl: None, ..SecurityInfo::user_and_system(SID) }, "NULL"),
            (SecurityInfo { owner_sid: "S-1-5-21-666".into(), ..SecurityInfo::user_and_system(SID) }, "owner"),
            (extra, "S-1-5-32-545"),
            (inherited.clone(), "protected"),
        ];
        for (result, want) in cases {
            let fs = secured_fs();
            fs.set_security(&state, inherited.clone());
            *fs.protect_result.lock().unwrap() = Some(result);
            let e = secure_store(&h, &fs, &root).unwrap_err().to_string();
            assert!(e.contains("after setting its list") && e.contains(want) && e.contains("state"), "{want}: {e}");
        }
        // A list that did not come out as a link-free, clean one is not believed even when it reads back fine.
        let fs = secured_fs();
        fs.set_security(&state, inherited);
        secure_store(&h, &fs, &root).unwrap();
    }

    #[test]
    fn provisioning_never_papers_over_a_foreign_grant_or_owner() {
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let fs = secured_fs();
        let log = format!("{root}\\private\\state\\alerts.jsonl");
        let mut grant = SecurityInfo { dacl_protected: false, ..SecurityInfo::user_and_system(SID) };
        grant.dacl.as_mut().unwrap().push(Ace::Allow { sid: "S-1-5-32-545".into(), mask: 0x0012_0089, flags: 0 });
        fs.file(&log).set_security(&log, grant.clone());
        let e = secure_store(&h, &fs, &root).unwrap_err().to_string();
        assert!(e.contains("S-1-5-32-545"), "{e}");
        assert_eq!(fs.security(&log).unwrap(), grant, "left as found, for investigation");
        let other = SecurityInfo { owner_sid: "S-1-5-21-666".into(), ..SecurityInfo::user_and_system(SID) };
        fs.set_security(&log, other.clone());
        assert!(secure_store(&h, &fs, &root).unwrap_err().to_string().contains("owner"));
        assert_eq!(fs.security(&log).unwrap(), other);
    }

    #[test]
    fn a_list_that_cannot_be_set_refuses() {
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let fs = secured_fs();
        fs.set_security(&format!("{root}\\private\\state"), SecurityInfo::private_to(SID));
        fs.fail_protect.store(true, std::sync::atomic::Ordering::SeqCst);
        let e = secure_store(&h, &fs, &root).unwrap_err().to_string();
        assert!(e.contains("state"), "{e}");
    }

    #[test]
    fn private_descendants_must_not_grant_other_users() {
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let state = format!("{root}\\private\\state");
        let log = format!("{state}\\alerts.jsonl");
        let fs = secured_fs();
        fs.file(&log).set_security(&log, SecurityInfo::user_and_system(SID));
        assert!(check_root_security(&h, &fs, &root).is_ok());

        // An explicit grant on a file below a good root (it keeps its own entries).
        let mut grant = SecurityInfo::user_and_system(SID);
        grant.dacl_protected = false;
        grant.dacl.as_mut().unwrap().push(Ace::Allow { sid: "S-1-5-32-545".into(), mask: 0x0012_0089, flags: 0 });
        fs.set_security(&log, grant);
        let e = check_root_security(&h, &fs, &root).unwrap_err().to_string();
        assert!(e.contains("alerts.jsonl") && e.contains("S-1-5-32-545"), "{e}");

        // Another owner (it could rewrite the list), and a NULL list.
        fs.set_security(&log, SecurityInfo { owner_sid: "S-1-5-21-666".into(), ..SecurityInfo::user_and_system(SID) });
        let e = check_root_security(&h, &fs, &root).unwrap_err().to_string();
        assert!(e.contains("alerts.jsonl") && e.contains("owner"), "{e}");
        fs.set_security(&log, SecurityInfo { dacl: None, ..SecurityInfo::user_and_system(SID) });
        assert!(check_root_security(&h, &fs, &root).unwrap_err().to_string().contains("NULL"));
        fs.set_security(&log, SecurityInfo::user_and_system(SID));

        // A folder whose list cannot be read, and a link inside private\.
        fs.dir(&format!("{state}\\nolist"));
        assert!(check_root_security(&h, &fs, &root).unwrap_err().to_string().contains("nolist"));
        fs.remove(&format!("{state}\\nolist"));
        fs.reparse_dir(&format!("{root}\\private\\run"));
        assert!(check_root_security(&h, &fs, &root).unwrap_err().to_string().contains("reparse"));
    }

    /// `inner` plus entries that the folder listing still shows but that are gone by the time they are looked
    /// at (an atomic write's `.tmp-*` renamed into place, a helper journal entry removed by `done()`).
    struct Vanishing<'a> {
        inner: &'a crate::host::MockFs,
        /// (folder, name, is_dir)
        phantoms: Vec<(String, String, bool)>,
        /// Folders whose listing says NotFound although they are still there.
        unlistable: Vec<String>,
        /// Folders that are there until they are listed: the listing says NotFound and they are gone from then on.
        gone_when_listed: std::sync::Mutex<Vec<(String, bool)>>,
        /// Entries the listing reports as regular files although they are folders by the time they are looked at
        /// (a file replaced by a folder between the listing and the check).
        listed_as_file: Vec<String>,
        /// Of `listed_as_file`: those that also `stat` as a file until their access list has been read once (the swap
        /// happens between the walk's first look and the check).
        file_until_checked: std::sync::Mutex<Vec<(String, bool)>>,
    }

    impl Vanishing<'_> {
        fn is_phantom(&self, path: &str) -> bool {
            self.phantoms.iter().any(|(d, n, _)| crate::winpath::eq(&crate::winpath::join(d, n), path))
                || self.gone_when_listed.lock().unwrap().iter().any(|(d, gone)| *gone && crate::winpath::eq(d, path))
        }
        fn gone(path: &str) -> std::io::Error {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("{path}: The system cannot find the file specified. (os error 2)"))
        }
    }

    impl HostFs for Vanishing<'_> {
        fn list_dir(&self, path: &str) -> std::io::Result<Vec<crate::host::Entry>> {
            if self.is_phantom(path) || self.unlistable.iter().any(|d| crate::winpath::eq(d, path)) {
                return Err(Self::gone(path));
            }
            if let Some(e) = self.gone_when_listed.lock().unwrap().iter_mut().find(|(d, _)| crate::winpath::eq(d, path)) {
                e.1 = true;
                return Err(Self::gone(path));
            }
            let mut v = self.inner.list_dir(path)?;
            for e in v.iter_mut() {
                if self.listed_as_file.iter().any(|f| crate::winpath::eq(&crate::winpath::join(path, &e.name), f)) {
                    e.is_dir = false;
                }
            }
            for (d, n, is_dir) in &self.phantoms {
                if crate::winpath::eq(d, path) {
                    v.push(crate::host::Entry { name: n.clone(), is_dir: *is_dir, reparse: false });
                }
            }
            Ok(v)
        }
        fn stat(&self, path: &str) -> std::io::Result<crate::host::Entry> {
            if self.is_phantom(path) {
                return Err(Self::gone(path));
            }
            let mut e = self.inner.stat(path)?;
            if self.file_until_checked.lock().unwrap().iter().any(|(p, checked)| !*checked && crate::winpath::eq(p, path)) {
                e.is_dir = false;
            }
            Ok(e)
        }
        fn security(&self, path: &str) -> std::io::Result<SecurityInfo> {
            if self.is_phantom(path) {
                return Err(Self::gone(path));
            }
            if let Some(e) = self.file_until_checked.lock().unwrap().iter_mut().find(|(p, _)| crate::winpath::eq(p, path)) {
                e.1 = true;
            }
            self.inner.security(path)
        }
        fn protect_private(&self, path: &str, sid: &str, is_dir: bool) -> std::io::Result<()> {
            if self.is_phantom(path) {
                return Err(Self::gone(path));
            }
            self.inner.protect_private(path, sid, is_dir)
        }
    }

    #[test]
    fn an_entry_that_vanishes_between_the_listing_and_its_check_is_skipped_but_nothing_else_is() {
        // Windows unit-test run on 309c15f: four concurrent `zts kill`s; one renamed its helper journal's
        // `<id>.tmp-<pid>` into place while another's store open was walking `helpers\`, whose access list read
        // then failed with "cannot find the file specified". Gone is gone: nothing is left to check there.
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let helpers = format!("{root}\\private\\titles\\demo\\helpers");
        let base = secured_fs();
        for d in [format!("{root}\\private\\titles"), format!("{root}\\private\\titles\\demo"), helpers.clone()] {
            base.dir(&d).set_security(&d, SecurityInfo::user_and_system(SID));
        }
        let fs = Vanishing {
            inner: &base,
            phantoms: vec![(helpers.clone(), "5adda9c35b7630c6.tmp-3316".into(), false), (helpers.clone(), "gone-folder".into(), true), (helpers.clone(), "6b2e.json".into(), false)],
            unlistable: Vec::new(),
            gone_when_listed: Default::default(),
            listed_as_file: Vec::new(), file_until_checked: Default::default(),
        };
        secure_store(&h, &fs, &root).unwrap();
        check_store_read_only(&h, &fs, &root).unwrap();
        check_root_security(&h, &fs, &root).unwrap();
        // A file whose access list cannot be read while the file itself is still there is refused as before, in
        // every mode: only "not found, and still not found" is skipped.
        let stuck = format!("{helpers}\\stuck.json");
        base.file(&stuck);
        for (what, r) in [("fix", secure_store(&h, &fs, &root)), ("read-only", check_store_read_only(&h, &fs, &root)), ("strict", check_root_security(&h, &fs, &root))] {
            let e = r.unwrap_err().to_string();
            assert!(e.contains("stuck.json") && e.contains("cannot read its access list"), "{what}: {e}");
        }
    }

    #[test]
    fn a_folder_whose_listing_says_not_found_is_skipped_only_if_it_is_really_gone() {
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let private = format!("{root}\\private");
        let state = format!("{private}\\state");
        let base = secured_fs();
        let helpers = format!("{private}\\titles");
        base.dir(&helpers).set_security(&helpers, SecurityInfo::user_and_system(SID));
        // Removed between its check and its listing (a concurrent zts): gone is gone.
        let fs = Vanishing { inner: &base, phantoms: Vec::new(), unlistable: Vec::new(), gone_when_listed: std::sync::Mutex::new(vec![(helpers.clone(), false)]), listed_as_file: Vec::new(), file_until_checked: Default::default() };
        secure_store(&h, &fs, &root).unwrap();
        // Still there, but its listing says NotFound: it was not checked inside, so it is refused, in every mode.
        let fs = Vanishing { inner: &base, phantoms: Vec::new(), unlistable: vec![state.clone()], gone_when_listed: Default::default(), listed_as_file: Vec::new(), file_until_checked: Default::default() };
        for (what, r) in [("fix", secure_store(&h, &fs, &root)), ("read-only", check_store_read_only(&h, &fs, &root)), ("strict", check_root_security(&h, &fs, &root))] {
            let e = r.unwrap_err().to_string();
            assert!(e.contains(&state) && e.contains("cannot list it"), "{what}: {e}");
        }
        // `private\` itself is never skipped, not even when it is really gone between its check and its listing.
        let fs = Vanishing { inner: &base, phantoms: Vec::new(), unlistable: vec![private.clone()], gone_when_listed: Default::default(), listed_as_file: Vec::new(), file_until_checked: Default::default() };
        assert!(secure_store(&h, &fs, &root).unwrap_err().to_string().contains("cannot list it"));
        let fs = Vanishing { inner: &base, phantoms: Vec::new(), unlistable: Vec::new(), gone_when_listed: std::sync::Mutex::new(vec![(private.clone(), false)]), listed_as_file: Vec::new(), file_until_checked: Default::default() };
        assert!(secure_store(&h, &fs, &root).unwrap_err().to_string().contains("cannot list it"));
    }

    #[test]
    fn a_file_replaced_by_a_folder_after_the_listing_is_walked_as_a_folder() {
        // The listing said "file", but by the time it is checked the path is a folder (deleted and re-created by
        // someone who may write there). Its own list is checked either way; what it holds must be checked too.
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let swapped = format!("{root}\\private\\state\\swapped");
        let inner = format!("{swapped}\\inner.json");
        let base = secured_fs();
        base.dir(&swapped).set_security(&swapped, SecurityInfo::user_and_system(SID));
        let mut grant = SecurityInfo::user_and_system(SID);
        grant.dacl.as_mut().unwrap().push(Ace::Allow { sid: "S-1-5-32-545".into(), mask: 0x0012_0089, flags: 0 });
        base.file(&inner).set_security(&inner, grant);
        let fs = Vanishing { inner: &base, phantoms: Vec::new(), unlistable: Vec::new(), gone_when_listed: Default::default(), listed_as_file: vec![swapped.clone()], file_until_checked: Default::default() };
        for (what, r) in [("fix", secure_store(&h, &fs, &root)), ("read-only", check_store_read_only(&h, &fs, &root)), ("strict", check_root_security(&h, &fs, &root))] {
            let e = r.unwrap_err().to_string();
            assert!(e.contains("inner.json") && e.contains("S-1-5-32-545"), "{what}: {e}");
        }
        // In fix mode the contents of a clean swapped folder are repaired too.
        let base = secured_fs();
        let inherited = SecurityInfo { dacl_protected: false, ..SecurityInfo::user_and_system(SID) };
        base.dir(&swapped).set_security(&swapped, inherited.clone());
        base.file(&inner).set_security(&inner, inherited);
        let fs = Vanishing { inner: &base, phantoms: Vec::new(), unlistable: Vec::new(), gone_when_listed: Default::default(), listed_as_file: vec![swapped.clone()], file_until_checked: Default::default() };
        secure_store(&h, &fs, &root).unwrap();
        assert_eq!(base.security(&inner).unwrap(), SecurityInfo::user_and_system(SID), "the folder's contents were checked and repaired");
    }

    #[test]
    fn a_file_that_becomes_a_folder_during_its_check_is_walked_as_a_folder() {
        // The swap lands after the walk's first look (still a file) but before or during the check: only the look
        // after the check sees the folder.
        let h = host();
        let root = format!("C:\\zts\\{SID}");
        let swapped = format!("{root}\\private\\state\\swapped");
        let inner = format!("{swapped}\\inner.json");
        let mut grant = SecurityInfo::user_and_system(SID);
        grant.dacl.as_mut().unwrap().push(Ace::Allow { sid: "S-1-5-32-545".into(), mask: 0x0012_0089, flags: 0 });
        type Run = fn(&HostInfo, &dyn HostFs, &str) -> Result<()>;
        let modes: [(&str, Run); 3] = [("fix", secure_store), ("read-only", check_store_read_only), ("strict", check_root_security)];
        for (what, run) in modes {
            let base = secured_fs();
            base.dir(&swapped).set_security(&swapped, SecurityInfo::user_and_system(SID));
            base.file(&inner).set_security(&inner, grant.clone());
            let fs = Vanishing {
                inner: &base,
                phantoms: Vec::new(),
                unlistable: Vec::new(),
                gone_when_listed: Default::default(),
                listed_as_file: vec![swapped.clone()],
                file_until_checked: std::sync::Mutex::new(vec![(swapped.clone(), false)]),
            };
            let e = run(&h, &fs, &root).unwrap_err().to_string();
            assert!(e.contains("inner.json") && e.contains("S-1-5-32-545"), "{what}: {e}");
        }
    }

    #[test]
    fn creator_owner_counts_only_as_inherit_only() {
        let h = host();
        let fs = secured_fs();
        let root = format!("C:\\zts\\{SID}");
        let mut s = SecurityInfo::private_to(SID);
        s.dacl.as_mut().unwrap().push(Ace::Allow { sid: SID_CREATOR_OWNER.into(), mask: 0x001F_01FF, flags: 0x03 });
        fs.set_security(&root, s);
        let e = check_root_security(&h, &fs, &root).unwrap_err().to_string();
        assert!(e.contains(SID_CREATOR_OWNER), "{e}");
    }

    #[test]
    fn root_security() {
        let h = host();
        let fs = secured_fs();
        let root = format!("C:\\zts\\{SID}");
        fs.set_security(&root, SecurityInfo::private_to(SID));
        assert!(check_root_security(&h, &fs, &root).is_ok());
        fs.set_security(&root, SecurityInfo { owner_sid: SID_ADMINISTRATORS.into(), ..SecurityInfo::private_to(SID) });
        assert!(check_root_security(&h, &fs, &root).is_ok());
        fs.set_security(&root, SecurityInfo { owner_sid: "S-1-5-21-666".into(), ..SecurityInfo::private_to(SID) });
        let e = check_root_security(&h, &fs, &root).unwrap_err();
        assert!(e.to_string().contains("owner"), "{e}");
        fs.set_security(&root, SecurityInfo { dacl_protected: false, ..SecurityInfo::private_to(SID) });
        assert!(check_root_security(&h, &fs, &root).unwrap_err().to_string().contains("protected"));
        assert!(check_root_security(&h, &fs, "C:\\nope").is_err());
    }

    #[test]
    fn root_dacl_must_not_grant_other_users() {
        let h = host();
        let fs = secured_fs();
        let root = format!("C:\\zts\\{SID}");
        let with = |ace: Ace| {
            let mut s = SecurityInfo::private_to(SID);
            s.dacl.as_mut().unwrap().push(ace);
            s
        };
        let allow = |sid: &str, flags: u8| Ace::Allow { sid: sid.into(), mask: 0x0012_0089, flags };
        // Users, Authenticated Users, Everyone, another user: a protected DACL
        // still grants them access. Inherit-only (0x08) entries reach the children.
        for (what, sec) in [
            ("users", with(allow("S-1-5-32-545", 0x03))),
            ("authenticated", with(allow("S-1-5-11", 0x03))),
            ("everyone", with(allow("S-1-1-0", 0))),
            ("other user", with(allow("S-1-5-21-666", 0x0B))),
            ("null dacl", SecurityInfo { dacl: None, ..SecurityInfo::private_to(SID) }),
            ("unknown ace", with(Ace::Other(5))),
        ] {
            fs.set_security(&root, sec);
            let e = check_root_security(&h, &fs, &root).unwrap_err().to_string();
            assert!(e.contains("access list"), "{what}: {e}");
        }
        // Deny entries and CREATOR OWNER are fine.
        fs.set_security(&root, with(Ace::Deny { sid: "S-1-1-0".into(), mask: 0x10000, flags: 0 }));
        assert!(check_root_security(&h, &fs, &root).is_ok());
        fs.set_security(&root, with(allow(SID_CREATOR_OWNER, 0x0B)));
        assert!(check_root_security(&h, &fs, &root).is_ok());
    }
}
