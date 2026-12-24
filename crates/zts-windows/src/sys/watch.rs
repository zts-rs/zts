//! The required monitors (ETW, Sandboxie trace, box Run keys, Startup
//! folders, volume arrival; Sysmon when asked for), the box registry reader
//! and host prerequisites for `zts doctor`.
//!
//! The registry, Startup and volume watchers poll (500 ms) instead of
//! `RegNotifyChangeKeyValue` / `ReadDirectoryChangesW`: the baseline
//! comparison already catches entries written before the watcher attached,
//! and a failed poll is a monitor loss like a failed watcher handle.

use std::ffi::c_void;
use std::io;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::NetworkManagement::NetManagement::{NetApiBufferFree, NetLocalGroupGetMembers, LOCALGROUP_MEMBERS_INFO_0, MAX_PREFERRED_LENGTH};
use windows_sys::Win32::Security::{CheckTokenMembership, CreateWellKnownSid, LookupAccountSidW, WinBuiltinEventLogReadersGroup, WinBuiltinPerfLoggingUsersSid, WELL_KNOWN_SID_TYPE};
use windows_sys::Win32::System::Registry::{RegCloseKey, RegEnumValueW, RegLoadAppKeyW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, REG_EXPAND_SZ, REG_SZ};

use super::{from_wide, wide, win_error, WinPlatform};
use crate::monitors::{autostart_lines, startup_snapshot, AutostartKey, EtwFilter, ExecAllow, FnSnapshot, Hive, SbieTraceMonitor, SnapshotMonitor, SysmonMonitor, WindowsMonitor, AUTOSTART_KEYS};
use crate::platform::MonitorPlan;
use zts_core::backend::Diagnostic;
use zts_core::monitor::BehaviorMonitor;

type SnapFn = Box<dyn FnMut() -> Result<Vec<String>, String> + Send>;
type Snap = FnSnapshot<SnapFn>;

const POLL: Duration = Duration::from_millis(500);

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: our key.
        unsafe { RegCloseKey(self.0) };
    }
}

/// `None` if the key does not exist.
fn open_key(root: HKEY, sub: &str) -> io::Result<Option<Key>> {
    let s = wide(sub);
    let mut k: HKEY = null_mut();
    // SAFETY: valid out-pointer.
    match unsafe { RegOpenKeyExW(root, s.as_ptr(), 0, KEY_READ, &mut k) } {
        0 => Ok(Some(Key(k))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        r => Err(win_error(&format!("opening {sub}"), r)),
    }
}

/// `name = data` for every value of a key.
fn values(k: &Key) -> io::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for i in 0.. {
        let mut name = vec![0u16; 16_384];
        let mut nlen = name.len() as u32;
        let mut data = vec![0u8; 65_536];
        let mut dlen = data.len() as u32;
        let mut ty = 0u32;
        // SAFETY: valid key and buffers.
        let r = unsafe { RegEnumValueW(k.0, i, name.as_mut_ptr(), &mut nlen, null(), &mut ty, data.as_mut_ptr(), &mut dlen) };
        if r == ERROR_NO_MORE_ITEMS {
            break;
        }
        if r != 0 {
            return Err(win_error("RegEnumValueW", r));
        }
        let text = if ty == REG_SZ || ty == REG_EXPAND_SZ {
            let units: Vec<u16> = data[..dlen as usize].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            from_wide(&units)
        } else {
            format!("<type {ty}, {dlen} bytes>")
        };
        out.push((from_wide(&name), text));
    }
    Ok(out)
}

/// The box's Run/RunOnce entries: from the loaded hive
/// (`HKU\Sandbox_<user>_<box>`) while the box runs, else from its `RegHive` file.
/// A held file is waited for, see [`crate::wire::read_box_hive`].
pub fn box_run_keys(user: &str, box_name: &str, box_root: &str) -> io::Result<Vec<String>> {
    crate::wire::read_box_hive(|| try_box_run_keys(user, box_name, box_root), || std::thread::sleep(crate::wire::HIVE_PAUSE))
}

/// `None` while another process holds the `RegHive` file, or while Sandboxie unloads the mounted hive (its key is
/// marked for deletion and answers 1018 to every open and read until the unload ends).
fn try_box_run_keys(user: &str, box_name: &str, box_root: &str) -> io::Result<Option<Vec<String>>> {
    crate::wire::hive_attempt(read_box_run_keys(user, box_name, box_root))
}

fn read_box_run_keys(user: &str, box_name: &str, box_root: &str) -> io::Result<Option<Vec<String>>> {
    let root = match open_key(HKEY_USERS, &format!("Sandbox_{user}_{box_name}"))? {
        Some(k) => k,
        None => {
            let hive = format!("{box_root}\\RegHive");
            // No hive file yet (NotFound) is an empty registry; a hive that cannot be looked at is an error.
            if !crate::wire::hive_file_presence_at(&hive)? {
                return Ok(Some(Vec::new()));
            }
            let w = wide(&hive);
            let mut k: HKEY = null_mut();
            // SAFETY: valid path; the hive is private to this handle.
            let r = unsafe { RegLoadAppKeyW(w.as_ptr(), &mut k, KEY_READ, 0, 0) };
            if r == ERROR_SHARING_VIOLATION {
                return Ok(None);
            }
            if r != 0 {
                return Err(win_error(&format!("loading {hive}"), r));
            }
            Key(k)
        }
    };
    let mut out = Vec::new();
    for key in AUTOSTART_KEYS {
        if let Some(k) = open_key(root.0, &key.box_path())? {
            let boxed = values(&k)?;
            // Only the keys that list their values are compared with the host (see `autostart_lines`).
            let host = if key.values.is_empty() { Vec::new() } else { host_values(key)? };
            out.extend(autostart_lines(key, &boxed, &host));
        }
    }
    out.sort();
    Ok(Some(out))
}

/// The same key on the host (the user's own hive or the machine's); a key the host does not have has no values.
fn host_values(key: &AutostartKey) -> io::Result<Vec<(String, String)>> {
    let root = match key.hive {
        Hive::User => HKEY_CURRENT_USER,
        Hive::Machine => HKEY_LOCAL_MACHINE,
    };
    match open_key(root, key.path)? {
        Some(k) => values(&k),
        None => Ok(Vec::new()),
    }
}

fn denied(root: HKEY, sub: &str) -> bool {
    super::hostinfo::reg_string(root, sub, "Value").map(|v| v.eq_ignore_ascii_case("Deny")).unwrap_or(false)
}

/// Desktop (non-packaged) apps may not use the microphone.
pub fn desktop_microphone_blocked() -> bool {
    const MIC: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone";
    denied(HKEY_LOCAL_MACHINE, MIC) || denied(HKEY_CURRENT_USER, MIC) || denied(HKEY_CURRENT_USER, &format!("{MIC}\\NonPackaged"))
}

fn snap(f: impl FnMut() -> Result<Vec<String>, String> + Send + 'static) -> Snap {
    FnSnapshot(Box::new(f) as SnapFn)
}

pub fn monitors(plat: &WinPlatform, plan: &MonitorPlan) -> Result<Vec<Box<dyn BehaviorMonitor>>, String> {
    let mut v: Vec<Box<dyn BehaviorMonitor>> = Vec::new();

    let etw = super::trace::EtwSession::start(&crate::monitors::session_name(&plan.tid), EtwFilter::new(&plan.decoys))?;
    let exec = ExecAllow::new(std::sync::Arc::new(super::fsx::WinFs), &plan.exec_allow);
    v.push(Box::new(WindowsMonitor::new(etw, &plan.box_name, plat.sbie.clone(), plan.decoys.clone(), exec, &plan.roots)));

    let reader = plat.sbie.trace_reader().map_err(|e| format!("Sandboxie trace: {e}"))?;
    v.push(Box::new(SbieTraceMonitor::new(reader, &plan.box_name, plat.sbie.clone(), plan.trace.clone())));

    let host = plat.host_info().map_err(|e| e.to_string())?;
    let (user, bx) = (plan.user.clone(), plan.box_name.clone());
    let root = crate::boxcfg::box_root(&host, &plan.tid);
    v.push(Box::new(SnapshotMonitor::new(
        "box-run-keys",
        "box-run-key",
        snap(move || box_run_keys(&user, &bx, &root).map_err(|e| e.to_string())),
        plan.run_key_baseline.clone(),
        POLL,
        SnapshotMonitor::<Snap>::persistence,
    )));

    let dirs: Vec<(String, PathBuf)> = plan.startup_dirs.iter().map(|(l, d)| (l.clone(), PathBuf::from(d))).collect();
    v.push(Box::new(SnapshotMonitor::new("startup", "startup-folder", snap(move || startup_snapshot(&dirs)), plan.startup_baseline.clone(), POLL, SnapshotMonitor::<Snap>::persistence)));

    v.push(Box::new(SnapshotMonitor::new(
        "volumes",
        "volume",
        snap(|| super::hostinfo::volume_names().map_err(|e| e.to_string())),
        plan.volume_baseline.clone(),
        POLL,
        SnapshotMonitor::<Snap>::volume,
    )));

    match super::trace::SysmonLog::open() {
        Ok(Some(log)) => v.push(Box::new(SysmonMonitor::new(log, &plan.user, &plan.box_name, plan.require_sysmon))),
        Ok(None) if plan.require_sysmon => return Err("the profile requires Sysmon, which is not installed".into()),
        Err(e) if plan.require_sysmon => return Err(e),
        // Optional and unavailable: the required monitors still cover the session.
        Ok(None) | Err(_) => {}
    }
    Ok(v)
}

fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<[u8; 68]> {
    let mut sid = [0u8; 68]; // SECURITY_MAX_SID_SIZE
    let mut len = sid.len() as u32;
    // SAFETY: buffer of SECURITY_MAX_SID_SIZE bytes.
    if unsafe { CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr() as *mut c_void, &mut len) } == 0 {
        return Err(super::last_error("CreateWellKnownSid"));
    }
    Ok(sid)
}

fn member_of(kind: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let mut sid = well_known_sid(kind)?;
    let mut is = 0;
    // SAFETY: null token = this thread's effective token.
    if unsafe { CheckTokenMembership(null_mut(), sid.as_mut_ptr() as *mut c_void, &mut is) } == 0 {
        return Err(super::last_error("CheckTokenMembership"));
    }
    Ok(is != 0)
}

/// Whether this user is listed in the local group itself (directly), whatever the token of this sign-in says.
fn listed_in(kind: WELL_KNOWN_SID_TYPE) -> io::Result<bool> {
    let mut sid = well_known_sid(kind)?;
    // The group is found by its name, which depends on the language of Windows.
    let (mut name, mut domain) = ([0u16; 257], [0u16; 257]);
    let (mut nlen, mut dlen, mut usage) = (name.len() as u32, domain.len() as u32, 0);
    // SAFETY: valid SID and buffers.
    if unsafe { LookupAccountSidW(null(), sid.as_mut_ptr() as *mut c_void, name.as_mut_ptr(), &mut nlen, domain.as_mut_ptr(), &mut dlen, &mut usage) } == 0 {
        return Err(super::last_error("LookupAccountSidW"));
    }
    let me = super::hostinfo::user_sid()?;
    let mut buf: *mut u8 = null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    // SAFETY: NUL-terminated name, valid out-pointers; MAX_PREFERRED_LENGTH asks for the whole list in one call.
    let r = unsafe { NetLocalGroupGetMembers(null(), name.as_ptr(), 0, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, null_mut()) };
    if r != 0 {
        return Err(win_error("NetLocalGroupGetMembers", r));
    }
    // SAFETY: the call returned `read` entries (none with a null buffer).
    let members = if buf.is_null() { &[][..] } else { unsafe { std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_0, read as usize) } };
    let listed = members.iter().any(|m| super::fsx::sid_string(m.lgrmi0_sid).is_ok_and(|s| s == me));
    // SAFETY: the buffer the call allocated, freed once and not used after.
    unsafe { NetApiBufferFree(buf as *const c_void) };
    Ok(listed)
}

pub fn diagnostics() -> Vec<Diagnostic> {
    let mut v = Vec::new();
    let group = |kind, check: &str, required: bool, why: &str, fix: &str| {
        let r = member_of(kind);
        Diagnostic {
            check: check.into(),
            ok: matches!(r, Ok(true)),
            required,
            detail: match r {
                // A list that cannot be read only costs the better hint.
                Ok(active) => crate::monitors::membership(active, !active && listed_in(kind).unwrap_or(false), why, fix),
                Err(e) => e.to_string(),
            },
        }
    };
    v.push(group(WinBuiltinPerfLoggingUsersSid, "Performance Log Users", true, "needed for the ETW monitor", "the zts installer adds you once"));
    let providers = super::trace::check_providers();
    v.push(Diagnostic {
        check: "ETW trace providers".into(),
        ok: providers.is_ok(),
        required: true,
        detail: providers.err().unwrap_or_else(|| "Kernel-Process and Kernel-File can be turned on from this account".into()),
    });
    v.push(group(WinBuiltinEventLogReadersGroup, "Event Log Readers", false, "needed only for Sysmon", "an administrator can add you"));
    let sysmon = ["Sysmon64", "Sysmon"].iter().find_map(|s| super::sbie::service_running(s).ok().map(|r| (s, r)));
    v.push(Diagnostic {
        check: "Sysmon".into(),
        ok: matches!(sysmon, Some((_, true))),
        required: false,
        detail: match sysmon {
            Some((s, true)) => format!("{s} running"),
            Some((s, false)) => format!("{s} installed but not running"),
            None => "not installed (optional; never bundled with zts)".into(),
        },
    });
    let mic = desktop_microphone_blocked();
    v.push(Diagnostic {
        check: "desktop microphone access".into(),
        ok: mic,
        required: false,
        detail: if mic { "blocked (audio = \"output_only\" profiles may run)".into() } else { "allowed (audio = \"output_only\" profiles are refused)".into() },
    });
    v
}
