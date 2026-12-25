//! Sandboxie-Plus: install folder (from the `SbieSvc` service entry, which only
//! admins can change), Authenticode check, `SbieDll.dll` loaded by full path,
//! box settings written through Sandboxie's service (or `SbieIni.exe`) and read back from the driver.
//!
//! The `SbieApi_*` signatures, the `CONF_GET_*` flags and the monitor record
//! layout follow the Sandboxie-Plus 1.19.1 sources (`core/dll/sbieapi.c`,
//! `core/drv/session.c`, `process_api.c`, `api_flags.h`). Check
//! them against the installed version.

use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::null_mut;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{HMODULE, HWND};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::Services::{CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS};

use super::{from_wide, wide};
use crate::audit::AppliedConfig;
use crate::boxcfg::{BoxConfig, IniOp};
use crate::ctl::SbieCtl;
use crate::monitors::{SbieTraceSource, TraceRecord};
use crate::wire;
use zts_core::backend::Diagnostic;

const CONF_GET_NO_GLOBAL: u32 = 0x4000_0000;
const CONF_GET_NO_EXPAND: u32 = 0x2000_0000;
const CONF_GET_NO_TEMPLS: u32 = 0x1000_0000;
const STATUS_INVALID_CID: i32 = 0xC000_000B_u32 as i32;

type QueryConf = unsafe extern "system" fn(*const u16, *const u16, u32, *mut c_void, u32) -> i32;
type ReloadConf = unsafe extern "system" fn(u32, u32) -> i32;
type EnumProcessEx = unsafe extern "system" fn(*const u16, u8, u32, *mut u32, *mut u32) -> i32;
type QueryProcess = unsafe extern "system" fn(HANDLEISH, *mut u16, *mut u16, *mut u16, *mut u32) -> i32;
/// `MSG_HEADER *SbieDll_CallServer(MSG_HEADER *req)`: length and status first, the answer is freed with `SbieDll_FreeMem`.
type CallServer = unsafe extern "system" fn(*const u32) -> *mut u32;
type FreeMem = unsafe extern "system" fn(*mut c_void);
/// `SbieApi_MonitorGetEx(ULONG *Type, ULONG *Pid, ULONG *Tid, WCHAR Name[256])`.
type MonitorGetEx = unsafe extern "system" fn(*mut u32, *mut u32, *mut u32, *mut u16) -> i32;
/// `SbieApi_MonitorControl(ULONG *NewState, ULONG *OldState)`.
type MonitorControl = unsafe extern "system" fn(*mut u32, *mut u32) -> i32;
#[allow(clippy::upper_case_acronyms)]
type HANDLEISH = *mut c_void;

/// Run `exe` (already signature-checked) with `args`, wait up to `timeout`.
/// The helper is written down in `log` before it starts (if that fails it is
/// not started) and again with its identity right after; the entry is removed
/// only once its exit is confirmed. It never outlives this call unless that
/// cannot be confirmed (the wait or the kill failed, or it is still running 5 s
/// after being ended): then the entry stays, and says so, for every later zts
/// process. On the timeout, or as soon as `cancel` is set, it is ended.
fn run_tool(exe: &str, args: &[String], timeout: Duration, cancel: &std::sync::atomic::AtomicBool, log: &dyn crate::ctl::HelperLog) -> io::Result<i32> {
    let procs = super::proc::Procs::default();
    // Sandboxie's own tools run outside any zts job: start them directly. The entry
    // is written first; it is dropped only if no process exists, and a process that
    // `CreateProcessW` made but that could not be named keeps it (see
    // `helpers::start_journalled`).
    let mut argv = vec![exe.to_string()];
    argv.extend(args.iter().cloned());
    let crate::helpers::Journalled { jid, id, named } = crate::helpers::start_journalled(log, || procs.spawn_plain(exe, &argv))?;
    let unconfirmed = |why: String| crate::ctl::helper_unconfirmed(format!("helper process {} could not be confirmed ended: {why}", id.pid));
    // The entry names the process (`named`); the exit is confirmed below.
    let finished = |r: io::Result<i32>| {
        // The helper has exited: forget it. A failure here only leaves an entry
        // that the next launch finds `Exited` and removes.
        let _ = log.done(&jid);
        r
    };
    let deadline = Instant::now() + timeout;
    let why = loop {
        match procs.wait(id, 50) {
            Ok(Some(c)) => return finished(named.map(|_| c)),
            Ok(None) => {}
            Err(e) => return Err(unconfirmed(format!("waiting for it failed: {e}"))),
        }
        if named.is_err() {
            break io::Error::other("the helper process could not be recorded");
        }
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            break io::Error::new(io::ErrorKind::Interrupted, format!("{exe} was cancelled"));
        }
        if Instant::now() >= deadline {
            break io::Error::new(io::ErrorKind::TimedOut, format!("{exe} did not finish in {} s", timeout.as_secs()));
        }
    };
    // End the helper and wait until it is gone before returning.
    if let Err(e) = procs.terminate_started(id) {
        return Err(unconfirmed(format!("after {why}: ending it failed: {e}")));
    }
    match procs.wait(id, crate::ctl::HELPER_END_WAIT.as_millis() as u32) {
        Ok(Some(_)) => finished(Err(match named {
            Err(e) => io::Error::other(format!("{why}: {e}")),
            Ok(()) => why,
        })),
        Ok(None) => Err(unconfirmed(format!("after {why}: it was still running 5 s after being ended"))),
        Err(e) => Err(unconfirmed(format!("after {why}: waiting for it failed: {e}"))),
    }
}

/// Authenticode check of one file: no UI and no network. Revocation is not
/// fetched online (an offline host must still run zts, and the launch path
/// makes no network requests); the files sit in an admin-only folder.
pub fn verify_signature(path: &str) -> io::Result<()> {
    let w = wide(path);
    // SAFETY: zeroed POD structs with their sizes set; `w` outlives the calls.
    unsafe {
        let mut file: WINTRUST_FILE_INFO = zeroed();
        file.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
        file.pcwszFilePath = w.as_ptr();
        let mut data: WINTRUST_DATA = zeroed();
        data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let r = WinVerifyTrust(-1isize as HWND, &mut action, &mut data as *mut _ as *mut c_void);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(-1isize as HWND, &mut action, &mut data as *mut _ as *mut c_void);
        if r != 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{path}: signature check failed ({:#x})", r as u32)));
        }
    }
    Ok(())
}

/// The folder of `SbieSvc.exe`, from `HKLM\SYSTEM\CurrentControlSet\Services\SbieSvc\ImagePath`.
pub fn install_dir() -> io::Result<String> {
    let image = super::hostinfo::reg_string(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\SbieSvc", "ImagePath")?;
    let image = image.trim();
    let exe = if let Some(rest) = image.strip_prefix('"') { rest.split('"').next().unwrap_or("") } else { image.split(' ').next().unwrap_or("") };
    let dir = crate::winpath::parent(exe).ok_or_else(|| io::Error::other(format!("odd SbieSvc path {image:?}")))?;
    if !Path::new(&dir).is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("Sandboxie folder {dir} is missing")));
    }
    Ok(dir)
}

pub fn service_running(name: &str) -> io::Result<bool> {
    let n = wide(name);
    // SAFETY: handles are closed below; zeroed POD status.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(super::last_error("OpenSCManagerW"));
        }
        let svc = OpenServiceW(scm, n.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            let e = super::last_error(&format!("service {name}"));
            CloseServiceHandle(scm);
            return Err(e);
        }
        let mut st: SERVICE_STATUS = zeroed();
        let ok = QueryServiceStatus(svc, &mut st);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return Err(super::last_error("QueryServiceStatus"));
        }
        Ok(st.dwCurrentState == SERVICE_RUNNING)
    }
}

pub struct Sbie {
    dir: String,
    query_conf: QueryConf,
    reload_conf: ReloadConf,
    enum_process: EnumProcessEx,
    query_process: QueryProcess,
    monitor_get: Option<MonitorGetEx>,
    monitor_control: Option<MonitorControl>,
    call_server: Option<(CallServer, FreeMem)>,
    /// One trace read at a time (the log itself is shared by the whole session).
    monitor_lock: Mutex<()>,
    _dll: HMODULE,
}

// SAFETY: the DLL stays loaded for the process lifetime; its API is thread-safe
// (it talks to the driver with one ioctl per call).
unsafe impl Send for Sbie {}
unsafe impl Sync for Sbie {}

fn proc_addr<T>(dll: HMODULE, name: &str) -> io::Result<T> {
    let n: Vec<u8> = name.bytes().chain([0]).collect();
    // SAFETY: valid module and NUL-terminated name.
    match unsafe { GetProcAddress(dll, n.as_ptr()) } {
        // SAFETY: `T` is the documented signature of `name`.
        Some(f) => Ok(unsafe { std::mem::transmute_copy::<unsafe extern "system" fn() -> isize, T>(&f) }),
        None => Err(io::Error::other(format!("SbieDll.dll has no {name}"))),
    }
}

impl Sbie {
    pub fn load() -> io::Result<Sbie> {
        let dir = install_dir()?;
        for f in ["SbieDll.dll", "Start.exe", "SbieIni.exe"] {
            verify_signature(&format!("{dir}\\{f}"))?;
        }
        let path = wide(&format!("{dir}\\SbieDll.dll"));
        // SAFETY: full path; its own folder and System32 only.
        let dll = unsafe { LoadLibraryExW(path.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if dll.is_null() {
            return Err(super::last_error("loading SbieDll.dll"));
        }
        Ok(Sbie {
            query_conf: proc_addr(dll, "SbieApi_QueryConf")?,
            reload_conf: proc_addr(dll, "SbieApi_ReloadConf")?,
            enum_process: proc_addr(dll, "SbieApi_EnumProcessEx")?,
            query_process: proc_addr(dll, "SbieApi_QueryProcess")?,
            monitor_get: proc_addr(dll, "SbieApi_MonitorGetEx").ok(),
            monitor_control: proc_addr(dll, "SbieApi_MonitorControl").ok(),
            call_server: proc_addr(dll, "SbieDll_CallServer").ok().zip(proc_addr(dll, "SbieDll_FreeMem").ok()),
            monitor_lock: Mutex::new(()),
            dir,
            _dll: dll,
        })
    }

    pub fn start_exe(&self) -> String {
        format!("{}\\Start.exe", self.dir)
    }
    /// The folder `SbieDll.dll`, `Start.exe` and `SbieIni.exe` were verified and loaded from.
    pub fn install_dir(&self) -> &str {
        &self.dir
    }
    pub fn sbieini_exe(&self) -> String {
        format!("{}\\SbieIni.exe", self.dir)
    }

    fn sbieini(&self, args: &[&str], log: &dyn crate::ctl::HelperLog) -> io::Result<()> {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        match run_tool(&self.sbieini_exe(), &args, Duration::from_secs(30), &std::sync::atomic::AtomicBool::new(false), log)? {
            0 => Ok(()),
            c => Err(io::Error::other(format!("SbieIni {} exited with {c}", args.join(" ")))),
        }
    }

    /// Send `ops` to Sandboxie's service itself (what `SbieIni.exe` does with one of them), so that it saves
    /// `Sandboxie.ini` and reloads the driver once, after the last. The calls have no time limit of their own: they run on
    /// a thread that is left behind if the service does not answer, and the launch is refused.
    fn send_changes(&self, (call, free): (CallServer, FreeMem), box_name: &str, ops: &[IniOp]) -> io::Result<()> {
        let requests = ops
            .iter()
            .enumerate()
            .map(|(i, op)| wire::ini_request(box_name, op, i + 1 == ops.len()))
            .collect::<Result<Vec<_>, String>>()
            .map_err(io::Error::other)?;
        let send = move || {
            requests.iter().try_for_each(|r| {
                // SAFETY: `r` is a whole message whose first word is its length; the answer starts with its length and
                // status, and is freed the way the DLL asks for.
                let status = unsafe {
                    let answer = call(r.as_ptr());
                    if answer.is_null() {
                        return Err("Sandboxie's service did not take a box setting (is it running?)".to_string());
                    }
                    let status = *answer.add(1);
                    free(answer as *mut c_void);
                    status
                };
                wire::ini_answer(status)
            })
        };
        let deadline = Instant::now() + SETTINGS_WAIT;
        match crate::capture::bounded(send, || Instant::now() >= deadline, Duration::from_millis(50)) {
            Ok(r) => r.map_err(io::Error::other),
            Err(crate::capture::BoundedEnd::Cancelled) => Err(io::Error::new(io::ErrorKind::TimedOut, format!("Sandboxie's service did not save the box settings in {} s", SETTINGS_WAIT.as_secs()))),
            Err(crate::capture::BoundedEnd::Panicked) => Err(io::Error::other("the thread that writes the box settings ended")),
        }
    }

    /// Every value of `name` in `section` (no globals/templates), with `extra_flags` (e.g. `CONF_GET_NO_EXPAND`).
    /// Complete or an error: the audit must never see a cut-short list.
    fn values_with_flags(&self, section: &str, name: &str, extra_flags: u32) -> io::Result<Vec<String>> {
        let (s, n) = (wide(section), wide(name));
        let flags = CONF_GET_NO_GLOBAL | CONF_GET_NO_TEMPLS | extra_flags;
        wire::conf_enumerate(2048, |i, buf| {
            // SAFETY: valid strings and buffer of the stated byte size.
            unsafe { (self.query_conf)(s.as_ptr(), n.as_ptr(), i | flags, buf.as_mut_ptr() as *mut c_void, (buf.len() * 2) as u32) }
        })
        .map_err(|e| io::Error::other(format!("[{section}] {name}: {e}")))
    }

    /// Setting names of `section` (`setting_name = NULL` enumerates them).
    fn names(&self, section: &str) -> io::Result<Vec<String>> {
        let s = wide(section);
        let all = wire::conf_enumerate(256, |i, buf| {
            // SAFETY: valid section and buffer of the stated byte size.
            unsafe { (self.query_conf)(s.as_ptr(), std::ptr::null(), i | CONF_GET_NO_GLOBAL | CONF_GET_NO_TEMPLS, buf.as_mut_ptr() as *mut c_void, (buf.len() * 2) as u32) }
        })
        .map_err(|e| io::Error::other(format!("[{section}] setting names: {e}")))?;
        let mut out: Vec<String> = Vec::new();
        for n in all {
            if !out.iter().any(|o| o.eq_ignore_ascii_case(&n)) {
                out.push(n);
            }
        }
        Ok(out)
    }

    fn section_with_flags(&self, section: &str, extra_flags: u32) -> io::Result<Vec<(String, String)>> {
        let mut v = Vec::new();
        for n in self.names(section)? {
            for val in self.values_with_flags(section, &n, extra_flags)? {
                v.push((n.clone(), val));
            }
        }
        Ok(v)
    }

    fn section(&self, section: &str) -> io::Result<Vec<(String, String)>> {
        self.section_with_flags(section, 0)
    }

    /// Raw unexpanded INI strings for `section`, so `SbieIni delete` matches exact stored values.
    fn raw_section(&self, section: &str) -> io::Result<Vec<(String, String)>> {
        self.section_with_flags(section, CONF_GET_NO_EXPAND)
    }

    pub fn diagnostics(&self) -> Vec<Diagnostic> {
        let mut v = vec![Diagnostic { check: "Sandboxie-Plus".into(), ok: true, required: true, detail: format!("{} (signed)", self.dir) }];
        for (svc, what) in [("SbieDrv", "Sandboxie driver"), ("SbieSvc", "Sandboxie service")] {
            let r = service_running(svc);
            v.push(Diagnostic {
                check: what.into(),
                ok: matches!(r, Ok(true)),
                required: true,
                detail: match r {
                    Ok(true) => "running".into(),
                    Ok(false) => "not running".into(),
                    Err(e) => e.to_string(),
                },
            });
        }
        let trace = self.monitor_get.is_some() && self.monitor_control.is_some();
        v.push(Diagnostic {
            check: "Sandboxie trace log".into(),
            ok: trace,
            required: true,
            detail: if trace { "SbieApi_MonitorControl and MonitorGetEx available".into() } else { "SbieApi_MonitorControl or MonitorGetEx missing (Sandboxie-Plus too old?)".into() },
        });
        v
    }

    pub fn trace_reader(self: &std::sync::Arc<Self>) -> io::Result<TraceReader> {
        if self.monitor_get.is_none() || self.monitor_control.is_none() {
            return Err(io::Error::other("SbieApi_MonitorControl or SbieApi_MonitorGetEx is missing"));
        }
        Ok(TraceReader { sbie: self.clone() })
    }
}

impl SbieCtl for Sbie {
    fn write_box(&self, cfg: &BoxConfig, same: &dyn Fn(&str, &str, &str) -> bool, log: &dyn crate::ctl::HelperLog) -> io::Result<()> {
        // Read raw unexpanded INI values so incremental `delete` matches exact stored lines; after `reload`,
        // `read_applied` reads the expanded driver view and audits every single rule.
        let left = || Ok(crate::boxcfg::plan_box_write(&self.raw_section(&cfg.name)?, cfg, same));
        let together = self.call_server.map(|c| move |ops: &[IniOp]| self.send_changes(c, &cfg.name, ops));
        crate::boxcfg::write_changes(left, together.as_ref().map(|t| t as crate::boxcfg::SendAll<'_>), |op| match op {
            IniOp::Set(k, v) => self.sbieini(&["set", &cfg.name, k, v], log),
            IniOp::Append(k, v) => self.sbieini(&["append", &cfg.name, k, v], log),
            IniOp::Delete(k, v) => self.sbieini(&["delete", &cfg.name, k, v], log),
            IniOp::Clear(k) => self.sbieini(&["set", &cfg.name, k, ""], log),
        })
    }

    fn reload(&self) -> io::Result<()> {
        // SAFETY: plain call; -1 = every session.
        let st = unsafe { (self.reload_conf)(u32::MAX, 0) };
        if st != 0 {
            return Err(io::Error::other(format!("SbieApi_ReloadConf: status {:#x}", st as u32)));
        }
        Ok(())
    }

    fn remove_box(&self, box_name: &str, log: &dyn crate::ctl::HelperLog) -> io::Result<()> {
        crate::ctl::check_removable_box(box_name)?;
        // `set <section> * ""` is the call Sandboxie's own manager makes to remove a box: it deletes the whole
        // section, header included, and does nothing (exit 0) for a section that is not there. Measured on
        // Sandboxie-Plus 1.19.1: `delete <section>` exits 1 and keeps it, and `set <section> <key> ""` per key
        // leaves an empty `[section]` header behind.
        self.sbieini(&["set", box_name, "*", ""], log)?;
        self.reload()?;
        let left = self.section(box_name)?;
        if !left.is_empty() {
            return Err(io::Error::other(format!("[{box_name}] still has {} setting(s) in Sandboxie.ini after the delete and the reload", left.len())));
        }
        Ok(())
    }

    fn read_applied(&self, box_name: &str) -> io::Result<AppliedConfig> {
        let box_section = self.section(box_name)?;
        let global = self.section("GlobalSettings")?;
        let mut templates: Vec<(String, Vec<(String, String)>)> = Vec::new();
        for (k, v) in box_section.iter().chain(&global) {
            if k.eq_ignore_ascii_case("Template") && !templates.iter().any(|(t, _)| t.eq_ignore_ascii_case(v)) {
                templates.push((v.clone(), self.section(&format!("Template_{v}"))?));
            }
        }
        Ok(AppliedConfig { box_section, global, templates })
    }

    fn box_processes(&self, box_name: &str) -> io::Result<Vec<u32>> {
        let b = wide(box_name);
        wire::box_pids(|pids, count| {
            let count = count.map_or(null_mut(), |c| c as *mut u32);
            // SAFETY: valid name; `pids` holds the driver's 512 elements; all sessions.
            unsafe { (self.enum_process)(b.as_ptr(), 1, u32::MAX, pids.as_mut_ptr(), count) }
        })
        .map_err(io::Error::other)
    }

    fn process_box(&self, pid: u32) -> io::Result<Option<String>> {
        let mut name = [0u16; 34];
        // SAFETY: buffers of the sizes the API documents (34 / unused nulls).
        let st = unsafe { (self.query_process)(pid as usize as HANDLEISH, name.as_mut_ptr(), null_mut(), null_mut(), null_mut()) };
        if st == STATUS_INVALID_CID {
            return Ok(None);
        }
        if st != 0 {
            return Err(io::Error::other(format!("SbieApi_QueryProcess {pid}: status {:#x}", st as u32)));
        }
        let n = from_wide(&name);
        Ok(if n.is_empty() { None } else { Some(n) })
    }

    fn terminate_box(&self, box_name: &str, cancel: &std::sync::atomic::AtomicBool, log: &dyn crate::ctl::HelperLog) -> io::Result<()> {
        match run_tool(&self.start_exe(), &[format!("/box:{box_name}"), "/terminate".into()], crate::ctl::TERMINATE_HELPER_TIMEOUT, cancel, log)? {
            0 => Ok(()),
            c => Err(io::Error::other(format!("Start.exe /terminate exited with {c}"))),
        }
    }

    fn end_box_process(&self, pid: u32, box_name: &str) -> io::Result<crate::ctl::DirectEnd> {
        super::proc::end_pinned(pid, box_name, || self.process_box(pid))
    }
}

/// How long Sandboxie's service gets for all settings of a box (one save and one reload; a tenth of a second is usual).
const SETTINGS_WAIT: Duration = Duration::from_secs(60);

/// How long Sandboxie's control program gets to come up when none runs.
const CONTROL_PROGRAM_WAIT: Duration = Duration::from_secs(20);

/// Reads Sandboxie's resource-monitor log (see `wire::monitor_read`).
pub struct TraceReader {
    sbie: std::sync::Arc<Sbie>,
}

impl SbieTraceSource for TraceReader {
    fn enable(&mut self) -> Result<(), String> {
        let control = self.sbie.monitor_control.ok_or("SbieApi_MonitorControl is missing")?;
        // SAFETY: two valid in/out pointers.
        let enable = || wire::monitor_enable(|new, old| unsafe { control(new, old) });
        // `Start.exe run_sbie_ctrl` asks Sandboxie's service to start the control program this account uses (SandMan if
        // it was ever opened, else SbieCtrl, hidden in the tray). It cannot touch a box, so it needs no journal entry.
        let start = || match run_tool(&self.sbie.start_exe(), &["run_sbie_ctrl".into()], Duration::from_secs(20), &std::sync::atomic::AtomicBool::new(false), &crate::ctl::NoHelperLog) {
            Ok(0) => Ok(()),
            Ok(c) => Err(format!("Start.exe run_sbie_ctrl exited with {c}")),
            Err(e) => Err(e.to_string()),
        };
        wire::turn_on_trace(enable, start, CONTROL_PROGRAM_WAIT)
    }

    fn next_record(&mut self, timeout: Duration) -> Result<Option<TraceRecord>, String> {
        let get = self.sbie.monitor_get.ok_or("SbieApi_MonitorGetEx is missing")?;
        let deadline = Instant::now() + timeout;
        loop {
            let guard = self.sbie.monitor_lock.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: valid out-pointers; `name` holds the 256 units the API fills.
            let record = wire::monitor_read(|ty, pid, tid, name| unsafe { get(ty, pid, tid, name.as_mut_ptr()) });
            drop(guard);
            if let Some(r) = record? {
                return Ok(Some(r));
            }
            if timeout.is_zero() || Instant::now() >= deadline {
                return Ok(None);
            }
            // Poll tightly (2 ms) so startup bursts do not overflow SbieDrv's fixed ring buffer.
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
