//! The real Windows platform. Compiled on Windows, and type-checked anywhere
//! with `RUSTFLAGS="--cfg zts_win_typecheck" cargo check -p zts-windows`
//! (nothing here may use `std::os::windows`, so it type-checks on Linux).
//!
//! Validate Sandboxie calls, ETW offsets and undocumented layouts on Windows
//! when updating either dependency.

#![allow(clippy::upper_case_acronyms, non_snake_case)]

mod fsx;
mod hostinfo;
mod pipesrv;
mod proc;
mod sbie;
mod trace;
mod unpack;
mod watch;

pub use unpack::{main as unpacker_main, Unpacker, SUBCOMMAND as UNPACKER_SUBCOMMAND};

use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE};

use zts_core::backend::Diagnostic;
use zts_core::monitor::BehaviorMonitor;
use zts_core::preflight::{PreflightChecker, PreflightReport, Verified};
use zts_core::store::Store;
use zts_core::{Result, ZtsError};

use crate::backend::SandboxieBackend;
use crate::ctl::{JobCtl, ProcessCtl, SbieCtl};
use crate::drives::{Drive, Drives};
use crate::host::{FileIdentity, FileProbe, HostFs, HostInfo};
use crate::pipe::PipeRequest;
use crate::platform::{ControlRequest, ControlServer, JobLimits, LaunchSpec, MonitorPlan, Platform, ProcId, Watchdog};
use crate::preflight::WindowsPreflight;
use crate::probe::AliasSource;

// ---------------------------------------------------------------------------
// Small helpers shared by the sys modules.

/// UTF-16, NUL-terminated.
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A NUL-terminated UTF-16 buffer to a String.
pub(crate) fn from_wide(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

/// A NUL-terminated UTF-16 pointer to a String.
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// `GetLastError()`.
pub(crate) fn last_code() -> u32 {
    // SAFETY: no preconditions.
    unsafe { GetLastError() }
}

pub(crate) fn last_error(what: &str) -> io::Error {
    win_error(what, last_code())
}

pub(crate) fn win_error(what: &str, code: u32) -> io::Error {
    io::Error::new(io::Error::from_raw_os_error(code as i32).kind(), format!("{what}: Windows error {code}"))
}

/// An owned kernel handle, closed on drop.
#[derive(Debug)]
pub(crate) struct Handle(pub HANDLE);

// SAFETY: kernel handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn new(h: HANDLE, what: &str) -> io::Result<Handle> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            Err(last_error(what))
        } else {
            Ok(Handle(h))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Memory returned by `LocalAlloc` (string SIDs, security descriptors).
pub(crate) struct Local(pub *mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by the API that returned it, freed once.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

pub(crate) use crate::winpath::openable;

// ---------------------------------------------------------------------------

/// The real platform.
pub struct WinPlatform {
    fs: fsx::WinFs,
    sbie: Arc<sbie::Sbie>,
    procs: Arc<proc::Procs>,
    host: HostInfo,
}

impl WinPlatform {
    /// Loads Sandboxie's `SbieDll.dll` (from its registered install folder,
    /// after its signature check passes).
    fn new(host: HostInfo) -> Result<Self> {
        let sbie = sbie::Sbie::load().map_err(|e| ZtsError::Unsupported(format!("Sandboxie-Plus is not usable: {e}")))?;
        Ok(WinPlatform { fs: fsx::WinFs, sbie: Arc::new(sbie), procs: Arc::new(proc::Procs::default()), host })
    }
}

impl Platform for WinPlatform {
    fn host(&self) -> Result<HostInfo> {
        Ok(self.host.clone())
    }
    fn fs(&self) -> &dyn HostFs {
        &self.fs
    }
    fn file_probe(&self) -> &dyn FileProbe {
        &self.fs
    }
    fn identity(&self) -> Arc<dyn FileIdentity> {
        Arc::new(fsx::WinFs)
    }
    fn aliases(&self) -> &dyn AliasSource {
        &self.fs
    }
    fn sbie(&self) -> Arc<dyn SbieCtl> {
        self.sbie.clone()
    }
    fn sandboxie_dir(&self) -> Option<String> {
        Some(self.sbie.install_dir().to_string())
    }
    fn probe_exe(&self) -> io::Result<String> {
        let probe = std::env::current_exe()?.with_file_name("zts-probe.exe");
        probe.to_str().map(str::to_string).ok_or_else(|| io::Error::other("probe path is not UTF-8"))
    }
    fn procs(&self) -> Arc<dyn ProcessCtl> {
        self.procs.clone()
    }
    fn local(&self, win: &str) -> PathBuf {
        PathBuf::from(win)
    }
    fn win(&self, local: &Path) -> Option<String> {
        local.to_str().map(str::to_string)
    }
    fn create_job(&self, name: &str, limits: JobLimits) -> io::Result<Arc<dyn JobCtl>> {
        let sid = self.host.sid.clone();
        Ok(Arc::new(proc::Job::create(name, &sid, limits)?))
    }
    fn open_job(&self, name: &str) -> io::Result<Arc<dyn JobCtl>> {
        Ok(Arc::new(proc::Job::open(name)?))
    }
    fn launch(&self, spec: &LaunchSpec, job: &dyn JobCtl) -> io::Result<ProcId> {
        let start = self.sbie.start_exe();
        let mut argv = vec![start.clone()];
        argv.extend(spec.start_args());
        self.procs.spawn_in_job(&start, &argv, &spec.cwd, Some(spec.env.as_slice()), job.name())
    }
    fn exit_code(&self, p: ProcId) -> io::Result<Option<i32>> {
        self.procs.exit_code(p)
    }
    fn current_process(&self) -> ProcId {
        proc::current()
    }
    fn go_first(&self) -> io::Result<()> {
        proc::go_first()
    }
    fn spawn_watchdog(&self, instance_id: &str) -> io::Result<Box<dyn Watchdog>> {
        let exe = std::env::current_exe()?;
        let exe = exe.to_str().ok_or_else(|| io::Error::other("zts's own path is not UTF-8"))?;
        let argv = vec![exe.to_string(), "__watchdog".into(), instance_id.into()];
        Ok(Box::new(proc::spawn_watchdog(exe, &argv, instance_id)?))
    }
    fn watchdog_armed(&self, instance_id: &str) -> io::Result<()> {
        proc::arm_watchdog(instance_id)
    }
    fn wait_for_exit(&self, pid: u32, created: u64) -> io::Result<()> {
        proc::wait_for_exit(pid, created)
    }
    fn import_box_registry(&self, box_name: &str, job: &dyn JobCtl, reg_file: &str) -> io::Result<()> {
        let start = self.sbie.start_exe();
        let reg = format!("{}\\System32\\reg.exe", hostinfo::windows_dir()?);
        // /hide_window: neither helper is anything the user should see flash up in a console.
        let argv = vec![start.clone(), format!("/box:{box_name}"), "/wait".into(), "/silent".into(), "/hide_window".into(), reg, "import".into(), reg_file.to_string()];
        let p = self.procs.spawn_in_job(&start, &argv, "C:\\", None, job.name())?;
        match self.procs.wait(p, 30_000)? {
            // Only "Start.exe ran": it exits 0 whatever reg.exe did (the probe reads the values back).
            Some(0) => Ok(()),
            Some(c) => Err(io::Error::other(format!("reg import in the box exited with {c}"))),
            None => Err(io::Error::new(io::ErrorKind::TimedOut, "reg import in the box did not finish in 30 s")),
        }
    }
    fn box_run_keys(&self, box_name: &str) -> io::Result<Vec<String>> {
        let host = &self.host;
        watch::box_run_keys(&host.user, box_name, &crate::boxcfg::box_root(host, box_name.trim_start_matches("zts_")))
    }
    fn volumes_snapshot(&self) -> io::Result<Vec<String>> {
        hostinfo::volume_names()
    }
    fn create_junction(&self, link: &str, target: &str) -> io::Result<()> {
        fsx::create_junction(link, target)
    }
    fn private_creator(&self, store_root: &str) -> Option<Arc<dyn zts_core::private::PrivateCreate>> {
        Some(Arc::new(fsx::WinPrivate::new(store_root, &self.host.sid)))
    }
    fn check_probe_file(&self, path: &str, body: &[u8], mode: crate::probe::BodyMatch) -> io::Result<bool> {
        fsx::check_probe_file(path, body, mode)
    }
    fn open_report_server(&self) -> io::Result<Arc<dyn crate::platform::ReportServer>> {
        let sid = self.host.sid.clone();
        Ok(Arc::new(proc::open_report_pipe(&sid)?))
    }
    fn run_probe(&self, box_name: &str, job: &dyn JobCtl, plan_file: &str, plan_sha: &str, nonce: &str, report: &dyn crate::platform::ReportServer) -> io::Result<Vec<u8>> {
        use crate::capture::ProbeDeadline;
        use std::time::Duration;
        let pipe = report.as_any().downcast_ref::<proc::ReportPipe>().ok_or_else(|| io::Error::other("the report server is not this platform's"))?;
        // ONE budget for connecting, checking the client, the report and the probe's exit; after
        // Start.exe has returned, a report with nobody connected gets only a short grace.
        let deadline = ProbeDeadline::new(Duration::from_secs(120), Duration::from_secs(5));
        let ms = |d: Duration| u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        let probe = self.probe_exe()?;
        if !Path::new(&probe).is_file() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{probe} is missing (it is installed next to zts.exe)")));
        }
        let start = self.sbie.start_exe();
        let argv = vec![start.clone(), format!("/box:{box_name}"), "/wait".into(), "/silent".into(), "/hide_window".into(), probe.clone(), plan_file.into(), self.sbie.sbieini_exe(), nonce.into(), plan_sha.into(), report.pipe_path().to_string()];

        // Whoever connects is checked before a byte is read, on ONE pinned handle (the pid cannot
        // be reused while it is held): still running, in THIS run's box (the driver says so),
        // running zts-probe.exe. The same handle then waits for its exit. The probe is blocked
        // on the go-ahead byte until the check is done, so it cannot have exited meanwhile.
        let client: Arc<std::sync::Mutex<Option<Arc<proc::PinnedProc>>>> = Arc::new(std::sync::Mutex::new(None));
        let bind = {
            let (sbie, slot) = (self.sbie.clone(), client.clone());
            let (box_name, probe) = (box_name.to_string(), probe.clone());
            move |pid: u32| -> Result<(), String> {
                let pinned = proc::PinnedProc::open(pid).map_err(|e| format!("the process that connected to the report pipe (pid {pid}) cannot be opened: {e}"))?;
                if pinned.wait_exit(0).map_err(|e| e.to_string())? {
                    return Err(format!("the process that connected to the report pipe (pid {pid}) had already exited"));
                }
                let boxed = sbie.process_box(pid).map_err(|e| format!("cannot tell which box the process that connected to the report pipe (pid {pid}) is in: {e}"))?;
                let found = crate::probe::PipeClient { pid, box_name: boxed, image: pinned.image_path().ok() };
                crate::probe::check_client(&found, &box_name, &probe)?;
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(pinned));
                Ok(())
            }
        };
        // The reader exists (parked) before the probe does; if anything below fails it is cancelled and joined.
        let state = Arc::new(crate::capture::ReportState::new());
        let mut capture = pipe.capture(bind, state.clone())?;
        // Start.exe gets no standard handles: it carries neither the probe's output nor its exit code.
        let p = self.procs.spawn_in_job(&start, &argv, "C:\\", None, job.name())?;
        // From here on, whatever ends this function early (a failed report, the deadline, an error) must not
        // leave the launcher running: it may still start the probe after zts has begun cleaning up. It is
        // ended and waited for before the error is returned; the caller then ends the job and the box too.
        let outcome = (|| -> io::Result<Vec<u8>> {
            capture.start();

            // Start.exe /wait returns when the boxed probe is gone. Its exit code means nothing. It is waited for in
            // short slices so that a report that FAILED meanwhile (a refused client, a read error) is the error
            // that is reported at once, not hidden behind the launcher until the deadline; the caller then ends the
            // box (job and box) before it does anything else.
            let started = std::time::Instant::now();
            let launcher_exit = loop {
                if let Some(code) = self.procs.wait(p, ms(deadline.left().min(Duration::from_millis(100))))? {
                    break code;
                }
                if capture.poll_failed() {
                    return match capture.finish(Duration::ZERO) {
                        Err(e) => Err(e),
                        Ok(_) => Err(io::Error::other("the probe's report ended before its launcher returned")),
                    };
                }
                if deadline.left().is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the probe did not finish within the 120 s deadline (connecting, checking, reporting and exiting)"));
                }
            };
            // From the launcher's return, a report with NOBODY connected gets only the short grace (re-read as the
            // state changes); anything that is connected, or being checked right now, gets what is left of the deadline.
            let launcher_returned = std::time::Instant::now();
            // The exit code decides nothing; it is the only trace Start.exe leaves (it runs /silent) when no probe came.
            let bytes = capture
                .finish_after_launcher(&deadline, launcher_returned, &state)
                .map_err(|e| io::Error::new(e.kind(), format!("{e} [Start.exe returned {launcher_exit} after {:.1} s]", (launcher_returned - started).as_secs_f32())))?;
            let who = client.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(|| io::Error::other("the probe's report arrived without a checked sender"))?;
            // The sender must be gone too (not merely done writing), confirmed on the very handle that was checked.
            if !who.wait_exit(ms(deadline.left()))? {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the probe's process was still running at the end of the deadline"));
            }
            Ok(bytes)
        })();
        if let Err(e) = &outcome {
            let ended = self.procs.terminate_started(p).is_ok() && matches!(self.procs.wait(p, 5_000), Ok(Some(_)));
            if !ended {
                return Err(io::Error::new(e.kind(), format!("{e}; the probe's launcher (Start.exe, pid {}) could not be confirmed ended", p.pid)));
            }
        }
        outcome
    }
    fn desktop_microphone_blocked(&self) -> bool {
        watch::desktop_microphone_blocked()
    }
    fn display_drivers(&self) -> Vec<String> {
        hostinfo::display_drivers()
    }
    fn trace_session_running(&self, tid: &str) -> io::Result<bool> {
        trace::session_running(&crate::monitors::session_name(tid))
    }
    fn stop_trace_session(&self, tid: &str) -> io::Result<()> {
        trace::stop_session(&crate::monitors::session_name(tid))
    }
    fn drain_trace_log(&self) -> Option<crate::monitors::TraceDrain> {
        crate::monitors::TraceDrain::start(self.sbie.trace_reader().ok()?).ok()
    }
    fn monitors(&self, plan: &MonitorPlan) -> std::result::Result<Vec<Box<dyn BehaviorMonitor>>, String> {
        watch::monitors(self, plan)
    }
    fn serve_control(&self, pipe: &str, tx: Sender<ControlRequest>) -> io::Result<Box<dyn ControlServer>> {
        let sid = self.host.sid.clone();
        Ok(Box::new(pipesrv::Server::start(pipe, &sid, tx)?))
    }
    fn pipe_request(&self, pipe: &str, req: PipeRequest) -> io::Result<String> {
        pipesrv::request(pipe, req)
    }
    fn diagnostics(&self) -> Vec<Diagnostic> {
        let mut v = self.sbie.diagnostics();
        v.extend(watch::diagnostics());
        v.extend(Unpacker::new().ok().map(|unpacker| zts_core::unpack::check(&unpacker)));
        v
    }
}

// ---------------------------------------------------------------------------
// CLI glue (kept here so the CLI needs no Windows-specific code).

/// What this PC is, with the boxes where the store in use has them.
fn host_facts() -> Result<HostInfo> {
    let mut host = this_pc()?;
    host.sandbox_root = crate::drives::sandbox_root(&host, store_root(&host)?);
    Ok(host)
}

fn this_pc() -> Result<HostInfo> {
    hostinfo::gather().map_err(|e| ZtsError::io("reading host facts", e))
}

fn drives(host: &HostInfo) -> Drives<'_> {
    Drives { host, fs: &fsx::WinFs, local: &|p| PathBuf::from(p) }
}

/// The store this process works on, decided once: a choice made while a title runs is not for its supervisor.
fn store_root(host: &HostInfo) -> Result<&'static str> {
    static ROOT: OnceLock<String> = OnceLock::new();
    if let Some(root) = ROOT.get() {
        return Ok(root);
    }
    let root = drives(host).store_root(zts_home().as_deref())?;
    Ok(ROOT.get_or_init(|| root))
}

fn zts_home() -> Option<String> {
    std::env::var("ZTS_HOME").ok()
}

/// The drives that can hold apps, and which one does (none of them if the chosen one is gone: another can be chosen).
pub fn list_drives() -> Result<Vec<Drive>> {
    let host = this_pc()?;
    Ok(drives(&host).list(store_root(&host).unwrap_or_default()))
}

/// Apps are kept on drive `letter` from the next command on. Refused while a title of the store in use runs.
pub fn use_drive(letter: char) -> Result<()> {
    if zts_home().is_some() {
        return Err(ZtsError::Usage("ZTS_HOME says where your apps are; take it out of the environment to choose a drive".into()));
    }
    let host = this_pc()?;
    // (Nothing runs from a store that cannot be opened: its drive may be gone.)
    let current = open_store(crate::layout::StoreAccess::Mutating).ok();
    let _still = current.as_ref().map(|store| store.lock_exclusive()).transpose()?;
    let creator = fsx::WinPrivate::new(&crate::drives::root_on(&host, host.system_drive), &host.sid);
    drives(&host).choose(letter, &|path, folder| fsx::create_store_folder(path, folder, &host.sid), Some(&creator))
}

/// The backend on the real platform.
pub fn backend() -> Result<SandboxieBackend> {
    let host = host_facts()?;
    let root = store_root(&host)?.to_string();
    Ok(SandboxieBackend::new(Arc::new(WinPlatform::new(host)?)).with_zts_home(Some(root)))
}

/// `zts __watchdog <instance id>`, started by `zts run` (see [`Platform::spawn_watchdog`]).
pub fn watchdog(instance_id: &str) -> Result<()> {
    backend()?.watch_supervisor(instance_id).map(|_| ())
}

/// The checked Windows store (`ZTS_HOME`, the one on the chosen drive or `%SystemDrive%\zts\<SID>`).
/// Needs no Sandboxie: `zts add` works before Sandboxie is set up.
pub fn open_store(access: crate::layout::StoreAccess) -> Result<Store> {
    let host = host_facts()?;
    let root = store_root(&host)?;
    let chain = crate::boxcfg::check_store_root(&host, &fsx::WinFs, root)?;
    crate::layout::check_store(&host, &fsx::WinFs, &chain.store_root, access)?;
    let creator: Option<Arc<dyn zts_core::private::PrivateCreate>> = match access {
        crate::layout::StoreAccess::Mutating => Some(Arc::new(fsx::WinPrivate::new(&chain.store_root, &host.sid))),
        crate::layout::StoreAccess::ReadOnly => None,
    };
    Ok(Store::windows(Path::new(&chain.store_root)).with_private_creator(creator))
}

/// The Windows preflight (core checks + reparse points + alternate streams).
pub fn preflight(store: &Store, app: &str, verified: Option<&Verified>) -> Result<(PreflightReport, Verified)> {
    let profile = store.load_profile(app)?;
    let manifest = store.load_manifest(app)?;
    let files = store.files_dir(app)?;
    let mods = store.mods_dir(app)?;
    WindowsPreflight { core: PreflightChecker { profile: &profile, app_root: &files, mods_root: &mods, manifest: manifest.as_ref(), verified }, probe: &fsx::WinFs }.run_recording()
}
