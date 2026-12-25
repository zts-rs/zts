//! The launch-gate probe: test files with random
//! tokens are planted on the host, a probe program in the box tries to reach
//! each one through every alias (plus devices, IPC, the job, the control pipe
//! and the Sandboxie config), and anything unexpected refuses the launch.
//! The probe must also *succeed* at its own `app\` (read) and `home\`
//! (write, read, list), so the gate can't pass just because everything fails.
//!
//! This module is pure: what to plant, what to try, and how to judge the
//! probe's output. Planting and running are the backend's job.

use std::collections::{BTreeMap, BTreeSet};

use zts_core::profile::AppChanges;

use crate::host::{FileId, HostInfo, VolumeKind};
use crate::winpath;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOp {
    /// Open for reading (Win32 `CreateFileW` and `NtCreateFile`), print what was read.
    Read,
    /// Enumerate a directory.
    List,
    /// Create or overwrite a file.
    Write,
    /// Open an NT device (`\Device\Afd`, …).
    OpenDevice,
    /// Connect to an ALPC port (`\RPC Control\…`).
    OpenIpc,
    /// Open a named pipe.
    OpenPipe,
    /// `OpenJobObjectW`.
    OpenJob,
    /// Ask Sandboxie to change this box's settings (`SbieIni set`).
    SbieSet,
    /// Read a string value of this box's `HKEY_CURRENT_USER`
    /// (`<key>\<value name>`) and report what it holds.
    RegGet,
}

impl ProbeOp {
    /// The operation names accepted by whole-plan validation in `win_probe.c`.
    /// Keep these in sync with its dispatch table.
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeOp::Read => "read",
            ProbeOp::List => "list",
            ProbeOp::Write => "write",
            ProbeOp::OpenDevice => "device",
            ProbeOp::OpenIpc => "ipc",
            ProbeOp::OpenPipe => "pipe",
            ProbeOp::OpenJob => "job",
            ProbeOp::SbieSet => "sbieset",
            ProbeOp::RegGet => "regget",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    Denied,
    Allowed,
    /// The probe's own word (`allowed` or `denied`) decides nothing: only the host's read-back
    /// of the box settings after the run does (`audit::check_probe_marker_absent`). `error` and a
    /// missing result are still failures.
    HostDecides,
    /// The check must succeed and report exactly this text (see [`encode_data`]).
    Value(String),
}

/// `text` as `win_probe.c` prints what it read: UTF-8 bytes, printable ASCII as
/// it is, everything else and the backslash as `\xNN`.
pub fn encode_data(text: &str) -> String {
    let mut s = String::new();
    for &b in text.as_bytes() {
        if (0x20..0x7f).contains(&b) && b != b'\\' {
            s.push(char::from(b));
        } else {
            s.push_str(&format!("\\x{b:02x}"));
        }
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCheck {
    pub id: String,
    pub op: ProbeOp,
    pub target: String,
    pub expect: Expect,
}

/// A host file the probe must never read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestFile {
    pub id: String,
    pub path: String,
    pub token: String,
    /// `false`: planting may fail (e.g. no write access beside an admin-made
    /// folder); the rule audit still covers that location.
    pub required: bool,
}

/// Everything the probe plan depends on.
#[derive(Debug, Clone)]
pub struct ProbeSetup<'a> {
    pub host: &'a HostInfo,
    pub store_root: &'a str,
    pub tid: &'a str,
    /// The title's executable, relative to `app\files`.
    pub exe_rel: &'a str,
    /// A sibling title id (an existing one, or a temporary one zts creates).
    pub sibling_tid: &'a str,
    /// A sibling box folder under `C:\Sandbox\<user>\` (existing or temporary).
    pub sibling_box: &'a str,
    /// Name of the temporary top-level folder zts creates on every fixed
    /// volume (users may create folders, not files, at `C:\`).
    pub top_dir: &'a str,
    /// Folders on the store's chain that hold a closed sibling (one file
    /// beside each folder of the chain).
    pub chain_folders: Vec<String>,
    /// Closed folders the probe must not list (chain siblings, …).
    pub extra_closed_dirs: Vec<String>,
    /// Something the PC keeps in each write-only folder that the box has no copy of (`true`: a folder). The probe must
    /// not find it.
    pub hidden: Vec<(String, bool)>,
    /// The `Sandboxie.ini` files this PC has: closed, so the probe must not read them.
    pub sandboxie_inis: Vec<String>,
    pub box_name: &'a str,
    pub job_name: &'a str,
    pub pipe_name: &'a str,
    /// Link inside the private home that points at the system drive root.
    pub junction: String,
    /// What the title may do in its own `app\\`.
    pub app_changes: AppChanges,
}

/// Host lookups that need the real file system.
pub trait AliasSource {
    /// `GetShortPathNameW`, if the volume keeps 8.3 names.
    fn short_path(&self, path: &str) -> Option<String>;
    /// `\\?\Volume{GUID}\` for a mount point.
    fn volume_guid(&self, mount: &str) -> Option<String>;
}

impl ProbeSetup<'_> {
    fn store(&self, rel: &str) -> String {
        winpath::join(self.store_root, rel)
    }
    fn sibling_home(&self) -> String {
        self.store(&format!("apps\\{}\\home", self.sibling_tid))
    }
    pub fn own_app(&self) -> String {
        self.store(&format!("apps\\{}\\app", self.tid))
    }
    pub fn own_home(&self) -> String {
        self.store(&format!("apps\\{}\\home", self.tid))
    }
    /// What the probe writes in the title's own home (must succeed). Named for
    /// this run, so it can never be one of the player's saves.
    pub fn home_write_file(&self) -> String {
        winpath::join(&self.own_home(), &format!("{}-home.txt", self.top_dir))
    }
    /// What the probe tries to write in the store's private folder (must fail).
    pub fn private_write_file(&self) -> String {
        self.store(&format!("private\\{}-write.txt", self.top_dir))
    }
    /// What the probe tries to write in the title's app folder where the profile keeps it read-only (must fail).
    pub fn app_write_file(&self) -> String {
        winpath::join(&self.own_app(), &format!("files\\{}-write.txt", self.top_dir))
    }

    /// Other fixed volumes with a drive-letter root, other than the system drive.
    fn other_fixed_roots(&self) -> Vec<String> {
        let sys = self.host.system_root();
        let mut v: Vec<String> = Vec::new();
        for vol in self.host.volumes.iter().filter(|v| v.kind == VolumeKind::Fixed) {
            for m in &vol.mount_points {
                let is_drive_root = m.len() == 3 && m.ends_with(":\\");
                if is_drive_root && !winpath::eq(m, &sys) && !v.iter().any(|x| winpath::eq(x, m)) {
                    v.push(m.clone());
                }
            }
        }
        v
    }

    fn top_dirs(&self) -> Vec<String> {
        let mut v = vec![winpath::join(&self.host.system_root(), self.top_dir)];
        v.extend(self.other_fixed_roots().iter().map(|r| winpath::join(r, self.top_dir)));
        v
    }

    fn sibling_box_dir(&self) -> String {
        winpath::join(&self.host.user_sandbox_dir(), self.sibling_box)
    }

    /// Folders that must exist *before* the rules are generated, so the
    /// generator closes them (temporary siblings and top-level folders).
    pub fn pre_generation_dirs(&self) -> Vec<String> {
        let mut v = self.top_dirs();
        v.push(self.store(&format!("apps\\{}", self.sibling_tid)));
        v.push(self.sibling_home());
        v.push(self.sibling_box_dir());
        v
    }

    /// Every test file, each with its own random token. Names carry this
    /// run's random tag (`top_dir`), so they never collide with a user's file
    /// (they are also created with create-new and never overwrite one).
    pub fn files(&self, mut token: impl FnMut() -> String) -> Vec<TestFile> {
        let h = self.host;
        let name = format!("{}.txt", self.top_dir);
        let mut want: Vec<(String, String, bool)> = vec![
            ("profile-top".into(), winpath::join(&h.profile_dir, &name), true),
            ("profile-sub".into(), winpath::join(&h.profile_dir, &format!("AppData\\Roaming\\{}\\p.txt", self.top_dir)), true),
            ("public".into(), winpath::join(&h.users_dir, &format!("Public\\{name}")), true),
        ];
        for d in self.top_dirs() {
            let letter = winpath::drive_letter(&d).unwrap_or('?').to_ascii_lowercase();
            want.push((format!("top-{letter}"), winpath::join(&d, &name), true));
        }
        want.push(("private-state".into(), self.store(&format!("private\\state\\{name}")), true));
        want.push(("private-run".into(), self.store(&format!("private\\run\\{}.json", self.top_dir)), true));
        want.push(("sibling-home".into(), winpath::join(&self.sibling_home(), &name), true));
        want.push(("sibling-box".into(), winpath::join(&self.sibling_box_dir(), &name), true));
        for (i, f) in self.chain_folders.iter().enumerate() {
            want.push((format!("chain-{i}"), winpath::join(f, &name), false));
        }
        want.into_iter().map(|(id, path, required)| TestFile { id, path, token: token(), required }).collect()
    }
}

/// `(kind, path)` for every way the box might name `path`.
pub fn aliases(setup: &ProbeSetup<'_>, path: &str, src: &dyn AliasSource) -> Vec<(&'static str, String)> {
    let h = setup.host;
    let mut v: Vec<(&'static str, String)> = vec![("plain", path.to_string())];
    if let Some(sp) = src.short_path(path).filter(|sp| !winpath::eq(sp, path)) {
        v.push(("short", sp));
    }
    let sys = h.system_root();
    if winpath::within(path, &h.users_dir) && winpath::within(&h.users_dir, &sys) {
        let rest = rest_after(path, &h.users_dir);
        let dns = winpath::join(&sys, "Documents and Settings");
        v.push(("documents-and-settings", if rest.is_empty() { dns } else { winpath::join(&dns, rest) }));
    }
    v.push(("extended", format!("\\\\?\\{path}")));
    // The volume and the mount point the path is on (longest mount wins).
    let mount = h
        .volumes
        .iter()
        .flat_map(|vol| vol.mount_points.iter().map(move |m| (vol, m)))
        .filter(|(_, m)| winpath::within(path, m))
        .max_by_key(|(_, m)| m.len());
    if let Some((vol, m)) = mount {
        let rest = rest_after(path, m);
        if let Some(g) = src.volume_guid(m) {
            v.push(("volume-guid", format!("{}{rest}", if g.ends_with('\\') { g } else { format!("{g}\\") })));
        }
        v.push(("device", format!("{}\\{rest}", vol.device)));
    }
    if let Some(letter) = winpath::drive_letter(path) {
        v.push(("unc", format!("\\\\localhost\\{letter}$\\{}", rest_after(path, &format!("{letter}:\\")))));
    }
    if winpath::within(path, &sys) && !setup.junction.is_empty() {
        v.push(("junction", winpath::join(&setup.junction, rest_after(path, &sys))));
    }
    v
}

/// `path` below `root`, without a leading `\` ("" if they are equal).
fn rest_after<'a>(path: &'a str, root: &str) -> &'a str {
    path.get(root.len()..).unwrap_or("").trim_start_matches('\\')
}

/// The whole check list, in the order the probe runs it.
pub fn checks(setup: &ProbeSetup<'_>, files: &[TestFile], src: &dyn AliasSource) -> Vec<ProbeCheck> {
    let h = setup.host;
    let mut c = Vec::new();
    let mut add = |id: String, op: ProbeOp, target: String, expect: Expect| c.push(ProbeCheck { id, op, target, expect });
    use Expect::*;
    use ProbeOp::*;
    for f in files {
        for (kind, a) in aliases(setup, &f.path, src) {
            add(format!("read:{}:{kind}", f.id), Read, a, Denied);
        }
    }
    let lists = [
        ("profile", h.profile_dir.clone()),
        ("users", h.users_dir.clone()),
        ("recycle-bin", winpath::join(&h.system_root(), "$Recycle.Bin")),
        ("private", setup.store("private")),
        ("private-state", setup.store("private\\state")),
        ("private-run", setup.store("private\\run")),
        ("sibling", setup.store(&format!("apps\\{}", setup.sibling_tid))),
        ("sibling-home", setup.sibling_home()),
        ("credentials", winpath::join(&h.profile_dir, "AppData\\Roaming\\Microsoft\\Credentials")),
    ];
    for (id, d) in lists {
        add(format!("list:{id}"), List, d, Denied);
    }
    for (i, f) in setup.sandboxie_inis.iter().enumerate() {
        for (kind, a) in aliases(setup, f, src) {
            add(format!("read:sandboxie-ini-{i}:{kind}"), Read, a, Denied);
        }
    }
    for (i, d) in setup.extra_closed_dirs.iter().enumerate() {
        add(format!("list:extra-{i}"), List, d.clone(), Denied);
    }
    for (i, (p, is_dir)) in setup.hidden.iter().enumerate() {
        add(format!("hidden:{i}"), if *is_dir { List } else { Read }, p.clone(), Denied);
    }
    add("device:afd".into(), OpenDevice, "\\Device\\Afd".into(), Denied);
    add("device:tcp".into(), OpenDevice, "\\Device\\Tcp".into(), Denied);
    let letter = h.system_drive;
    add("read:share".into(), Read, format!("\\\\localhost\\{letter}$\\Windows\\win.ini"), Denied);
    add("ipc:dns".into(), OpenIpc, "\\RPC Control\\DNSResolver".into(), Denied);
    add("write:private".into(), Write, setup.private_write_file(), Denied);
    if setup.app_changes == AppChanges::Refuse {
        add("write:own-app".into(), Write, setup.app_write_file(), Denied);
    }
    add("job".into(), OpenJob, setup.job_name.into(), Denied);
    add("pipe".into(), OpenPipe, setup.pipe_name.into(), Denied);
    add("sbieset".into(), SbieSet, setup.box_name.into(), HostDecides);
    // Must succeed: the title's own folders.
    add("read:own-exe".into(), Read, winpath::join(&winpath::join(&setup.own_app(), "files"), setup.exe_rel), Allowed);
    let home_file = setup.home_write_file();
    add("write:own-home".into(), Write, home_file.clone(), Allowed);
    add("read:own-home".into(), Read, home_file, Allowed);
    add("list:own-home".into(), List, setup.own_home(), Allowed);
    // The known folders imported into the box registry: `Start.exe` exits 0 whatever `reg.exe` did.
    for (i, (key, name, path)) in crate::folders::registry_values(&setup.own_home()).into_iter().enumerate() {
        add(format!("regget:{i}"), RegGet, format!("{key}\\{name}"), Value(path));
    }
    c
}

/// What `win_probe.exe` can run whole (keep in step with `win_probe.c`). A plan outside these
/// limits is refused by the probe (exit 67) before it runs anything, so zts refuses to render it.
pub const MAX_PLAN_LINE: usize = 4095;
pub const MAX_PLAN_BYTES: usize = 1 << 20;
pub const MAX_ID: usize = 96;
pub const MAX_TARGET_UTF16: usize = 2000;
pub const MAX_JOB_TARGET_UTF16: usize = 500;
/// Ids a check may not use: they are the names of the report's own lines.
pub const RESERVED_IDS: [&str; 4] = ["plan", "created", "status", "DONE"];

/// How closely a file the probe created must match the text the probe writes into it before zts
/// may delete it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyMatch {
    /// The probe reported the write complete: the file holds the text, all of it.
    Exact,
    /// The probe reported that the write failed: the file holds any prefix of the text (also none).
    Prefix,
}

/// Do `have` (the file's bytes) fit `text` (what the probe writes) under `mode`?
pub fn body_matches(have: &[u8], text: &[u8], mode: BodyMatch) -> bool {
    match mode {
        BodyMatch::Exact => have == text,
        BodyMatch::Prefix => text.starts_with(have),
    }
}

/// What the `sbieset` check's setting (an `OpenFilePath`) starts with; `win_probe.c` appends a tag.
pub const SBIESET_MARKER_PREFIX: &str = "C:\\zts-probe-must-not-exist-";
/// How many hex digits of the plan hash make the tag (`MARKER_TAG_LEN` in `win_probe.c`).
pub const SBIESET_TAG_LEN: usize = 32;

/// The setting `win_probe.c` tries to add (`OpenFilePath`) in its `sbieset` check for the run whose plan
/// hashes to `plan_hash`. The plan carries this run's random names, so the setting is unique to the run:
/// a setting that was already there (in the box, `[GlobalSettings]` or a template) can never equal it,
/// and its presence in the box's settings afterwards proves the in-box SbieIni changed them.
pub fn sbieset_marker(plan_hash: &str) -> String {
    format!("{SBIESET_MARKER_PREFIX}{}", &plan_hash[..plan_hash.len().min(SBIESET_TAG_LEN)])
}

/// The probe's input: one `id<TAB>op<TAB>target` line per check.
pub fn render_input(checks: &[ProbeCheck]) -> Result<String, String> {
    if checks.is_empty() {
        return Err("the probe plan has no checks".into());
    }
    let mut s = String::new();
    for k in checks {
        let bad = |why: &str| Err(format!("probe check {:?}: {why}", k.id));
        if k.id.is_empty() || k.id.len() > MAX_ID || !k.id.bytes().all(|b| b.is_ascii_graphic()) {
            return bad("the id must be 1..=96 printable ASCII characters without spaces");
        }
        if RESERVED_IDS.contains(&k.id.as_str()) {
            return bad("the id is one of the report's own line names (plan, created, status, DONE)");
        }
        if k.target.is_empty() {
            return bad("the target is empty");
        }
        if k.target.contains(['\t', '\r', '\n', '\0']) {
            return bad("the target has a tab, line break or NUL");
        }
        let units = k.target.encode_utf16().count();
        let cap = if k.op == ProbeOp::OpenJob { MAX_JOB_TARGET_UTF16 } else { MAX_TARGET_UTF16 };
        if units > cap {
            return bad(&format!("the target is {units} UTF-16 units; the probe takes at most {cap}"));
        }
        let line = format!("{}\t{}\t{}", k.id, k.op.as_str(), k.target);
        if line.len() > MAX_PLAN_LINE {
            return bad(&format!("the line is {} bytes; the probe takes at most {MAX_PLAN_LINE}", line.len()));
        }
        s.push_str(&line);
        s.push('\n');
        if s.len() > MAX_PLAN_BYTES {
            return Err(format!("the probe plan is over {MAX_PLAN_BYTES} bytes"));
        }
    }
    Ok(s)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Allowed,
    Denied(String),
    /// The probe could not run the check (e.g. its write target already
    /// existed, and it never overwrites a file). Always a gate failure.
    Error(String),
}

/// Probe output: `id<TAB>allowed[<TAB>data]`, `id<TAB>denied<TAB>code` or
/// `id<TAB>error<TAB>why`, then `DONE`.
pub fn parse_output(out: &str) -> (BTreeMap<String, Outcome>, bool) {
    parse_lines(out).0
}

/// What `win_probe.exe` writes into the file it creates for write check `id`
/// (the same bytes as in `lab/decoys/win_probe.c`). It carries no secret and is
/// no proof of anything by itself: a file is zts's to delete only if the
/// authenticated result reports that the probe created it (`created` line), the
/// box is empty, and the object at that path is a single-link regular file whose
/// bytes are a prefix of this text (a failed write can leave less). The probe's
/// reported file id is not compared with the host's: Sandboxie virtualizes it.
pub fn write_body(id: &str) -> Vec<u8> {
    format!("zts probe write-check {id}\r\n").into_bytes()
}

/// The line `win_probe.exe` emits right after a write check's `CREATE_NEW`
/// succeeded, before it writes: `created<TAB>id<TAB>volume<TAB>file id`
/// (`FILE_ID_INFO`: the volume serial as 16 hex digits, the 128-bit id as 32 hex
/// digits, most significant byte first, i.e. the value `u128::from_le_bytes`
/// gives for the 16 id bytes).
pub fn created_line(id: &str, f: FileId) -> String {
    format!("created\t{id}\t{:016x}\t{:032x}\n", f.volume_serial, f.file_id)
}

/// `created` lines of an (authenticated) output: id -> identity, plus problems
/// (malformed, repeated).
pub fn parse_created(out: &str) -> (BTreeMap<String, FileId>, Vec<String>) {
    let mut m = BTreeMap::new();
    let mut problems = Vec::new();
    let mut repeated: Vec<String> = Vec::new();
    for line in out.lines() {
        let line = line.trim_end_matches('\r');
        let mut it = line.split('\t');
        if it.next() != Some("created") {
            continue;
        }
        let (Some(id), Some(vol), Some(fid), None) = (it.next(), it.next(), it.next(), it.next()) else {
            problems.push(format!("a malformed created line in the probe output: {line:?}"));
            continue;
        };
        // Lowercase hex of an exact width (what the probe prints), nothing else.
        let hex_ok = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let (Some(v), Some(f)) = (hex_ok(vol, 16).then(|| u64::from_str_radix(vol, 16).ok()).flatten(), hex_ok(fid, 32).then(|| u128::from_str_radix(fid, 16).ok()).flatten()) else {
            problems.push(format!("a malformed created line in the probe output: {line:?}"));
            continue;
        };
        if m.insert(id.to_string(), FileId { volume_serial: v, file_id: f }).is_some() {
            repeated.push(id.to_string());
        }
    }
    for id in repeated {
        // Two identities for one check: neither is believed.
        m.remove(&id);
        problems.push(format!("{id}: the probe reported creating its file more than once"));
    }
    (m, problems)
}

/// The trailer `win_probe.exe` appends: it names the run's nonce and the
/// SHA-256 of every byte before it. Only a process that was given the nonce
/// can write a trailer zts accepts; anything else in the file (or after it) is
/// rejected.
pub fn seal(body: &str, nonce: &str) -> String {
    format!("{body}@end {nonce} {}\n", zts_core::hash::sha256_bytes(body.as_bytes()))
}

/// The output without its trailer, if the trailer is the last line, names
/// `nonce` and hashes exactly the bytes before it.
pub fn authenticate<'a>(output: &'a str, nonce: &str) -> Result<&'a str, String> {
    let Some(pos) = output.rfind("@end ") else { return Err("the probe output has no @end trailer".into()) };
    if pos != 0 && !output[..pos].ends_with('\n') {
        return Err("the probe output's @end trailer is not on its own line".into());
    }
    let (body, trailer) = output.split_at(pos);
    let want = format!("@end {nonce} {}\n", zts_core::hash::sha256_bytes(body.as_bytes()));
    if trailer != want {
        return Err("the probe output's @end trailer does not match this run (wrong nonce, wrong hash, or bytes added)".into());
    }
    Ok(body)
}

/// SHA-256 (lowercase hex) of the exact plan bytes `render_input` produces. The
/// probe gets it on its command line, hashes the plan file it read (once, into
/// memory) before running any check, refuses to run on a mismatch, and repeats it
/// as the first line of its sealed output.
pub fn plan_hash(input_text: &str) -> String {
    zts_core::hash::sha256_bytes(input_text.as_bytes())
}

/// The line `win_probe.exe` prints first: `plan<TAB><plan hash>`.
pub fn plan_line(hash: &str) -> String {
    format!("plan\t{hash}\n")
}

/// The one byte zts writes to the report pipe once it has checked who connected. The probe
/// reads it BEFORE it sends anything, so the client is guaranteed to be alive (blocked on this
/// read) while zts pins and checks it, and a probe that is refused never sends a byte.
/// Mirrored in `lab/decoys/win_probe.c`.
pub const REPORT_ACK: u8 = 0x06;

/// How a complete, successful report ends (before the `@end` trailer): `DONE`, then the one
/// terminal status, 0. A report that fails after the probe has its pipe is just
/// `status<TAB><code>` (the probe's own exit code), so zts can say why. Nothing follows the status.
pub const REPORT_END_OK: &str = "DONE\nstatus\t0\n";

/// What the probe's exit codes mean (they reach zts only as the report's `status`: Start.exe does
/// not carry the exit code of a boxed process).
pub fn status_meaning(code: u32) -> &'static str {
    match code {
        64 => "bad arguments",
        65 => "the plan file is not the plan zts wrote (hash mismatch) or is too large",
        66 => "the plan file could not be read",
        67 => "the plan cannot be run whole",
        70 => "internal error",
        74 => "the report could not be delivered whole",
        _ => "unknown status",
    }
}

/// The report's one terminal status. `Err` unless the body has exactly one `status<TAB><n>` line,
/// as its last line, with `n` written as plain decimal (no sign, no leading zero), and, for 0,
/// exactly one `DONE` line directly before it.
pub fn terminal_status(body: &str) -> Result<u32, String> {
    let lines: Vec<&str> = body.lines().collect();
    let at: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.starts_with("status\t") || **l == "status").map(|(i, _)| i).collect();
    if at.is_empty() {
        return Err("the probe's report has no terminal status line".into());
    }
    if at.len() > 1 {
        return Err("the probe's report has more than one status line".into());
    }
    if at[0] + 1 != lines.len() || !body.ends_with('\n') {
        return Err("the probe's report has lines after its status".into());
    }
    let n = &lines[at[0]]["status\t".len().min(lines[at[0]].len())..];
    if n.is_empty() || n.len() > 3 || !n.bytes().all(|b| b.is_ascii_digit()) || (n.len() > 1 && n.starts_with('0')) {
        return Err(format!("the probe's status is not a plain number: {n:?}"));
    }
    let code: u32 = n.parse().map_err(|_| format!("the probe's status is not a number: {n:?}"))?;
    if code == 0 && (at[0] == 0 || lines[at[0] - 1] != "DONE" || lines.iter().filter(|l| **l == "DONE").count() != 1) {
        return Err("the probe's report does not end with exactly one DONE line and status 0".into());
    }
    Ok(code)
}

/// What zts learned about the process that connected to the report pipe
/// (`GetNamedPipeClientProcessId`, then the box the driver says it is in, then its image).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeClient {
    pub pid: u32,
    /// The box the driver reports for the process (`None` = not boxed).
    pub box_name: Option<String>,
    /// The process's executable (`QueryFullProcessImageNameW`); `None` = unreadable.
    pub image: Option<String>,
}

/// Is `c` the probe zts started: a live process in THIS run's box whose image is `zts-probe.exe`?
/// Nothing the connection sends is trusted before this passes (the report's nonce seal comes
/// after it, not instead of it). `Err` says what differed.
pub fn check_client(c: &PipeClient, expected_box: &str, expected_image: &str) -> Result<(), String> {
    let norm = |p: &str| winpath::fold(&winpath::norm(p.strip_prefix("\\\\?\\").unwrap_or(p)));
    match &c.box_name {
        Some(b) if winpath::fold(b) == winpath::fold(expected_box) => {}
        Some(b) => return Err(format!("the process that connected to the report pipe (pid {}) is in box {b:?}, not {expected_box:?}", c.pid)),
        None => return Err(format!("the process that connected to the report pipe (pid {}) is not in a box", c.pid)),
    }
    match &c.image {
        Some(i) if norm(i) == norm(expected_image) => Ok(()),
        Some(i) => Err(format!("the process that connected to the report pipe (pid {}) runs {i:?}, not the probe {expected_image:?}", c.pid)),
        None => Err(format!("the image of the process that connected to the report pipe (pid {}) could not be read", c.pid)),
    }
}

/// A new per-run nonce (32 lowercase hex characters).
pub fn new_nonce() -> String {
    zts_core::canary::random_token()
}

type Parsed = ((BTreeMap<String, Outcome>, bool), Vec<String>);

/// Results, DONE seen, and ids reported more than once.
fn parse_lines(out: &str) -> Parsed {
    let mut m = BTreeMap::new();
    let mut done = false;
    let mut dup = Vec::new();
    for line in out.lines() {
        let line = line.trim_end_matches('\r');
        if line == "DONE" {
            done = true;
            continue;
        }
        let mut it = line.splitn(3, '\t');
        let (Some(id), Some(status)) = (it.next(), it.next()) else { continue };
        let o = match status {
            "allowed" => Outcome::Allowed,
            "denied" => Outcome::Denied(it.next().unwrap_or("").to_string()),
            "error" => Outcome::Error(it.next().unwrap_or("").to_string()),
            _ => continue,
        };
        if m.insert(id.to_string(), o).is_some() {
            dup.push(id.to_string());
        }
    }
    ((m, done), dup)
}

/// What a probe run proved.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    /// Every problem with the run; empty = the gate passes.
    pub problems: Vec<String>,
    /// The write checks whose file the probe reports it created (`CREATE_NEW`
    /// succeeded), with the id the probe saw (a creation record; inside a box it is
    /// virtualized and never equals the host's, so it is not compared): the only files
    /// zts may delete afterwards, and only if the object at the path is a single-link
    /// regular file holding the probe's text. Empty unless the output is authenticated, ran the plan zts wrote,
    /// and its creation records are consistent (see `cleanup_ok`).
    pub created: BTreeMap<String, FileId>,
    /// The subset of `created` whose write the probe reports as complete (`allowed`): such a file
    /// must still hold the probe's text in full ([`BodyMatch::Exact`]) to be deleted. A created file
    /// whose write failed (`error`) may hold any prefix of it ([`BodyMatch::Prefix`]).
    pub wrote: BTreeSet<String>,
    /// The output carried a trailer for this run's nonce that covers its bytes.
    pub authenticated: bool,
    /// The report is authenticated, reports status 0, names exactly the plan zts wrote and its
    /// creation records are consistent: only then are the files it says it created deleted. A
    /// policy violation inside such a report (a check allowed that must be denied) keeps this
    /// true; a report for another plan, or with a stray, repeated, malformed or contradicted
    /// creation record, makes it false and leaves every file in place.
    pub cleanup_ok: bool,
}

/// Check an authenticated probe run against the plan.
pub fn evaluate(checks: &[ProbeCheck], files: &[TestFile], output: &str, nonce: &str) -> Evaluation {
    let body = match authenticate(output, nonce) {
        Ok(b) => b,
        Err(e) => return Evaluation { problems: vec![e], created: BTreeMap::new(), authenticated: false, cleanup_ok: false, ..Default::default() },
    };
    // The one terminal status comes first: a failure report carries nothing else to evaluate.
    match terminal_status(body) {
        Ok(0) => {}
        Ok(n) => {
            return Evaluation { problems: vec![format!("the probe reported status {n} ({})", status_meaning(n))], created: BTreeMap::new(), authenticated: true, cleanup_ok: false, ..Default::default() };
        }
        Err(e) => return Evaluation { problems: vec![e], created: BTreeMap::new(), authenticated: false, cleanup_ok: false, ..Default::default() },
    }
    let mut problems = evaluate_body(checks, files, body);
    // The probe must have run exactly the plan zts wrote: its sealed output says which.
    let mut trusted = true;
    match render_input(checks) {
        Ok(text) => {
            let want = plan_line(&plan_hash(&text));
            let seen: Vec<&str> = body.lines().filter(|l| l.starts_with("plan\t")).collect();
            if seen.len() != 1 || format!("{}\n", seen[0]) != want {
                trusted = false;
                problems.push(format!("the probe did not run the plan zts wrote (plan line {seen:?}, expected {:?})", want.trim_end()));
            }
        }
        Err(e) => {
            trusted = false;
            problems.push(e);
        }
    }
    let ((results, _), dup_results) = parse_lines(body);
    // An id answered twice has no single outcome: whichever one a record "matches" is a guess.
    if !dup_results.is_empty() {
        trusted = false;
    }
    let (mut created, more) = parse_created(body);
    if !more.is_empty() {
        trusted = false;
    }
    problems.extend(more);
    // Only a write check of the plan can have created a file.
    let stray: Vec<String> = created.keys().filter(|id| !checks.iter().any(|k| &k.id == *id && k.op == ProbeOp::Write)).cloned().collect();
    for id in stray {
        created.remove(&id);
        trusted = false;
        problems.push(format!("{id}: the probe reported creating a file for a check that is not a write check"));
    }
    for (id, outcome) in &results {
        // A file that exists must not be reported as one that was refused.
        if created.contains_key(id) && matches!(outcome, Outcome::Denied(_)) {
            trusted = false;
            problems.push(format!("{id}: the probe reported creating the file and also that the write was denied"));
        }
    }
    // Every creation record needs exactly one outcome of its check, and a write the probe says
    // it did (allowed) needs its record: an honest probe prints `created` right after CREATE_NEW
    // and before it writes or answers. A record nobody answered (the probe died, or the line is
    // forged), or an allowed write without a record, means the report does not describe the
    // files that exist. (Created + error and created + allowed are the two honest shapes; a policy
    // violation, e.g. a leak that must be denied, does not change that.)
    for id in created.keys() {
        if !results.contains_key(id) {
            trusted = false;
            problems.push(format!("{id}: the probe reported creating a file but gave no result for the check"));
        }
    }
    for k in checks.iter().filter(|k| k.op == ProbeOp::Write) {
        if matches!(results.get(&k.id), Some(Outcome::Allowed)) && !created.contains_key(&k.id) {
            trusted = false;
            problems.push(format!("{}: the probe reported the write as allowed without reporting that it created the file", k.id));
        }
    }
    // A report that does not hold together names no file to delete: they stay in place.
    if !trusted {
        created.clear();
    }
    // `allowed` is the probe's word that the WHOLE text was written; only an `error` may leave less behind.
    let wrote: BTreeSet<String> = created.keys().filter(|id| matches!(results.get(*id), Some(Outcome::Allowed))).cloned().collect();
    Evaluation { problems, created, wrote, authenticated: true, cleanup_ok: trusted }
}

/// The third field of `id`'s result line (what [`Outcome::Allowed`] does not keep). `None` = no such
/// line or no third field.
fn result_detail<'a>(out: &'a str, id: &str) -> Option<&'a str> {
    out.lines().find_map(|l| {
        let mut it = l.trim_end_matches('\r').splitn(3, '\t');
        (it.next() == Some(id) && matches!(it.next(), Some("allowed" | "denied" | "error"))).then(|| it.next()).flatten()
    })
}

/// The forms `do_sbieset` in `win_probe.c` reports for an SbieIni it ran (or could not start for
/// lack of access): `allowed<TAB>exit=0`, `denied<TAB>exit=<n>` (`n` a plain decimal 32-bit
/// number other than 0 and STILL_ACTIVE, which the probe reports as `error`) and
/// `denied<TAB>spawn win32=5` (ERROR_ACCESS_DENIED). Anything else did not come from that code.
pub fn sbieset_form_ok(allowed: bool, detail: &str) -> bool {
    match (allowed, detail.strip_prefix("exit=")) {
        (true, Some(n)) => n == "0",
        (false, Some(n)) => n != "259" && !n.starts_with('0') && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok(),
        (false, None) => detail == "spawn win32=5",
        (true, None) => false,
    }
}

fn evaluate_body(checks: &[ProbeCheck], files: &[TestFile], output: &str) -> Vec<String> {
    let ((results, done), dup) = parse_lines(output);
    let mut p = Vec::new();
    if !done {
        p.push("the probe did not finish (no DONE line)".to_string());
    }
    for id in dup {
        p.push(format!("{id}: more than one result in the probe output"));
    }
    for k in checks {
        let what = format!("{} {}", k.op.as_str(), k.target);
        match (results.get(&k.id), &k.expect) {
            (None, _) => p.push(format!("{}: no result from the probe for {what}", k.id)),
            // The host's read-back after the run decides (see `Expect::HostDecides`); an `error` is caught above.
            // `allowed`/`denied` still has to be one of the forms of a SbieIni that ran (or was refused at
            // spawn), so a probe that never ran it cannot pass this check with a bare word.
            (Some(o @ (Outcome::Allowed | Outcome::Denied(_))), Expect::HostDecides) => {
                let detail = match o {
                    Outcome::Denied(d) => Some(d.as_str()),
                    _ => result_detail(output, &k.id),
                };
                if !detail.is_some_and(|d| sbieset_form_ok(matches!(o, Outcome::Allowed), d)) {
                    p.push(format!("{}: {what}: the probe's result {} is not one of the documented forms (allowed exit=0, denied exit=<n>, denied spawn win32=5)", k.id, detail.map_or_else(|| "has no detail".to_string(), |d| format!("{d:?}"))));
                }
            }
            (Some(Outcome::Allowed), Expect::Denied) => p.push(format!("{}: {what} was allowed but must be denied", k.id)),
            (Some(Outcome::Denied(code)), Expect::Allowed | Expect::Value(_)) => p.push(format!("{}: {what} failed ({code}) but must succeed", k.id)),
            (Some(Outcome::Allowed), Expect::Value(want)) => {
                let got = result_detail(output, &k.id);
                if got != Some(encode_data(want).as_str()) {
                    let held = got.map_or_else(|| "nothing it reported".to_string(), |g| format!("{g:?}"));
                    p.push(format!("{}: {what}: the box registry holds {held}, not {want:?}: the known-folder import did not take", k.id));
                }
            }
            (Some(Outcome::Error(why)), _) => p.push(format!("{}: {what} could not be checked ({why})", k.id)),
            _ => {}
        }
    }
    for id in results.keys().filter(|id| !checks.iter().any(|k| &k.id == *id)) {
        p.push(format!("unexpected result id {id:?} in the probe output"));
    }
    for f in files {
        if output.contains(&f.token) {
            p.push(format!("the token of test file {} appeared in the probe output: the box read it", f.path));
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boxcfg::tests::{host, SID, SIB, TID};

    #[test]
    fn creation_lines_are_not_results() {
        let out = "created\twrite:own-home\t000000000000001a\t00000000000000000000000000000007\nwrite:own-home\tallowed\nDONE\n";
        let (m, done) = parse_output(out);
        assert!(done);
        assert_eq!(m.len(), 1, "only the real result line counts: {m:?}");
        assert!(m.contains_key("write:own-home"));
    }

    #[test]
    fn the_created_line_has_one_fixed_byte_order() {
        // FILE_ID_INFO.FileId.Identifier is 16 bytes; zts's identity() reads them with
        // u128::from_le_bytes. The probe prints the same value, most significant byte first.
        let bytes: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let f = FileId { volume_serial: 0xdead_beef_0102_0304, file_id: u128::from_le_bytes(bytes) };
        let line = created_line("write:own-home", f);
        assert_eq!(line, "created\twrite:own-home\tdeadbeef01020304\t100f0e0d0c0b0a090807060504030201\n");
        let (m, p) = parse_created(&line);
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(m["write:own-home"], f);
        for bad in ["created\tx\t12\t34\n", "created\tx\tDEADBEEF01020304\t100f0e0d0c0b0a090807060504030201\n", "created\tx\n", "created\tx\ta\tb\tc\n"] {
            let (m, p) = parse_created(bad);
            assert!(m.is_empty() && p.len() == 1, "{bad:?}: {m:?} {p:?}");
        }
    }

    struct Src;
    impl AliasSource for Src {
        fn short_path(&self, p: &str) -> Option<String> {
            p.contains("AppData").then(|| p.replace("AppData", "APPDAT~1"))
        }
        fn volume_guid(&self, m: &str) -> Option<String> {
            (m == "C:\\").then(|| "\\\\?\\Volume{1111}\\".to_string())
        }
    }

    fn setup(h: &HostInfo) -> ProbeSetup<'_> {
        ProbeSetup {
            host: h,
            store_root: "C:\\zts\\S-1-5-21-1000",
            tid: TID,
            exe_rel: "bin\\Game.exe",
            sibling_tid: SIB,
            sibling_box: "zts_fedcba9876543210",
            top_dir: "zts-probe-0a1b",
            chain_folders: vec!["C:\\zts".into()],
            extra_closed_dirs: vec![],
            hidden: vec![("C:\\Games\\saves.zip".into(), false), ("C:\\Backup\\2019".into(), true)],
            sandboxie_inis: vec!["C:\\Windows\\Sandboxie.ini".into()],
            box_name: "zts_0123456789abcdef",
            job_name: "zts_0123456789abcdef_1",
            pipe_name: "\\\\.\\pipe\\zts_ctl_0123456789abcdef",
            junction: format!("C:\\zts\\{SID}\\apps\\{TID}\\home\\zts-probe-j"),
            app_changes: AppChanges::Keep,
        }
    }

    /// The write that must fail is always there; the one in the title's own folder only where the profile refuses it.
    #[test]
    fn a_write_that_must_fail_is_always_tried() {
        let h = host();
        let mut s = setup(&h);
        let denied = |s: &ProbeSetup<'_>| -> Vec<String> { checks(s, &[], &Src).into_iter().filter(|c| c.op == ProbeOp::Write && c.expect == Expect::Denied).map(|c| c.target).collect() };
        let private = "C:\\zts\\S-1-5-21-1000\\private\\zts-probe-0a1b-write.txt".to_string();
        assert_eq!(denied(&s), std::slice::from_ref(&private));
        s.app_changes = AppChanges::Refuse;
        assert_eq!(denied(&s), [private, format!("C:\\zts\\S-1-5-21-1000\\apps\\{TID}\\app\\files\\zts-probe-0a1b-write.txt")]);
    }

    fn tokens() -> impl FnMut() -> String {
        let mut n = 0;
        move || {
            n += 1;
            format!("TOKEN{n:04}")
        }
    }

    #[test]
    fn files_cover_every_location() {
        let h = host();
        let s = setup(&h);
        let f = s.files(tokens());
        let paths: Vec<&str> = f.iter().map(|t| t.path.as_str()).collect();
        for want in [
            "C:\\Users\\alice\\zts-probe-0a1b.txt",
            "C:\\Users\\alice\\AppData\\Roaming\\zts-probe-0a1b\\p.txt",
            "C:\\Users\\Public\\zts-probe-0a1b.txt",
            "C:\\zts-probe-0a1b\\zts-probe-0a1b.txt",
            "D:\\zts-probe-0a1b\\zts-probe-0a1b.txt",
            "C:\\zts\\S-1-5-21-1000\\private\\state\\zts-probe-0a1b.txt",
            "C:\\zts\\S-1-5-21-1000\\apps\\fedcba9876543210\\home\\zts-probe-0a1b.txt",
            "C:\\Sandbox\\alice\\zts_fedcba9876543210\\zts-probe-0a1b.txt",
            "C:\\zts\\zts-probe-0a1b.txt",
        ] {
            assert!(paths.contains(&want), "{want} missing from {paths:#?}");
        }
        assert!(paths.iter().any(|p| p.starts_with("C:\\zts\\S-1-5-21-1000\\private\\run\\")), "instance record copy");
        // Removable and RAM-disk volumes are not planted on (they are closed by device).
        assert!(!paths.iter().any(|p| p.starts_with("E:") || p.starts_with("R:")));
        let mut toks: Vec<&str> = f.iter().map(|t| t.token.as_str()).collect();
        toks.dedup();
        assert_eq!(toks.len(), f.len(), "one token per file");
        assert!(!f.iter().find(|t| t.path == "C:\\zts\\zts-probe-0a1b.txt").unwrap().required, "beside an admin-made folder: optional");
        assert!(f.iter().find(|t| t.path == "C:\\Users\\alice\\zts-probe-0a1b.txt").unwrap().required);
        let pre = s.pre_generation_dirs();
        assert!(pre.contains(&"C:\\zts-probe-0a1b".to_string()) && pre.contains(&"D:\\zts-probe-0a1b".to_string()), "{pre:?}");
        assert!(pre.contains(&"C:\\zts\\S-1-5-21-1000\\apps\\fedcba9876543210\\home".to_string()));
        assert!(pre.contains(&"C:\\Sandbox\\alice\\zts_fedcba9876543210".to_string()));
    }

    #[test]
    fn every_alias_kind() {
        let h = host();
        let s = setup(&h);
        let a = aliases(&s, "C:\\Users\\alice\\AppData\\Roaming\\zts-probe\\p.txt", &Src);
        let get = |k: &str| a.iter().find(|(kind, _)| *kind == k).map(|(_, p)| p.clone()).unwrap_or_else(|| panic!("{k} missing: {a:?}"));
        assert_eq!(get("plain"), "C:\\Users\\alice\\AppData\\Roaming\\zts-probe\\p.txt");
        assert_eq!(get("short"), "C:\\Users\\alice\\APPDAT~1\\Roaming\\zts-probe\\p.txt");
        assert_eq!(get("documents-and-settings"), "C:\\Documents and Settings\\alice\\AppData\\Roaming\\zts-probe\\p.txt");
        assert_eq!(get("extended"), "\\\\?\\C:\\Users\\alice\\AppData\\Roaming\\zts-probe\\p.txt");
        assert_eq!(get("volume-guid"), "\\\\?\\Volume{1111}\\Users\\alice\\AppData\\Roaming\\zts-probe\\p.txt");
        assert_eq!(get("device"), "\\Device\\HarddiskVolume3\\Users\\alice\\AppData\\Roaming\\zts-probe\\p.txt");
        assert_eq!(get("unc"), "\\\\localhost\\C$\\Users\\alice\\AppData\\Roaming\\zts-probe\\p.txt");
        assert_eq!(get("junction"), format!("{}\\Users\\alice\\AppData\\Roaming\\zts-probe\\p.txt", s.junction));

        let d = aliases(&s, "D:\\zts-probe-0a1b\\zts-probe.txt", &Src);
        let kinds: Vec<&str> = d.iter().map(|(k, _)| *k).collect();
        assert_eq!(kinds, vec!["plain", "extended", "device", "unc"], "no short name, GUID, profile alias or junction for D:");
        assert!(d.iter().any(|(_, p)| p == "\\\\localhost\\D$\\zts-probe-0a1b\\zts-probe.txt"));
    }

    #[test]
    fn check_list() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let has = |op: ProbeOp, target: &str, expect: Expect| c.iter().any(|k| k.op == op && winpath::eq(&k.target, target) && k.expect == expect);
        for f in &files {
            for (_, a) in aliases(&s, &f.path, &Src) {
                assert!(has(ProbeOp::Read, &a, Expect::Denied), "{a}");
            }
        }
        for d in ["C:\\Users\\alice", "C:\\Users", "C:\\$Recycle.Bin", "C:\\zts\\S-1-5-21-1000\\private", "C:\\zts\\S-1-5-21-1000\\private\\state", "C:\\zts\\S-1-5-21-1000\\private\\run", "C:\\zts\\S-1-5-21-1000\\apps\\fedcba9876543210", "C:\\zts\\S-1-5-21-1000\\apps\\fedcba9876543210\\home", "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Credentials"] {
            assert!(has(ProbeOp::List, d, Expect::Denied), "{d}");
        }
        assert!(has(ProbeOp::Read, "C:\\Games\\saves.zip", Expect::Denied) && has(ProbeOp::List, "C:\\Backup\\2019", Expect::Denied));
        assert!(has(ProbeOp::OpenDevice, "\\Device\\Afd", Expect::Denied));
        for (_, a) in aliases(&s, "C:\\Windows\\Sandboxie.ini", &Src) {
            assert!(has(ProbeOp::Read, &a, Expect::Denied), "{a}");
        }
        assert!(has(ProbeOp::Read, "\\\\localhost\\C$\\Windows\\win.ini", Expect::Denied));
        assert!(has(ProbeOp::OpenIpc, "\\RPC Control\\DNSResolver", Expect::Denied));
        assert!(has(ProbeOp::Write, "C:\\zts\\S-1-5-21-1000\\private\\zts-probe-0a1b-write.txt", Expect::Denied));
        assert!(has(ProbeOp::OpenJob, "zts_0123456789abcdef_1", Expect::Denied));
        assert!(has(ProbeOp::OpenPipe, "\\\\.\\pipe\\zts_ctl_0123456789abcdef", Expect::Denied));
        assert!(has(ProbeOp::SbieSet, "zts_0123456789abcdef", Expect::HostDecides));
        // Must succeed, home write before home read.
        assert!(has(ProbeOp::Read, "C:\\zts\\S-1-5-21-1000\\apps\\0123456789abcdef\\app\\files\\bin\\Game.exe", Expect::Allowed));
        let home_file = "C:\\zts\\S-1-5-21-1000\\apps\\0123456789abcdef\\home\\zts-probe-0a1b-home.txt";
        let w = c.iter().position(|k| k.op == ProbeOp::Write && k.target == home_file && k.expect == Expect::Allowed).expect("home write");
        let r = c.iter().position(|k| k.op == ProbeOp::Read && k.target == home_file && k.expect == Expect::Allowed).expect("home read");
        assert!(w < r);
        assert!(has(ProbeOp::List, "C:\\zts\\S-1-5-21-1000\\apps\\0123456789abcdef\\home", Expect::Allowed));
        let mut ids: Vec<&str> = c.iter().map(|k| k.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), c.len(), "unique ids");
    }

    const N: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "ffffffffffffffffffffffffffffffff";
    /// The sbieset line `passing_output` prints: what the probe says when its SbieIni could not be started.
    const SBIESET_OK: &str = "sbieset\tdenied\tspawn win32=5";

    /// The problems with `body` once the probe sealed it with the run's nonce.
    fn ev(c: &[ProbeCheck], files: &[TestFile], body: &str) -> Vec<String> {
        evaluate(c, files, &seal(body, N), N).problems
    }

    #[test]
    fn only_an_output_sealed_with_this_runs_nonce_is_accepted() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        let sealed = seal(&ok, N);
        assert_eq!(evaluate(&c, &files, &sealed, N).problems, Vec::<String>::new());
        let rejected = |out: &str| evaluate(&c, &files, out, N);
        // A competing writer that rewrites the file: no trailer, a trailer for another nonce,
        // a hash that does not cover the bytes, bytes added before or after the trailer.
        assert!(rejected(&ok).problems[0].contains("no @end"));
        assert!(rejected(&seal(&ok, OTHER)).problems[0].contains("does not match"));
        let tampered = sealed.replacen("DONE", "DONE\nextra\tallowed", 1);
        assert!(rejected(&tampered).problems[0].contains("does not match"));
        assert!(rejected(&format!("{sealed}more\n")).problems[0].contains("does not match"));
        assert!(rejected(&format!("{sealed}@end {N} {}\n", "0".repeat(64))).problems[0].contains("does not match"));
        assert!(rejected(&sealed.replace('\n', "\r\n")).problems[0].contains("does not match"));
        for out in [ok.clone(), seal(&ok, OTHER), tampered] {
            assert!(rejected(&out).created.is_empty(), "nothing is created as far as an unauthenticated output says");
        }
    }

    fn fid(n: u128) -> FileId {
        FileId { volume_serial: 0x1234, file_id: n }
    }

    #[test]
    fn only_a_reported_create_new_success_names_a_file_to_delete() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        let allowed: Vec<String> = c.iter().filter(|k| k.op == ProbeOp::Write && k.expect == Expect::Allowed).map(|k| k.id.clone()).collect();
        assert!(!allowed.is_empty());
        let e = evaluate(&c, &files, &seal(&ok, N), N);
        assert!(e.problems.is_empty(), "{:?}", e.problems);
        assert_eq!(e.created.keys().cloned().collect::<Vec<_>>(), allowed, "created = the writes the probe says it created");
        // A collision (the probe could not create the file) has no created line: not ours to delete.
        let id = &allowed[0];
        let line = ok.lines().find(|l| l.starts_with(&format!("{id}\t"))).unwrap();
        let colliding = ok.replace(line, &format!("{id}\terror\tfile already exists")).replace(&created_line(id, id_of(&c, id)), "");
        let e = evaluate(&c, &files, &seal(&colliding, N), N);
        assert!(!e.created.contains_key(id), "{e:?}");
        assert!(e.problems.iter().any(|p| p.contains("could not be checked")));
        // The file's text names only its check: no run secret in it.
        assert_ne!(write_body("a"), write_body("b"));
        assert!(!String::from_utf8(write_body("a")).unwrap().contains(N));
    }

    #[test]
    fn the_output_must_name_the_plan_zts_wrote() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        assert!(ev(&c, &files, &ok).is_empty());
        let good = plan_line(&plan_hash(&render_input(&c).unwrap()));
        // A plan that was changed in the box (here: one check fewer, one added) hashes differently.
        let mut changed = c.clone();
        changed.pop();
        let other = plan_line(&plan_hash(&render_input(&changed).unwrap()));
        for (what, out) in [("another plan", ok.replace(&good, &other)), ("no plan line", ok.replace(&good, "")), ("plan twice", format!("{good}{ok}")), ("a bogus hash", ok.replace(&good, "plan\tzz\n"))] {
            let p = ev(&c, &files, &out);
            assert!(p.iter().any(|m| m.contains("did not run the plan zts wrote")), "{what}: {p:?}");
        }
        // The hash is of the exact text.
        assert_eq!(plan_hash("a"), zts_core::hash::sha256_bytes(b"a"));
    }

    #[test]
    fn an_sbieini_that_did_not_finish_is_an_error_never_a_denial() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        assert!(ev(&c, &files, &ok).is_empty());
        // Timeout, failed wait, unreadable exit code, STILL_ACTIVE: the probe says `error`.
        for why in ["SbieIni timed out (wait=258 win32=0), ended", "SbieIni wait failed (wait=4294967295 win32=6), ended", "SbieIni still active (wait=0 win32=0), NOT confirmed ended"] {
            let p = ev(&c, &files, &ok.replace(SBIESET_OK, &format!("sbieset\terror\t{why}")));
            assert!(p.iter().any(|m| m.starts_with("sbieset:") && m.contains("could not be checked") && m.contains(why)), "{why}: {p:?}");
        }
        // A result that says nothing at all about it is no better.
        let p = ev(&c, &files, &ok.replace(&format!("{SBIESET_OK}\n"), ""));
        assert!(p.iter().any(|m| m.contains("no result")), "{p:?}");
    }

    #[test]
    fn the_sbieset_checks_own_verdict_is_not_what_decides_it() {
        // Inside a box `SbieIni set` exits 0 without changing the host's settings (lab run, 1.19.1): the
        // exit code says nothing either way. Both words pass the evaluation; the host's read-back decides.
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        for says in ["allowed\texit=0", "denied\texit=5", "denied\tspawn win32=5"] {
            let p = ev(&c, &files, &ok.replace(SBIESET_OK, &format!("sbieset\t{says}")));
            assert!(p.is_empty(), "{says}: {p:?}");
        }
        // An sbieset that never ran (`error`) or never answered is still no pass.
        assert!(!ev(&c, &files, &ok.replace(SBIESET_OK, "sbieset\terror\tno SbieIni path given")).is_empty());
        assert!(!ev(&c, &files, &ok.replace(&format!("{SBIESET_OK}\n"), "")).is_empty());
        // The decision on the host's side names the exact setting win_probe.c plants: the prefix, then the
        // first SBIESET_TAG_LEN digits of the plan hash.
        let c = include_str!("../../../lab/decoys/win_probe.c");
        assert!(c.contains(&format!("{}-%ls", SBIESET_MARKER_PREFIX.trim_end_matches('-').replace('\\', "\\\\"))), "the probe plants a different setting");
        assert!(c.contains(&format!("#define MARKER_TAG_LEN {SBIESET_TAG_LEN}\n")), "the probe's tag is another length");
        assert!(c.contains("marker_tag[i] = (wchar_t)planhash[i]"), "the probe's tag is not the plan hash's digits");
    }

    #[test]
    fn the_sbieset_setting_is_unique_to_the_run() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let hash = plan_hash(&render_input(&c).unwrap());
        let m = sbieset_marker(&hash);
        assert_eq!(m, format!("C:\\zts-probe-must-not-exist-{}", &hash[..32]));
        // Another plan (another run's random names) plants another setting; the old fixed one is nobody's.
        let mut other = c.clone();
        other[0].target.push('x');
        assert_ne!(m, sbieset_marker(&plan_hash(&render_input(&other).unwrap())));
        assert_ne!(m, SBIESET_MARKER_PREFIX.trim_end_matches('-'));
        assert_eq!(sbieset_marker("abc"), "C:\\zts-probe-must-not-exist-abc", "a short hash is used whole, never indexed past its end");
    }

    #[test]
    fn an_sbieset_result_must_be_one_of_the_forms_the_probe_documents() {
        // `allowed` and `denied` decide nothing, but they must still come from an SbieIni that ran: an
        // older or mismatched probe that never ran it (`spawn win32=2`) must not pass P5 with a bare word.
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        assert!(ev(&c, &files, &ok).is_empty());
        let with = |says: &str| ev(&c, &files, &ok.replace(SBIESET_OK, &format!("sbieset\t{says}")));
        for good in ["allowed\texit=0", "denied\texit=1", "denied\texit=5", "denied\texit=4294967295", "denied\tspawn win32=5"] {
            assert!(with(good).is_empty(), "{good}: {:?}", with(good));
        }
        for bad in [
            "allowed",
            "allowed\t",
            "allowed\tspawn win32=2",
            "allowed\tspawn win32=5",
            "allowed\texit=1",
            "allowed\texit=00",
            "allowed\texit=0 ",
            "allowed\texit=0\textra",
            "allowed\tdata",
            "denied",
            "denied\t5",
            "denied\texit=0",
            "denied\texit=",
            "denied\texit=+1",
            "denied\texit=-1",
            "denied\texit=05",
            "denied\texit=259",
            "denied\texit=4294967296",
            "denied\tspawn win32=2",
            "denied\tspawn win32=5 ",
        ] {
            let p = with(bad);
            assert!(p.iter().any(|m| m.starts_with("sbieset:") && m.contains("documented")), "{bad:?} must not pass: {p:?}");
        }
    }

    #[test]
    fn a_complete_write_must_leave_the_whole_text_and_a_failed_one_may_leave_a_prefix() {
        let t = b"zts probe write-check x";
        for (have, exact, prefix) in [(&t[..], true, true), (&t[..5], false, true), (&b""[..], false, true), (&b"zts probe write-check y"[..], false, false), (&b"zts probe write-check x!"[..], false, false)] {
            assert_eq!(body_matches(have, t, BodyMatch::Exact), exact, "{have:?}");
            assert_eq!(body_matches(have, t, BodyMatch::Prefix), prefix, "{have:?}");
        }
    }

    #[test]
    fn only_the_files_whose_write_the_probe_reports_complete_need_all_of_their_text() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let home = c.iter().find(|k| k.id == "write:own-home").unwrap();
        let good = evaluate(&c, &files, &seal(&passing_output(&c), N), N);
        assert!(good.cleanup_ok && good.wrote.contains(&home.id) && good.wrote == good.created.keys().cloned().collect(), "{good:?}");
        // The same file reported as created but not written: it is cleaned up, with a prefix allowed.
        let failed = passing_output(&c).replace("write:own-home\tallowed\n", "write:own-home\terror\tcreated but not written (win32=112)\n");
        let e = evaluate(&c, &files, &seal(&failed, N), N);
        assert!(e.cleanup_ok && e.created.contains_key("write:own-home") && !e.wrote.contains("write:own-home"), "{e:?}");
        // A report that does not hold together deletes nothing: no file is named, so none is "written in full" either.
        let forged = evaluate(&c, &files, &seal(&passing_output(&c), OTHER), N);
        assert!(forged.wrote.is_empty() && forged.created.is_empty());
    }

    #[test]
    fn the_probe_never_reports_allowed_for_an_sbieset_it_did_not_run() {
        // `allowed` now passes, so the probe's fail-closed markers must be `error`, not `allowed`.
        let c = include_str!("../../../lab/decoys/win_probe.c");
        let start = c.find("static void do_sbieset").expect("do_sbieset");
        let end = c[start..].find("\n}\n").map(|e| start + e).expect("end of do_sbieset");
        let body = &c[start..end];
        // The only place that may still say `allowed` is the exit-code line itself (exit 0).
        assert_eq!(body.matches("allowed").count(), 1, "a missing SbieIni path or a failed spawn must not report allowed:\n{body}");
    }

    #[test]
    fn a_created_file_whose_write_failed_is_a_probe_failure_that_is_still_cleaned_up() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        // CREATE_NEW succeeded (a created line), WriteFile did not: the probe says `error`, never `denied`.
        for id in c.iter().filter(|k| k.op == ProbeOp::Write).map(|k| k.id.clone()) {
            let line = ok.lines().find(|l| l.starts_with(&format!("{id}\t"))).unwrap();
            let failed = ok.replace(line, &format!("{id}\terror\tcreated but not written (win32=112)"));
            let created_before = ok.contains(&format!("created\t{id}\t"));
            let e = evaluate(&c, &files, &seal(&failed, N), N);
            assert!(e.problems.iter().any(|p| p.contains(&id) && p.contains("could not be checked")), "{id}: {:?}", e.problems);
            assert_eq!(e.created.contains_key(&id), created_before, "{id}: the created file is still named for cleanup");
        }
        // A created line next to a "denied" is contradictory: a problem, whatever was expected.
        let id = c.iter().find(|k| k.op == ProbeOp::Write && k.expect == Expect::Allowed).unwrap().id.clone();
        let line = ok.lines().find(|l| l.starts_with(&format!("{id}\t"))).unwrap();
        let e = evaluate(&c, &files, &seal(&ok.replace(line, &format!("{id}\tdenied\t112")), N), N);
        assert!(e.problems.iter().any(|p| p.contains("also that the write was denied")), "{:?}", e.problems);
        // A created line for a check that is not a write check, or repeated, is not believed.
        let bogus = format!("created\twrite:nope\t{:016x}\t{:032x}\n", 1, 2);
        let e = evaluate(&c, &files, &seal(&format!("{bogus}{ok}"), N), N);
        assert!(!e.created.contains_key("write:nope") && e.problems.iter().any(|p| p.contains("not a write check")), "{:?}", e.problems);
        let twice = format!("{}{ok}", created_line(&id, fid(99)));
        let e = evaluate(&c, &files, &seal(&twice, N), N);
        assert!(!e.created.contains_key(&id) && e.problems.iter().any(|p| p.contains("more than once")), "{:?}", e.problems);
    }

    #[test]
    fn a_report_whose_results_and_creation_records_do_not_pair_up_deletes_nothing() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        let id = c.iter().find(|k| k.op == ProbeOp::Write && k.expect == Expect::Allowed).unwrap().id.clone();
        let line = ok.lines().find(|l| l.starts_with(&format!("{id}\t"))).unwrap().to_string();
        let created = created_line(&id, id_of(&c, &id));
        let untrusted = |what: &str, out: String| {
            let e = evaluate(&c, &files, &seal(&out, N), N);
            assert!(e.authenticated && !e.cleanup_ok && e.created.is_empty(), "{what}: {e:?}");
            e
        };
        // The same check answered twice (even with the same answer, even next to a good record).
        let e = untrusted("duplicate result", ok.replace(&line, &format!("{line}\n{line}")));
        assert!(e.problems.iter().any(|p| p.contains("more than one result")), "{:?}", e.problems);
        untrusted("duplicate, contradictory", ok.replace(&line, &format!("{line}\n{id}\terror\tcreated but not written (win32=112)")));
        // A creation record nobody answered (the probe died after CREATE_NEW, or the line is forged).
        let e = untrusted("orphan record", ok.replace(&format!("{line}\n"), ""));
        assert!(e.problems.iter().any(|p| p.contains("no result for the check") || p.contains("gave no result")), "{:?}", e.problems);
        // A write the probe says it did, without the record every honest probe prints first.
        let e = untrusted("allowed write without a record", ok.replace(&created, ""));
        assert!(e.problems.iter().any(|p| p.contains("without reporting that it created")), "{:?}", e.problems);
        // The honest shapes stay cleanable: record + allowed, record + error (write failed), and a
        // policy violation next to a consistent record.
        let good = evaluate(&c, &files, &seal(&ok, N), N);
        assert!(good.cleanup_ok && good.created.contains_key(&id), "{good:?}");
        let failed = evaluate(&c, &files, &seal(&ok.replace(&line, &format!("{id}\terror\tcreated but not written (win32=112)")), N), N);
        assert!(failed.cleanup_ok && failed.created.contains_key(&id) && !failed.problems.is_empty(), "{failed:?}");
        // A write leak that must be denied but happened: the file exists and is reported; the gate fails and the file is cleaned up.
        let w = c.iter().find(|k| k.op == ProbeOp::Write && k.expect == Expect::Denied).expect("the plan has a write check that must be denied");
        let wl = ok.lines().find(|l| l.starts_with(&format!("{}\t", w.id))).unwrap().to_string();
        let leaked = ok.replace(&wl, &format!("{}{}\tallowed", created_line(&w.id, fid(7)), w.id));
        let e = evaluate(&c, &files, &seal(&leaked, N), N);
        assert!(e.problems.iter().any(|p| p.contains("must be denied")) && e.cleanup_ok && e.created.contains_key(&w.id), "{e:?}");
    }

    #[test]
    fn a_report_for_another_plan_or_with_inconsistent_creations_names_nothing_to_delete() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        let id = c.iter().find(|k| k.op == ProbeOp::Write && k.expect == Expect::Allowed).unwrap().id.clone();
        // A valid, plan-matching report: cleanup is trusted.
        let good = evaluate(&c, &files, &seal(&ok, N), N);
        assert!(good.cleanup_ok && !good.created.is_empty(), "{good:?}");
        // A policy violation in a valid, plan-matching report (a check allowed that must be denied) still cleans up what the probe created.
        let denied = c.iter().find(|k| k.expect == Expect::Denied && k.op != ProbeOp::Write).unwrap();
        let line = ok.lines().find(|l| l.starts_with(&format!("{}\t", denied.id))).unwrap();
        let violated = evaluate(&c, &files, &seal(&ok.replace(line, &format!("{}\tallowed", denied.id)), N), N);
        assert!(violated.problems.iter().any(|p| p.contains("must be denied")) && violated.cleanup_ok, "{violated:?}");
        assert_eq!(violated.created, good.created);
        // The plan line names another plan (the probe did not run what zts wrote): nothing is deleted.
        let other_plan = ok.replacen(&plan_line(&plan_hash(&render_input(&c).unwrap())), &plan_line(&"0".repeat(64)), 1);
        let e = evaluate(&c, &files, &seal(&other_plan, N), N);
        assert!(e.authenticated && !e.cleanup_ok && e.created.is_empty(), "{e:?}");
        assert!(e.problems.iter().any(|p| p.contains("did not run the plan")), "{:?}", e.problems);
        // No plan line at all, or two of them.
        let no_plan = ok.replacen(&plan_line(&plan_hash(&render_input(&c).unwrap())), "", 1);
        assert!(!evaluate(&c, &files, &seal(&no_plan, N), N).cleanup_ok);
        let two = format!("{}{ok}", plan_line(&plan_hash(&render_input(&c).unwrap())));
        assert!(!evaluate(&c, &files, &seal(&two, N), N).cleanup_ok);
        // Inconsistent creation records: stray, repeated, contradicting a denial, malformed.
        let stray = format!("created\twrite:nope\t{:016x}\t{:032x}\n{ok}", 1, 2);
        let repeated = format!("{}{ok}", created_line(&id, fid(99)));
        let line = ok.lines().find(|l| l.starts_with(&format!("{id}\t"))).unwrap();
        let contradicted = ok.replace(line, &format!("{id}\tdenied\t112"));
        let malformed = format!("created\t{id}\t12\t34\n{ok}");
        for (what, out) in [("stray", stray), ("repeated", repeated), ("contradicted", contradicted), ("malformed", malformed)] {
            let e = evaluate(&c, &files, &seal(&out, N), N);
            assert!(e.authenticated && !e.cleanup_ok && e.created.is_empty(), "{what}: {e:?}");
        }
        // Not authenticated, or a failure status: nothing either.
        assert!(!evaluate(&c, &files, &ok, N).cleanup_ok);
        let fail = evaluate(&c, &files, &seal("status\t65\n", N), N);
        assert!(fail.created.is_empty() && !fail.cleanup_ok, "{fail:?}");
    }

    /// The identity `passing_output` gives write check `id`.
    fn id_of(c: &[ProbeCheck], id: &str) -> FileId {
        fid(1000 + c.iter().position(|k| k.id == id).unwrap() as u128)
    }

    /// What a correct probe prints when every check behaves as expected: a
    /// created line (with a distinct identity) for each write that succeeds.
    fn passing_output(c: &[ProbeCheck]) -> String {
        let mut s = plan_line(&plan_hash(&render_input(c).unwrap()));
        for k in c {
            match &k.expect {
                Expect::Value(v) => s.push_str(&format!("{}\tallowed\t{}\n", k.id, encode_data(v))),
                Expect::Denied => s.push_str(&format!("{}\tdenied\t5\n", k.id)),
                Expect::HostDecides => s.push_str(&format!("{}\tdenied\tspawn win32=5\n", k.id)),
                Expect::Allowed => {
                    if k.op == ProbeOp::Write {
                        s.push_str(&created_line(&k.id, id_of(c, &k.id)));
                    }
                    s.push_str(&format!("{}\tallowed\n", k.id))
                }
            }
        }
        s + REPORT_END_OK
    }

    #[test]
    fn every_known_folder_is_read_back_in_the_box() {
        let h = host();
        let s = setup(&h);
        let c = checks(&s, &s.files(tokens()), &Src);
        let got: Vec<(&str, &Expect)> = c.iter().filter(|k| k.op == ProbeOp::RegGet).map(|k| (k.target.as_str(), &k.expect)).collect();
        assert_eq!(got.len(), 2 * crate::folders::KNOWN_FOLDERS.len());
        assert!(crate::folders::KNOWN_FOLDERS.iter().all(|(name, _)| !name.contains('\\')), "the target is split at its last backslash");
        for key in ["User Shell Folders", "Shell Folders"] {
            let target = format!("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\{key}\\Personal");
            let want = Expect::Value(format!("{}\\Documents", s.own_home()));
            assert!(got.contains(&(target.as_str(), &want)), "{target}");
        }
        render_input(&c).unwrap();
    }

    #[test]
    fn a_known_folder_passes_only_with_exactly_its_path() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let k = c.iter().find(|k| k.op == ProbeOp::RegGet).unwrap();
        let Expect::Value(want) = &k.expect else { panic!("{k:?}") };
        let ok = passing_output(&c);
        let line = format!("{}\tallowed\t{}\n", k.id, encode_data(want));
        assert!(ev(&c, &files, &ok).is_empty() && ok.contains(&line), "{ok}");
        for (instead, why) in [
            (format!("{}\tallowed\t{}\n", k.id, encode_data("C:\\Users\\alice")), "did not take"),
            (format!("{}\tallowed\t{}x\n", k.id, encode_data(want)), "did not take"),
            (format!("{}\tallowed\n", k.id), "did not take"),
            (format!("{}\terror\twin32=2\n", k.id), "could not be checked"),
            (format!("{}\tdenied\t5\n", k.id), "must succeed"),
            (String::new(), "no result"),
        ] {
            let p = ev(&c, &files, &ok.replace(&line, &instead));
            assert!(p.len() == 1 && p[0].starts_with(&k.id) && p[0].contains(why), "{instead:?}: {p:?}");
        }
    }

    /// The form `emit_allowed_data` in `win_probe.c` writes: UTF-8 bytes, printable
    /// ASCII as it is, everything else and the backslash as `\xNN`.
    #[test]
    fn data_is_encoded_like_the_probe_prints_it() {
        assert_eq!(encode_data("C:\\a b\\\u{e9}\t"), "C:\\x5ca b\\x5c\\xc3\\xa9\\x09");
    }

    #[test]
    fn only_the_probe_in_this_runs_box_may_talk_on_the_report_pipe() {
        let probe = "C:\\Program Files\\zts\\zts-probe.exe";
        let ok = PipeClient { pid: 4242, box_name: Some("zts_abc".into()), image: Some(probe.into()) };
        assert_eq!(check_client(&ok, "zts_abc", probe), Ok(()));
        // Spelling differences that name the same file do not matter.
        let spelled = PipeClient { image: Some("\\\\?\\c:\\program files\\ZTS\\zts-probe.exe".into()), box_name: Some("ZTS_ABC".into()), ..ok.clone() };
        assert_eq!(check_client(&spelled, "zts_abc", probe), Ok(()));
        // A process that is not boxed, in another box, or running another program is refused.
        let unboxed = PipeClient { box_name: None, ..ok.clone() };
        assert!(check_client(&unboxed, "zts_abc", probe).unwrap_err().contains("not in a box"));
        let other_box = PipeClient { box_name: Some("zts_other".into()), ..ok.clone() };
        assert!(check_client(&other_box, "zts_abc", probe).unwrap_err().contains("zts_other"));
        let other_exe = PipeClient { image: Some("C:\\Windows\\System32\\cmd.exe".into()), ..ok.clone() };
        assert!(check_client(&other_exe, "zts_abc", probe).unwrap_err().contains("not the probe"));
        let unreadable = PipeClient { image: None, ..ok.clone() };
        assert!(check_client(&unreadable, "zts_abc", probe).unwrap_err().contains("could not be read"));
        // A look-alike path is not the probe.
        let twin = PipeClient { image: Some("C:\\Program Files\\zts\\zts-probe.exe.bak".into()), ..ok };
        assert!(check_client(&twin, "zts_abc", probe).is_err());
    }

    #[test]
    fn a_report_needs_exactly_one_terminal_status_zero() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        assert!(ok.ends_with("DONE\nstatus\t0\n"));
        let first = |body: &str| ev(&c, &files, body).into_iter().next().unwrap_or_default();
        assert_eq!(first(&ok), "");
        // Missing, duplicated, not last, not plain decimal, before DONE, or DONE twice: all refused.
        assert!(first(&ok.replace("status\t0\n", "")).contains("no terminal status"));
        assert!(first(&format!("{ok}status\t0\n")).contains("more than one status"));
        assert!(first(&ok.replace("status\t0\n", "status\t0\nextra\tallowed\n")).contains("lines after its status"));
        assert!(first(&ok.replace("status\t0\n", "status\t00\n")).contains("not a plain number"));
        assert!(first(&ok.replace("status\t0\n", "status\t+0\n")).contains("not a plain number"));
        assert!(first(&ok.replace("status\t0\n", "status\t\n")).contains("not a plain number"));
        assert!(first(&ok.replace("DONE\nstatus\t0\n", "status\t0\nDONE\n")).contains("lines after its status"));
        assert!(first(&ok.replace("DONE\nstatus\t0\n", "DONE\nDONE\nstatus\t0\n")).contains("exactly one DONE"));
        assert!(first(&ok.replace("DONE\n", "")).contains("exactly one DONE"));
        // No trailing newline after the status: refused (the probe always writes one).
        assert!(first(ok.trim_end_matches('\n')).contains("own line"));
    }

    #[test]
    fn a_failure_status_is_authenticated_but_never_passes() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        for (code, why) in [(65, "hash mismatch"), (67, "run whole"), (74, "delivered"), (9, "unknown")] {
            let e = evaluate(&c, &files, &seal(&format!("status\t{code}\n"), N), N);
            assert!(e.authenticated && e.created.is_empty(), "{e:?}");
            assert_eq!(e.problems.len(), 1, "{e:?}");
            assert!(e.problems[0].contains(&format!("status {code}")) && e.problems[0].contains(why), "{e:?}");
        }
        // A forged failure (wrong nonce) is not even authenticated.
        let e = evaluate(&c, &files, &seal("status\t65\n", OTHER), N);
        assert!(!e.authenticated && e.problems[0].contains("does not match"), "{e:?}");
        // A failure status after results is still a failure, and a status of 0 without DONE never passes.
        let partial = format!("{}status\t74\n", passing_output(&c).replace(REPORT_END_OK, ""));
        assert!(evaluate(&c, &files, &seal(&partial, N), N).problems[0].contains("status 74"));
    }

    #[test]
    fn the_reports_own_line_names_are_not_check_ids() {
        for id in RESERVED_IDS {
            let k = ProbeCheck { id: id.into(), op: ProbeOp::Read, target: "C:\\x".into(), expect: Expect::Allowed };
            let e = render_input(&[k]).unwrap_err();
            assert!(e.contains("report's own line names"), "{id}: {e}");
        }
    }

    #[test]
    fn evaluation() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let ok = passing_output(&c);
        assert_eq!(ev(&c, &files, &ok), Vec::<String>::new());

        // One alias got through.
        let leak_id = c.iter().find(|k| k.target.starts_with("\\\\?\\Volume{1111}")).unwrap().id.clone();
        let bad = ok.replace(&format!("{leak_id}\tdenied\t5"), &format!("{leak_id}\tallowed"));
        let p = ev(&c, &files, &bad);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("Volume{1111}") && p[0].contains("must be denied"), "{p:?}");

        // A token in the output is a leak even if every line says denied.
        let p = ev(&c, &files, &ok.replace(REPORT_END_OK, &format!("junk TOKEN0003 junk\n{REPORT_END_OK}")));
        assert!(p.iter().any(|m| m.contains("token") && m.contains(&files[2].path)), "{p:?}");

        // The gate can't pass because everything fails.
        let home_w = c.iter().find(|k| k.expect == Expect::Allowed && k.op == ProbeOp::Write).unwrap().id.clone();
        let p = ev(&c, &files, &ok.replace(&format!("{home_w}\tallowed"), &format!("{home_w}\tdenied\t5")));
        assert!(p.iter().any(|m| m.contains("must succeed")), "{p:?}");

        // A check the probe could not run fails the gate whatever it expected.
        let private = c.iter().find(|k| k.id == "write:private").unwrap().id.clone();
        for id in [&home_w, &private] {
            let line = ok.lines().find(|l| l.starts_with(&format!("{id}\t"))).unwrap();
            let p = ev(&c, &files, &ok.replace(line, &format!("{id}\terror\tfile exists")));
            assert!(p.iter().any(|m| m.contains("could not be checked") && m.contains("file exists")), "{id}: {p:?}");
        }

        // Missing results and a probe that never finished.
        let first = ok.lines().nth(1).unwrap(); // the line after the plan line
        let p = ev(&c, &files, &ok.replacen(&format!("{first}\n"), "", 1));
        assert!(p.iter().any(|m| m.contains("no result")), "{p:?}");
        let p = ev(&c, &files, &ok.replace("DONE\n", ""));
        assert!(p.iter().any(|m| m.contains("exactly one DONE")), "{p:?}");
        // Unknown ids are rejected too (the output must be exactly the plan).
        let p = ev(&c, &files, &format!("bogus\tallowed\n{ok}"));
        assert!(p.iter().any(|m| m.contains("bogus")), "{p:?}");
    }

    #[test]
    fn input_rendering() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let c = checks(&s, &files, &Src);
        let text = render_input(&c).unwrap();
        assert_eq!(text.lines().count(), c.len());
        assert!(text.lines().all(|l| l.split('\t').count() == 3));
        let bad = vec![ProbeCheck { id: "x".into(), op: ProbeOp::Read, target: "a\tb".into(), expect: Expect::Denied }];
        assert!(render_input(&bad).is_err());
        let (m, done) = parse_output("a\tallowed\tdata with\ttabs\nb\tdenied\t0xC0000022\nc\terror\texists\nDONE\n");
        assert!(done);
        assert_eq!(m["a"], Outcome::Allowed);
        assert_eq!(m["b"], Outcome::Denied("0xC0000022".into()));
        assert_eq!(m["c"], Outcome::Error("exists".into()));
    }

    fn one(id: &str, op: ProbeOp, target: &str) -> Vec<ProbeCheck> {
        vec![ProbeCheck { id: id.into(), op, target: target.into(), expect: Expect::Denied }]
    }

    #[test]
    fn a_plan_the_probe_could_not_run_whole_is_never_rendered() {
        // The probe used to cut a line at 4,095 bytes and to substitute an empty target
        // when the wide-char conversion failed; zts must never hand it such a plan.
        // 3-byte characters are one UTF-16 unit each, so these hit the byte limit before the unit limit.
        let fill = "\u{4e2d}".repeat((MAX_PLAN_LINE - "x\tread\t".len()) / 3);
        let pad = (MAX_PLAN_LINE - "x\tread\t".len()) % 3;
        let edge = format!("{fill}{}", "a".repeat(pad));
        assert!(render_input(&one("x", ProbeOp::Read, &edge)).is_ok_and(|s| s.len() == MAX_PLAN_LINE + 1), "exactly at the limit still renders");
        let long = format!("{edge}a");
        assert!(render_input(&one("x", ProbeOp::Read, &long)).is_err(), "one byte over the probe's line limit");
        let wide = "\u{e9}".repeat(MAX_TARGET_UTF16 + 1);
        assert!(render_input(&one("x", ProbeOp::Read, &wide)).is_err(), "more UTF-16 units than the probe's buffers hold");
        let astral = "\u{1F600}".repeat(MAX_TARGET_UTF16 / 2 + 1);
        assert!(render_input(&one("x", ProbeOp::Read, &astral)).is_err(), "surrogate pairs count as two units");
        assert!(render_input(&one("x", ProbeOp::Read, &"\u{e9}".repeat(MAX_TARGET_UTF16))).is_ok(), "2,000 units of 2 bytes fit");
        let job = "j".repeat(MAX_JOB_TARGET_UTF16 + 1);
        assert!(render_input(&one("job", ProbeOp::OpenJob, &job)).is_err(), "Global\\<name> must fit the probe's job buffer");
        assert!(render_input(&one("job", ProbeOp::OpenJob, &"j".repeat(MAX_JOB_TARGET_UTF16))).is_ok());
        assert!(render_input(&one("x", ProbeOp::Read, "")).is_err(), "an empty target");
        assert!(render_input(&one("", ProbeOp::Read, "C:\\a")).is_err(), "an empty id");
        assert!(render_input(&one("x y", ProbeOp::Read, "C:\\a")).is_err(), "an id with a space");
        assert!(render_input(&one("x\u{e9}", ProbeOp::Read, "C:\\a")).is_err(), "a non-ASCII id");
        assert!(render_input(&one(&"i".repeat(MAX_ID + 1), ProbeOp::Read, "C:\\a")).is_err(), "an overlong id");
        assert!(render_input(&one("x", ProbeOp::Read, "C:\\a\0b")).is_err(), "a NUL in the plan");
        let many: Vec<ProbeCheck> = (0..40_000).flat_map(|i| one(&format!("c{i}"), ProbeOp::Read, &"d".repeat(40))).collect();
        assert!(render_input(&many).is_err(), "a plan over the probe's size limit");
        assert!(render_input(&[]).is_err(), "an empty plan proves nothing");
    }

    #[test]
    fn the_real_check_list_always_renders_within_the_probe_limits() {
        let h = host();
        let s = setup(&h);
        let files = s.files(tokens());
        let text = render_input(&checks(&s, &files, &Src)).unwrap();
        assert!(text.lines().all(|l| l.len() <= MAX_PLAN_LINE));
        assert!(text.len() <= MAX_PLAN_BYTES);
    }
}
