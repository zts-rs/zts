//! Byte- and text-level formats the real platform (`sys`) reads and writes,
//! kept here so they are tested on every OS: ETW payloads, Sandboxie monitor
//! records, Sysmon event XML, `CreateProcessW` command lines and environment
//! blocks.
//!
//! Check the payload layouts and constants against live events when updating
//! Windows or Sandboxie.

use std::io;
use std::time::{Duration, Instant};

use crate::boxcfg::IniOp;
use crate::monitors::{SysmonEvent, TraceKind, TraceRecord};

// ---------------------------------------------------------------------------
// Command lines and environment blocks.

/// Quote one argument by the MSVCRT rules (what `CommandLineToArgvW` undoes).
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut s = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                s.push_str(&"\\".repeat(backslashes * 2 + 1));
                s.push('"');
                backslashes = 0;
            }
            c => {
                s.push_str(&"\\".repeat(backslashes));
                s.push(c);
                backslashes = 0;
            }
        }
    }
    s.push_str(&"\\".repeat(backslashes * 2));
    s.push('"');
    s
}

/// The whole command line.
pub fn command_line(argv: &[String]) -> String {
    argv.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
}

/// The environment of the processes zts itself starts (Sandboxie's tools, and
/// `Start.exe` for the probe and the registry import): the system folders,
/// nothing of the user's.
///
/// `SystemDrive` is needed by what `Start.exe` starts in a box: Sandboxie
/// expands the `ProfileList` registry values (`%SystemDrive%\ProgramData`, …)
/// in that process's environment and refuses to initialise it (SBIE2306) unless
/// they come out as drive paths.
pub fn helper_env(windows_dir: &str) -> Result<Vec<(String, String)>, String> {
    let w = windows_dir;
    let drive = crate::winpath::drive_letter(w).ok_or_else(|| format!("the Windows folder {w:?} is not on a drive letter"))?;
    let v = |k: &str, x: String| (k.to_string(), x);
    Ok(vec![
        v("SystemDrive", format!("{drive}:")),
        v("SystemRoot", w.into()),
        v("windir", w.into()),
        v("ComSpec", format!("{w}\\System32\\cmd.exe")),
        v("PATH", format!("{w}\\System32;{w}")),
    ])
}

/// A `CREATE_UNICODE_ENVIRONMENT` block: `k=v\0` sorted by name (ignoring
/// case), then a final `\0`. Names may not be empty or hold `=` or NUL.
pub fn env_block(env: &[(String, String)]) -> Result<Vec<u16>, String> {
    let mut vars: Vec<&(String, String)> = env.iter().collect();
    for (k, v) in &vars {
        if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
            return Err(format!("environment variable {k:?} cannot be passed to Windows"));
        }
    }
    vars.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in vars {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

// ---------------------------------------------------------------------------
// ETW payloads (Microsoft-Windows-Kernel-Process / Kernel-File).

/// Kernel-Process event ids.
pub const PROCESS_START: u16 = 1;
pub const PROCESS_STOP: u16 = 2;
/// Kernel-File event ids.
pub const FILE_NAME_CREATE: u16 = 10;
pub const FILE_CREATE: u16 = 12;
pub const FILE_CREATE_NEW: u16 = 30;

/// Whether the monitor depends on a Kernel-Process event of this id: a record of it that cannot be decoded is a
/// lost observation, not an event it does not care about.
pub fn process_event_is_expected(id: u16) -> bool {
    matches!(id, PROCESS_START | PROCESS_STOP)
}

/// The same for a Kernel-File event id.
pub fn file_event_is_expected(id: u16) -> bool {
    matches!(id, FILE_NAME_CREATE | FILE_CREATE | FILE_CREATE_NEW)
}

/// The kinds of record the monitor cannot do without, and what they are called in a refusal: a process start (exec
/// alerts, and which process is the title's) and a file create (decoy opens). Index = slot in the counters.
pub const CRITICAL_KINDS: [&str; 2] = ["process start", "file create"];

/// The counter slot of a critical kind (`process`: Kernel-Process provider, otherwise Kernel-File), if it is one.
pub fn critical_slot(process: bool, id: u16) -> Option<usize> {
    match (process, id) {
        (true, PROCESS_START) => Some(0),
        (false, FILE_CREATE) => Some(1),
        _ => None,
    }
}

/// The critical kinds that were seen (some record of that id arrived) but never decoded, from per-slot counts of
/// decoded and undecodable records. A kind that was not seen at all is no evidence either way; one that decodes
/// sometimes is only a stray bad record.
pub fn blind_kinds(decoded: [u64; 2], undecoded: [u64; 2]) -> Vec<&'static str> {
    (0..CRITICAL_KINDS.len()).filter(|&i| undecoded[i] > 0 && decoded[i] == 0).map(|i| CRITICAL_KINDS[i]).collect()
}

/// `ProcessStart`: `(pid, create time, parent pid, image)`. ImageName is
/// NUL-terminated UTF-16. Layouts from the provider manifest:
/// version 0: ProcessID u32, CreateTime u64, ParentProcessID u32, SessionID u32,
/// ImageName; versions 1 and 2: Flags u32 before ImageName;
/// version 3: ProcessID u32, ProcessSequenceNumber u64, CreateTime u64,
/// ParentProcessID u32, ParentProcessSequenceNumber u64, SessionID, Flags,
/// ProcessTokenElevationType, ProcessTokenIsElevated (u32 each), MandatoryLabel
/// (a SID), ImageName. A later version is read as version 3.
pub fn parse_process_start(version: u8, data: &[u8]) -> Option<(u32, u64, u32, String)> {
    let (created_at, ppid_at, name_at) = match version {
        0 => (4, 12, 20),
        1 | 2 => (4, 12, 24),
        _ => (12, 20, 48 + sid_len(data.get(48..)?)?),
    };
    let created = u64::from_le_bytes(data.get(created_at..created_at + 8)?.try_into().ok()?);
    Some((u32_at(data, 0)?, created, u32_at(data, ppid_at)?, utf16z_at(data, name_at)?))
}

/// The size of the SID at the start of `data`: revision 1, a count of at most
/// 15 sub-authorities, a 6-byte authority and 4 bytes for each.
fn sid_len(data: &[u8]) -> Option<usize> {
    match (data.first()?, data.get(1)?) {
        (1, &n) if n <= 15 => Some(8 + 4 * usize::from(n)),
        _ => None,
    }
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// A NUL-terminated UTF-16 string at `at`; `None` if it has no NUL.
fn utf16z_at(data: &[u8], at: usize) -> Option<String> {
    let rest = data.get(at..)?;
    let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    let end = units.iter().position(|&u| u == 0)?;
    Some(String::from_utf16_lossy(&units[..end]))
}

/// `ProcessStop`: ProcessID u32 first.
pub fn parse_process_stop(data: &[u8]) -> Option<u32> {
    u32_at(data, 0)
}

/// The file name of a Kernel-File create event (`ptr` = 4 or 8 bytes).
/// NameCreate: FileKey ptr, FileName. Create/CreateNewFile version 0: Irp,
/// ThreadId, FileObject (3 ptrs), 3 × u32, FileName; version ≥ 1: Irp,
/// FileObject (2 ptrs), 4 × u32, FileName.
pub fn parse_file_name(id: u16, version: u8, ptr: usize, data: &[u8]) -> Option<String> {
    let at = match id {
        FILE_NAME_CREATE => ptr,
        FILE_CREATE | FILE_CREATE_NEW if version == 0 => 3 * ptr + 12,
        FILE_CREATE | FILE_CREATE_NEW => 2 * ptr + 16,
        _ => return None,
    };
    utf16z_at(data, at)
}

// ---------------------------------------------------------------------------
// Sandboxie resource-monitor records (`SbieApi_MonitorGetEx`).

pub const MONITOR_PIPE: u32 = 0x0002;
pub const MONITOR_IPC: u32 = 0x0003;
pub const MONITOR_FILE: u32 = 0x000A;
pub const MONITOR_KEY: u32 = 0x000B;
pub const MONITOR_TYPE_MASK: u32 = 0x00FF;
pub const MONITOR_OPEN: u32 = 0x0001_0000;
pub const MONITOR_DENY: u32 = 0x0002_0000;
/// `SbieApi_MonitorGetEx` takes `Name[256]`: the record's strings, cut to 255
/// units and a NUL.
pub const MONITOR_NAME_UNITS: usize = 256;

pub fn decode_monitor(type_: u32, pid: u32, name: String) -> TraceRecord {
    let kind = match type_ & MONITOR_TYPE_MASK {
        MONITOR_FILE => TraceKind::File,
        MONITOR_PIPE => TraceKind::Pipe,
        MONITOR_IPC => TraceKind::Ipc,
        MONITOR_KEY => TraceKind::Key,
        _ => TraceKind::Other,
    };
    TraceRecord { pid, kind, path: name, denied: type_ & MONITOR_DENY != 0 }
}

/// Nothing (more) to read.
pub const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;

/// The driver has no state for this Windows session: no Sandboxie control program runs in it.
const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001_u32 as i32;
const CONTROL_PROGRAM: &str = "Sandboxie keeps this log only while its control program (SandMan.exe or SbieCtrl.exe) runs";

/// Turn the driver's resource monitor on through `SbieApi_MonitorControl(
/// NewState, OldState)`, and say whether it is on. Without it every read fails
/// with `STATUS_DEVICE_NOT_READY`. Nothing here turns it off: it is shared.
///
/// The call reports success also when it did nothing, which it does while no
/// Sandboxie control program runs in this Windows session. `OldState` is the
/// state before the call, so the second call tells what the first one did.
pub fn monitor_enable(mut control: impl FnMut(&mut u32, &mut u32) -> i32) -> Result<bool, String> {
    let mut on = false;
    for _ in 0..2 {
        let (mut new, mut old) = (1u32, 0u32);
        match control(&mut new, &mut old) {
            0 => on = old != 0,
            st => return Err(format!("SbieApi_MonitorControl(enable): status {:#x}", st as u32)),
        }
    }
    Ok(on)
}

/// Turn the trace log on with `enable` ([`monitor_enable`]), and start a
/// control program first if there is none. Usually the box's own first process
/// (the launch gate's probe) has made Sandboxie start one, and it may still be
/// on its way: then a second start does nothing, so only the log itself counts.
pub fn turn_on_trace(mut enable: impl FnMut() -> Result<bool, String>, start_control: impl FnOnce() -> Result<(), String>, wait: Duration) -> Result<(), String> {
    if enable()? {
        return Ok(());
    }
    let started = start_control();
    let deadline = Instant::now() + wait;
    while !enable()? {
        if Instant::now() >= deadline {
            let why = started.err().map(|e| format!(" (starting one: {e})")).unwrap_or_default();
            return Err(format!("it is off. {CONTROL_PROGRAM}, and none came up in {} s{why}. Open Sandboxie-Plus and try again", wait.as_secs()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

/// One read through `SbieApi_MonitorGetEx(Type, Pid, Tid, Name)`: the oldest
/// record, which the driver removes, or `None` for an empty log.
///
/// The driver numbers nothing and drops new records when its buffer is full, so
/// lost records cannot be seen here.
///
/// A record too long for `Name` comes back as `STATUS_BUFFER_TOO_SMALL` with
/// its type and first character zeroed by the DLL; the pid and the rest of the
/// name are there. It is reported as a denied open of that name (every NT path
/// starts with `\`): the classes that raise alerts are closed trees, so a long
/// path under one cannot hide the attempt.
pub fn monitor_read(call: impl FnOnce(&mut u32, &mut u32, &mut u32, &mut [u16; MONITOR_NAME_UNITS]) -> i32) -> Result<Option<TraceRecord>, String> {
    let (mut type_, mut pid, mut tid) = (0u32, 0u32, 0u32);
    let mut name = [0u16; MONITOR_NAME_UNITS];
    let first_string = |units: &[u16]| String::from_utf16_lossy(&units[..units.iter().position(|&c| c == 0).unwrap_or(units.len())]);
    match call(&mut type_, &mut pid, &mut tid, &mut name) {
        STATUS_NO_MORE_ENTRIES => Ok(None),
        STATUS_BUFFER_TOO_SMALL => {
            let path = format!("\\{}", first_string(&name[1..]));
            let within = |root: &str| path.get(..root.len()).is_some_and(|p| p.eq_ignore_ascii_case(root));
            let kind = if within("\\REGISTRY\\") {
                MONITOR_KEY
            } else if within("\\Device\\NamedPipe\\") {
                MONITOR_PIPE
            } else if within("\\Device\\") {
                MONITOR_FILE
            } else {
                MONITOR_IPC
            };
            Ok(Some(decode_monitor(kind | MONITOR_DENY, pid, path)))
        }
        0 if type_ == 0 => Ok(None),
        0 => Ok(Some(decode_monitor(type_, pid, first_string(&name)))),
        STATUS_UNSUCCESSFUL => Err(format!("SbieApi_MonitorGetEx: status {STATUS_UNSUCCESSFUL:#x}. {CONTROL_PROGRAM}; was it closed?")),
        st => Err(format!("SbieApi_MonitorGetEx: status {:#x}", st as u32)),
    }
}

// ---------------------------------------------------------------------------
// Sandboxie box process list (`SbieApi_EnumProcessEx`).

/// The driver's `API_MAX_PIDS`: element 0 is the count, the rest are pids.
pub const BOX_PID_SLOTS: usize = 512;

/// Every pid in a box. `call(pids, count)` is the API call.
///
/// No count pointer is passed: the driver reads one as the CAPACITY of the
/// buffer (a 0 there made every box look empty). Without it element 0 comes back
/// as the count. A full buffer may be a cut-short list and is an error.
pub fn box_pids(call: impl FnOnce(&mut [u32; BOX_PID_SLOTS], Option<&mut u32>) -> i32) -> Result<Vec<u32>, String> {
    let mut pids = [0u32; BOX_PID_SLOTS];
    match call(&mut pids, None) {
        0 => match pids[0] as usize {
            n if n < BOX_PID_SLOTS - 1 => Ok(pids[1..=n].to_vec()),
            n => Err(format!("the box has {n} or more processes: the list may be cut short")),
        },
        st => Err(format!("SbieApi_EnumProcessEx: status {:#x}", st as u32)),
    }
}

// ---------------------------------------------------------------------------
// The box's registry hive (`<box root>\RegHive`).

/// Attempts at a hive Sandboxie holds, [`HIVE_PAUSE`] apart.
pub const HIVE_ATTEMPTS: u32 = 20;
pub const HIVE_PAUSE: Duration = Duration::from_millis(250);

/// One reading of the box's registry. `attempt` is a whole try (the mounted
/// hive, else its file) and answers `None` while the file is held: Sandboxie
/// holds it while it mounts or unmounts the hive, the latter as the last process
/// of the box exits. Only that is tried again. A hive that stays held, like any
/// error, is a failure.
pub fn read_box_hive<T>(mut attempt: impl FnMut() -> io::Result<Option<T>>, mut pause: impl FnMut()) -> io::Result<T> {
    for i in 0..HIVE_ATTEMPTS {
        if i > 0 {
            pause();
        }
        if let Some(v) = attempt()? {
            return Ok(v);
        }
    }
    Err(io::Error::other(format!(
        "the box hive stayed held by another process (Windows error 32) or marked for deletion (Windows error 1018), {HIVE_ATTEMPTS} attempts"
    )))
}

/// Whether the box's `RegHive` file exists, from what the file system said about it (`metadata` of its path). Only
/// NotFound means there is no hive; every other error (access denied, a path problem, ...) is returned with the path,
/// and a folder or other non-file in its place is an error too, so an unreadable hive is never taken for an empty one.
pub fn hive_file_presence(meta: io::Result<std::fs::Metadata>, path: &str) -> io::Result<bool> {
    match meta {
        Ok(m) if m.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other(format!("{path} is not a file"))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io::Error::new(e.kind(), format!("looking at {path}: {e}"))),
    }
}

/// [`hive_file_presence`] for the entry at `path` itself: a link is looked at, not followed, so a link to nothing is
/// "not a file" (an error), never "not found". The entry's parent (the box root) is looked at the same way first: a
/// link, junction or other non-folder there would make the file be read from wherever it points, so it is an error;
/// a missing parent is a box that was never created (no hive yet). Only that one level is checked: the folders above
/// it (`C:\Sandbox`) may legitimately be a junction onto another drive, and a swap after this look is not excluded
/// (the registry load that follows takes the path again).
///
/// What this does NOT establish, on purpose: that the box root is where Sandboxie's configured root says it is. A
/// real box folder reached through a redirected ancestor passes this check, and `RegLoadAppKeyW` resolves the path
/// again afterwards, so a different valid hive could supply the persistence snapshot. Redirecting an ancestor needs
/// write access to `C:\Sandbox` (or above) from OUTSIDE the box; the title cannot make it (the box closes the other
/// boxes' roots and the store), and an administrator who can do it can already rewrite `Sandboxie.ini`. Closing it
/// means knowing which resolved root is trusted (the configured `FileRootPath`, resolved once and kept for the run),
/// which a relocated root needs anyway; that is open work, not something this look can decide.
pub fn hive_file_presence_at(path: &str) -> io::Result<bool> {
    if let Some(parent) = std::path::Path::new(path).parent().filter(|p| !p.as_os_str().is_empty()) {
        match std::fs::symlink_metadata(parent) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(io::Error::new(e.kind(), format!("looking at {}: {e}", parent.display()))),
            Ok(m) if zts_core::ownfile::is_link(&m) => {
                return Err(io::Error::other(format!("{} is a link or other reparse point; the box hive was not read through it", parent.display())));
            }
            Ok(m) if !m.is_dir() => return Err(io::Error::other(format!("{} is not a folder", parent.display()))),
            Ok(_) => {}
        }
    }
    hive_file_presence(std::fs::symlink_metadata(path), path)
}

/// ERROR_KEY_DELETED: the key is marked for deletion and refuses every open or read until its last handle closes.
const ERROR_KEY_DELETED_TEXT: &str = "Windows error 1018";

/// One try of [`read_box_hive`], with the registry's own way of saying "being unmounted": while Sandboxie
/// unloads the hive, `HKU\Sandbox_<user>_<box>` is marked for deletion and a read answers 1018. That ends by
/// itself, like a held `RegHive` file, so it is "not yet" (`Ok(None)`); any other error stays one.
/// The error text is matched by its whole code (`win_error` writes `…: Windows error <code>`).
pub fn hive_attempt<T>(r: io::Result<Option<T>>) -> io::Result<Option<T>> {
    match r {
        Err(e) if e.to_string().ends_with(ERROR_KEY_DELETED_TEXT) => Ok(None),
        r => r,
    }
}

// ---------------------------------------------------------------------------
// Sysmon event XML (`EvtRender(EvtRenderEventXml)`).

/// EventID and the `TargetObject` data item (if any).
pub fn parse_sysmon_xml(xml: &str) -> Option<SysmonEvent> {
    let open = xml.find("<EventID")?;
    let body = &xml[open..];
    let start = body.find('>')? + 1;
    let end = body.find("</EventID>")?;
    let id = body.get(start..end)?.trim().parse().ok()?;
    let target = ["<Data Name='TargetObject'>", "<Data Name=\"TargetObject\">"].iter().find_map(|tag| {
        let i = xml.find(tag)? + tag.len();
        let j = xml[i..].find("</Data>")?;
        Some(xml_unescape(&xml[i..i + j]))
    });
    Some(SysmonEvent { id, target })
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

// ---------------------------------------------------------------------------
// Sandboxie configuration read-back (`SbieApi_QueryConf` by index).

/// `MSGID_SBIE_INI_SET_SETTING` / `ADD_SETTING` / `DEL_SETTING` of Sandboxie's service.
const INI_SET: u32 = 0x1811;
const INI_ADD: u32 = 0x1812;
const INI_DEL: u32 = 0x1814;
/// Characters of the message's fixed text fields, the end mark included.
const INI_FIELD: usize = 66;
/// Where the fields of `SBIE_INI_SETTING_REQ` start, in bytes, and the size of the struct itself.
const INI_REFRESH_AT: usize = 140;
const INI_SECTION_AT: usize = 142;
const INI_SETTING_AT: usize = 274;
const INI_VALUE_LEN_AT: usize = 408;
const INI_VALUE_AT: usize = 412;
const INI_STRUCT: usize = 416;

/// The message `SbieIni.exe` sends to Sandboxie's service for one change of a box section (`SBIE_INI_SETTING_REQ`,
/// core/svc/sbieiniwire.h), as 32-bit words so that it is aligned the way the service's own struct is. With `save` the
/// service writes `Sandboxie.ini` and reloads the driver after this change; without it the change waits in the
/// service's memory for the next one that does. Sandboxie's own manager sends its changes like this too.
pub fn ini_request(box_name: &str, op: &IniOp, save: bool) -> Result<Vec<u32>, String> {
    let (msg, key, value) = match op {
        IniOp::Set(k, v) => (INI_SET, k, v.as_str()),
        IniOp::Append(k, v) => (INI_ADD, k, v.as_str()),
        IniOp::Delete(k, v) => (INI_DEL, k, v.as_str()),
        IniOp::Clear(k) => (INI_SET, k, ""),
    };
    let field = |name: &str, what: &str| -> Result<Vec<u16>, String> {
        let u: Vec<u16> = name.encode_utf16().collect();
        // An empty name means something else to the service (the global section, a whole section), and so does `*`.
        if u.is_empty() || name == "*" || u.len() >= INI_FIELD || name.contains(['\0', '\r', '\n']) {
            return Err(format!("{what} {name:?} cannot be written to Sandboxie.ini"));
        }
        Ok(u)
    };
    let (section, setting) = (field(box_name, "the box name")?, field(key, "the setting")?);
    if value.contains(['\0', '\r', '\n']) || (value.is_empty() && !matches!(op, IniOp::Clear(_))) {
        return Err(format!("the value {value:?} of {key} cannot be written to Sandboxie.ini"));
    }
    let value: Vec<u16> = value.encode_utf16().collect();
    let length = INI_STRUCT + (value.len() + 1) * 2;
    let mut b = vec![0u8; length.next_multiple_of(4)];
    let mut put = |at: usize, units: &[u16]| {
        for (i, u) in units.iter().enumerate() {
            b[at + i * 2..at + i * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
    };
    put(INI_SECTION_AT, &section);
    put(INI_SETTING_AT, &setting);
    put(INI_VALUE_AT, &value);
    b[0..4].copy_from_slice(&(length as u32).to_le_bytes());
    b[4..8].copy_from_slice(&msg.to_le_bytes());
    b[INI_REFRESH_AT] = u8::from(save);
    b[INI_VALUE_LEN_AT..INI_VALUE_LEN_AT + 4].copy_from_slice(&(value.len() as u32).to_le_bytes());
    Ok(b.as_chunks::<4>().0.iter().map(|c| u32::from_ne_bytes(*c)).collect())
}

/// What the service's answer to an [`ini_request`] means.
pub fn ini_answer(status: u32) -> Result<(), String> {
    match status {
        0 => Ok(()),
        0xC000_006A => Err("Sandboxie's settings are protected by a password: take it off in Sandboxie (Options > Global Settings), zts has to write its boxes there".into()),
        0xC000_0155 => Err("Sandboxie lets only administrators change its settings: turn off \"Only administrators can make changes\" in Sandboxie (Options > Global Settings), zts has to write its boxes there".into()),
        s => Err(format!("Sandboxie's service refused a box setting (status {s:#x})")),
    }
}

/// The index is past the last value or name (end of the enumeration).
pub const STATUS_RESOURCE_NAME_NOT_FOUND: i32 = 0xC000_008B_u32 as i32;
/// The value does not fit the buffer.
pub const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
/// Upper bound on entries per enumeration (a runaway guard).
pub const CONF_MAX_ENTRIES: u32 = 4096;
/// Largest buffer offered for one value, in UTF-16 units.
pub const CONF_MAX_UNITS: usize = 1 << 16;

/// Every entry of an indexed `SbieApi_QueryConf` enumeration. `query(index,
/// buf)` returns the NT status and fills `buf` (NUL-terminated). The audit is
/// only as good as this list, so only the end-of-enumeration status ends it:
/// a value that does not fit is re-read with a bigger buffer, and any other
/// status, or hitting the entry cap, is an error (never a cut-short list).
pub fn conf_enumerate(start_units: usize, mut query: impl FnMut(u32, &mut [u16]) -> i32) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for i in 0..CONF_MAX_ENTRIES {
        let mut buf = vec![0u16; start_units.max(1)];
        loop {
            match query(i, &mut buf) {
                0 => {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    out.push(String::from_utf16_lossy(&buf[..end]));
                    break;
                }
                STATUS_RESOURCE_NAME_NOT_FOUND => return Ok(out),
                STATUS_BUFFER_TOO_SMALL if buf.len() < CONF_MAX_UNITS => buf = vec![0u16; (buf.len() * 2).min(CONF_MAX_UNITS)],
                st => return Err(format!("SbieApi_QueryConf entry {i}: status {:#x}", st as u32)),
            }
        }
    }
    Err(format!("more than {CONF_MAX_ENTRIES} entries; refusing a possibly incomplete read-back"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16z(s: &str) -> Vec<u8> {
        s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_box_setting_is_sent_the_way_sandboxies_service_reads_it() {
        /// `SBIE_INI_SETTING_REQ` as the C compiler lays it out for the service.
        #[repr(C)]
        struct Req {
            length: u32,
            msgid: u32,
            password: [u16; 66],
            refresh: u8,
            section: [u16; 66],
            setting: [u16; 66],
            value_len: u32,
            value: [u16; 1],
        }
        assert_eq!(
            (INI_REFRESH_AT, INI_SECTION_AT, INI_SETTING_AT, INI_VALUE_LEN_AT, INI_VALUE_AT, INI_STRUCT),
            (
                std::mem::offset_of!(Req, refresh),
                std::mem::offset_of!(Req, section),
                std::mem::offset_of!(Req, setting),
                std::mem::offset_of!(Req, value_len),
                std::mem::offset_of!(Req, value),
                std::mem::size_of::<Req>()
            )
        );
        let text = |b: &[u8], at: usize| -> String { String::from_utf16(&b[at..].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|u| *u != 0).collect::<Vec<_>>()).unwrap() };
        let bytes = |op: &IniOp, save| ini_request("zts_ab", op, save).unwrap().iter().flat_map(|w| w.to_ne_bytes()).collect::<Vec<u8>>();
        let word = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());

        let b = bytes(&IniOp::Append("ClosedFilePath".into(), "C:\\Üsers\\x".into()), false);
        assert_eq!((word(&b, 4), b[140], word(&b, 408)), (0x1812, 0, 10));
        assert_eq!((text(&b, 8), text(&b, 142), text(&b, 274), text(&b, 412)), ("".into(), "zts_ab".into(), "ClosedFilePath".into(), "C:\\Üsers\\x".into()));
        // The service checks that the text and its end mark are inside the length it was told.
        assert_eq!(word(&b, 0), 416 + 22);
        assert!(b.len() >= word(&b, 0) as usize);

        assert_eq!(word(&bytes(&IniOp::Set("A".into(), "1".into()), true), 4), 0x1811);
        assert_eq!(bytes(&IniOp::Set("A".into(), "1".into()), true)[140], 1, "the last one saves");
        assert_eq!(word(&bytes(&IniOp::Delete("A".into(), "1".into()), true), 4), 0x1814);
        let clear = bytes(&IniOp::Clear("A".into()), true);
        assert_eq!((word(&clear, 4), word(&clear, 408)), (0x1811, 0), "a cleared key is a set without a value");
    }

    #[test]
    fn a_setting_that_would_mean_something_else_to_the_service_is_not_sent() {
        let set = |k: &str, v: &str| IniOp::Set(k.into(), v.into());
        // `*` removes the whole section, an empty name replaces it, an empty section is [GlobalSettings], and an
        // append or a delete without a value does something else than it says.
        for (b, op) in [
            ("zts_a", set("*", "x")),
            ("zts_a", set("", "x")),
            ("", set("A", "x")),
            ("zts_a", IniOp::Clear("*".into())),
            ("zts_a", IniOp::Delete("A".into(), "".into())),
            ("zts_a", IniOp::Append("A".into(), "".into())),
            ("zts_a", set("A", "x\r\n[GlobalSettings]")),
            ("zts_a", set("A", "x\0y")),
            ("zts_a", set("A\nB", "x")),
            ("zts_a", set(&"k".repeat(66), "x")),
            (&"b".repeat(66), set("A", "x")),
        ] {
            assert!(ini_request(b, &op, true).is_err(), "{b:?} {op:?}");
        }
        assert!(ini_request("zts_a", &set(&"k".repeat(65), &"v".repeat(5000)), true).is_ok());
    }

    #[test]
    fn a_refused_setting_says_what_to_change_in_sandboxie() {
        assert_eq!(ini_answer(0), Ok(()));
        assert!(ini_answer(0xC000_006A).unwrap_err().contains("password"));
        assert!(ini_answer(0xC000_0155).unwrap_err().contains("administrators"));
        assert!(ini_answer(0xC000_000D).unwrap_err().contains("0xc000000d"));
    }

    #[test]
    fn quoting_follows_msvcrt_rules() {
        assert_eq!(quote_arg("plain"), "plain");
        assert_eq!(quote_arg(""), "\"\"");
        assert_eq!(quote_arg("C:\\Program Files\\x.exe"), "\"C:\\Program Files\\x.exe\"");
        assert_eq!(quote_arg("a\"b"), "\"a\\\"b\"");
        // Backslashes before a quote are doubled, and so are trailing ones.
        assert_eq!(quote_arg("a\\\"b c"), "\"a\\\\\\\"b c\"");
        assert_eq!(quote_arg("dir with space\\"), "\"dir with space\\\\\"");
        // Backslashes elsewhere stay single.
        assert_eq!(quote_arg("a\\b c"), "\"a\\b c\"");
        assert_eq!(command_line(&["a b".into(), "/box:x".into()]), "\"a b\" /box:x");
    }

    /// The box's `RegHive` file is absent only when the file system says NotFound. Any other failure to look at it
    /// (access denied, a path problem) is a failure to read the registry, not an empty registry: an "empty" answer
    /// would mean "no Run values", and an attacker's value in a hive nobody could read would never be seen.
    #[test]
    fn a_hive_file_is_absent_only_when_the_file_system_says_not_found() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let dir = std::env::temp_dir().join(format!("zts-hive-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("RegHive");
        std::fs::write(&file, b"regf").unwrap();

        assert!(hive_file_presence(std::fs::metadata(&file), "RegHive").unwrap(), "a file is there");
        assert!(!hive_file_presence(Err(io::Error::from(NotFound)), "RegHive").unwrap(), "not found = no hive yet");
        let denied = hive_file_presence(Err(io::Error::new(PermissionDenied, "access is denied")), "RegHive").unwrap_err();
        assert!(denied.to_string().contains("RegHive") && denied.to_string().contains("access is denied"), "{denied}");
        assert_eq!(denied.kind(), PermissionDenied);
        let other = hive_file_presence(Err(io::Error::other("path too long")), "RegHive").unwrap_err();
        assert!(other.to_string().contains("path too long"), "{other}");
        // A folder where the file belongs is not "no hive" either.
        let e = hive_file_presence(std::fs::metadata(&dir), "RegHive").unwrap_err();
        assert!(e.to_string().contains("not a file"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `std::fs::metadata` follows the leaf link, so a `RegHive` that is a link to nothing said NotFound and looked
    /// like "no hive yet" (an empty registry). The check looks at the entry itself: a link is never a hive.
    #[cfg(unix)]
    #[test]
    fn a_hive_that_is_a_link_is_never_an_empty_registry() {
        let dir = std::env::temp_dir().join(format!("zts-hive-link-{}", zts_core::canary::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let hive = dir.join("RegHive");
        let path = hive.to_str().unwrap();

        assert!(!hive_file_presence_at(path).unwrap(), "no entry at all = no hive yet");

        std::os::unix::fs::symlink(dir.join("nowhere"), &hive).unwrap();
        let dangling = hive_file_presence_at(path).unwrap_err();
        assert!(dangling.to_string().contains("not a file"), "{dangling}");

        std::fs::remove_file(&hive).unwrap();
        let real = dir.join("real");
        std::fs::write(&real, b"regf").unwrap();
        std::os::unix::fs::symlink(&real, &hive).unwrap();
        assert!(hive_file_presence_at(path).is_err(), "a link to a real file is still a redirected hive");

        std::fs::remove_file(&hive).unwrap();
        std::fs::write(&hive, b"regf").unwrap();
        assert!(hive_file_presence_at(path).unwrap(), "a plain file is the hive");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The hive is read from `<box root>\RegHive`. If the box root itself (the entry's parent) is a link or a junction,
    /// the file is read from wherever it points: a hive nobody looked at, or "no hive" (an empty registry) for a
    /// target that has none. The parent is looked at too; a missing parent is a box that was never created.
    #[cfg(unix)]
    #[test]
    fn a_hive_below_a_box_root_that_is_a_link_is_never_trusted() {
        let dir = std::env::temp_dir().join(format!("zts-hive-root-{}", zts_core::canary::random_token()));
        let elsewhere = dir.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("RegHive"), b"regf").unwrap();
        let root = dir.join("zts_box");
        let hive = root.join("RegHive");
        let path = hive.to_str().unwrap();

        assert!(!hive_file_presence_at(path).unwrap(), "no box folder at all = no hive yet");

        std::os::unix::fs::symlink(&elsewhere, &root).unwrap();
        let e = hive_file_presence_at(path).unwrap_err();
        assert!(e.to_string().contains("link"), "a box root that is a link: {e}");
        // also when the target has no hive: an empty registry must not be the answer
        std::fs::remove_file(elsewhere.join("RegHive")).unwrap();
        assert!(hive_file_presence_at(path).is_err(), "a link to a folder with no hive is not 'no hive yet'");

        std::fs::remove_file(&root).unwrap();
        std::fs::write(&root, b"a file where the box folder belongs").unwrap();
        assert!(hive_file_presence_at(path).is_err(), "a box root that is not a folder");

        std::fs::remove_file(&root).unwrap();
        std::fs::create_dir(&root).unwrap();
        assert!(!hive_file_presence_at(path).unwrap(), "a real, empty box folder = no hive yet");
        std::fs::write(&hive, b"regf").unwrap();
        assert!(hive_file_presence_at(path).unwrap(), "a real folder with a plain file is the hive");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `ExpandEnvironmentStrings` as far as the test needs it: a known `%name%` is replaced, an unknown one stays.
    fn expand(value: &str, env: &[(String, String)]) -> String {
        env.iter().fold(value.to_string(), |v, (k, x)| v.replace(&format!("%{k}%"), x))
    }

    /// Sandboxie expands these `ProfileList` values in the environment of the process it is starting and
    /// refuses it (SBIE2306) unless the result is a drive path.
    #[test]
    fn the_environment_of_a_boxed_helper_expands_the_profile_list_to_drive_paths() {
        let env = helper_env("C:\\Windows").unwrap();
        for value in ["%SystemDrive%\\ProgramData", "%SystemDrive%\\Users", "%SystemDrive%\\Users\\Public", "%SystemDrive%\\Users\\Default"] {
            let got = expand(value, &env);
            assert!(got.starts_with("C:\\"), "{value} -> {got}");
        }
        let get = |n: &str| env.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        assert_eq!(get("SystemDrive"), Some("C:"));
        assert_eq!(get("SystemRoot"), Some("C:\\Windows"));
        assert_eq!(get("windir"), Some("C:\\Windows"));
        assert_eq!(get("ComSpec"), Some("C:\\Windows\\System32\\cmd.exe"));
        assert_eq!(get("PATH"), Some("C:\\Windows\\System32;C:\\Windows"));
        assert!(helper_env("\\\\server\\share\\Windows").is_err());
        assert!(helper_env("").is_err());
    }

    #[test]
    fn env_block_is_sorted_and_double_terminated() {
        let env = vec![("b".to_string(), "2".to_string()), ("A".to_string(), "1".to_string())];
        let block = env_block(&env).unwrap();
        let s = String::from_utf16(&block).unwrap();
        assert_eq!(s, "A=1\0b=2\0\0");
        assert!(env_block(&[("".into(), "x".into())]).is_err());
        assert!(env_block(&[("a=b".into(), "x".into())]).is_err());
        assert!(env_block(&[("a".into(), "x\0y".into())]).is_err());
        assert_eq!(String::from_utf16(&env_block(&[]).unwrap()).unwrap(), "\0\0");
    }

    fn start_payload(flags: bool) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(4321u32.to_le_bytes());
        d.extend(0x01d9_0000_0000_0001u64.to_le_bytes());
        d.extend(100u32.to_le_bytes());
        d.extend(1u32.to_le_bytes());
        if flags {
            d.extend(0u32.to_le_bytes());
        }
        d.extend(utf16z("\\Device\\HarddiskVolume3\\g\\game.exe"));
        d.extend([1, 2, 3, 4]); // later fields are ignored
        d
    }

    #[test]
    fn process_start_both_versions() {
        let want = Some((4321, 0x01d9_0000_0000_0001, 100, "\\Device\\HarddiskVolume3\\g\\game.exe".to_string()));
        assert_eq!(parse_process_start(0, &start_payload(false)), want);
        assert_eq!(parse_process_start(2, &start_payload(true)), want);
        // Truncated payloads are refused, never read past the end.
        let p = start_payload(true);
        for n in [0, 3, 10, 20, 24] {
            assert_eq!(parse_process_start(2, &p[..n]), None, "len {n}");
        }
        // An image name without its NUL is refused.
        let mut q = start_payload(false);
        q.truncate(q.len() - 6);
        assert_eq!(parse_process_start(0, &q), None);
        assert_eq!(parse_process_stop(&4321u32.to_le_bytes()), Some(4321));
        assert_eq!(parse_process_stop(&[1, 2]), None);
    }

    /// Version 3 (the provider manifest, build 18990): sequence numbers beside both pids, token fields and the
    /// mandatory label's SID before the image name.
    fn start_payload_v3(parent_sequence: u64) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(4321u32.to_le_bytes());
        d.extend(7000u64.to_le_bytes()); // ProcessSequenceNumber
        d.extend(0x01d9_0000_0000_0001u64.to_le_bytes());
        d.extend(100u32.to_le_bytes());
        d.extend(parent_sequence.to_le_bytes());
        for field in [1u32, 0, 3, 0] {
            d.extend(field.to_le_bytes()); // SessionID, Flags, ElevationType, IsElevated
        }
        d.extend([1, 1, 0, 0, 0, 0, 0, 16]); // S-1-16-8192
        d.extend(8192u32.to_le_bytes());
        d.extend(utf16z("\\Device\\HarddiskVolume3\\g\\game.exe"));
        d.extend([1, 2, 3, 4]);
        d
    }

    /// Windows 11 sends this layout. Read as version 2, the image name was the parent's sequence number:
    /// alerts showed `ᥖ` (0x1956) as the program, and the parent pid was part of the create time.
    #[test]
    fn process_start_version_3() {
        let want = Some((4321, 0x01d9_0000_0000_0001, 100, "\\Device\\HarddiskVolume3\\g\\game.exe".to_string()));
        let p = start_payload_v3(0x1956);
        assert_eq!(parse_process_start(3, &p), want);
        assert_eq!(parse_process_start(4, &p), want, "a later version is read as version 3");
        for n in [0, 12, 24, 48, 49, 56, 60, p.len() - 8] {
            assert_eq!(parse_process_start(3, &p[..n]), None, "len {n}");
        }
        // Where the label should start there is no SID: a layout zts does not know is refused, not guessed at.
        let mut q = p;
        q[48] = 9;
        assert_eq!(parse_process_start(3, &q), None);
    }

    /// Readiness must not let one working kind of record stand in for another: a stream whose file opens decode but
    /// whose process starts never do shows the monitor no exec and cannot attribute a short-lived child.
    #[test]
    fn a_critical_kind_that_was_seen_but_never_decoded_is_blind() {
        assert_eq!(critical_slot(true, PROCESS_START), Some(0));
        assert_eq!(critical_slot(false, FILE_CREATE), Some(1));
        // Other kinds are not critical, whichever provider they come from.
        assert_eq!(critical_slot(true, PROCESS_STOP), None);
        assert_eq!(critical_slot(false, FILE_NAME_CREATE), None);
        assert_eq!(critical_slot(false, PROCESS_START), None, "a file event with a process id is another event");
        // Nothing seen: no evidence either way. Seen and decoded (even with a few failures): fine.
        assert!(blind_kinds([0, 0], [0, 0]).is_empty());
        assert!(blind_kinds([9, 4], [3, 0]).is_empty());
        // Seen and never decoded: named.
        assert_eq!(blind_kinds([0, 5], [2, 0]), vec!["process start"]);
        assert_eq!(blind_kinds([7, 0], [0, 1]), vec!["file create"]);
        assert_eq!(blind_kinds([0, 0], [1, 1]), vec!["process start", "file create"]);
        // Every critical kind is one the monitor already counts as expected.
        assert!(process_event_is_expected(PROCESS_START) && file_event_is_expected(FILE_CREATE));
    }

    #[test]
    fn an_id_a_parser_decodes_is_an_id_the_monitor_counts_as_expected() {
        // `trace.rs` counts a record of an expected id that does not decode; an id a parser handles but this list
        // forgets would never be counted when it breaks.
        let name = "\\Device\\HarddiskVolume3\\a";
        for id in 0u16..200 {
            for prefix in [8usize, 32, 36] {
                let mut b = vec![0u8; prefix];
                b.extend(utf16z(name));
                let decoded = (0..=1).any(|version| parse_file_name(id, version, 8, &b).is_some());
                assert!(!decoded || file_event_is_expected(id), "file event {id} is decoded but not listed as expected");
            }
        }
        assert!([FILE_NAME_CREATE, FILE_CREATE, FILE_CREATE_NEW].into_iter().all(file_event_is_expected));
        assert!(process_event_is_expected(PROCESS_START) && process_event_is_expected(PROCESS_STOP) && !process_event_is_expected(3));
    }

    #[test]
    fn file_names_by_event_and_pointer_size() {
        let name = "\\Device\\HarddiskVolume3\\zts\\x\\.ssh\\id_ed25519";
        let mut nc = vec![0u8; 8];
        nc.extend(utf16z(name));
        assert_eq!(parse_file_name(FILE_NAME_CREATE, 0, 8, &nc).as_deref(), Some(name));
        let mut c1 = vec![0u8; 2 * 8 + 16];
        c1.extend(utf16z(name));
        assert_eq!(parse_file_name(FILE_CREATE, 1, 8, &c1).as_deref(), Some(name));
        assert_eq!(parse_file_name(FILE_CREATE_NEW, 1, 8, &c1).as_deref(), Some(name));
        let mut c0 = vec![0u8; 3 * 4 + 12];
        c0.extend(utf16z(name));
        assert_eq!(parse_file_name(FILE_CREATE, 0, 4, &c0).as_deref(), Some(name));
        assert_eq!(parse_file_name(99, 1, 8, &c1), None);
        assert_eq!(parse_file_name(FILE_CREATE, 1, 8, &c1[..20]), None);
    }

    // The driver's own values (1.19.1 `api_flags.h`), written out so that a wrong constant here cannot pass.
    const FILE_DENIED: u32 = 0x0002_000A;
    const FILE_OPENED: u32 = 0x0001_000A;

    #[test]
    fn monitor_records_decode_kind_and_denial() {
        let r = decode_monitor(FILE_DENIED, 7, "\\Device\\Afd".into());
        assert_eq!(r, TraceRecord { pid: 7, kind: TraceKind::File, path: "\\Device\\Afd".into(), denied: true });
        assert!(!decode_monitor(FILE_OPENED, 7, "f".into()).denied);
        assert_eq!(decode_monitor(0x0001_0002, 7, "p".into()).kind, TraceKind::Pipe);
        assert_eq!(decode_monitor(0x0002_0003, 7, "i".into()).kind, TraceKind::Ipc);
        assert_eq!(decode_monitor(0x0000_000B, 7, "k".into()).kind, TraceKind::Key);
        assert!(!decode_monitor(0x4000_000A, 7, "t".into()).denied, "a trace entry that is not a closed path");
        assert_eq!(decode_monitor(0x0002_0004, 7, "w".into()).kind, TraceKind::Other);
    }

    /// `Session_Api_MonitorGetEx` plus the DLL wrapper (1.19.1): the record's strings, each with its NUL, go into
    /// `Name[256]`; longer data is cut to 255 units + NUL with STATUS_BUFFER_TOO_SMALL (the record is gone from the
    /// log either way), and on any failure the wrapper zeroes `*Type` and `Name[0]`, nothing else.
    fn monitor_driver(type_: u32, pid: u32, strings: &[&str], ty: &mut u32, p: &mut u32, name: &mut [u16; MONITOR_NAME_UNITS]) -> i32 {
        let data: Vec<u16> = strings.iter().flat_map(|s| s.encode_utf16().chain([0])).collect();
        (*ty, *p) = (type_, pid);
        let cap = MONITOR_NAME_UNITS - 1;
        let n = data.len().min(cap);
        name[..n].copy_from_slice(&data[..n]);
        name[n] = 0;
        if data.len() > cap {
            (*ty, name[0]) = (0, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        0
    }

    #[test]
    fn a_trace_read_gives_the_first_string_of_the_record() {
        let got = monitor_read(|ty, pid, _tid, name| monitor_driver(FILE_DENIED, 4242, &["\\Device\\HarddiskVolume3\\zts\\x", "(FD) 00120089.01.00000060"], ty, pid, name));
        assert_eq!(got, Ok(Some(TraceRecord { pid: 4242, kind: TraceKind::File, path: "\\Device\\HarddiskVolume3\\zts\\x".into(), denied: true })));
    }

    /// A name too long for `Name[256]` loses its type and its first character, never the record: the first 254
    /// characters still say which closed tree it is under, so a long path cannot hide a probe of one.
    #[test]
    fn a_record_too_long_for_the_buffer_is_still_a_denied_open_of_its_path() {
        for (root, kind) in [
            ("\\Device\\HarddiskVolume3\\Users\\alice\\.ssh\\", TraceKind::File),
            ("\\Device\\NamedPipe\\", TraceKind::Pipe),
            ("\\REGISTRY\\USER\\", TraceKind::Key),
            ("\\RPC Control\\", TraceKind::Ipc),
        ] {
            let long = format!("{root}{}", "a".repeat(400));
            let r = monitor_read(|ty, pid, _tid, name| monitor_driver(FILE_DENIED, 9, &[&long, "(FD) 00120089.01.00000060"], ty, pid, name)).unwrap().unwrap();
            assert_eq!((r.pid, r.kind, r.denied), (9, kind, true), "{root}");
            assert_eq!(r.path, long[..254 + 1].to_string(), "{root}");
        }
        // A short path whose access string overflows the buffer keeps its whole path.
        let path = format!("\\Device\\HarddiskVolume3\\{}", "b".repeat(210));
        let r = monitor_read(|ty, pid, _tid, name| monitor_driver(FILE_DENIED, 9, &[&path, "(FD) 00120089.01.00000060"], ty, pid, name)).unwrap().unwrap();
        assert_eq!(r.path, path);
    }

    #[test]
    fn a_trace_read_is_a_record_nothing_or_an_error() {
        assert_eq!(monitor_read(|_, _, _, _| STATUS_NO_MORE_ENTRIES), Ok(None));
        assert_eq!(monitor_read(|_, _, _, _| 0), Ok(None), "no type: no record");
        // The log was turned off under us, and anything else unknown: never "nothing to read".
        for st in [0xC000_00A3_u32, 0xC000_000D, 0xC000_0022, 0xC000_0001] {
            let e = monitor_read(|_, _, _, _| st as i32).unwrap_err();
            assert!(e.contains("SbieApi_MonitorGetEx") && e.contains(&format!("{st:#x}")), "{e}");
        }
    }

    /// `Session_Api_MonitorControl` (1.19.1): the old state is written first, then the new state is applied.
    #[test]
    fn enabling_the_trace_log_turns_it_on_and_never_off() {
        for was_on in [false, true] {
            let mut on = was_on;
            let is_on = monitor_enable(|new, old| {
                *old = u32::from(on);
                on = *new != 0;
                0
            });
            assert!(on && is_on == Ok(true), "was_on={was_on}: {is_on:?}");
        }
        // Without a Sandboxie control program in this Windows session the driver has no log: the call "succeeds" and
        // changes nothing.
        assert_eq!(monitor_enable(|_, old| { *old = 0; 0 }), Ok(false));
        let e = monitor_enable(|_, _| 0xC000_0022_u32 as i32).unwrap_err();
        assert!(e.contains("SbieApi_MonitorControl(enable)") && e.contains("0xc0000022"), "{e}");
    }

    /// Found on a fresh Windows 11: with no SandMan or SbieCtrl running, every launch was refused with
    /// "SbieApi_MonitorGetEx: status 0xc0000001".
    #[test]
    fn the_trace_log_gets_a_control_program_when_none_runs() {
        let quick = Duration::from_millis(250);
        // one runs already: none is started
        assert_eq!(turn_on_trace(|| Ok(true), || panic!("started a second one"), quick), Ok(()));
        // none runs: it is started, and the log comes on a little later; that its launcher complains does not matter then
        // (the box's own first process may have started one at the same moment)
        let looks = std::cell::Cell::new(0);
        let after_three = || { looks.set(looks.get() + 1); Ok(looks.get() > 3) };
        assert_eq!(turn_on_trace(after_three, || Err("exited with 1".into()), Duration::from_secs(5)), Ok(()));
        // it never comes: refused, with what to do and why the start failed
        let e = turn_on_trace(|| Ok(false), || Err("exited with 1".into()), quick).unwrap_err();
        assert!(e.contains("SandMan.exe") && e.contains("SbieCtrl.exe") && e.contains("exited with 1"), "{e}");
        assert!(turn_on_trace(|| Ok(false), || Ok(()), quick).is_err());
        // an answer that is an error is not "off"
        assert_eq!(turn_on_trace(|| Err("status 0xc0000022".into()), || panic!("started"), quick), Err("status 0xc0000022".into()));
        // closed while a title runs
        let e = monitor_read(|_, _, _, _| 0xC000_0001_u32 as i32).unwrap_err();
        assert!(e.contains("SbieCtrl.exe"), "{e}");
    }

    /// `Process_Api_Enum` (1.19.1): with a count pointer it is in/out and holds the CAPACITY, pids start at element 0;
    /// without one, element 0 is the count and at most 511 pids follow.
    fn enum_driver(boxed: &[u32], pids: &mut [u32; BOX_PID_SLOTS], count: Option<&mut u32>) -> i32 {
        match count {
            Some(count) => {
                let n = boxed.len().min(*count as usize);
                pids[..n].copy_from_slice(&boxed[..n]);
                *count = n as u32;
            }
            None => {
                let n = boxed.len().min(BOX_PID_SLOTS - 1);
                pids[1..=n].copy_from_slice(&boxed[..n]);
                pids[0] = n as u32;
            }
        }
        0
    }

    #[test]
    fn the_box_process_list_is_what_the_driver_has_in_the_box() {
        let list = |boxed: &[u32]| box_pids(|p, c| enum_driver(boxed, p, c));
        assert_eq!(list(&[]), Ok(vec![]));
        assert_eq!(list(&[1200, 4, 8920]), Ok(vec![1200, 4, 8920]));
        let many: Vec<u32> = (1..=510).collect();
        assert_eq!(list(&many), Ok(many.clone()));
        // A full buffer may be a cut-short list: never "these are all of them".
        for n in [511, 600] {
            let e = list(&(1..=n).collect::<Vec<u32>>()).unwrap_err();
            assert!(e.contains("cut short"), "{e}");
        }
        let e = box_pids(|_, _| 0xC000_000D_u32 as i32).unwrap_err();
        assert!(e.contains("SbieApi_EnumProcessEx") && e.contains("0xc000000d"), "{e}");
    }

    #[test]
    fn sysmon_xml_event_id_and_target() {
        let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>13</EventID></System><EventData><Data Name='RuleName'>-</Data><Data Name='TargetObject'>HKU\\Sandbox_alice_zts_t1\\user\\current\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x &amp; y</Data></EventData></Event>";
        assert_eq!(
            parse_sysmon_xml(xml),
            Some(SysmonEvent { id: 13, target: Some("HKU\\Sandbox_alice_zts_t1\\user\\current\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\x & y".into()) })
        );
        let four = "<Event><System><EventID Qualifiers=''>4</EventID></System><EventData><Data Name=\"State\">Stopped</Data></EventData></Event>";
        assert_eq!(parse_sysmon_xml(four), Some(SysmonEvent { id: 4, target: None }));
        assert_eq!(parse_sysmon_xml("<Event><System></System></Event>"), None);
        assert_eq!(parse_sysmon_xml("<Event><System><EventID>x</EventID></System></Event>"), None);
    }

    fn conf_source<'a>(values: &'a [&'a str]) -> impl FnMut(u32, &mut [u16]) -> i32 + 'a {
        move |i, buf| match values.get(i as usize) {
            None => STATUS_RESOURCE_NAME_NOT_FOUND,
            Some(v) => {
                let w: Vec<u16> = v.encode_utf16().chain([0]).collect();
                if w.len() > buf.len() {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                buf[..w.len()].copy_from_slice(&w);
                0
            }
        }
    }

    #[test]
    fn conf_enumeration_reads_to_the_end_and_grows_the_buffer() {
        let long = format!("C:\\{}", "x".repeat(5000));
        let vals = ["OpenFilePath=a", long.as_str(), "b"];
        assert_eq!(conf_enumerate(16, conf_source(&vals)).unwrap(), vals);
        assert_eq!(conf_enumerate(16, conf_source(&[])).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn conf_enumeration_never_returns_a_cut_short_list() {
        // Any other status mid-way is an error, not the end.
        let e = conf_enumerate(64, |i, buf| {
            if i == 1 {
                return 0xC000_0001_u32 as i32;
            }
            buf[..2].copy_from_slice(&['a' as u16, 0]);
            0
        })
        .unwrap_err();
        assert!(e.contains("entry 1"), "{e}");
        // A value that never fits.
        assert!(conf_enumerate(16, |_, _| STATUS_BUFFER_TOO_SMALL).is_err());
        // Hitting the cap.
        let e = conf_enumerate(4, |_, buf| {
            buf[0] = 0;
            0
        })
        .unwrap_err();
        assert!(e.contains("incomplete"), "{e}");
    }

    /// Sandboxie holds `RegHive` while it unmounts it, which happens as the last process of the box exits.
    #[test]
    fn a_box_hive_held_for_a_moment_is_read_once_it_is_free() {
        let (mut attempts, mut pauses) = (0, 0);
        let got = read_box_hive(
            || {
                attempts += 1;
                Ok((attempts == 3).then_some("read"))
            },
            || pauses += 1,
        );
        assert_eq!(got.unwrap(), "read");
        assert_eq!((attempts, pauses), (3, 2));
    }

    #[test]
    fn a_box_hive_that_stays_held_is_a_failure_after_a_bounded_wait() {
        let (mut attempts, mut pauses) = (0, 0);
        let e = read_box_hive::<()>(
            || {
                attempts += 1;
                Ok(None)
            },
            || pauses += 1,
        )
        .unwrap_err();
        assert!(e.to_string().contains("Windows error 32"), "{e}");
        assert_eq!((attempts, pauses), (HIVE_ATTEMPTS, HIVE_ATTEMPTS - 1));
        assert!(HIVE_PAUSE * (HIVE_ATTEMPTS - 1) <= Duration::from_secs(5), "a watcher must not stall");
    }

    /// While Sandboxie unmounts the hive, the key `HKU\Sandbox_<user>_<box>` is marked for deletion: opening it
    /// (or reading a key below it) answers ERROR_KEY_DELETED (1018), a state that ends by itself. Like a held file
    /// it is waited for; any other error is still a failure.
    #[test]
    fn a_hive_key_marked_for_deletion_is_waited_for_like_a_held_file() {
        let unloading = || io::Error::other("opening Sandbox_zts_zts_0123: Windows error 1018");
        assert!(matches!(hive_attempt::<()>(Err(unloading())), Ok(None)));
        assert!(matches!(hive_attempt(Ok(Some(7))), Ok(Some(7))));
        assert!(matches!(hive_attempt::<()>(Ok(None)), Ok(None)));
        let e = hive_attempt::<()>(Err(io::Error::other("opening Sandbox_zts_zts_0123: Windows error 5"))).unwrap_err();
        assert!(e.to_string().ends_with("Windows error 5"), "{e}");
        // The code must be the whole number: 21018 and 10180 are other errors.
        for other in ["RegEnumValueW: Windows error 21018", "RegEnumValueW: Windows error 10180", "Windows error 1018: more"] {
            assert!(hive_attempt::<()>(Err(io::Error::other(other))).is_err(), "{other}");
        }
        // A value read below the hive key can meet the same state.
        assert!(matches!(hive_attempt::<()>(Err(io::Error::other("RegEnumValueW: Windows error 1018"))), Ok(None)));

        // Through the reader: two attempts in the unloading state, then the hive is gone and the file is read.
        let (mut attempts, mut pauses) = (0, 0);
        let got = read_box_hive(
            || {
                attempts += 1;
                hive_attempt(if attempts <= 2 { Err(unloading()) } else { Ok(Some("read")) })
            },
            || pauses += 1,
        );
        assert_eq!(got.unwrap(), "read");
        assert_eq!((attempts, pauses), (3, 2));

        // A key that stays marked for deletion is a failure after the same bounded wait.
        let e = read_box_hive::<()>(|| hive_attempt(Err(unloading())), || {}).unwrap_err();
        assert!(e.to_string().contains("1018"), "{e}");
    }

    #[test]
    fn any_other_hive_error_is_not_tried_again() {
        let mut attempts = 0;
        let e = read_box_hive::<()>(
            || {
                attempts += 1;
                Err(io::Error::other("loading RegHive: Windows error 5"))
            },
            || panic!("no pause before a failure that waiting cannot cure"),
        )
        .unwrap_err();
        assert!(e.to_string().contains("error 5"), "{e}");
        assert_eq!(attempts, 1);
    }
}
