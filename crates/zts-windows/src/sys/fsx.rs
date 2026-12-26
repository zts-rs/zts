//! File-system queries: listing, owner/ACL, reparse points, alternate data
//! streams, file identity, 8.3 names, volume GUIDs and junctions.

use std::ffi::c_void;
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_MORE_DATA, ERROR_NO_MORE_FILES, ERROR_SHARING_VIOLATION, GENERIC_WRITE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AddAccessAllowedAceEx, GetAce, GetLengthSid, GetSecurityDescriptorControl, GetSecurityDescriptorSacl, InitializeAcl, ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_ALL_ACCESS, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, ReadFile, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindFirstStreamW, FindNextFileW, FindNextStreamW, FindStreamInfoStandard,
    GetFileAttributesW, GetFileInformationByHandleEx, GetShortPathNameW, GetVolumeNameForVolumeMountPointW, FileIdInfo, FileStreamInfo, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    WIN32_FIND_DATAW, WIN32_FIND_STREAM_DATA,
};
use windows_sys::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::{from_wide, last_code, last_error, openable, wide, Handle, Local};
use crate::host::{attribute_error_kind, Ace, Entry, FileId, FileIdentity, FileProbe, HostFs, SecurityInfo, SID_SYSTEM};
use crate::probe::AliasSource;
use crate::winpath;

pub struct WinFs;

fn not_found(p: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("{p} not found"))
}

fn attrs(p: &str) -> io::Result<u32> {
    let w = wide(&openable(p));
    // SAFETY: NUL-terminated path.
    let a = unsafe { GetFileAttributesW(w.as_ptr()) };
    if a == INVALID_FILE_ATTRIBUTES {
        let code = last_code();
        let e = super::win_error(&format!("GetFileAttributesW {p}"), code);
        return Err(io::Error::new(attribute_error_kind(code, e.kind()), e.to_string()));
    }
    Ok(a)
}

impl HostFs for WinFs {
    fn list_dir(&self, path: &str) -> io::Result<Vec<Entry>> {
        let mut out = Vec::new();
        self.visit_dir(path, &mut |e| {
            out.push(e);
            true
        })?;
        Ok(out)
    }

    fn visit_dir(&self, path: &str, f: &mut dyn FnMut(Entry) -> bool) -> io::Result<()> {
        let pattern = wide(&format!("{}\\*", openable(&winpath::norm(path)).trim_end_matches('\\')));
        // SAFETY: zeroed POD out-parameter.
        let mut fd: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
        // SAFETY: valid pattern and out-buffer.
        let h = unsafe { FindFirstFileExW(pattern.as_ptr(), FindExInfoBasic, &mut fd as *mut _ as *mut c_void, FindExSearchNameMatch, null(), 0) };
        if h == INVALID_HANDLE_VALUE {
            let e = last_error(&format!("listing {path}"));
            return Err(if e.kind() == io::ErrorKind::NotFound { not_found(path) } else { e });
        }
        loop {
            let name = from_wide(&fd.cFileName);
            if name != "." && name != ".." {
                let e = Entry {
                    name,
                    is_dir: fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
                    reparse: fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                };
                if !f(e) {
                    // SAFETY: closing our handle.
                    unsafe { FindClose(h) };
                    return Ok(());
                }
            }
            // SAFETY: valid find handle.
            if unsafe { FindNextFileW(h, &mut fd) } == 0 {
                let code = last_code();
                // SAFETY: closing our handle.
                unsafe { FindClose(h) };
                if code == ERROR_NO_MORE_FILES {
                    return Ok(());
                }
                return Err(super::win_error(&format!("listing {path}"), code));
            }
        }
    }

    fn stat(&self, path: &str) -> io::Result<Entry> {
        let a = attrs(path).map_err(|e| if e.kind() == io::ErrorKind::NotFound { not_found(path) } else { e })?;
        Ok(Entry { name: winpath::file_name(path).unwrap_or_default(), is_dir: a & FILE_ATTRIBUTE_DIRECTORY != 0, reparse: a & FILE_ATTRIBUTE_REPARSE_POINT != 0 })
    }

    fn security(&self, path: &str) -> io::Result<SecurityInfo> {
        let w = wide(&openable(path));
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: out-pointers are valid; `sd` is freed by `Local` (`owner` and
        // `dacl` point into it).
        let r = unsafe { GetNamedSecurityInfoW(w.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null_mut(), &mut dacl, null_mut(), &mut sd) };
        if r != 0 {
            return Err(super::win_error(&format!("GetNamedSecurityInfoW {path}"), r));
        }
        let _sd = Local(sd);
        let mut control: u16 = 0;
        let mut rev: u32 = 0;
        // SAFETY: `sd` is a valid descriptor.
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut rev) } == 0 {
            return Err(last_error("GetSecurityDescriptorControl"));
        }
        // SAFETY: `dacl` is null (NULL DACL) or points into `sd`, alive here.
        let dacl = if dacl.is_null() { None } else { Some(unsafe { aces(dacl) }?) };
        Ok(SecurityInfo { owner_sid: sid_string(owner)?, dacl_protected: control & SE_DACL_PROTECTED != 0, dacl })
    }

    fn protect_private(&self, path: &str, sid: &str, is_dir: bool) -> io::Result<()> {
        let user = string_to_sid(sid)?;
        let system = string_to_sid(SID_SYSTEM)?;
        let flags = if is_dir { OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE } else { 0 };
        // SAFETY: both SIDs are valid (from ConvertStringSidToSidW).
        let sid_len = unsafe { GetLengthSid(user.0) + GetLengthSid(system.0) } as usize;
        // ACL header + two ACCESS_ALLOWED_ACEs (each ends in the SID's first u32).
        let size = std::mem::size_of::<ACL>() + 2 * (std::mem::size_of::<ACCESS_ALLOWED_ACE>() - 4) + sid_len;
        let mut buf = vec![0u32; size.div_ceil(4)];
        let acl = buf.as_mut_ptr() as *mut ACL;
        // SAFETY: `buf` is DWORD-aligned and `buf.len() * 4` bytes long.
        if unsafe { InitializeAcl(acl, (buf.len() * 4) as u32, ACL_REVISION) } == 0 {
            return Err(last_error("InitializeAcl"));
        }
        for who in [&system, &user] {
            // SAFETY: valid ACL with room for both entries; valid SID.
            if unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, flags, FILE_ALL_ACCESS, who.0) } == 0 {
                return Err(last_error("AddAccessAllowedAceEx"));
            }
        }
        let w = wide(&openable(path));
        // SAFETY: NUL-terminated path; owner and group untouched (null); the
        // DACL is set and marked protected (no inheritance from above).
        let r = unsafe {
            SetNamedSecurityInfoW(w.as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, null_mut(), null_mut(), acl, null())
        };
        if r != 0 {
            return Err(super::win_error(&format!("SetNamedSecurityInfoW {path}"), r));
        }
        Ok(())
    }
}

/// Lets programs of this user that run with low integrity write to the folder `path` and to what will be made in it (see
/// [`super::unpack`]). Its access list is not changed.
pub fn open_to_low_integrity(path: &str) -> io::Result<()> {
    let sddl = wide("S:(ML;OICI;NW;;;LW)");
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated SDDL; `sd` receives a descriptor that `Local` frees.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return Err(last_error("building the integrity label"));
    }
    let sd = Local(sd);
    let (mut there, mut label, mut default) = (0, null_mut(), 0);
    // SAFETY: a valid descriptor; `label` points into it.
    if unsafe { GetSecurityDescriptorSacl(sd.0, &mut there, &mut label, &mut default) } == 0 || there == 0 {
        return Err(last_error("GetSecurityDescriptorSacl"));
    }
    let w = wide(&openable(path));
    // SAFETY: NUL-terminated path and a label that lives as long as `sd`; nothing else of the folder is changed.
    let r = unsafe { SetNamedSecurityInfoW(w.as_ptr(), SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, null_mut(), null_mut(), null(), label) };
    if r != 0 {
        return Err(super::win_error(&format!("SetNamedSecurityInfoW {path}"), r));
    }
    Ok(())
}

/// `S-1-…` → a SID, freed on drop.
pub(super) fn string_to_sid(s: &str) -> io::Result<Local> {
    let w = wide(s);
    let mut sid: PSID = null_mut();
    // SAFETY: NUL-terminated string; `sid` receives a LocalAlloc'd SID.
    if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut sid) } == 0 {
        return Err(last_error(&format!("ConvertStringSidToSidW {s}")));
    }
    Ok(Local(sid))
}

/// Every entry of a DACL. Layout (winnt.h): `ACE_HEADER { u8 type, u8 flags,
/// u16 size }`, then for ACCESS_ALLOWED (0) / ACCESS_DENIED (1) a `u32`
/// mask followed by the SID.
///
/// # Safety
/// `acl` must point to a valid ACL that outlives the call.
unsafe fn aces(acl: *mut ACL) -> io::Result<Vec<Ace>> {
    const ALLOWED: u8 = 0;
    const DENIED: u8 = 1;
    // SAFETY: valid ACL (caller).
    let count = unsafe { (*acl).AceCount };
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..u32::from(count) {
        let mut ace: *mut c_void = null_mut();
        // SAFETY: index below AceCount; `ace` receives a pointer into the ACL.
        if unsafe { GetAce(acl, i, &mut ace) } == 0 {
            return Err(last_error("GetAce"));
        }
        let p = ace as *const u8;
        // SAFETY: every ACE starts with a 4-byte header.
        let (ty, flags) = unsafe { (*p, *p.add(1)) };
        out.push(match ty {
            ALLOWED | DENIED => {
                // SAFETY: these types carry a u32 mask at +4 and the SID at +8.
                let mask = unsafe { std::ptr::read_unaligned(p.add(4) as *const u32) };
                let sid = sid_string(unsafe { p.add(8) } as PSID)?;
                if ty == ALLOWED {
                    Ace::Allow { sid, mask, flags }
                } else {
                    Ace::Deny { sid, mask, flags }
                }
            }
            t => Ace::Other(t),
        });
    }
    Ok(out)
}

/// `S-1-5-…` for a SID pointer.
pub(crate) fn sid_string(sid: PSID) -> io::Result<String> {
    let mut s: *mut u16 = null_mut();
    // SAFETY: `sid` is valid; `s` is freed by `Local`.
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
        return Err(last_error("ConvertSidToStringSidW"));
    }
    let _l = Local(s as *mut c_void);
    // SAFETY: NUL-terminated string from the API.
    Ok(unsafe { super::from_wide_ptr(s) })
}

impl FileProbe for WinFs {
    fn is_reparse_point(&self, p: &Path) -> io::Result<bool> {
        let s = p.to_str().ok_or_else(|| io::Error::other("path is not UTF-8"))?;
        Ok(attrs(s)? & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }

    fn alternate_streams(&self, p: &Path) -> io::Result<Vec<String>> {
        let s = p.to_str().ok_or_else(|| io::Error::other("path is not UTF-8"))?;
        let w = wide(&openable(s));
        // SAFETY: zeroed POD out-parameter.
        let mut d: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
        // SAFETY: valid path and out-buffer.
        let h = unsafe { FindFirstStreamW(w.as_ptr(), FindStreamInfoStandard, &mut d as *mut _ as *mut c_void, 0) };
        if h == INVALID_HANDLE_VALUE {
            let code = last_code();
            // Directories without named streams report "handle EOF".
            return if code == ERROR_HANDLE_EOF { Ok(Vec::new()) } else { Err(super::win_error("FindFirstStreamW", code)) };
        }
        let mut out = Vec::new();
        loop {
            let name = from_wide(&d.cStreamName);
            if name != "::$DATA" {
                out.push(name);
            }
            // SAFETY: valid find handle and buffer.
            if unsafe { FindNextStreamW(h, &mut d as *mut _ as *mut c_void) } == 0 {
                break;
            }
        }
        // FindClose, not CloseHandle, ends a stream search.
        // SAFETY: our find handle.
        unsafe { FindClose(h) };
        Ok(out)
    }
}

impl FileIdentity for WinFs {
    fn identity(&self, path: &str) -> Option<FileId> {
        let w = wide(&openable(path));
        // SAFETY: valid path; 0 access is enough for FileIdInfo.
        let h = unsafe { CreateFileW(w.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, null_mut()) };
        let h = Handle::new(h, "CreateFileW").ok()?;
        // SAFETY: zeroed POD out-parameter.
        let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: valid handle and buffer of the right size.
        let ok = unsafe { GetFileInformationByHandleEx(h.0, FileIdInfo, &mut info as *mut _ as *mut c_void, std::mem::size_of::<FILE_ID_INFO>() as u32) };
        (ok != 0).then(|| FileId { volume_serial: info.VolumeSerialNumber, file_id: u128::from_le_bytes(info.FileId.Identifier) })
    }
}

impl AliasSource for WinFs {
    fn short_path(&self, path: &str) -> Option<String> {
        let w = wide(&openable(path));
        let mut buf = vec![0u16; 1024];
        // SAFETY: valid buffers.
        let n = unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
        (n > 0 && (n as usize) < buf.len()).then(|| from_wide(&buf).trim_start_matches(r"\\?\").to_string())
    }

    fn volume_guid(&self, mount: &str) -> Option<String> {
        let m = if mount.ends_with('\\') { mount.to_string() } else { format!("{mount}\\") };
        let w = wide(&m);
        let mut buf = [0u16; 64];
        // SAFETY: valid buffers.
        (unsafe { GetVolumeNameForVolumeMountPointW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } != 0).then(|| from_wide(&buf))
    }
}

const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

/// Open `path` itself (a link at its last component is opened, not followed)
/// and return the handle with the object's attributes. `share` is what other openers may do while it lives.
fn open_no_follow(path: &str, access: u32, share: u32) -> io::Result<(Handle, u32)> {
    let w = wide(&openable(path));
    // SAFETY: NUL-terminated path; FILE_FLAG_OPEN_REPARSE_POINT opens a link
    // itself, FILE_FLAG_BACKUP_SEMANTICS lets a folder open so it can be refused.
    let h = unsafe { CreateFileW(w.as_ptr(), access, share, null(), OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, null_mut()) };
    let h = Handle::new(h, &format!("opening {path}"))?;
    let attrs = handle_attributes(&h, path)?;
    Ok((h, attrs))
}

fn handle_attributes(h: &Handle, path: &str) -> io::Result<u32> {
    // SAFETY: zeroed POD out-parameter.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid handle and buffer.
    if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0 {
        return Err(last_error(&format!("GetFileInformationByHandle {path}")));
    }
    Ok(info.dwFileAttributes)
}

/// The names of the data streams of the file on `h` (`FileStreamInfo` on the open handle; the buffer
/// grows on ERROR_MORE_DATA up to 1 MiB, then it is an error). ERROR_HANDLE_EOF = no stream records at all.
fn list_streams(h: &Handle) -> io::Result<Vec<String>> {
    const MAX_BUF: usize = 1 << 20;
    let mut cap = 4096usize;
    loop {
        // u64 elements: the records inside want 8-byte alignment.
        let mut buf = vec![0u64; cap / 8];
        // SAFETY: valid handle; the buffer holds `cap` bytes.
        let ok = unsafe { GetFileInformationByHandleEx(h.0, FileStreamInfo, buf.as_mut_ptr() as *mut c_void, cap as u32) };
        if ok != 0 {
            // SAFETY: `buf` owns `cap` initialised bytes.
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, cap) };
            return crate::cleanup::parse_stream_info(bytes).map_err(|e| io::Error::other(format!("its streams could not be read ({e})")));
        }
        match last_code() {
            ERROR_HANDLE_EOF => return Ok(Vec::new()),
            ERROR_MORE_DATA if cap < MAX_BUF => cap *= 4,
            code => return Err(io::Error::other(super::win_error("FileStreamInfo", code).to_string())),
        }
    }
}

/// How many names (hard links) the file at `path` has; a link is not followed.
pub fn names_of(path: &str) -> io::Result<u64> {
    let (h, _) = open_no_follow(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)?;
    // SAFETY: zeroed POD out-parameter.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid handle and buffer.
    if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0 {
        return Err(last_error(&format!("GetFileInformationByHandle {path}")));
    }
    Ok(info.nNumberOfLinks.into())
}

/// Check the file a probe run left in the box copy at `path` against what the probe writes, and LEAVE IT
/// THERE: zts never deletes a probe file (why: `cleanup`'s module comment). ONE read-only no-follow handle
/// does all of it: the object is a regular file (not a link, reparse point or folder), has exactly one hard
/// link, its bytes are `body` itself when the probe reported the write complete (`BodyMatch::Exact`: same
/// size, same bytes) or a prefix of it, also nothing, when the probe's write failed part-way
/// (`BodyMatch::Prefix`), and it has no data stream but its unnamed one. Anything else is reported (the
/// launch gate fails on it). `Ok(true)` = present and checked (retained); `Ok(false)` = absent.
///
/// The probe's own file id is NOT compared: inside a box Sandboxie's driver virtualizes
/// `FILE_ID_INFO` (lab run, Sandboxie-Plus 1.19.1: the probe saw `...ffaefffffffd614f`, the host
/// `...51000000029eb0` for the same file), so it can never equal what the host sees.
pub fn check_probe_file(path: &str, body: &[u8], mode: crate::probe::BodyMatch) -> io::Result<bool> {
    // No DELETE access: this handle cannot delete anything. Others may only READ while it lives, so the size
    // check and the read see one version of the file. A file somebody holds open for writing or deleting (a
    // sharing violation) cannot be checked: it is reported.
    let (h, a) = match open_no_follow(path, FILE_READ_ATTRIBUTES | FILE_READ_DATA, FILE_SHARE_READ) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) if e.to_string().ends_with(&format!("Windows error {ERROR_SHARING_VIOLATION}")) => {
            return Err(io::Error::other(format!("{path} is in use by another process (sharing violation); it was left in place")));
        }
        r => r?,
    };
    if a & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::other(format!("{path} is a link, reparse point or folder; it was left in place")));
    }
    // SAFETY: zeroed POD out-parameter.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: valid handle and buffer.
    if unsafe { GetFileInformationByHandle(h.0, &mut info) } == 0 {
        return Err(last_error(&format!("GetFileInformationByHandle {path}")));
    }
    if info.nNumberOfLinks != 1 {
        return Err(io::Error::other(format!("{path} has {} hard links, not one; it was left in place", info.nNumberOfLinks)));
    }
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size > body.len() as u64 || (mode == crate::probe::BodyMatch::Exact && size != body.len() as u64) {
        return Err(io::Error::other(format!("{path} does not hold the probe's text ({size} bytes, expected {}{}); it was left in place", if mode == crate::probe::BodyMatch::Exact { "" } else { "at most " }, body.len())));
    }
    let mut buf = vec![0u8; size as usize];
    let mut got = 0usize;
    while got < buf.len() {
        let mut n = 0u32;
        // SAFETY: valid handle; the pointer and length stay inside `buf`.
        let ok = unsafe { ReadFile(h.0, buf[got..].as_mut_ptr(), (buf.len() - got) as u32, &mut n, null_mut()) };
        if ok == 0 {
            return Err(last_error(&format!("reading {path}")));
        }
        if n == 0 {
            break;
        }
        got += n as usize;
    }
    if got != buf.len() || !crate::probe::body_matches(&buf, body, mode) {
        return Err(io::Error::other(format!("{path} does not hold the probe's text; it was left in place")));
    }
    // A named stream on a probe file is something the probe did not write: reported. (A point-in-time listing is
    // enough here: nothing is deleted, so a stream added after it loses nothing.)
    let names = list_streams(&h).map_err(|e| io::Error::other(format!("{path}: its streams cannot be listed ({e}); it was left in place")))?;
    crate::cleanup::only_the_unnamed_data_stream(&names).map_err(|e| io::Error::other(format!("{path}: {e}; it was left in place")))?;
    Ok(true)
}

/// A new folder for stores with the access list the installer gives `C:\zts` and the store in it; `sid` is this account.
pub fn create_store_folder(path: &str, folder: crate::drives::Folder, sid: &str) -> io::Result<()> {
    let sddl = match folder {
        // (Users: look, and make a folder of their own.)
        crate::drives::Folder::OfAllAccounts => format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;FA;;;{sid})(A;;0x1200ad;;;BU)"),
        crate::drives::Folder::OfThisAccount => format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"),
    };
    let (_sd, sa) = attributes(&sddl)?;
    // SAFETY: NUL-terminated path and a valid descriptor that outlives the call.
    if unsafe { CreateDirectoryW(wide(path).as_ptr(), &sa) } == 0 {
        return Err(last_error(&format!("creating {path}")));
    }
    Ok(())
}

/// The security descriptor `sddl` describes (kept alive by the returned `Local`) and the attributes that name it.
fn attributes(sddl: &str) -> io::Result<(Local, SECURITY_ATTRIBUTES)> {
    let sddl = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: valid SDDL string; `sd` is freed by `Local`.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
        return Err(last_error("building the access list"));
    }
    let owner = Local(sd);
    let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
    Ok((owner, sa))
}

/// A directory junction `link` → `target` (`FSCTL_SET_REPARSE_POINT`).
pub fn create_junction(link: &str, target: &str) -> io::Result<()> {
    std::fs::create_dir(link)?;
    let result = (|| {
        let subst: Vec<u16> = format!("\\??\\{target}").encode_utf16().collect();
        let print: Vec<u16> = target.encode_utf16().collect();
        let (sb, pb) = (subst.len() * 2, print.len() * 2);
        // MountPointReparseBuffer: 4 u16 offsets/lengths, then both names, each NUL-terminated.
        let path_bytes = sb + 2 + pb + 2;
        let data_len = 8 + path_bytes;
        let mut buf: Vec<u8> = Vec::with_capacity(8 + data_len);
        buf.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buf.extend_from_slice(&(data_len as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        for v in [0u16, sb as u16, (sb + 2) as u16, pb as u16] {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        for c in subst.iter().chain(&[0]).chain(&print).chain(&[0]) {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        let w = wide(&openable(link));
        // SAFETY: valid path.
        let h = unsafe { CreateFileW(w.as_ptr(), GENERIC_WRITE, 0, null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, null_mut()) };
        let h = Handle::new(h, "opening the junction folder")?;
        let mut ret = 0u32;
        // SAFETY: valid handle and input buffer.
        let ok = unsafe { DeviceIoControl(h.0, FSCTL_SET_REPARSE_POINT, buf.as_ptr() as *const c_void, buf.len() as u32, null_mut(), 0, &mut ret, null_mut()) };
        if ok == 0 {
            return Err(last_error("FSCTL_SET_REPARSE_POINT"));
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_dir(link);
    }
    result
}


/// Creates the store's new private files and folders with their final access
/// list from the first instant: protected (no inheritance from above), full
/// access for the user and SYSTEM only (`CreateFileW`/`CreateDirectoryW` with
/// that descriptor, so there is never a moment with an inherited list).
#[derive(Debug)]
pub struct WinPrivate {
    store_root: String,
    sid: String,
}

impl WinPrivate {
    pub fn new(store_root: &str, sid: &str) -> WinPrivate {
        WinPrivate { store_root: store_root.to_string(), sid: sid.to_string() }
    }

    fn attributes(&self, dir: bool) -> io::Result<(Local, SECURITY_ATTRIBUTES)> {
        let flags = if dir { "OICI" } else { "" };
        attributes(&format!("D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;{})", self.sid))
    }

    fn owns(&self, path: &Path) -> io::Result<Option<String>> {
        let p = path.to_str().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8"))?;
        Ok(crate::layout::is_private_path(&self.store_root, p).then(|| p.to_string()))
    }
}

impl zts_core::private::PrivateCreate for WinPrivate {
    fn create_file(&self, path: &Path) -> io::Result<bool> {
        let Some(p) = self.owns(path)? else { return Ok(false) };
        let (_sd, sa) = self.attributes(false)?;
        let w = wide(&openable(&p));
        // SAFETY: NUL-terminated path and a valid descriptor that outlives the call;
        // CREATE_NEW never opens an existing file (`AlreadyExists`).
        let h = unsafe { CreateFileW(w.as_ptr(), GENERIC_WRITE, 0, &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut()) };
        drop(Handle::new(h, &format!("creating {p}"))?);
        Ok(true)
    }

    fn create_dir(&self, path: &Path) -> io::Result<bool> {
        let Some(p) = self.owns(path)? else { return Ok(false) };
        let (_sd, sa) = self.attributes(true)?;
        let w = wide(&openable(&p));
        // SAFETY: NUL-terminated path and a valid descriptor that outlives the call.
        if unsafe { CreateDirectoryW(w.as_ptr(), &sa) } == 0 {
            return Err(last_error(&format!("creating {p}")));
        }
        Ok(true)
    }
}
