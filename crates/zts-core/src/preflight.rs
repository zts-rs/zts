//! Preflight integrity checks run before every launch (and by `zts verify`):
//! SHA-256 of the entry point, the file manifest of the whole app tree, mod
//! hashes, and static PE inspection with `goblin`.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Result, ZtsError};
use crate::hash::sha256_file;
use crate::policy::Severity;
use crate::profile::{AppKind, Profile};

pub const MANIFEST_VERSION: u32 = 1;
/// The most of a PE file that is read to parse it (goblin needs the bytes in memory). An installer's payload does not
/// count: it lies behind the image, which is all that is parsed (see [`read_pe_image`]).
pub const PE_PARSE_LIMIT: u64 = 512 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ManifestEntry {
    File { sha256: String, size: u64 },
    /// Recorded, never followed.
    Symlink { target: String },
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub files: BTreeMap<String, ManifestEntry>,
}

impl Manifest {
    /// Walk `root` without following symlinks and hash every regular file.
    pub fn generate(root: &Path) -> Result<Manifest> {
        Ok(Self::generate_knowing(root, None)?.0)
    }

    /// [`Manifest::generate`] that takes the hash of a file from `known` when the file still has the stamp it had when
    /// it was hashed. Also answers the stamps of what this look saw.
    fn generate_knowing(root: &Path, known: Option<&Verified>) -> Result<(Manifest, Verified)> {
        let mut files = BTreeMap::new();
        let mut to_hash = Vec::new();
        walk(root, root, &mut files, &mut to_hash)?;
        let mut stamps = Verified { version: VERIFIED_VERSION, files: BTreeMap::new() };
        let now = SystemTime::now();
        to_hash.retain(|(rel, _, meta)| {
            let Some(seen) = Stamp::of(meta, now) else { return true };
            let Some(sha256) = known.and_then(|k| k.files.get(rel)).filter(|(stamp, _)| *stamp == seen).map(|(_, sha)| sha.clone()) else { return true };
            files.insert(rel.clone(), ManifestEntry::File { sha256: sha256.clone(), size: meta.len() });
            stamps.files.insert(rel.clone(), (seen, sha256));
            false
        });
        for ((rel, _, meta), sha256) in to_hash.iter().zip(hash_all(&to_hash)?) {
            if let Some(seen) = Stamp::of(meta, now) {
                stamps.files.insert(rel.clone(), (seen, sha256.clone()));
            }
            files.insert(rel.clone(), ManifestEntry::File { sha256, size: meta.len() });
        }
        Ok((Manifest { version: MANIFEST_VERSION, files }, stamps))
    }

    pub fn load(path: &Path) -> Result<Manifest> {
        let s = fs::read_to_string(path)
            .map_err(|e| ZtsError::io(format!("reading manifest {}", path.display()), e))?;
        let m: Manifest = serde_json::from_str(&s)
            .map_err(|e| ZtsError::Preflight(vec![format!("manifest {}: {e}", path.display())]))?;
        if m.version != MANIFEST_VERSION {
            return Err(ZtsError::Preflight(vec![format!("unsupported manifest version {}", m.version)]));
        }
        Ok(m)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.save_with(None, path)
    }

    /// [`Manifest::save`] through a store's creator (the same path as every
    /// private file: created with its final access list).
    pub fn save_with(&self, creator: Option<&dyn crate::private::PrivateCreate>, path: &Path) -> Result<()> {
        let s = serde_json::to_string_pretty(self).expect("manifest serializes");
        crate::store::atomic_write_with(creator, path, (s + "\n").as_bytes())
    }

    /// Compare the tree at `root` against this manifest. Returns every problem.
    pub fn verify(&self, root: &Path) -> Result<Vec<String>> {
        Ok(self.compare(&Manifest::generate(root)?))
    }

    fn compare(&self, current: &Manifest) -> Vec<String> {
        let mut problems = Vec::new();
        for (path, want) in &self.files {
            match current.files.get(path) {
                None => problems.push(format!("missing: {path}")),
                Some(have) if have != want => problems.push(format!("modified: {path}")),
                _ => {}
            }
        }
        for path in current.files.keys() {
            if !self.files.contains_key(path) {
                problems.push(format!("unexpected new entry: {path}"));
            }
        }
        problems
    }
}

pub const VERIFIED_VERSION: u32 = 1;

/// The files of a title as they were when their contents were last hashed. A big game takes minutes to read, and a
/// launch would do that every time; a file whose size and times are unchanged since its hash was checked is not read
/// again. This finds what the manifest is there to find (a changed, replaced, added or missing file). It does not find
/// damage below the file system, which changes no time: `zts verify` always reads everything.
///
/// It is no weaker against somebody who can write the store: they could rewrite the manifest as well.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Verified {
    version: u32,
    files: BTreeMap<String, (Stamp, String)>,
}

impl Verified {
    /// `None` for a file that is missing, damaged or from another version: everything is read again.
    pub fn load(path: &Path) -> Option<Verified> {
        let v: Verified = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        (v.version == VERIFIED_VERSION).then_some(v)
    }

    pub fn save_with(&self, creator: Option<&dyn crate::private::PrivateCreate>, path: &Path) -> Result<()> {
        crate::store::atomic_write_with(creator, path, &serde_json::to_vec(self).expect("stamps serialize"))
    }
}

/// Size, time of the last write, and the time of the last change of any kind (Unix) or of the creation (Windows), as
/// nanoseconds since 1970.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Stamp(u64, u64, u64);

impl Stamp {
    /// `None` when the times cannot be read, or are so close to `now` that a write right after this look could leave
    /// them as they are.
    fn of(meta: &fs::Metadata, now: SystemTime) -> Option<Stamp> {
        const SETTLED: Duration = Duration::from_secs(3);
        #[cfg(unix)]
        let changed = {
            use std::os::unix::fs::MetadataExt;
            UNIX_EPOCH + Duration::new(u64::try_from(meta.ctime()).ok()?, u32::try_from(meta.ctime_nsec()).ok()?)
        };
        #[cfg(not(unix))]
        let changed = meta.created().ok()?;
        let nanos = |t: SystemTime| {
            now.duration_since(t).ok().filter(|age| *age >= SETTLED)?;
            u64::try_from(t.duration_since(UNIX_EPOCH).ok()?.as_nanos()).ok()
        };
        Some(Stamp(meta.len(), nanos(meta.modified().ok()?)?, nanos(changed)?))
    }
}

type ToHash = (String, PathBuf, fs::Metadata);

/// The hashes of `files`, in their order. A few files are read at once: more than that gains nothing on an SSD and
/// slows a hard disk down.
fn hash_all(files: &[ToHash]) -> Result<Vec<String>> {
    let readers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(4).min(files.len());
    let next = AtomicUsize::new(0);
    let hashes = Mutex::new(vec![String::new(); files.len()]);
    let failed: Mutex<Option<ZtsError>> = Mutex::new(None);
    std::thread::scope(|s| {
        for _ in 0..readers {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some((_, path, _)) = files.get(i) else { return };
                match sha256_file(path) {
                    Ok(h) => hashes.lock().expect("no reader panics")[i] = h,
                    Err(e) => {
                        *failed.lock().expect("no reader panics") = Some(ZtsError::io(format!("hashing {}", path.display()), e));
                        next.store(files.len(), Ordering::Relaxed);
                        return;
                    }
                }
            });
        }
    });
    match failed.into_inner().expect("no reader panics") {
        Some(e) => Err(e),
        None => Ok(hashes.into_inner().expect("no reader panics")),
    }
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, ManifestEntry>, files: &mut Vec<ToHash>) -> Result<()> {
    let rd = fs::read_dir(dir).map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
    let mut entries: Vec<_> = rd
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = rel_string(root, &path)?;
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| ZtsError::io(format!("stat {}", path.display()), e))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)
                .map_err(|e| ZtsError::io(format!("readlink {}", path.display()), e))?;
            let target = target
                .to_str()
                .ok_or_else(|| ZtsError::Preflight(vec![format!("non-UTF-8 symlink target: {rel}")]))?
                .to_string();
            out.insert(rel, ManifestEntry::Symlink { target });
        } else if ft.is_dir() {
            out.insert(rel, ManifestEntry::Dir);
            walk(root, &path, out, files)?;
        } else if ft.is_file() {
            files.push((rel, path, meta));
        } else {
            return Err(ZtsError::Preflight(vec![format!(
                "special file (device/fifo/socket) not allowed in app tree: {rel}"
            )]));
        }
    }
    Ok(())
}

fn rel_string(root: &Path, path: &Path) -> Result<String> {
    let rel = path.strip_prefix(root).expect("walk stays under root");
    let parts: Option<Vec<&str>> = rel.components().map(|c| c.as_os_str().to_str()).collect();
    parts
        .map(|p| p.join("/"))
        .ok_or_else(|| ZtsError::Preflight(vec![format!("non-UTF-8 file name: {}", rel.display())]))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub code: String,
    pub message: String,
}

impl Finding {
    fn new(severity: Severity, code: &str, message: impl Into<String>) -> Self {
        Finding { severity, code: code.into(), message: message.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeReport {
    pub machine: u16,
    pub is_64: bool,
    pub is_dll: bool,
    pub findings: Vec<Finding>,
}

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;

/// (import name, severity, why)
const SUSPICIOUS_IMPORTS: &[(&str, Severity, &str)] = &[
    ("WriteProcessMemory", Severity::Warning, "process injection"),
    ("CreateRemoteThread", Severity::Warning, "process injection"),
    ("CreateRemoteThreadEx", Severity::Warning, "process injection"),
    ("NtUnmapViewOfSection", Severity::Warning, "process hollowing"),
    ("QueueUserAPC", Severity::Warning, "APC injection"),
    ("SetWindowsHookExA", Severity::Warning, "global hooks / keylogging"),
    ("SetWindowsHookExW", Severity::Warning, "global hooks / keylogging"),
    ("CryptUnprotectData", Severity::Warning, "decrypting stored credentials (browser stealers)"),
    ("CredEnumerateA", Severity::Warning, "credential enumeration"),
    ("CredEnumerateW", Severity::Warning, "credential enumeration"),
    ("LsaRetrievePrivateData", Severity::Warning, "LSA secrets"),
    ("URLDownloadToFileA", Severity::Info, "downloads files"),
    ("URLDownloadToFileW", Severity::Info, "downloads files"),
    ("InternetOpenUrlA", Severity::Info, "network access"),
    ("InternetOpenUrlW", Severity::Info, "network access"),
    ("WinHttpOpen", Severity::Info, "network access"),
];

const PACKER_SECTIONS: &[&str] = &["UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".enigma1", ".MPRESS1"];

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// The image part of the PE file at `path`: from its start to the end of its last section. What an installer appends
/// behind it (often gigabytes) is data to Windows' loader too. `None` when the headers do not say where the image ends.
fn read_pe_image(path: &Path, len: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    (&mut file).take(64 * 1024).read_to_end(&mut bytes)?;
    let u16_at = |at: usize| bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64);
    let end = (|| {
        let pe = usize::try_from(u32_at(0x3c)?).ok()?;
        if bytes.get(pe..pe + 4)? != b"PE\0\0" {
            return None;
        }
        let table = pe + 24 + u16_at(pe + 20)?;
        (0..u16_at(pe + 6)?).try_fold(bytes.len() as u64, |end, i| {
            let section = table + i * 40;
            Some(end.max(u32_at(section + 20)? + u32_at(section + 16)?))
        })
    })();
    let Some(end) = end.map(|e| e.min(len)).filter(|e| *e <= PE_PARSE_LIMIT) else { return Ok(None) };
    file.take(end.saturating_sub(bytes.len() as u64)).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// [`inspect_pe`] of a file, without reading what lies behind the image. A file whose image alone does not parse (an old
/// linker may put its debug data behind the image) is judged as a whole when it is small enough.
fn inspect_pe_file(path: &Path, len: u64) -> std::io::Result<PeReport> {
    if let Some(image) = read_pe_image(path, len)? {
        let report = inspect_pe(&image);
        if image.len() as u64 == len || !report.findings.iter().any(|f| f.code == "pe.invalid") {
            return Ok(report);
        }
    }
    if len <= PE_PARSE_LIMIT {
        return Ok(inspect_pe(&fs::read(path)?));
    }
    Ok(PeReport {
        machine: 0,
        is_64: false,
        is_dll: false,
        findings: vec![Finding::new(Severity::Info, "pe.too_large", "PE image larger than 512 MiB: hashed but not parsed")],
    })
}

/// Static inspection of a PE image. A parse failure is reported as a
/// critical finding rather than an error so callers see one uniform report.
pub fn inspect_pe(bytes: &[u8]) -> PeReport {
    // The signature lies behind the image and is not verified here, only reported as present (from the header).
    let mut opts = goblin::pe::options::ParseOptions::default();
    opts.parse_attribute_certificates = false;
    let pe = match goblin::pe::PE::parse_with_opts(bytes, &opts) {
        Ok(pe) => pe,
        Err(e) => {
            return PeReport {
                machine: 0,
                is_64: false,
                is_dll: false,
                findings: vec![Finding::new(Severity::Critical, "pe.invalid", format!("not a valid PE image: {e}"))],
            }
        }
    };
    let mut findings = Vec::new();
    let machine = pe.header.coff_header.machine;
    if machine != goblin::pe::header::COFF_MACHINE_X86 && machine != goblin::pe::header::COFF_MACHINE_X86_64 {
        findings.push(Finding::new(
            Severity::Warning,
            "pe.machine",
            format!("machine 0x{machine:04x} is not x86/x86-64; it will not run under Wine on this host"),
        ));
    }
    if pe.is_lib {
        findings.push(Finding::new(Severity::Warning, "pe.dll", "entry point is a DLL, not an executable"));
    }

    let entry = pe.entry as u32;
    let mut entry_ok = entry == 0 && pe.is_lib;
    for s in &pe.sections {
        let name = s.name().unwrap_or("?").to_string();
        let ch = s.characteristics;
        let start = s.virtual_address;
        let size = s.virtual_size.max(s.size_of_raw_data);
        let executable = ch & IMAGE_SCN_MEM_EXECUTE != 0 || ch & IMAGE_SCN_CNT_CODE != 0;
        if executable && entry >= start && entry < start.saturating_add(size) {
            entry_ok = true;
        }
        if ch & IMAGE_SCN_MEM_EXECUTE != 0 && ch & IMAGE_SCN_MEM_WRITE != 0 {
            findings.push(Finding::new(
                Severity::Warning,
                "pe.wx_section",
                format!("section {name} is both writable and executable (self-modifying code / packer)"),
            ));
        }
        if PACKER_SECTIONS.contains(&name.as_str()) {
            findings.push(Finding::new(Severity::Warning, "pe.packer", format!("packer section name {name}")));
        }
        if executable {
            let off = s.pointer_to_raw_data as usize;
            let len = s.size_of_raw_data as usize;
            if let Some(raw) = bytes.get(off..off.saturating_add(len)) {
                let h = shannon_entropy(raw);
                if raw.len() >= 4096 && h > 7.2 {
                    findings.push(Finding::new(
                        Severity::Warning,
                        "pe.high_entropy",
                        format!("executable section {name} has entropy {h:.2} (packed or encrypted code)"),
                    ));
                }
            }
        }
    }
    if !entry_ok {
        findings.push(Finding::new(
            Severity::Critical,
            "pe.entry_outside_code",
            format!("entry point RVA 0x{entry:x} is not inside an executable section"),
        ));
    }

    if pe.tls_data.as_ref().map(|t| !t.callbacks.is_empty()).unwrap_or(false) {
        findings.push(Finding::new(Severity::Info, "pe.tls_callbacks", "TLS callbacks run code before the entry point"));
    }

    let mut seen = std::collections::BTreeSet::new();
    for imp in &pe.imports {
        if let Some((_, sev, why)) = SUSPICIOUS_IMPORTS.iter().find(|(n, _, _)| *n == imp.name) {
            if seen.insert(imp.name.to_string()) {
                findings.push(Finding::new(*sev, "pe.import", format!("imports {}!{} ({why})", imp.dll, imp.name)));
            }
        }
    }
    if pe.imports.is_empty() && !pe.is_lib {
        findings.push(Finding::new(
            Severity::Warning,
            "pe.no_imports",
            "no import table (typical of packed or hand-crafted binaries)",
        ));
    }

    let has_cert = pe
        .header
        .optional_header
        .and_then(|oh| oh.data_directories.get_certificate_table().copied())
        .map(|d| d.size > 0)
        .unwrap_or(false);
    if has_cert {
        findings.push(Finding::new(Severity::Info, "pe.signed", "Authenticode signature present (signature not verified)"));
    }

    PeReport { machine, is_64: pe.is_64, is_dll: pe.is_lib, findings }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub executable: PathBuf,
    pub exe_sha256: Option<String>,
    pub expected_sha256: String,
    pub problems: Vec<String>,
    pub pe: Option<PeReport>,
}

impl PreflightReport {
    /// Problems that block a launch: integrity failures and critical PE findings.
    pub fn blocking(&self) -> Vec<String> {
        let mut b = self.problems.clone();
        if let Some(pe) = &self.pe {
            for f in pe.findings.iter().filter(|f| f.severity == Severity::Critical) {
                b.push(format!("{}: {}", f.code, f.message));
            }
        }
        b
    }

    pub fn passed(&self) -> bool {
        self.blocking().is_empty()
    }

    pub fn into_result(self) -> Result<PreflightReport> {
        let b = self.blocking();
        if b.is_empty() {
            Ok(self)
        } else {
            Err(ZtsError::Preflight(b))
        }
    }
}

/// The problem of a title that was added for the wrong platform.
pub const WINDOWS_AS_LINUX: &str = "this is a Windows program, but it was added as a Linux one: remove it and add it again";

fn starts_like_windows(exe: &Path) -> io::Result<bool> {
    let mut head = [0u8; 2];
    match io::Read::read_exact(&mut fs::File::open(exe)?, &mut head) {
        Ok(()) => Ok(&head == b"MZ"),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

pub struct PreflightChecker<'a> {
    pub profile: &'a Profile,
    /// Directory holding the app's files (what becomes `/app` in the sandbox).
    pub app_root: &'a Path,
    /// Directory holding `<mod-name>/<path>` mod files.
    pub mods_root: &'a Path,
    pub manifest: Option<&'a Manifest>,
    /// The stamps of an earlier check: files that still have them are not read again. `None` reads everything.
    pub verified: Option<&'a Verified>,
}

impl PreflightChecker<'_> {
    pub fn run(&self) -> Result<PreflightReport> {
        Ok(self.run_recording()?.0)
    }

    /// [`PreflightChecker::run`] that also answers the stamps to use for the next check, if this one passes.
    pub fn run_recording(&self) -> Result<(PreflightReport, Verified)> {
        // Every file is read once: the entry point's hash is the one the manifest check finds.
        let (current, stamps) = match self.manifest {
            Some(_) => {
                let (m, s) = Manifest::generate_knowing(self.app_root, self.verified)?;
                (Some(m), s)
            }
            None => (None, Verified::default()),
        };
        let mut problems = Vec::new();
        let exe = self.app_root.join(&self.profile.app.executable);
        let mut exe_sha256 = None;
        let mut pe = None;

        match fs::symlink_metadata(&exe) {
            Ok(m) if m.file_type().is_file() => {
                let h = match current.as_ref().and_then(|c| c.files.get(&self.profile.app.executable)) {
                    Some(ManifestEntry::File { sha256, .. }) => sha256.clone(),
                    _ => sha256_file(&exe).map_err(|e| ZtsError::io(format!("hashing {}", exe.display()), e))?,
                };
                if h != self.profile.app.sha256 {
                    problems.push(format!(
                        "executable hash mismatch: expected {}, found {h}",
                        self.profile.app.sha256
                    ));
                }
                exe_sha256 = Some(h);
                if self.profile.app.kind == AppKind::Windows {
                    pe = Some(inspect_pe_file(&exe, m.len()).map_err(|e| ZtsError::io(format!("reading {}", exe.display()), e))?);
                } else if exe.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                    && starts_like_windows(&exe).map_err(|e| ZtsError::io(format!("reading {}", exe.display()), e))?
                {
                    problems.push(WINDOWS_AS_LINUX.into());
                }
            }
            Ok(_) => problems.push(format!("executable {} is not a regular file", exe.display())),
            Err(e) => problems.push(format!("executable {}: {e}", exe.display())),
        }

        match self.manifest.zip(current.as_ref()) {
            Some((m, current)) => problems.extend(m.compare(current)),
            None => problems.push("no manifest recorded for this app (re-add it)".into()),
        }

        for m in &self.profile.mods {
            let p = self.mods_root.join(&m.name).join(&m.path);
            match fs::symlink_metadata(&p) {
                Ok(md) if md.file_type().is_file() => {
                    let h = sha256_file(&p).map_err(|e| ZtsError::io(format!("hashing {}", p.display()), e))?;
                    if h != m.sha256 {
                        problems.push(format!("mod {}: hash mismatch (expected {}, found {h})", m.name, m.sha256));
                    }
                }
                Ok(_) => problems.push(format!("mod {}: {} is not a regular file", m.name, p.display())),
                Err(e) => problems.push(format!("mod {}: {}: {e}", m.name, p.display())),
            }
        }

        Ok((PreflightReport { executable: exe, exe_sha256, expected_sha256: self.profile.app.sha256.clone(), problems, pe }, stamps))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256_bytes;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("zts-pf-{tag}-{}-{}", std::process::id(), sha256_bytes(tag.as_bytes()).get(..8).unwrap()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// Smallest useful PE32+: one executable .text section holding the entry point.
    pub(crate) fn tiny_pe(entry_in_code: bool, wx: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x400];
        b[0] = b'M';
        b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        b[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // machine
        b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // sections
        b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // opt header size
        b[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE|LARGE_ADDRESS_AWARE
        let opt = coff + 20;
        b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        let entry: u32 = if entry_in_code { 0x1000 } else { 0x9000 };
        b[opt + 16..opt + 20].copy_from_slice(&entry.to_le_bytes());
        b[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // image base
        b[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // section align
        b[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // file align
        b[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes()); // major OS
        b[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes()); // major subsystem
        b[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
        b[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // size of headers
        b[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // console
        b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // number of rva and sizes
        let sec = opt + 240;
        b[sec..sec + 5].copy_from_slice(b".text");
        b[sec + 8..sec + 12].copy_from_slice(&0x10u32.to_le_bytes()); // virtual size
        b[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VA
        b[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        b[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // raw ptr
        let mut ch = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | 0x4000_0000;
        if wx {
            ch |= IMAGE_SCN_MEM_WRITE;
        }
        b[sec + 36..sec + 40].copy_from_slice(&ch.to_le_bytes());
        b[0x200] = 0xc3; // ret
        b
    }

    #[test]
    fn manifest_detects_tampering() {
        let d = tmpdir("manifest");
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("a.txt"), b"a").unwrap();
        fs::write(d.join("sub/b.bin"), b"b").unwrap();
        // The symlink entry only exists where the test can create one without privilege.
        #[cfg(unix)]
        std::os::unix::fs::symlink("a.txt", d.join("link")).unwrap();
        let m = Manifest::generate(&d).unwrap();
        assert_eq!(m.files.len(), if cfg!(unix) { 4 } else { 3 });
        assert!(m.verify(&d).unwrap().is_empty());

        fs::write(d.join("sub/b.bin"), b"B").unwrap();
        fs::write(d.join("new.dll"), b"x").unwrap();
        fs::remove_file(d.join("a.txt")).unwrap();
        let p = m.verify(&d).unwrap();
        assert!(p.iter().any(|x| x == "modified: sub/b.bin"), "{p:?}");
        assert!(p.iter().any(|x| x == "unexpected new entry: new.dll"), "{p:?}");
        assert!(p.iter().any(|x| x == "missing: a.txt"), "{p:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn pe_inspection() {
        let ok = inspect_pe(&tiny_pe(true, false));
        assert!(ok.is_64);
        assert!(!ok.findings.iter().any(|f| f.severity == Severity::Critical), "{:?}", ok.findings);
        assert!(ok.findings.iter().any(|f| f.code == "pe.no_imports"));

        let wx = inspect_pe(&tiny_pe(true, true));
        assert!(wx.findings.iter().any(|f| f.code == "pe.wx_section"));

        let bad_entry = inspect_pe(&tiny_pe(false, false));
        assert!(bad_entry.findings.iter().any(|f| f.code == "pe.entry_outside_code" && f.severity == Severity::Critical));

        let garbage = inspect_pe(b"not a pe at all");
        assert!(garbage.findings.iter().any(|f| f.code == "pe.invalid"));
    }

    #[test]
    fn preflight_blocks_on_hash_mismatch() {
        let d = tmpdir("preflight");
        let app = d.join("files");
        fs::create_dir_all(&app).unwrap();
        let pe = tiny_pe(true, false);
        fs::write(app.join("game.exe"), &pe).unwrap();
        let manifest = Manifest::generate(&app).unwrap();
        let mut profile = Profile::new("demo", AppKind::Windows, "game.exe", &sha256_bytes(&pe));
        let mods = d.join("mods");
        let r = PreflightChecker { profile: &profile, app_root: &app, mods_root: &mods, manifest: Some(&manifest), verified: None }
            .run()
            .unwrap();
        assert!(r.passed(), "{:?}", r.blocking());

        profile.app.sha256 = sha256_bytes(b"other");
        let r = PreflightChecker { profile: &profile, app_root: &app, mods_root: &mods, manifest: Some(&manifest), verified: None }
            .run()
            .unwrap();
        assert!(!r.passed());
        assert!(matches!(r.into_result(), Err(ZtsError::Preflight(_))));
        fs::remove_dir_all(&d).unwrap();
    }

    /// A big game takes minutes to read. What was read once and has not been touched since is not read again.
    #[test]
    fn an_untouched_file_is_not_read_again_and_a_touched_one_is() {
        let d = tmpdir("stamps");
        let old = SystemTime::now() - Duration::from_secs(3600);
        for name in ["a.pak", "b.pak"] {
            fs::write(d.join(name), b"data").unwrap();
            fs::File::options().write(true).open(d.join(name)).unwrap().set_modified(old).unwrap();
        }
        // Both were written a moment ago: too fresh to trust their times.
        let (first, fresh) = Manifest::generate_knowing(&d, None).unwrap();
        assert!(fresh.files.is_empty(), "{fresh:?}");
        std::thread::sleep(Duration::from_millis(3100));
        let (_, mut stamps) = Manifest::generate_knowing(&d, None).unwrap();
        assert_eq!(stamps.files.len(), 2);
        // A mark in the record shows which hashes were taken from it.
        for (_, sha) in stamps.files.values_mut() {
            *sha = "from the record".into();
        }
        fs::write(d.join("b.pak"), b"DATA").unwrap();
        let (again, _) = Manifest::generate_knowing(&d, Some(&stamps)).unwrap();
        assert_eq!(again.files["a.pak"], ManifestEntry::File { sha256: "from the record".into(), size: 4 });
        assert_eq!(again.files["b.pak"], ManifestEntry::File { sha256: sha256_bytes(b"DATA"), size: 4 }, "changed, although its size is the same");
        assert_eq!(first.compare(&again).len(), 2);
        // The time of the last write can be set back by any program; the change is still seen (Unix: the change time).
        #[cfg(unix)]
        {
            fs::write(d.join("a.pak"), b"evil").unwrap();
            fs::File::options().write(true).open(d.join("a.pak")).unwrap().set_modified(old).unwrap();
            let (again, _) = Manifest::generate_knowing(&d, Some(&stamps)).unwrap();
            assert_eq!(again.files["a.pak"], ManifestEntry::File { sha256: sha256_bytes(b"evil"), size: 4 });
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn many_files_get_their_own_hashes_and_a_failure_is_reported() {
        let d = tmpdir("many");
        for i in 0..50 {
            fs::write(d.join(format!("f{i}")), format!("content {i}")).unwrap();
        }
        let m = Manifest::generate(&d).unwrap();
        for i in 0..50 {
            assert!(matches!(&m.files[&format!("f{i}")], ManifestEntry::File { sha256, .. } if *sha256 == sha256_bytes(format!("content {i}").as_bytes())));
        }
        let gone = (String::from("gone"), d.join("gone"), fs::metadata(d.join("f0")).unwrap());
        assert!(hash_all(&[gone]).unwrap_err().to_string().contains("gone"));
        fs::remove_dir_all(&d).unwrap();
    }

    /// An installer is a small program with its payload appended. Only the program is loaded into memory, and a payload
    /// of any size does not keep it from being inspected.
    #[test]
    fn an_installer_with_a_huge_payload_is_inspected_without_reading_the_payload() {
        let d = tmpdir("payload");
        let exe = d.join("setup.exe");
        for (entry_ok, wx) in [(true, true), (false, false)] {
            let pe = tiny_pe(entry_ok, wx);
            fs::write(&exe, &pe).unwrap();
            // Sparse: it takes no space.
            let len = PE_PARSE_LIMIT * 8;
            fs::File::options().write(true).open(&exe).unwrap().set_len(len).unwrap();
            assert!(read_pe_image(&exe, len).unwrap().unwrap().len() <= 64 * 1024);
            let report = inspect_pe_file(&exe, len).unwrap();
            assert_eq!(report.findings, inspect_pe(&pe).findings);
        }
        fs::write(&exe, b"MZ garbage").unwrap();
        assert!(inspect_pe_file(&exe, 10).unwrap().findings.iter().any(|f| f.code == "pe.invalid"));
        fs::remove_dir_all(&d).unwrap();
    }

    /// Such a title can never start: the check says why instead of passing.
    #[test]
    fn a_windows_program_stored_as_a_linux_one_does_not_pass() {
        let d = tmpdir("wrong-kind");
        for (exe, bytes, kind, wrong) in [
            ("setup.exe", &b"MZ rest"[..], AppKind::Linux, true),
            ("setup.exe", &b"#!/bin/sh"[..], AppKind::Linux, false),
            // a portable program that runs on both starts with MZ too
            ("tool.com", &b"MZ rest"[..], AppKind::Linux, false),
            ("setup.exe", &b"MZ rest"[..], AppKind::Windows, false),
        ] {
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join(exe), bytes).unwrap();
            let profile = Profile::new("demo", kind, exe, &sha256_bytes(bytes));
            let manifest = Manifest::generate(&d).unwrap();
            let report = PreflightChecker { profile: &profile, app_root: &d, mods_root: &d, manifest: Some(&manifest), verified: None }.run().unwrap();
            assert_eq!(report.problems.iter().any(|p| p == WINDOWS_AS_LINUX), wrong, "{exe} {kind:?}: {:?}", report.problems);
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn entropy() {
        assert_eq!(shannon_entropy(&[0u8; 100]), 0.0);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-9);
    }
}
