//! Preflight integrity checks run before every launch (and by `zts verify`):
//! SHA-256 of the entry point, the file manifest of the whole app tree, mod
//! hashes, and static PE inspection with `goblin`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Result, ZtsError};
use crate::hash::{sha256_file, sha256_file_telling};
use crate::old;
use crate::policy::Severity;
use crate::profile::{AppKind, Profile};
use crate::programs::{windows_file, WindowsFile};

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
        Ok(Self::generate_knowing(root, None, &|_| {})?.0)
    }

    /// The manifest of a copy that was made this moment. `made`: the files that were hashed as they were written, which
    /// are not read again. Says how many more bytes are done (from several threads), and answers what it saw for the
    /// first check of these files.
    pub(crate) fn generate_telling(root: &Path, made: &HashMap<PathBuf, String>, read: &(dyn Fn(u64) + Sync)) -> Result<(Manifest, Verified)> {
        Self::generate_from(root, None, made, read)
    }

    /// [`Manifest::generate`] that takes the hash of a file from `known` when the file still has the stamp it had when
    /// it was hashed. Also answers the stamps of what this look saw.
    fn generate_knowing(root: &Path, known: Option<&Verified>, read: &(dyn Fn(u64) + Sync)) -> Result<(Manifest, Verified)> {
        Self::generate_from(root, known, &HashMap::new(), read)
    }

    fn generate_from(root: &Path, known: Option<&Verified>, made: &HashMap<PathBuf, String>, read: &(dyn Fn(u64) + Sync)) -> Result<(Manifest, Verified)> {
        let mut files = BTreeMap::new();
        let mut found = Vec::new();
        walk(root, root, &mut files, &mut found)?;
        let mut to_hash: Vec<ToHash> = each(&found, |(rel, path)| match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => Ok((rel.clone(), path.clone(), meta)),
            Ok(_) => Err(ZtsError::Preflight(vec![format!("{rel} changed while it was looked at")])),
            Err(e) => Err(ZtsError::io(format!("stat {}", path.display()), e)),
        })?;
        let mut stamps = Verified { version: VERIFIED_VERSION, files: BTreeMap::new() };
        let now = SystemTime::now();
        to_hash.retain(|(rel, _, meta)| {
            let Some(seen) = Stamp::of(meta, now) else { return true };
            let Some(sha256) = known.and_then(|k| k.files.get(rel)).filter(|(stamp, _)| *stamp == seen).map(|(_, sha)| sha.clone()) else { return true };
            files.insert(rel.clone(), ManifestEntry::File { sha256: sha256.clone(), size: meta.len() });
            stamps.files.insert(rel.clone(), (seen, sha256));
            false
        });
        for ((rel, _, meta), sha256) in to_hash.iter().zip(each(&to_hash, |(_, path, meta)| hash_of(path, meta, made, read))?) {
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

/// How long ago a file must have changed for its times to say that it is still the same.
pub(crate) const SETTLED: Duration = Duration::from_secs(3);

impl Stamp {
    /// `None` when the times cannot be read, or are so close to `now` that a write right after this look could leave
    /// them as they are.
    fn of(meta: &fs::Metadata, now: SystemTime) -> Option<Stamp> {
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

/// The hash of one file: the one from `made`, or what reading it says.
fn hash_of(path: &Path, meta: &fs::Metadata, made: &HashMap<PathBuf, String>, read: &(dyn Fn(u64) + Sync)) -> Result<String> {
    if let Some(hash) = made.get(path) {
        read(meta.len());
        return Ok(hash.clone());
    }
    sha256_file_telling(path, read).map_err(|e| ZtsError::io(format!("hashing {}", path.display()), e))
}

/// What `one` says about each of `files`, in their order; the first failure ends it. A few files are worked on at once:
/// more than that gains nothing on an SSD and slows a hard disk down.
pub(crate) fn each<T: Sync, R: Send>(files: &[T], one: impl Fn(&T) -> Result<R> + Sync) -> Result<Vec<R>> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(4).min(files.len());
    let next = AtomicUsize::new(0);
    let failed: Mutex<Option<ZtsError>> = Mutex::new(None);
    let work = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(file) = files.get(i) else { return done };
            match one(file) {
                Ok(answer) => done.push((i, answer)),
                Err(e) => {
                    failed.lock().expect("no worker panics").get_or_insert(e);
                    next.store(files.len(), Ordering::Relaxed);
                    return done;
                }
            }
        }
    };
    let mut done: Vec<(usize, R)> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        workers.into_iter().flat_map(|w| w.join().expect("no worker panics")).collect()
    });
    if let Some(e) = failed.into_inner().expect("no worker panics") {
        return Err(e);
    }
    done.sort_by_key(|(i, _)| *i);
    Ok(done.into_iter().map(|(_, answer)| answer).collect())
}

/// What lies below `dir`: links and folders go to `out`, files (their path below `root`, and their path) to `files`.
fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, ManifestEntry>, files: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let rd = fs::read_dir(dir).map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
    let mut entries: Vec<_> = rd
        .collect::<std::io::Result<Vec<_>>>()
        .map_err(|e| ZtsError::io(format!("reading {}", dir.display()), e))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = rel_string(root, &path);
        let ft = entry.file_type().map_err(|e| ZtsError::io(format!("stat {}", path.display()), e))?;
        if ft.is_symlink() {
            let target = fs::read_link(&path)
                .map_err(|e| ZtsError::io(format!("readlink {}", path.display()), e))?;
            let target = target.to_str().map_or_else(|| format!("\0{}", escaped(target.as_os_str())), str::to_string);
            out.insert(rel, ManifestEntry::Symlink { target });
        } else if ft.is_dir() {
            out.insert(rel, ManifestEntry::Dir);
            walk(root, &path, out, files)?;
        } else if ft.is_file() {
            files.push((rel, path));
        } else {
            return Err(ZtsError::Preflight(vec![format!(
                "special file (device/fifo/socket) not allowed in app tree: {rel}"
            )]));
        }
    }
    Ok(())
}

/// `path` below `root`, with `/` between the names. A name that is no Unicode (an old archive in another alphabet's
/// encoding) follows a second `/`, escaped: no real path has an empty name in it, so the two never meet.
fn rel_string(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).expect("walk stays under root");
    let names: Vec<String> = rel.components().map(|c| c.as_os_str()).map(|name| name.to_str().map_or_else(|| format!("/{}", escaped(name)), str::to_string)).collect();
    names.join("/")
}

/// The bytes of `name` as text: what is no Unicode as `\x94`, and a backslash doubled.
fn escaped(name: &std::ffi::OsStr) -> String {
    let mut text = String::new();
    for chunk in name.as_encoded_bytes().utf8_chunks() {
        text.push_str(&chunk.valid().replace('\\', "\\\\"));
        chunk.invalid().iter().for_each(|byte| text.push_str(&format!("\\x{byte:02x}")));
    }
    text
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub code: String,
    pub message: String,
}

impl Finding {
    pub(crate) fn new(severity: Severity, code: &str, message: impl Into<String>) -> Self {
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
pub(crate) fn read_pe_image(path: &Path, len: u64) -> std::io::Result<Option<Vec<u8>>> {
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

/// The check of the program at `path`, which has `len` bytes: a Windows one, or one from before Windows 95.
fn inspect_pe_file(path: &Path, len: u64) -> std::io::Result<PeReport> {
    let mut report = inspect_image(path, len)?;
    if report.findings.iter().any(|f| f.code == "pe.invalid") {
        if let Some(old) = old::of_file(path) {
            report.findings = vec![old.finding(cfg!(windows))];
        }
    }
    Ok(report)
}

/// [`inspect_pe`] of a file, without reading what lies behind the image. A file whose image alone cannot be read in full (an
/// old linker may put its debug data behind the image) is judged as a whole when it is small enough.
fn inspect_image(path: &Path, len: u64) -> std::io::Result<PeReport> {
    if let Some(image) = read_pe_image(path, len)? {
        let report = inspect_pe(&image);
        if image.len() as u64 == len || !report.findings.iter().any(|f| f.code == "pe.invalid" || f.code == "pe.unusual") {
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

/// The headers of a PE image, read by hand: only what Windows itself needs to start the program. The full parser is strict
/// about tables that Windows ignores, and installers and copy-protected games are full of odd ones.
struct PeHeaders {
    machine: u16,
    is_64: bool,
    is_dll: bool,
    entry: u32,
    dotnet: bool,
    signed: bool,
    sections: Vec<PeSection>,
}

struct PeSection {
    name: String,
    start: u32,
    size: u32,
    raw_at: usize,
    raw_len: usize,
    flags: u32,
}

impl PeHeaders {
    fn read(bytes: &[u8]) -> Option<Self> {
        let u16_at = |at: usize| bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let u32_at = |at: usize| bytes.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let pe = u32_at(0x3c)? as usize;
        if bytes.get(..2)? != b"MZ" || bytes.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
            return None;
        }
        let optional = pe + 24;
        let is_64 = match u16_at(optional)? {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let directories = optional + if is_64 { 112 } else { 96 };
        let count = u32_at(directories - 4)? as usize;
        let has = |n: usize| n < count && u32_at(directories + n * 8 + 4).is_some_and(|size| size > 0);
        let table = optional + u16_at(pe + 20)? as usize;
        let sections = (0..u16_at(pe + 6)? as usize).map(|i| {
            let at = table + i * 40;
            let name = bytes.get(at..at + 8)?;
            let raw_len = u32_at(at + 16)?;
            Some(PeSection {
                name: String::from_utf8_lossy(name).trim_end_matches('\0').to_string(),
                start: u32_at(at + 12)?,
                size: u32_at(at + 8)?.max(raw_len),
                raw_at: u32_at(at + 20)? as usize,
                raw_len: raw_len as usize,
                flags: u32_at(at + 36)?,
            })
        });
        Some(Self {
            machine: u16_at(pe + 4)?,
            is_64,
            is_dll: u16_at(pe + 22)? & 0x2000 != 0,
            entry: u32_at(optional + 16)?,
            dotnet: has(14),
            signed: has(4),
            sections: sections.collect::<Option<_>>()?,
        })
    }
}

/// Static inspection of a PE image. A file that is no PE image is a critical finding rather than an error, so callers see
/// one uniform report.
pub fn inspect_pe(bytes: &[u8]) -> PeReport {
    let Some(pe) = PeHeaders::read(bytes) else {
        let why = "this is not a Windows program, or the file is damaged or incomplete; download or copy it again";
        return PeReport { machine: 0, is_64: false, is_dll: false, findings: vec![Finding::new(Severity::Critical, "pe.invalid", why)] };
    };
    let mut findings = Vec::new();
    let machine = pe.machine;
    if machine != goblin::pe::header::COFF_MACHINE_X86 && machine != goblin::pe::header::COFF_MACHINE_X86_64 {
        findings.push(Finding::new(
            Severity::Warning,
            "pe.machine",
            format!("machine 0x{machine:04x} is not x86/x86-64; it will not run under Wine on this host"),
        ));
    }
    if pe.is_dll {
        findings.push(Finding::new(Severity::Warning, "pe.dll", "entry point is a DLL, not an executable"));
    }

    let entry = pe.entry;
    // A .NET program may have none: Windows starts the .NET runtime instead.
    let mut entry_ok = entry == 0 && (pe.is_dll || pe.dotnet);
    let mut entry_in_section = false;
    for s in &pe.sections {
        let (name, ch) = (&s.name, s.flags);
        let executable = ch & IMAGE_SCN_MEM_EXECUTE != 0 || ch & IMAGE_SCN_CNT_CODE != 0;
        if entry >= s.start && entry < s.start.saturating_add(s.size) {
            entry_in_section = true;
            entry_ok |= executable;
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
            if let Some(raw) = bytes.get(s.raw_at..s.raw_at.saturating_add(s.raw_len)) {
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
        // Windows starts a 32-bit program whose entry point lies in a data section; old copy protection does that.
        findings.push(Finding::new(
            if entry_in_section { Severity::Warning } else { Severity::Critical },
            "pe.entry_outside_code",
            format!("entry point RVA 0x{entry:x} is not inside an executable section"),
        ));
    }

    // What it imports is only information, so a table the parser cannot read is too. The signature lies behind the image
    // and is not verified here, only reported as present (from the header).
    let mut opts = goblin::pe::options::ParseOptions::default().with_parse_resources(false);
    opts.parse_attribute_certificates = false;
    let parsed = goblin::pe::PE::parse_with_opts(bytes, &opts).or_else(|_| goblin::pe::PE::parse_with_opts(bytes, &opts.with_parse_mode(goblin::options::ParseMode::Permissive)));
    match parsed {
        Err(e) => findings.push(Finding::new(Severity::Warning, "pe.unusual", format!("its tables could not be read, so what it imports is not known: {e}"))),
        Ok(parsed) => {
            if parsed.tls_data.as_ref().is_some_and(|t| !t.callbacks.is_empty()) {
                findings.push(Finding::new(Severity::Info, "pe.tls_callbacks", "TLS callbacks run code before the entry point"));
            }
            let mut seen = std::collections::BTreeSet::new();
            for imp in &parsed.imports {
                if let Some((_, sev, why)) = SUSPICIOUS_IMPORTS.iter().find(|(n, _, _)| *n == imp.name) {
                    if seen.insert(imp.name.to_string()) {
                        findings.push(Finding::new(*sev, "pe.import", format!("imports {}!{} ({why})", imp.dll, imp.name)));
                    }
                }
            }
            if parsed.imports.is_empty() && !pe.is_dll && !pe.dotnet {
                findings.push(Finding::new(
                    Severity::Warning,
                    "pe.no_imports",
                    "no import table (typical of packed or hand-crafted binaries)",
                ));
            }
        }
    }

    if pe.signed {
        findings.push(Finding::new(Severity::Info, "pe.signed", "Authenticode signature present (signature not verified)"));
    }

    PeReport { machine, is_64: pe.is_64, is_dll: pe.is_dll, findings }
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
                let (m, s) = Manifest::generate_knowing(self.app_root, self.verified, &|_| {})?;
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
                    // (An .msi or a script is no program image.)
                    if windows_file(&self.profile.app.executable) == Some(WindowsFile::Program) {
                        pe = Some(inspect_pe_file(&exe, m.len()).map_err(|e| ZtsError::io(format!("reading {}", exe.display()), e))?);
                    }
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

    /// The inspection informs; what Windows starts must not be refused because of it. Each of these is a real program that
    /// was: 64-bit .NET (no entry point at all), OpenRA's installer (its relocations are not in the file, an NSIS
    /// habit), and old copy-protected games (the entry point is in a section that is not marked as code).
    #[test]
    fn programs_that_windows_starts_are_not_refused() {
        let opt = 0x80 + 4 + 20;
        let dir = |b: &mut Vec<u8>, n: usize, rva: u32, size: u32| {
            b[opt + 112 + n * 8..][..4].copy_from_slice(&rva.to_le_bytes());
            b[opt + 116 + n * 8..][..4].copy_from_slice(&size.to_le_bytes());
        };
        let critical = |b: &[u8]| inspect_pe(b).findings.into_iter().filter(|f| f.severity == Severity::Critical).map(|f| f.message).collect::<Vec<_>>();

        let mut dotnet = tiny_pe(true, false);
        dotnet[opt + 16..opt + 20].copy_from_slice(&0u32.to_le_bytes());
        assert!(!critical(&dotnet).is_empty(), "no entry point and no .NET either");
        dir(&mut dotnet, 14, 0x1000, 72);
        assert_eq!(critical(&dotnet), [""; 0]);

        let mut nsis = tiny_pe(true, false);
        dir(&mut nsis, 5, 0x3a000, 0x1000);
        assert_eq!(critical(&nsis), [""; 0]);
        assert_eq!(inspect_pe(&nsis).machine, 0x8664);

        let mut protected = tiny_pe(true, false);
        protected[opt + 240 + 36..opt + 240 + 40].copy_from_slice(&0xC000_0040u32.to_le_bytes());
        assert_eq!(critical(&protected), [""; 0]);
        assert!(inspect_pe(&protected).findings.iter().any(|f| f.code == "pe.entry_outside_code" && f.severity == Severity::Warning));
    }

    /// Half a download is told as such, not as an error of a parser.
    #[test]
    fn a_damaged_program_is_refused_in_words() {
        let says = |b: &[u8]| inspect_pe(b).findings.into_iter().find(|f| f.severity == Severity::Critical).map(|f| f.message).unwrap_or_default();
        let whole = tiny_pe(true, false);
        for part in [&whole[..0x180], &b"<!DOCTYPE html><html>"[..], b"MZ", b""] {
            let message = says(part);
            assert!(message.contains("damaged") && message.contains("download"), "{} bytes: {message}", part.len());
        }
        assert_eq!(says(&whole), "");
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
        let (first, fresh) = Manifest::generate_knowing(&d, None, &|_| {}).unwrap();
        assert!(fresh.files.is_empty(), "{fresh:?}");
        std::thread::sleep(Duration::from_millis(3100));
        let (_, mut stamps) = Manifest::generate_knowing(&d, None, &|_| {}).unwrap();
        assert_eq!(stamps.files.len(), 2);
        // A mark in the record shows which hashes were taken from it.
        for (_, sha) in stamps.files.values_mut() {
            *sha = "from the record".into();
        }
        fs::write(d.join("b.pak"), b"DATA").unwrap();
        let (again, _) = Manifest::generate_knowing(&d, Some(&stamps), &|_| {}).unwrap();
        assert_eq!(again.files["a.pak"], ManifestEntry::File { sha256: "from the record".into(), size: 4 });
        assert_eq!(again.files["b.pak"], ManifestEntry::File { sha256: sha256_bytes(b"DATA"), size: 4 }, "changed, although its size is the same");
        assert_eq!(first.compare(&again).len(), 2);
        // The time of the last write can be set back by any program; the change is still seen (Unix: the change time).
        #[cfg(unix)]
        {
            fs::write(d.join("a.pak"), b"evil").unwrap();
            fs::File::options().write(true).open(d.join("a.pak")).unwrap().set_modified(old).unwrap();
            let (again, _) = Manifest::generate_knowing(&d, Some(&stamps), &|_| {}).unwrap();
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
        assert!(each(&[gone], |(_, path, meta)| hash_of(path, meta, &HashMap::new(), &|_| {})).unwrap_err().to_string().contains("gone"));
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

    /// A game for DOS or for Windows 3 is no damaged download. Whether it can start depends on the computer.
    #[test]
    fn a_program_from_before_windows_95_is_told_as_what_it_is() {
        let d = tmpdir("old");
        fs::create_dir_all(&d).unwrap();
        let mut dos = vec![0u8; 0x600];
        for (at, bytes) in [(0, &b"MZ"[..]), (4, &[3]), (8, &[4])] {
            dos[at..at + bytes.len()].copy_from_slice(bytes);
        }
        for (name, bytes, code) in [("GAME.EXE", &dos[..], "pe.dos"), ("game.com", &[0xb4, 0x4c, 0xcd, 0x21], "pe.dos"), ("GAME.EXE", &dos[..0x500], "pe.invalid")] {
            fs::write(d.join(name), bytes).unwrap();
            let report = inspect_pe_file(&d.join(name), bytes.len() as u64).unwrap();
            assert_eq!(report.findings.iter().map(|f| f.code.as_str()).collect::<Vec<_>>(), [code], "{name}");
            let refused = report.findings[0].severity == Severity::Critical;
            assert_eq!(refused, code == "pe.invalid" || cfg!(windows), "{name}");
        }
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

    /// Old games come in archives whose names are in another alphabet's encoding, which is no UTF-8. Such a name is
    /// recorded in a form that no real name has, so the file is checked like any other.
    #[cfg(target_os = "linux")]
    #[test]
    fn files_with_names_that_are_no_utf8_are_checked_like_the_others() {
        use std::os::unix::ffi::OsStrExt;
        let d = tmpdir("odd-names");
        let odd = |bytes: &[u8]| d.join(std::ffi::OsStr::from_bytes(bytes));
        // "画像" and "背景.bmp" in Shift-JIS
        fs::create_dir(odd(b"\x89\xe6\x91\x9c")).unwrap();
        let picture = odd(b"\x89\xe6\x91\x9c").join(std::ffi::OsStr::from_bytes(b"\x94w\x8ci.bmp"));
        fs::write(&picture, b"one").unwrap();
        fs::write(odd(b"\x94w\x8ci.bmp"), b"two").unwrap();
        let m = Manifest::generate(&d).unwrap();
        assert_eq!(m.files.len(), 3, "{:?}", m.files.keys());
        m.save(&d.with_extension("json")).unwrap();
        let back = Manifest::load(&d.with_extension("json")).unwrap();
        assert!(back.verify(&d).unwrap().is_empty());
        fs::write(&picture, b"changed").unwrap();
        let problems = back.verify(&d).unwrap();
        assert!(problems.len() == 1 && problems[0].starts_with("modified: ") && problems[0].ends_with(".bmp"), "{problems:?}");
        assert!(!problems[0].contains('\0'), "{problems:?}");
        fs::remove_dir_all(&d).unwrap();
        fs::remove_file(d.with_extension("json")).unwrap();
    }
}
