//! Taking a downloaded archive apart. zts has no code of its own for that: a program of this computer does it (7-Zip and
//! others), and the platform says how that program is started: on Linux in a sandbox that has no network and sees nothing
//! but the archive and the folder it writes to, because an archive from the internet can be made to attack the program that
//! opens it.

use std::any::Any;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use crate::archive::{Archive, Kind};
use crate::backend::Diagnostic;
use crate::disk::readable_size;
use crate::{disc, oldnames, Result, ZtsError};

/// A program that takes archives apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Program {
    SevenZip,
    Unrar,
    /// libarchive's tar, also the `tar.exe` of Windows.
    Bsdtar,
    Tar,
    Unzip,
}

/// What the platform adds.
pub trait Host {
    /// Where the program is on this computer.
    fn find(&self, program: Program) -> Option<PathBuf>;
    /// Where the program finds the archive and the folder it writes to, when that is not where they are.
    fn places(&self, archive: &Path, out: &Path) -> (PathBuf, PathBuf) {
        (archive.into(), out.into())
    }
    /// The command that runs `tool` with `arguments`; it may read `archive` and write to `out`.
    fn command(&self, tool: &Path, arguments: &[OsString], archive: &[PathBuf], out: &Path) -> Result<Command>;
    /// Ties the program to this process, so that it ends when zts does. What is answered is kept until then.
    fn started(&self, _: &Child) -> io::Result<Box<dyn Any>> {
        Ok(Box::new(()))
    }
    /// What is left on the drive of `dir`.
    fn free_space(&self, dir: &Path) -> Option<u64> {
        crate::disk::free_space(dir)
    }
    /// How many names the file has: one with more is a hard link to something.
    fn names_of(&self, file: &Path) -> io::Result<u64>;
}

/// Why an attempt failed, by what the program said.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Refusal {
    Password,
    /// A part of the archive is not there.
    MissingPart(Option<String>),
    /// The drive is full.
    Room,
    /// This program cannot, another one may.
    CannotDo,
    Damaged(String),
    /// It would write to another place than the folder for it.
    Outside,
}

/// Given to a program that asks for a missing password on the terminal: no archive has it.
const NO_PASSWORD: &str = "zts-was-given-no-password";

/// What an archive may leave free on its drive.
pub const ROOM_TO_KEEP: u64 = 500_000_000;

/// How much of what a program says is kept, from its end.
const SAID_MAX: usize = 32 << 10;

impl Program {
    /// How it may be called (without `.exe`), the best first.
    pub fn names(self) -> &'static [&'static str] {
        match self {
            Program::SevenZip => &["7zz", "7z", "7za"],
            Program::Unrar => &["unrar"],
            Program::Bsdtar => &["bsdtar"],
            Program::Tar => &["tar"],
            Program::Unzip => &["unzip"],
        }
    }

    /// The programs that can take apart an archive of this kind, the best first; `parts`: it has more than one file.
    fn for_kind(kind: Kind, parts: bool) -> &'static [Program] {
        use Program::*;
        match (kind, parts) {
            (Kind::Rar, true) => &[SevenZip, Unrar],
            (_, true) => &[SevenZip],
            (Kind::Zip, _) => &[SevenZip, Bsdtar, Unzip],
            (Kind::Rar, _) => &[SevenZip, Unrar, Bsdtar],
            // (7-Zip takes the compression away first and leaves the tar for a second round.)
            (Kind::Tar, _) => &[Bsdtar, Tar, SevenZip],
            (Kind::SevenZip | Kind::Disc | Kind::Other, _) => &[SevenZip, Bsdtar],
        }
    }

    /// `page`: with which letters the names in a zip are written.
    fn arguments(self, archive: &Path, out: &Path, password: Option<&str>, page: Option<u16>) -> Vec<OsString> {
        let joined = |before: &str, path: &Path, after: &str| {
            let mut word = OsString::from(before);
            word.push(path);
            word.push(after);
            word
        };
        let words = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
        let asked = password.unwrap_or(NO_PASSWORD);
        match self {
            // -spd: a `*` in the name is a `*`; -snl-: no symbolic links. Without a password `-p` alone is an empty one.
            Program::SevenZip => {
                let mut all = words(&["x", "-y", "-spd", "-snl-", "-bso0", "-bsp1", &format!("-p{}", password.unwrap_or_default())]);
                all.extend(page.map(|page| format!("-mcp={page}").into()));
                all.extend([joined("-o", out, ""), "--".into(), archive.into()]);
                all
            }
            Program::Unrar => {
                let mut all = words(&["x", "-o+", &format!("-p{}", password.unwrap_or("-")), "--"]);
                all.extend([archive.into(), joined("", out, std::path::MAIN_SEPARATOR_STR)]);
                all
            }
            Program::Bsdtar => {
                let mut all = words(&["-x", "-f"]);
                all.extend([archive.into(), "-C".into(), out.into(), "--no-same-owner".into(), "--passphrase".into(), asked.into()]);
                // (With it, the one of Windows leaves the files out: "unreadable filename".)
                if let Some(page) = page.filter(|_| !cfg!(windows)) {
                    all.extend(["--options".into(), if page == oldnames::UNICODE { "zip:hdrcharset=UTF-8".into() } else { format!("zip:hdrcharset=CP{page}").into() }]);
                }
                // (So that `--passphrase` is never the last word.)
                all.push("--no-same-permissions".into());
                all
            }
            Program::Tar => vec!["-x".into(), "-f".into(), archive.into(), "-C".into(), out.into(), "--no-same-owner".into()],
            Program::Unzip => vec!["-o".into(), "-q".into(), "-P".into(), asked.into(), archive.into(), "-d".into(), out.into()],
        }
    }

    fn worked(self, code: Option<i32>) -> bool {
        // (1 is a warning of 7-Zip and unzip: something after the end of the archive, a slash of the wrong kind.)
        code == Some(0) || (code == Some(1) && matches!(self, Program::SevenZip | Program::Unzip))
    }

    /// Why it failed, from what it `said` and the `code` it ended with.
    fn refusal(self, said: &str, code: Option<i32>) -> Refusal {
        let low = said.to_lowercase();
        let has = |words: &[&str]| words.iter().any(|w| low.contains(w));
        if has(&["no space left", "not enough space", "disk full"]) {
            return Refusal::Room;
        }
        if (self == Program::Unrar && code == Some(11)) || (self == Program::Unzip && code == Some(82)) || has(&["wrong password", "password is incorrect", "incorrect password", "incorrect passphrase", "passphrase required"]) {
            return Refusal::Password;
        }
        if has(&["dangerous", "through symlink", "path contains '..'"]) {
            return Refusal::Outside;
        }
        for before in ["missing volume : ", "cannot find volume "] {
            if let Some(at) = low.find(before) {
                let part = low.get(at..).map_or("", |rest| &rest[before.len()..]).lines().next().unwrap_or_default().trim();
                return Refusal::MissingPart(part.rsplit(['/', '\\']).next().filter(|p| !p.is_empty()).map(str::to_string));
            }
        }
        if low.contains("missing volume") {
            return Refusal::MissingPart(None);
        }
        if has(&["unsupported", "not supported", "unavailable", "unrecognized archive format", "as archive", "is not archive", "is not rar archive", "end-of-central-directory signature not found", "does not look like a tar", "failed to open"]) || code.is_none() {
            return Refusal::CannotDo;
        }
        let line = |l: &&str| !l.trim().is_empty() && !l.trim().ends_with(':');
        let about = |l: &&str| ["error", "crc", "truncated", "corrupt", "damaged", "headers", "unexpected"].iter().any(|w| l.to_lowercase().contains(w));
        let line = said.lines().filter(line).find(about).or_else(|| said.lines().rfind(line)).unwrap_or("it gave no reason");
        Refusal::Damaged(line.trim().chars().take(300).collect())
    }
}

/// Unpacks `archive` into the empty folder `out`. `tell` is told the percent that are done, when the program shows them. A
/// refusal may leave something in `out`.
pub fn unpack(archive: &Archive, out: &Path, password: Option<&str>, host: &dyn Host, tell: &dyn Fn(u64)) -> Result<()> {
    let name = archive.name();
    if !archive.missing.is_empty() {
        return Err(missing_part(&name, &archive.missing.join(", ")));
    }
    let password = password.filter(|p| !p.is_empty());
    let plain = PlainDisc::of(archive, out, host)?;
    let archive = plain.as_ref().map_or(archive, |disc| &disc.archive);
    // (What the first one says counts most: it is the one that knows most.)
    let mut why = None;
    let page = archive.volumes.last().filter(|_| archive.kind == Kind::Zip).and_then(|last| oldnames::letters_of(&oldnames::names_in_zip(last))).map(|letters| letters.page);
    for &program in Program::for_kind(archive.kind, archive.volumes.len() > 1) {
        let Some(tool) = host.find(program) else { continue };
        if why.is_some() {
            crate::store::remove_title_tree(out)?;
            crate::alert::create_private_dir(out)?;
        }
        let (from, to) = host.places(&archive.first, out);
        let mut command = host.command(&tool, &program.arguments(&from, &to, password, page), &archive.volumes, out)?;
        let Err(refusal) = run(program, &mut command, out, host, tell)? else {
            settle(out, host)?;
            #[cfg(unix)]
            oldnames::make_readable(out).map_err(|e| ZtsError::io(format!("renaming what was in {name}"), e))?;
            return Ok(());
        };
        match refusal {
            Refusal::Password => return Err(ZtsError::Password { archive: name, wrong: password.is_some() }),
            Refusal::Room => return Err(no_room(&name, out, host)),
            Refusal::MissingPart(part) => return Err(missing_part(&name, part.as_deref().unwrap_or("the next one"))),
            Refusal::Outside => return Err(ZtsError::Archive(format!("{name} holds files that would go to other places of this computer than its own folder. An honest archive has none: it is not unpacked"))),
            refusal => why = why.or(Some(refusal)),
        }
    }
    let none = why.as_ref().filter(|why| **why == Refusal::CannotDo).and_then(|_| no_archive(archive));
    Err(match why {
        _ if none.is_some() => ZtsError::Archive(format!("{name} is {}: the download did not work, or the link has run out. Download it again, or from another place", none.unwrap_or_default())),
        Some(Refusal::Damaged(said)) => ZtsError::Archive(format!("{name} is damaged or was not downloaded to its end: download it again ({said})")),
        _ => ZtsError::Unsupported(format!("nothing on this computer can unpack {name}: {}", what_to_install(archive.kind))),
    })
}

/// What a file is that only has the name of an archive, by how it begins. `None`: it may be one.
fn no_archive(archive: &Archive) -> Option<&'static str> {
    let mut head = Vec::new();
    fs::File::open(&archive.first).ok()?.take(1024).read_to_end(&mut head).ok()?;
    let begins: &[u8] = match archive.kind {
        Kind::Zip => b"PK",
        Kind::Rar => b"Rar!",
        Kind::SevenZip => b"7z\xBC\xAF",
        Kind::Tar | Kind::Disc | Kind::Other => b"",
    };
    let text = String::from_utf8_lossy(&head).to_lowercase();
    let text = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if text.starts_with("<!doctype") || text.starts_with("<html") {
        return Some("a web page and not an archive");
    }
    (!head.starts_with(begins)).then_some("not an archive, whatever its name says")
}

/// Whether this computer can unpack what is usually downloaded, for `zts doctor`.
pub fn check(host: &dyn Host) -> Diagnostic {
    let found = host.find(Program::SevenZip);
    let detail = found.as_ref().map_or_else(|| format!("only some kinds (.zip, .tar): for .rar and .7z, {}", what_to_install(Kind::Rar)), |tool| tool.display().to_string());
    Diagnostic { check: "unpacking archives".into(), ok: found.is_some(), required: false, detail }
}

/// The copy of an image that programs can read (see [`disc`]), in a folder of its own next to the one it is unpacked to.
struct PlainDisc {
    archive: Archive,
    folder: PathBuf,
}

impl PlainDisc {
    /// `None`: the archive is no such image, or is plain as it is.
    fn of(archive: &Archive, out: &Path, host: &dyn Host) -> Result<Option<PlainDisc>> {
        let image = &archive.first;
        let what = |at: &Path, e| ZtsError::io(format!("copying {}", at.display()), e);
        // (An .iso can be such an image, too: some programs call every disc that.)
        let layout = if archive.kind == Kind::Disc { disc::Layout::of(&mut fs::File::open(image).map_err(|e| what(image, e))?).map_err(|e| what(image, e))? } else { None };
        let Some(layout) = layout.filter(|layout| !layout.is_plain()) else { return Ok(None) };
        let size = fs::metadata(image).map_err(|e| what(image, e))?.len();
        if host.free_space(out).is_some_and(|free| free < size.saturating_add(ROOM_TO_KEEP)) {
            return Err(no_room(&archive.name(), out, host));
        }
        let folder = out.with_file_name(format!(".disc-{}", &crate::canary::random_token()[..8]));
        crate::alert::create_private_dir(&folder)?;
        let copy = folder.join(archive.name());
        let plain = PlainDisc { archive: Archive { first: copy.clone(), volumes: vec![copy.clone()], ..archive.clone() }, folder };
        disc::write_plain(layout, image, &copy).map_err(|e| what(image, e))?;
        Ok(Some(plain))
    }
}

impl Drop for PlainDisc {
    fn drop(&mut self) {
        let _ = crate::store::remove_title_tree(&self.folder);
    }
}

fn no_room(name: &str, out: &Path, host: &dyn Host) -> ZtsError {
    let left = host.free_space(out).map(|free| format!(" ({} are free there)", readable_size(free))).unwrap_or_default();
    ZtsError::Archive(format!("{name} does not fit on the drive that holds zts's apps once it is unpacked{left}. Make room and try again"))
}

fn missing_part(name: &str, parts: &str) -> ZtsError {
    ZtsError::NotFound(format!("{parts}: a part of {name} that has to lie next to it. Download every part into one folder"))
}

fn what_to_install(kind: Kind) -> String {
    if cfg!(windows) {
        return "install zts again with its installer, which brings 7-Zip, or install 7-Zip yourself (free, from 7-zip.org), and try again".into();
    }
    let packages = match kind {
        Kind::Rar => ["7zip", "7zip 7zip-rar", "unrar", "unrar"],
        _ => ["7zip", "7zip", "7zip", "7zip"],
    };
    format!("install 7-Zip ({}) and try again", crate::tools::install(packages))
}

/// Runs the command to its end. What it writes goes to `out`; before that drive is full the program is stopped.
fn run(program: Program, command: &mut Command, out: &Path, host: &dyn Host, tell: &dyn Fn(u64)) -> Result<std::result::Result<(), Refusal>> {
    let what = |e| ZtsError::io(format!("running {}", program.names()[0]), e);
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(what)?;
    let tied = host.started(&child);
    let (percent, said) = (AtomicU64::new(0), Mutex::new(Vec::new()));
    let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
    let status = std::thread::scope(|scope| {
        scope.spawn(|| listen(stdout, &percent, &said));
        scope.spawn(|| listen(stderr, &percent, &said));
        let mut told = 0;
        let mut full = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => {}
                Err(e) => break Err(e),
            }
            full = full || host.free_space(out).is_some_and(|free| free < ROOM_TO_KEEP);
            if full || tied.is_err() {
                let _ = child.kill();
            }
            let now = percent.load(Ordering::Relaxed);
            if now != told {
                told = now;
                tell(now);
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        (status, full)
    });
    let (status, full) = (status.0.map_err(what)?, status.1);
    let _tied = tied.map_err(what)?;
    if full {
        return Ok(Err(Refusal::Room));
    }
    if program.worked(status.code()) {
        return Ok(Ok(()));
    }
    let said = said.into_inner().unwrap_or_else(|p| p.into_inner());
    Ok(Err(program.refusal(&String::from_utf8_lossy(&said), status.code())))
}

/// Keeps the end of what a program says, and the last percent in it.
fn listen(from: Option<impl Read>, percent: &AtomicU64, said: &Mutex<Vec<u8>>) {
    let Some(mut from) = from else { return };
    let mut piece = [0; 4096];
    let mut line = Vec::new();
    while let Ok(n @ 1..) = from.read(&mut piece) {
        line.extend_from_slice(&piece[..n]);
        if let Some(now) = percent_in(&line) {
            percent.store(now, Ordering::Relaxed);
        }
        // (A number can be cut in two by the end of a piece.)
        line.drain(..line.len().saturating_sub(16));
        let mut said = said.lock().unwrap_or_else(|p| p.into_inner());
        said.extend_from_slice(&piece[..n]);
        let over = said.len().saturating_sub(SAID_MAX);
        said.drain(..over);
    }
}

/// The last `N%` in what a program shows.
fn percent_in(shown: &[u8]) -> Option<u64> {
    let mut found = None;
    for (at, _) in shown.iter().enumerate().filter(|(_, b)| **b == b'%') {
        let digits = shown[..at].iter().rev().take_while(|b| b.is_ascii_digit()).count();
        let n = std::str::from_utf8(&shown[at - digits..at]).ok().and_then(|n| n.parse().ok()).filter(|n| *n <= 100);
        found = n.or(found);
    }
    found
}

/// Leaves only plain files, folders and links below `dir`, with the ordinary rights of files that belong to the user: an
/// archive can hold folders nobody may open, programs that run as somebody else, pipes, and second names of other files.
fn settle(dir: &Path, host: &dyn Host) -> Result<()> {
    let what = |at: &Path, e| ZtsError::io(format!("looking at the unpacked {}", at.display()), e);
    #[cfg(unix)]
    let mode = |path: &Path, keep: u32, give: u32| {
        use std::os::unix::fs::PermissionsExt;
        let now = fs::symlink_metadata(path)?.permissions().mode() & 0o7777;
        let then = now & keep | give;
        if now == then { Ok(()) } else { fs::set_permissions(path, fs::Permissions::from_mode(then)) }
    };
    #[cfg(unix)]
    mode(dir, 0o755, 0o700).map_err(|e| what(dir, e))?;
    for entry in fs::read_dir(dir).and_then(|all| all.collect::<io::Result<Vec<_>>>()).map_err(|e| what(dir, e))? {
        let (path, kind) = (entry.path(), entry.file_type().map_err(|e| what(dir, e))?);
        if kind.is_dir() {
            settle(&path, host)?;
        } else if kind.is_file() {
            if host.names_of(&path).map_err(|e| what(&path, e))? > 1 {
                let own = dir.join(format!("{}.own", crate::canary::random_token()));
                fs::copy(&path, &own).and_then(|_| fs::rename(&own, &path)).map_err(|e| what(&path, e))?;
            }
            #[cfg(unix)]
            mode(&path, 0o755, 0o600).map_err(|e| what(&path, e))?;
        } else if !kind.is_symlink() {
            fs::remove_file(&path).map_err(|e| what(&path, e))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(program: Program, password: Option<&str>) -> String {
        words_for(program, password, None)
    }

    fn words_for(program: Program, password: Option<&str>, page: Option<u16>) -> String {
        program.arguments(Path::new("/in/a b.zip"), Path::new("/out"), password, page).iter().map(|a| a.to_str().unwrap()).collect::<Vec<_>>().join("|")
    }

    #[test]
    fn no_program_is_ever_started_in_a_way_that_waits_for_a_password() {
        assert_eq!(words(Program::SevenZip, None), "x|-y|-spd|-snl-|-bso0|-bsp1|-p|-o/out|--|/in/a b.zip");
        assert_eq!(words(Program::SevenZip, Some("-x 1")), "x|-y|-spd|-snl-|-bso0|-bsp1|-p-x 1|-o/out|--|/in/a b.zip");
        let sep = std::path::MAIN_SEPARATOR;
        assert_eq!(words(Program::Unrar, None), format!("x|-o+|-p-|--|/in/a b.zip|/out{sep}"));
        assert_eq!(words(Program::Unrar, Some("pw")), format!("x|-o+|-ppw|--|/in/a b.zip|/out{sep}"));
        for program in [Program::Bsdtar, Program::Unzip] {
            assert!(words(program, None).contains(NO_PASSWORD), "{program:?}: asks on the terminal without one");
            assert!(words(program, Some("pw")).contains("|pw|"), "{program:?}");
        }
        assert_eq!(words(Program::Tar, None), "-x|-f|/in/a b.zip|-C|/out|--no-same-owner");
    }

    #[test]
    fn a_program_is_told_the_letters_of_an_old_zip() {
        assert!(words_for(Program::SevenZip, None, Some(932)).contains("|-mcp=932|"));
        assert!(words_for(Program::SevenZip, None, Some(65001)).contains("|-mcp=65001|"));
        // (The one of Windows then skips every such file; without it, the names are only wrong.)
        assert_eq!(words_for(Program::Bsdtar, None, Some(932)).contains("|--options|zip:hdrcharset=CP932|"), !cfg!(windows));
        assert_eq!(words_for(Program::Bsdtar, None, Some(65001)).contains("|--options|zip:hdrcharset=UTF-8|"), !cfg!(windows));
        for program in [Program::SevenZip, Program::Bsdtar] {
            assert!(!words(program, None).contains("cp=") && !words(program, None).contains("charset"));
        }
    }

    #[test]
    fn what_the_programs_say_is_understood() {
        use Refusal::*;
        for (said, code, means) in [
            ("ERROR: /in/x.7z : Cannot open encrypted archive. Wrong password?\n", 2, Password),
            ("ERROR: Data Error in encrypted file. Wrong password? : setup.exe", 2, Password),
            ("The specified password is incorrect.", 11, Password),
            ("", 11, Password),
            ("bsdtar: Incorrect passphrase: Unknown error", 1, Password),
            ("   skipping: a.txt   incorrect password", 82, Password),
            ("ERROR: Missing volume : x.part2.rar\nERROR = Unexpected end of archive", 2, MissingPart(Some("x.part2.rar".into()))),
            ("Cannot find volume /in/g.r01", 1, MissingPart(Some("g.r01".into()))),
            ("ERROR: E_FAIL : No space left on device", 2, Room),
            ("System ERROR:\nThere is not enough space on the disk.", 2, Room),
            ("ERROR: Unsupported Method : a.bin", 2, CannotDo),
            ("ERROR: /in/x.rar : Cannot open the file as archive", 2, CannotDo),
            ("bsdtar: Error opening archive: Unrecognized archive format", 1, CannotDo),
            ("bsdtar: RAR encryption support unavailable.", 1, CannotDo),
            // The tar of Windows cannot open a file whose name is not in the system's own letters.
            ("bsdtar: Error opening archive: Failed to open 'C:\\Users\\u\\Downloads\\???? ??????.zip'", 1, CannotDo),
            ("ERROR: CRC Failed : a.bin", 2, Damaged("ERROR: CRC Failed : a.bin".into())),
            ("\nERRORS:\nUnexpected end of archive\n\nERROR: CRC Failed : setup-1.bin", 2, Damaged("Unexpected end of archive".into())),
            ("bsdtar: Removing leading '/' from member names\nGame/out/x: Cannot extract through symlink Game/out/x", 1, Outside),
            ("bsdtar: ../../x: Path contains '..': Unknown error", 1, Outside),
            ("ERROR: Dangerous link path was ignored : a : /etc", 2, Outside),
            ("bsdtar: Truncated input file (needed 5 bytes, only 1 available)", 1, Damaged("bsdtar: Truncated input file (needed 5 bytes, only 1 available)".into())),
        ] {
            let program = if said.starts_with("bsdtar") { Program::Bsdtar } else if code == 11 || said.starts_with("Cannot find volume") { Program::Unrar } else if code == 82 { Program::Unzip } else { Program::SevenZip };
            assert_eq!(program.refusal(said, Some(code)), means, "{said}");
        }
    }

    #[test]
    fn how_far_it_is_is_read_from_what_it_shows() {
        assert_eq!(percent_in(b"  0%\x08\x08\x08\x08    \x08\x08\x08\x08 12% 3 - a.bin\x08\x08"), Some(12));
        assert_eq!(percent_in(b"\r100% 5"), Some(100));
        assert_eq!(percent_in(b"nothing 7 here, 1000%"), None);
    }
}
