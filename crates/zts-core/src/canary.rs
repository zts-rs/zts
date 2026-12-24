//! Canary catalog: decoy "secrets" planted in the sandbox home, plus the
//! persistence locations the watcher keeps an eye on.
//!
//! Canary content is plainly labelled decoy text with a per-run token. It never
//! resembles a usable credential, so a leaked canary harms nothing.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::profile::AppKind;

/// Wine user name inside the sandbox (we provide a synthetic passwd entry).
pub const SANDBOX_USER: &str = "zts";
/// Wine prefix relative to the sandbox home.
pub const WINE_PREFIX_REL: &str = ".wine";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryScope {
    /// Relative to the sandbox home (Linux-style apps and Wine's Z: view of $HOME).
    Home,
    /// Relative to the Wine user profile `drive_c/users/zts`.
    WineProfile,
    /// Relative to a Windows title's private home (`apps\<tid>\home`), laid
    /// out like a real profile because the known folders point into it.
    /// Planted only by the Windows backend ([`CanaryCatalog::plant_private_home`]).
    PrivateHome,
}

#[derive(Debug, Clone)]
pub struct CanarySpec {
    pub id: &'static str,
    pub scope: CanaryScope,
    pub rel: &'static str,
    pub label: &'static str,
    /// Executable names (lowercase, without `.exe`) of the program that keeps its own data at `rel`. A title
    /// whose executable is one of these is not given this decoy: it would trip it on its first start.
    pub owners: &'static [&'static str],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlantedCanary {
    pub id: String,
    pub path: PathBuf,
    pub token: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersistenceKind {
    /// Any file created/renamed into this directory.
    Dir,
    /// Any write to this file (shell rc files).
    File,
    /// A Wine registry hive; only Run/RunOnce entries count.
    RegistryHive,
}

#[derive(Debug, Clone)]
pub struct PersistenceSpec {
    pub id: &'static str,
    pub scope: CanaryScope,
    pub rel: &'static str,
    pub kind: PersistenceKind,
}

pub struct CanaryCatalog {
    pub canaries: Vec<CanarySpec>,
    pub persistence: Vec<PersistenceSpec>,
}

const fn c(id: &'static str, scope: CanaryScope, rel: &'static str, label: &'static str) -> CanarySpec {
    CanarySpec { id, scope, rel, label, owners: &[] }
}
/// A decoy at the path a known program keeps its own data at (see [`CanarySpec::owners`]).
const fn co(id: &'static str, scope: CanaryScope, rel: &'static str, label: &'static str, owners: &'static [&'static str]) -> CanarySpec {
    CanarySpec { id, scope, rel, label, owners }
}
const fn p(id: &'static str, scope: CanaryScope, rel: &'static str, kind: PersistenceKind) -> PersistenceSpec {
    PersistenceSpec { id, scope, rel, kind }
}

impl CanaryCatalog {
    pub fn standard() -> Self {
        use CanaryScope::*;
        use PersistenceKind::*;
        CanaryCatalog {
            canaries: vec![
                c("ssh-key", Home, ".ssh/id_ed25519", "SSH private key"),
                c("aws", Home, ".aws/credentials", "AWS credentials"),
                c("gh", Home, ".config/gh/hosts.yml", "GitHub CLI token"),
                c("git-credentials", Home, ".git-credentials", "git credential store"),
                c("firefox-linux", Home, ".mozilla/firefox/zts.default/logins.json", "Firefox saved logins"),
                c("chrome-linux", Home, ".config/google-chrome/Default/Login Data", "Chrome saved logins"),
                c("keyring", Home, ".local/share/keyrings/login.keyring", "GNOME keyring"),
                c("firefox-win", WineProfile, "AppData/Roaming/Mozilla/Firefox/Profiles/zts.default/logins.json", "Firefox saved logins (Windows)"),
                c("chrome-win", WineProfile, "AppData/Local/Google/Chrome/User Data/Default/Login Data", "Chrome saved logins (Windows)"),
                c("discord-win", WineProfile, "AppData/Roaming/discord/Local Storage/leveldb/000003.log", "Discord token store"),
                c("bitcoin-win", WineProfile, "AppData/Roaming/Bitcoin/wallet.dat", "Bitcoin wallet"),
                c("exodus-win", WineProfile, "AppData/Roaming/Exodus/exodus.wallet/seed.seco", "Exodus wallet seed"),
                c("ssh-key-ph", PrivateHome, ".ssh/id_ed25519", "SSH private key"),
                c("aws-ph", PrivateHome, ".aws/credentials", "AWS credentials"),
                c("git-credentials-ph", PrivateHome, ".git-credentials", "git credential store"),
                c("gh-ph", PrivateHome, "AppData/Roaming/GitHub CLI/hosts.yml", "GitHub CLI token"),
                co("firefox-ph", PrivateHome, "AppData/Roaming/Mozilla/Firefox/Profiles/zts.default/logins.json", "Firefox saved logins", &["firefox"]),
                co("chrome-ph", PrivateHome, "AppData/Local/Google/Chrome/User Data/Default/Login Data", "Chrome saved logins", &["chrome"]),
                co("edge-ph", PrivateHome, "AppData/Local/Microsoft/Edge/User Data/Default/Login Data", "Edge saved logins", &["msedge"]),
                co("discord-ph", PrivateHome, "AppData/Roaming/discord/Local Storage/leveldb/000003.log", "Discord token store", &["discord"]),
                co("bitcoin-ph", PrivateHome, "AppData/Roaming/Bitcoin/wallet.dat", "Bitcoin wallet", &["bitcoin-qt"]),
                co("exodus-ph", PrivateHome, "AppData/Roaming/Exodus/exodus.wallet/seed.seco", "Exodus wallet seed", &["exodus"]),
                co("telegram-ph", PrivateHome, "AppData/Roaming/Telegram Desktop/tdata/key_datas", "Telegram session key store", &["telegram"]),
                co("telegram-map-ph", PrivateHome, "AppData/Roaming/Telegram Desktop/tdata/D877F783D5D3EF8C/map0", "Telegram session map", &["telegram"]),
            ],
            persistence: vec![
                p("xdg-autostart", Home, ".config/autostart", Dir),
                p("systemd-user", Home, ".config/systemd/user", Dir),
                p("desktop-entries", Home, ".local/share/applications", Dir),
                p("environment-d", Home, ".config/environment.d", Dir),
                p("bashrc", Home, ".bashrc", File),
                p("profile", Home, ".profile", File),
                p("bash-profile", Home, ".bash_profile", File),
                p("zshrc", Home, ".zshrc", File),
                p("win-startup", WineProfile, "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup", Dir),
                p("win-startup-all", Home, ".wine/drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp", Dir),
                p("win-registry-user", Home, ".wine/user.reg", RegistryHive),
                p("win-registry-system", Home, ".wine/system.reg", RegistryHive),
            ],
        }
    }

    fn applies(scope: CanaryScope, kind: AppKind) -> bool {
        match scope {
            CanaryScope::Home => true,
            CanaryScope::WineProfile => kind == AppKind::Windows,
            CanaryScope::PrivateHome => false,
        }
    }

    /// Startup folders (relative to a private home) the Windows backend watches.
    pub fn private_home_persistence() -> Vec<&'static str> {
        vec!["AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"]
    }

    /// Host path of a scoped relative path below the sandbox home `home`.
    pub fn resolve(home: &Path, scope: CanaryScope, rel: &str) -> PathBuf {
        home.join(Self::below_home(scope, rel))
    }

    /// A scoped relative path as a path below the sandbox home.
    fn below_home(scope: CanaryScope, rel: &str) -> PathBuf {
        match scope {
            CanaryScope::Home | CanaryScope::PrivateHome => PathBuf::from(rel),
            CanaryScope::WineProfile => Path::new(WINE_PREFIX_REL).join("drive_c/users").join(SANDBOX_USER).join(rel),
        }
    }

    /// Write the decoys (0600) and return where they are.
    pub fn plant(&self, home: &Path, kind: AppKind, token: &str) -> io::Result<Vec<PlantedCanary>> {
        self.plant_where(home, token, |spec| Self::applies(spec.scope, kind))
    }

    /// Decoys for a Windows title's private home (the `PrivateHome` scope only).
    pub fn plant_private_home(&self, home: &Path, token: &str) -> io::Result<Vec<PlantedCanary>> {
        self.plant_where(home, token, |spec| spec.scope == CanaryScope::PrivateHome)
    }

    /// [`Self::plant_private_home`] for the title whose entry point is `executable` (a path as the profile
    /// keeps it, either slash): the decoys at that program's own data path are left out, so Telegram, a
    /// browser or a wallet run as a title does not kill itself by opening its own store. The match is the
    /// whole file name, `<owner>.exe`, case-insensitively; a name that merely contains the owner's does not
    /// count. Every other decoy is planted as before.
    pub fn plant_private_home_for(&self, home: &Path, token: &str, executable: &str) -> io::Result<Vec<PlantedCanary>> {
        let own = self.own_decoys(executable);
        // A title started by an older build has these decoys in its home already, and the program would read
        // them as its own data: take back the ones that are verifiably ours.
        for spec in &own {
            remove_own_decoy(home, &Self::resolve(home, spec.scope, spec.rel), spec)?;
        }
        self.plant_where(home, token, |spec| spec.scope == CanaryScope::PrivateHome && !own.iter().any(|o| o.id == spec.id))
    }

    /// The private-home decoys that sit at the data path of the program a title's `executable` is (see
    /// [`CanarySpec::owners`]): the ones [`Self::plant_private_home_for`] leaves out.
    pub fn own_decoys(&self, executable: &str) -> Vec<&CanarySpec> {
        let file = executable.rsplit(['\\', '/']).next().unwrap_or("").to_ascii_lowercase();
        let Some(stem) = file.strip_suffix(".exe") else { return Vec::new() };
        self.canaries.iter().filter(|s| s.scope == CanaryScope::PrivateHome && s.owners.contains(&stem)).collect()
    }

    /// Plant the picked decoys below `home`.
    ///
    /// On unix the home may be one the title writes (the Linux sandbox home is bind-mounted into the sandbox), so
    /// every step goes through [`crate::homeprep::Anchored`]: no link is ever followed, a new decoy is created
    /// exclusively, and a file already in a decoy's place is replaced only if it is, byte for byte, a decoy of ours
    /// (any token). A plain file that is not ours is the title's own data: it is kept unchanged and still watched
    /// (a read of it is still a canary access). A link, folder or special file in a decoy's place, or a link in the
    /// folders above it, refuses the plant (and with it the launch): zts can neither write through it nor watch it.
    fn plant_where(&self, home: &Path, token: &str, pick: impl Fn(&CanarySpec) -> bool) -> io::Result<Vec<PlantedCanary>> {
        #[cfg(unix)]
        let anchor = crate::homeprep::Anchored::open(home)?;
        let mut out = Vec::new();
        for spec in self.canaries.iter().filter(|s| pick(s)) {
            let rel = Self::below_home(spec.scope, spec.rel);
            let path = home.join(&rel);
            let body = decoy_body(spec, token);
            #[cfg(unix)]
            anchor.plant(&rel, body.as_bytes(), &|bytes| is_exactly_our_decoy(spec, bytes))?;
            #[cfg(not(unix))]
            {
                // The Windows private home is the store's own folder: the boxed title writes to its box copy, never
                // here, so there is no title-made link to guard against.
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                write_private(&path, body.as_bytes())?;
            }
            out.push(PlantedCanary { id: spec.id.to_string(), path, token: token.to_string() });
        }
        Ok(out)
    }

    /// Make sure every persistence location exists so it can be watched.
    /// Returns (spec, host path) pairs for the watcher. On unix, as in [`Self::plant_where`], nothing is made through
    /// a link: a folder or rc file whose place holds a link (or the wrong kind of thing) is an error, an rc file the
    /// title already wrote is kept as it is, and a missing one is created empty and exclusively.
    pub fn prepare_persistence(&self, home: &Path, kind: AppKind) -> io::Result<Vec<(PersistenceSpec, PathBuf)>> {
        #[cfg(unix)]
        let anchor = crate::homeprep::Anchored::open(home)?;
        let mut out = Vec::new();
        for spec in &self.persistence {
            let windows_only = spec.scope == CanaryScope::WineProfile || spec.rel.starts_with(".wine/");
            if windows_only && kind != AppKind::Windows {
                continue;
            }
            let rel = Self::below_home(spec.scope, spec.rel);
            let path = home.join(&rel);
            #[cfg(unix)]
            match spec.kind {
                PersistenceKind::Dir => anchor.ensure_dir(&rel)?,
                PersistenceKind::File => drop(anchor.ensure_file(&rel)?),
                // Hives are created by wineboot; the watcher watches the parent dir.
                PersistenceKind::RegistryHive => anchor.ensure_dir(rel.parent().unwrap_or(Path::new("")))?,
            }
            #[cfg(not(unix))]
            match spec.kind {
                PersistenceKind::Dir => fs::create_dir_all(&path)?,
                PersistenceKind::File => {
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    if !path.exists() {
                        write_private(&path, b"")?;
                    }
                }
                PersistenceKind::RegistryHive => {
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                }
            }
            out.push((spec.clone(), path));
        }
        Ok(out)
    }
}

/// The text of the decoy for `spec`, with the title's `token`.
fn decoy_body(spec: &CanarySpec, token: &str) -> String {
    format!(
        "ZTS CANARY DECOY - not a real {label}.\nid={id}\ntoken={token}{end}",
        label = spec.label,
        id = spec.id,
        end = DECOY_END,
    )
}

const DECOY_END: &str = "\nReading this file inside a zts sandbox raises an alert.\n";

/// Whether `bytes` are, in full, the decoy zts plants for `spec` (any token). A file that has had anything added to
/// it, cut from it or changed in it is somebody's data now, not our decoy.
fn is_exactly_our_decoy(spec: &CanarySpec, bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else { return false };
    let head = format!("ZTS CANARY DECOY - not a real {}.\nid={}\ntoken=", spec.label, spec.id);
    let Some(rest) = text.strip_prefix(&head) else { return false };
    let Some(token) = rest.strip_suffix(DECOY_END) else { return false };
    !token.is_empty() && token.len() <= 128 && token.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The most a decoy can be: a larger file is never read.
const MAX_DECOY_BYTES: u64 = 1024;

/// Delete `path` (below `root`) if it is a regular file with ONE name that is, byte for byte, a decoy zts plants for
/// `spec` (only the token may differ); anything else (a missing path, a folder, a link, a file with another hard
/// link, one that is longer, shorter or different: real data) is left as it is. True if it was deleted.
///
/// Every folder from `root` down to the file's parent is first checked to be a real folder (a link on the way is an
/// error, and nothing behind it is touched). The file is then opened ONCE, without following a link, and its type,
/// its number of names and its bytes are read from that handle, which is also what deletes it (see
/// [`crate::ownfile`]): what is checked is what goes. The folders are checked by name and the file is opened by name
/// after that, so the open file is also asked where it really is: if a folder on the way was swapped for a link in
/// between, the file is somewhere else than meant and nothing is deleted.
///
/// On NTFS a file with the right bytes can still hold other data in a named stream (`file:name`), and a delete takes
/// every stream. The handle's stream list must therefore hold the unnamed stream and nothing else
/// ([`crate::ownfile::only_the_unnamed_data_stream`]); a file with another stream, or whose list cannot be read, is
/// left as it is (an error for the unreadable list). Residual, and not closable by a share mode (they are per
/// stream): a stream another process creates between that last listing and the delete goes with the file. The
/// window is the few instructions between two calls on one open handle, on a file zts itself planted in the box's
/// own copy of the title's folders.
pub fn remove_own_decoy(root: &Path, path: &Path, spec: &CanarySpec) -> io::Result<bool> {
    remove_own_decoy_with(root, path, spec, &mut |_| {})
}

/// Where [`remove_own_decoy_with`] calls its hook (a test swaps something there).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The folders above the file were checked; the file is not yet opened.
    ChainChecked,
    /// The file was opened and read; nothing is deleted yet.
    FileChecked,
}

fn remove_own_decoy_with(root: &Path, path: &Path, spec: &CanarySpec, hook: &mut dyn FnMut(Step)) -> io::Result<bool> {
    remove_own_decoy_checked(root, path, spec, hook, &crate::ownfile::Held::stream_names)
}

/// [`remove_own_decoy_with`] with the way the open file's data streams are listed passed in (a test lists some
/// that only NTFS can have).
fn remove_own_decoy_checked(root: &Path, path: &Path, spec: &CanarySpec, hook: &mut dyn FnMut(Step), streams: &dyn Fn(&crate::ownfile::Held) -> io::Result<Vec<String>>) -> io::Result<bool> {
    let rel = path.strip_prefix(root).map_err(|_| io::Error::other(format!("{} is not inside {}", path.display(), root.display())))?;
    // Resolved FIRST: the place the open file is compared with must not move when the root is swapped later.
    let canonical_root = match fs::canonicalize(root) {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !crate::ownfile::check_chain(root, path.parent().unwrap_or(root))? {
        return Ok(false);
    }
    hook(Step::ChainChecked);
    let Some(mut held) = crate::ownfile::open(path)? else { return Ok(false) };
    if !held.is_at(&canonical_root, rel)? {
        return Err(io::Error::other(format!("{} was reached through a link or a redirected folder; nothing was deleted", path.display())));
    }
    let facts = held.facts()?;
    if !facts.regular || facts.links != 1 || facts.len > MAX_DECOY_BYTES {
        return Ok(false);
    }
    let body = held.read_prefix(MAX_DECOY_BYTES as usize + 1)?;
    if body.len() as u64 != facts.len || !is_exactly_our_decoy(spec, &body) {
        return Ok(false);
    }
    // The last look, right before the delete: the unnamed stream and nothing else.
    let names = streams(&held).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}; it was left in place", path.display())))?;
    if crate::ownfile::only_the_unnamed_data_stream(&names).is_err() {
        return Ok(false);
    }
    hook(Step::FileChecked);
    held.delete(path)
}

/// Put `body` at `rel` below a sandbox home the title can write, for a file zts alone manages there (`.asoundrc`):
/// the folders on the way are real folders (never a link), and a new file replaces the NAME, so a link the title left
/// in its place is replaced itself and its target is never written ([`crate::homeprep::Anchored::replace`]).
#[cfg(unix)]
pub fn replace_managed_file(home: &Path, rel: &Path, body: &[u8]) -> io::Result<()> {
    crate::homeprep::Anchored::open(home)?.replace(rel, body)
}

/// The non-unix write (the Windows private home, see [`CanaryCatalog::plant_where`]); unix goes through
/// [`crate::homeprep`].
#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    fs::write(path, data)
}

/// Values set under `...\CurrentVersion\Run` / `RunOnce` (+ Policies Explorer Run)
/// in a Wine `.reg` hive file. Returns `"<section>: <value line>"` strings.
pub fn registry_run_entries(hive: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_run = None::<String>;
    for line in hive.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix('[') {
            let section = rest.split(']').next().unwrap_or("").replace("\\\\", "\\");
            let lower = section.to_ascii_lowercase();
            let is_run = lower.ends_with("\\currentversion\\run")
                || lower.ends_with("\\currentversion\\runonce")
                || lower.ends_with("\\currentversion\\policies\\explorer\\run");
            in_run = is_run.then_some(section);
            continue;
        }
        if let Some(section) = &in_run {
            if t.starts_with('"') {
                out.push(format!("{section}: {t}"));
            }
        }
    }
    out
}

/// `n` bytes from the operating system's cryptographic generator: `/dev/urandom` on unix,
/// `BCryptGenRandom` (system-preferred RNG) on Windows. There is no fallback: a token that
/// protects something (a nonce, an unguessable pipe name) must never come from a weaker
/// source, so a failure here is an error the caller cannot paper over.
pub fn os_random(buf: &mut [u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        bcrypt_random(buf)
    }
    #[cfg(not(windows))]
    {
        #[cfg(unix)]
        {
            use std::io::Read;
            fs::File::open("/dev/urandom")?.read_exact(buf)
        }
        #[cfg(not(unix))]
        {
            let _ = buf;
            Err(std::io::Error::other("no operating-system random generator on this platform"))
        }
    }
}

/// The Windows generator (also compiled by the Windows type-check on other hosts).
#[cfg(any(windows, zts_win_typecheck))]
#[cfg_attr(not(windows), allow(dead_code))]
fn bcrypt_random(buf: &mut [u8]) -> std::io::Result<()> {
    use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
    // SAFETY: a valid buffer of `buf.len()` bytes; no algorithm handle with the system-preferred flag.
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status == 0 {
        return Ok(());
    }
    Err(std::io::Error::other(format!("BCryptGenRandom failed (NTSTATUS {status:#010x})")))
}

/// `bytes` random bytes as lowercase hex. Panics if the OS generator fails (fail closed:
/// no weaker substitute exists).
pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    os_random(&mut buf).unwrap_or_else(|e| panic!("the operating system's random generator failed: {e}"));
    crate::hash::to_hex(&buf)
}

/// 128-bit random hex token from the OS generator ([`os_random`]).
pub fn random_token() -> String {
    random_hex(16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plant_and_prepare() {
        let d = std::env::temp_dir().join(format!("zts-canary-{}", random_token()));
        let cat = CanaryCatalog::standard();
        let linux = cat.plant(&d, AppKind::Linux, "tok").unwrap();
        assert!(linux.iter().all(|c| c.path.starts_with(&d)));
        assert!(linux.iter().any(|c| c.id == "ssh-key"));
        assert!(!linux.iter().any(|c| c.id.ends_with("-win")));
        let body = fs::read_to_string(&linux[0].path).unwrap();
        assert!(body.contains("DECOY") && body.contains("token=tok"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&linux[0].path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let win = cat.plant(&d, AppKind::Windows, "tok").unwrap();
        // Compare with `/` separators: on Windows the joined path uses backslashes.
        assert!(win
            .iter()
            .any(|c| c.path.to_string_lossy().replace('\\', "/").contains(".wine/drive_c/users/zts/AppData")));

        let pers = cat.prepare_persistence(&d, AppKind::Windows).unwrap();
        assert!(d.join(".config/autostart").is_dir());
        assert!(d.join(".bashrc").is_file());
        assert!(pers.iter().any(|(s, _)| s.kind == PersistenceKind::RegistryHive));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn private_home_decoys_are_separate_from_wine() {
        let d = std::env::temp_dir().join(format!("zts-canary-ph-{}", random_token()));
        let cat = CanaryCatalog::standard();
        // Linux and Wine launches never plant the Windows private-home layout.
        for kind in [AppKind::Linux, AppKind::Windows] {
            let planted = cat.plant(&d, kind, "tok").unwrap();
            assert!(!planted.iter().any(|c| c.id.ends_with("-ph")), "{kind:?}");
        }
        fs::remove_dir_all(&d).unwrap();

        let ph = cat.plant_private_home(&d, "tok2").unwrap();
        let rels: Vec<String> = ph.iter().map(|c| c.path.strip_prefix(&d).unwrap().to_string_lossy().replace('\\', "/")).collect();
        assert!(rels.contains(&"AppData/Roaming/Mozilla/Firefox/Profiles/zts.default/logins.json".to_string()), "{rels:?}");
        assert!(rels.contains(&".ssh/id_ed25519".to_string()), "{rels:?}");
        assert!(!rels.iter().any(|r| r.starts_with(".wine") || r.starts_with(".config") || r.starts_with(".local")), "{rels:?}");
        assert!(ph.iter().all(|c| c.id.ends_with("-ph")));
        assert!(fs::read_to_string(&ph[0].path).unwrap().contains("token=tok2"));
        let dirs = CanaryCatalog::private_home_persistence();
        assert!(dirs.iter().any(|r| r.ends_with("Start Menu/Programs/Startup")));
        fs::remove_dir_all(&d).unwrap();
    }

    /// Telegram Desktop keeps its session in `tdata`: stealers copy `key_datas` and the `D877F783D5D3EF8C` map
    /// files. A title that reads either must trip a decoy.
    #[test]
    fn private_home_has_telegram_tdata_decoys() {
        let d = std::env::temp_dir().join(format!("zts-canary-tg-{}", random_token()));
        let cat = CanaryCatalog::standard();
        let ph = cat.plant_private_home(&d, "tok3").unwrap();
        let rels: Vec<String> = ph.iter().map(|c| c.path.strip_prefix(&d).unwrap().to_string_lossy().replace('\\', "/")).collect();
        for want in ["AppData/Roaming/Telegram Desktop/tdata/key_datas", "AppData/Roaming/Telegram Desktop/tdata/D877F783D5D3EF8C/map0"] {
            assert!(rels.contains(&want.to_string()), "missing {want}: {rels:?}");
        }
        // The Telegram decoys are private-home only: a Linux or Wine launch never plants them.
        for kind in [AppKind::Linux, AppKind::Windows] {
            let other = cat.plant(&d, kind, "tok").unwrap();
            assert!(!other.iter().any(|c| c.id.starts_with("telegram")), "{kind:?}");
        }
        fs::remove_dir_all(&d).unwrap();
    }

    /// A decoy sits at the path the real program keeps its own data at, and any open counts. So a title that IS
    /// that program would trip its own decoy on its first start: the decoys of the program's own store are not
    /// planted for it (matched on the title's executable name), and every other decoy still is.
    #[test]
    fn a_title_that_is_the_program_does_not_get_that_programs_own_decoys() {
        let cat = CanaryCatalog::standard();
        let ids = |exe: &str| {
            let d = std::env::temp_dir().join(format!("zts-canary-own-{}", random_token()));
            let planted = cat.plant_private_home_for(&d, "tok", exe).unwrap();
            fs::remove_dir_all(&d).unwrap();
            planted.into_iter().map(|c| c.id).collect::<Vec<_>>()
        };
        let all = ids("game.exe");
        assert_eq!(all.len(), cat.canaries.iter().filter(|s| s.scope == CanaryScope::PrivateHome).count(), "an unrelated title gets every decoy");
        for (exe, gone, kept) in [
            ("Telegram.exe", "telegram", "chrome-ph"),
            (r"bin\TELEGRAM.EXE", "telegram", "discord-ph"),
            ("sub/dir/chrome.exe", "chrome-ph", "telegram-ph"),
            ("Discord.exe", "discord-ph", "chrome-ph"),
            ("msedge.exe", "edge-ph", "chrome-ph"),
            ("firefox.exe", "firefox-ph", "edge-ph"),
        ] {
            let got = ids(exe);
            assert!(!got.iter().any(|i| i.starts_with(gone)), "{exe}: {gone} still planted: {got:?}");
            assert!(got.iter().any(|i| i == kept), "{exe}: {kept} must stay: {got:?}");
        }
        // The name has to be the program's, not merely contain it.
        assert_eq!(ids("telegram-stealer-helper.exe"), all);
        assert_eq!(ids("telegram.scr"), all, "another extension is another program");
        assert_eq!(ids(""), all);
    }

    /// A title launched by an older build already has the decoys of its own program in its home. Leaving them
    /// would feed the program fake data at its live paths, so they are removed when the program's own title is
    /// planted for, but only a file that is verifiably one of ours: real data at the same path stays.
    #[test]
    fn an_old_decoy_at_the_programs_own_path_is_removed_but_real_data_is_not() {
        let cat = CanaryCatalog::standard();
        let d = std::env::temp_dir().join(format!("zts-canary-stale-{}", random_token()));
        cat.plant_private_home_for(&d, "tok", "game.exe").unwrap();
        let key = d.join("AppData/Roaming/Telegram Desktop/tdata/key_datas");
        let map = d.join("AppData/Roaming/Telegram Desktop/tdata/D877F783D5D3EF8C/map0");
        let chrome = d.join("AppData/Local/Google/Chrome/User Data/Default/Login Data");
        assert!(key.exists() && map.exists() && chrome.exists());
        // Real Telegram data replaced one of them since.
        fs::write(&map, b"TDF$\x01\x02real session map").unwrap();

        let planted = cat.plant_private_home_for(&d, "tok2", "Telegram.exe").unwrap();
        assert!(!key.exists(), "our old decoy is gone");
        assert!(map.exists() && fs::read(&map).unwrap().starts_with(b"TDF$"), "a file that is not ours is left alone");
        assert!(chrome.exists(), "another program's decoy stays");
        assert!(!planted.iter().any(|c| c.id.starts_with("telegram")), "and none is registered for the title");
        fs::remove_dir_all(&d).unwrap();
    }

    /// Only a file that is, in full, one of our decoys goes. The start matching is not enough: a program that
    /// appended to it, cut it short or changed one byte has made it its own data.
    #[test]
    fn an_old_decoy_is_taken_back_only_if_every_byte_is_ours() {
        let cat = CanaryCatalog::standard();
        let spec = cat.canaries.iter().find(|s| s.id == "chrome-ph").unwrap();
        let d = std::env::temp_dir().join(format!("zts-canary-full-{}", random_token()));
        fs::create_dir_all(&d).unwrap();
        let path = d.join("Login Data");
        let ours = decoy_body(spec, "abc123");
        let cases: Vec<(&str, Vec<u8>, bool)> = vec![
            ("our decoy with another token", ours.clone().into_bytes(), true),
            ("with something appended", format!("{ours}real user data\n").into_bytes(), false),
            ("with something put in front", format!("x{ours}").into_bytes(), false),
            ("cut short", ours.as_bytes()[..ours.len() - 5].to_vec(), false),
            ("one byte changed in the label", ours.replace("not a real", "not a rea1").into_bytes(), false),
            ("an empty token", ours.replace("token=abc123", "token=").into_bytes(), false),
            ("a token with a line break", ours.replace("abc123", "abc\n123").into_bytes(), false),
            ("another decoy's text", decoy_body(cat.canaries.iter().find(|s| s.id == "discord-ph").unwrap(), "abc123").into_bytes(), false),
            ("a large file that starts like ours", [ours.as_bytes(), &vec![b'x'; 4096]].concat(), false),
            ("not UTF-8", vec![0xff, 0xfe, 0x00], false),
        ];
        for (what, bytes, removed) in cases {
            fs::write(&path, &bytes).unwrap();
            assert_eq!(remove_own_decoy(&d, &path, spec).unwrap(), removed, "{what}");
            assert_eq!(path.exists(), !removed, "{what}");
        }
        // A planted decoy of this build is recognised whatever its token.
        let planted = cat.plant_private_home(&d, "T0ken9").unwrap();
        assert!(planted.iter().any(|c| c.id == "chrome-ph"));
        assert!(remove_own_decoy(&d, &d.join("AppData/Local/Google/Chrome/User Data/Default/Login Data"), spec).unwrap());
        fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)] // like the tests that use it
    fn chrome_spec(cat: &CanaryCatalog) -> &CanarySpec {
        cat.canaries.iter().find(|s| s.id == "chrome-ph").unwrap()
    }

    /// A decoy with a second name is not "ours alone": the other name may belong to a real file that merely holds the
    /// same bytes, and a delete through one name should not be the way to find out. Both names stay.
    #[cfg(unix)]
    #[test]
    fn an_old_decoy_with_a_second_hard_link_is_left_alone() {
        let cat = CanaryCatalog::standard();
        let spec = chrome_spec(&cat);
        let d = std::env::temp_dir().join(format!("zts-canary-hl-{}", random_token()));
        let planted = cat.plant_private_home(&d, "tok").unwrap();
        let path = planted.iter().find(|c| c.id == "chrome-ph").unwrap().path.clone();
        let other = d.join("elsewhere.bin");
        fs::hard_link(&path, &other).unwrap();
        assert!(!remove_own_decoy(&d, &path, spec).unwrap());
        assert!(path.exists() && other.exists(), "neither name was deleted");
        fs::remove_file(&other).unwrap();
        assert!(remove_own_decoy(&d, &path, spec).unwrap(), "with its extra name gone it is ours again");
        fs::remove_dir_all(&d).unwrap();
    }

    /// The folders above the decoy are checked, without following links: a link planted on the way (to a folder that
    /// holds an exact decoy) is refused, and nothing behind it is deleted.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_folders_above_an_old_decoy_is_refused_and_nothing_behind_it_is_deleted() {
        let cat = CanaryCatalog::standard();
        let spec = chrome_spec(&cat);
        let d = std::env::temp_dir().join(format!("zts-canary-chain-{}", random_token()));
        let home = d.join("home");
        let outside = d.join("outside");
        let there = cat.plant_private_home(&outside, "tok").unwrap().into_iter().find(|c| c.id == "chrome-ph").unwrap().path;
        fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(outside.join("AppData"), home.join("AppData")).unwrap();
        let via_link = home.join("AppData/Local/Google/Chrome/User Data/Default/Login Data");
        assert!(via_link.exists(), "the decoy is reachable through the link");
        let e = remove_own_decoy(&home, &via_link, spec).unwrap_err().to_string();
        assert!(e.contains("link"), "{e}");
        assert!(there.exists(), "nothing behind the link was deleted");
        // A path that is not below the root is refused as well.
        assert!(remove_own_decoy(&home, &there, spec).is_err());
        // A missing folder on the way means there is nothing to take back.
        assert!(!remove_own_decoy(&d.join("no-such-home"), &d.join("no-such-home/AppData/x"), spec).unwrap());
        fs::remove_dir_all(&d).unwrap();
    }

    /// What is checked is what is deleted: a decoy swapped for something else after it was checked (renamed away,
    /// a real file moved into its place, or a link put there) is left alone, because the delete is only done for
    /// the very file the check read.
    #[cfg(unix)]
    #[test]
    fn a_decoy_swapped_after_it_was_checked_is_not_deleted() {
        let cat = CanaryCatalog::standard();
        let spec = chrome_spec(&cat);
        let d = std::env::temp_dir().join(format!("zts-canary-swap-{}", random_token()));
        let real = d.join("real-data");
        type Swap = Box<dyn Fn(&Path)>;
        let swaps: Vec<(&str, Swap)> = vec![
            ("a real file renamed over it", Box::new({
                let real = real.clone();
                move |p| {
                    fs::write(&real, b"the user's real login data").unwrap();
                    fs::rename(&real, p).unwrap();
                }
            })),
            ("a link to real data put in its place", Box::new({
                let real = real.clone();
                move |p| {
                    fs::write(&real, b"the user's real login data").unwrap();
                    fs::remove_file(p).unwrap();
                    std::os::unix::fs::symlink(&real, p).unwrap();
                }
            })),
        ];
        for (what, swap) in swaps {
            let planted = cat.plant_private_home(&d, "tok").unwrap();
            let path = planted.iter().find(|c| c.id == "chrome-ph").unwrap().path.clone();
            let deleted = remove_own_decoy_with(&d, &path, spec, &mut |step| if step == Step::FileChecked { swap(&path) }).unwrap();
            assert!(!deleted, "{what}");
            assert_eq!(fs::read(&real).ok().or_else(|| fs::read(&path).ok()).unwrap(), b"the user's real login data", "{what}: the real data is intact");
            let _ = fs::remove_file(&real);
            let _ = fs::remove_file(&path);
        }
        // Without a swap the very same call deletes it (the hook alone is not what stops the delete).
        let planted = cat.plant_private_home(&d, "tok").unwrap();
        let path = planted.iter().find(|c| c.id == "chrome-ph").unwrap().path.clone();
        assert!(remove_own_decoy_with(&d, &path, spec, &mut |_| {}).unwrap());
        fs::remove_dir_all(&d).unwrap();
    }

    /// NTFS share modes are per stream: `FILE_SHARE_READ` on the unnamed stream does not stop anyone from keeping
    /// something in `file:name`, and a delete takes every stream with it. A decoy whose handle lists any stream but
    /// the unnamed one is therefore somebody's data and stays; a stream list that cannot be read stays too, as an
    /// error. The list is a seam here because only NTFS has one (on Unix it is empty).
    #[cfg(unix)]
    #[test]
    fn a_decoy_that_carries_a_named_stream_or_whose_streams_cannot_be_read_is_left_alone() {
        let cat = CanaryCatalog::standard();
        let spec = chrome_spec(&cat);
        let d = std::env::temp_dir().join(format!("zts-canary-ads-{}", random_token()));
        let planted = cat.plant_private_home(&d, "tok").unwrap();
        let path = planted.iter().find(|c| c.id == "chrome-ph").unwrap().path.clone();
        let names = |v: &[&str]| -> io::Result<Vec<String>> { Ok(v.iter().map(|s| s.to_string()).collect()) };
        for (what, listed) in [
            ("a named stream next to the unnamed one", names(&["::$DATA", ":Zone.Identifier:$DATA"])),
            ("a named stream alone", names(&[":secret:$DATA"])),
            ("the unnamed stream twice", names(&["::$DATA", "::$DATA"])),
        ] {
            let outcome = remove_own_decoy_checked(&d, &path, spec, &mut |_| {}, &|_| listed.as_ref().map(Clone::clone).map_err(|e| io::Error::new(e.kind(), e.to_string())));
            assert!(matches!(outcome, Ok(false)), "{what}: {outcome:?}");
            assert!(path.exists(), "{what}: the file is still there");
        }
        let outcome = remove_own_decoy_checked(&d, &path, spec, &mut |_| {}, &|_| Err(io::Error::other("its streams could not be read")));
        assert!(outcome.is_err(), "an unreadable stream list is an error, not 'no streams': {outcome:?}");
        assert!(path.exists(), "an unreadable stream list deletes nothing");
        // Only the unnamed stream (or no record at all) is a decoy zts can take back.
        for ok in [names(&["::$DATA"]), names(&[])] {
            fs::remove_dir_all(&d).ok();
            let planted = cat.plant_private_home(&d, "tok").unwrap();
            let path = planted.iter().find(|c| c.id == "chrome-ph").unwrap().path.clone();
            let deleted = remove_own_decoy_checked(&d, &path, spec, &mut |_| {}, &|_| ok.as_ref().map(Clone::clone).map_err(|e| io::Error::new(e.kind(), e.to_string()))).unwrap();
            assert!(deleted && !path.exists());
        }
        fs::remove_dir_all(&d).ok();
    }

    /// The folders above the decoy are checked by name, and the file is opened by name afterwards. A folder on the way
    /// swapped for a link between the two (the file then opens through the link, and it holds a matching decoy
    /// there) must not make the delete reach outside the tree: the file that was opened has to be at the place that
    /// was meant, which is read from the handle.
    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_link_after_the_chain_check_deletes_nothing_behind_it() {
        let cat = CanaryCatalog::standard();
        let spec = chrome_spec(&cat);
        let d = std::env::temp_dir().join(format!("zts-canary-race-{}", random_token()));
        let home = d.join("home");
        let outside = d.join("outside");
        let there = cat.plant_private_home(&outside, "tok").unwrap().into_iter().find(|c| c.id == "chrome-ph").unwrap().path;
        let here = cat.plant_private_home(&home, "tok").unwrap().into_iter().find(|c| c.id == "chrome-ph").unwrap().path;
        let moved = d.join("moved-aside");
        let outcome = remove_own_decoy_with(&home, &here, spec, &mut |step| {
            if step == Step::ChainChecked {
                // the real AppData goes aside and a link to the other tree takes its place
                fs::rename(home.join("AppData"), &moved).unwrap();
                std::os::unix::fs::symlink(outside.join("AppData"), home.join("AppData")).unwrap();
            }
        });
        assert!(there.exists(), "the matching decoy behind the swapped folder was not deleted (outcome {outcome:?})");
        assert!(!matches!(outcome, Ok(true)), "{outcome:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    /// The ROOT itself can be swapped too: if the place the root is compared with is worked out after the file was
    /// opened, a root that became a link to another tree resolves to that tree, the opened file is there, and the two
    /// agree. The root is resolved first, before anything is looked at, so the swapped root makes the file's real place
    /// differ from it.
    #[cfg(unix)]
    #[test]
    fn a_root_swapped_for_a_link_after_the_chain_check_deletes_nothing_behind_it() {
        let cat = CanaryCatalog::standard();
        let spec = chrome_spec(&cat);
        let d = std::env::temp_dir().join(format!("zts-canary-rootrace-{}", random_token()));
        let home = d.join("home");
        let outside = d.join("outside");
        let there = cat.plant_private_home(&outside, "tok").unwrap().into_iter().find(|c| c.id == "chrome-ph").unwrap().path;
        let here = cat.plant_private_home(&home, "tok").unwrap().into_iter().find(|c| c.id == "chrome-ph").unwrap().path;
        let moved = d.join("home-aside");
        let outcome = remove_own_decoy_with(&home, &here, spec, &mut |step| {
            if step == Step::ChainChecked {
                // the whole root goes aside and a link to the other tree takes its place
                fs::rename(&home, &moved).unwrap();
                std::os::unix::fs::symlink(&outside, &home).unwrap();
            }
        });
        assert!(there.exists(), "the matching decoy behind the swapped root was not deleted (outcome {outcome:?})");
        assert!(!matches!(outcome, Ok(true)), "{outcome:?}");
        fs::remove_dir_all(&d).unwrap();
    }

    /// A named pipe where a decoy is expected must not hang the launch (opening a FIFO blocks) nor count as ours.
    #[cfg(unix)]
    #[test]
    fn a_fifo_or_a_folder_in_the_decoys_place_is_left_alone() {
        let cat = CanaryCatalog::standard();
        let spec = chrome_spec(&cat);
        let d = std::env::temp_dir().join(format!("zts-canary-fifo-{}", random_token()));
        let path = d.join("Login Data");
        fs::create_dir_all(&d).unwrap();
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(!remove_own_decoy(&d, &path, spec).unwrap());
        assert!(path.exists());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!remove_own_decoy(&d, &path, spec).unwrap());
        assert!(path.is_dir());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn os_random_fills_every_byte_and_differs_per_call() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        os_random(&mut a).unwrap();
        os_random(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(a[..16].iter().any(|&x| x != 0) && a[16..].iter().any(|&x| x != 0), "{a:?}");
    }

    #[test]
    fn random_hex_has_the_requested_length_and_alphabet() {
        let t = random_hex(24);
        assert_eq!(t.len(), 48);
        assert!(t.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{t}");
    }

    #[test]
    fn registry_run_parsing() {
        let hive = "WINE REGISTRY Version 2\n\n[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1700000000\n#time=1\n\"Updater\"=\"C:\\\\evil.exe\"\n\n[Software\\\\Wine] 1\n\"x\"=\"y\"\n";
        let e = registry_run_entries(hive);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("Updater"));
        assert!(registry_run_entries("[Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run] 1\n\n").is_empty());
    }

    #[test]
    fn tokens_are_unique() {
        assert_ne!(random_token(), random_token());
        assert_eq!(random_token().len(), 32);
    }

    /// A fresh sandbox home and a folder "outside" it that stands for the user's real files.
    #[cfg(unix)]
    fn home_and_outside(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("zts-canary-{tag}-{}", random_token()));
        let (home, outside) = (root.join("home"), root.join("outside"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&outside).unwrap();
        (root, home, outside)
    }

    #[cfg(unix)]
    #[test]
    fn a_link_the_title_left_in_the_folders_of_a_decoy_is_never_followed() {
        // The Linux sandbox home is the title's to write: `.ssh -> ~/.ssh` made in one run must not let the next
        // launch write a decoy over the user's real key.
        let (root, home, outside) = home_and_outside("dirlink");
        fs::write(outside.join("id_ed25519"), b"REAL KEY").unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".ssh")).unwrap();
        let err = CanaryCatalog::standard().plant(&home, AppKind::Linux, "tok").unwrap_err();
        assert!(err.to_string().contains(".ssh"), "{err}");
        assert_eq!(fs::read(outside.join("id_ed25519")).unwrap(), b"REAL KEY");
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_or_special_file_in_a_decoys_place_refuses_the_plant_and_creates_nothing_behind_it() {
        for kind in ["dangling", "file-link", "fifo", "folder"] {
            let (root, home, outside) = home_and_outside("leaf");
            fs::create_dir_all(home.join(".aws")).unwrap();
            let at = home.join(".aws/credentials");
            match kind {
                "dangling" => std::os::unix::fs::symlink(outside.join("made"), &at).unwrap(),
                "file-link" => {
                    fs::write(outside.join("made"), b"REAL").unwrap();
                    std::os::unix::fs::symlink(outside.join("made"), &at).unwrap();
                }
                "fifo" => {
                    let c = std::ffi::CString::new(at.as_os_str().to_str().unwrap()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                }
                _ => fs::create_dir(&at).unwrap(),
            }
            assert!(CanaryCatalog::standard().plant(&home, AppKind::Linux, "tok").is_err(), "{kind}");
            match kind {
                "dangling" => assert!(!outside.join("made").exists(), "nothing created through the link"),
                "file-link" => assert_eq!(fs::read(outside.join("made")).unwrap(), b"REAL"),
                _ => {}
            }
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_in_a_decoys_place_that_is_not_ours_is_kept_as_it_is_and_still_watched() {
        let (root, home, outside) = home_and_outside("foreign");
        let cat = CanaryCatalog::standard();
        fs::write(home.join(".git-credentials"), b"the title's own data").unwrap();
        // A second name for a file elsewhere, holding exactly a decoy: one name of it must not be rewritten.
        fs::create_dir_all(home.join(".aws")).unwrap();
        let aws = cat.canaries.iter().find(|s| s.id == "aws").unwrap();
        fs::write(outside.join("linked"), decoy_body(aws, "old")).unwrap();
        fs::hard_link(outside.join("linked"), home.join(".aws/credentials")).unwrap();
        let planted = cat.plant(&home, AppKind::Linux, "tok").unwrap();
        assert_eq!(fs::read(home.join(".git-credentials")).unwrap(), b"the title's own data");
        assert_eq!(fs::read_to_string(outside.join("linked")).unwrap(), decoy_body(aws, "old"));
        for id in ["git-credentials", "aws"] {
            assert!(planted.iter().any(|c| c.id == id), "{id} is still watched");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn our_own_decoy_from_an_earlier_launch_is_replaced_with_the_new_token() {
        let (root, home, _) = home_and_outside("renew");
        let cat = CanaryCatalog::standard();
        cat.plant(&home, AppKind::Linux, "first").unwrap();
        cat.plant(&home, AppKind::Linux, "second").unwrap();
        let body = fs::read_to_string(home.join(".ssh/id_ed25519")).unwrap();
        assert!(body.contains("token=second") && !body.contains("token=first"), "{body}");
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn persistence_places_are_made_without_following_a_link() {
        for case in ["rc-dangling", "rc-link", "dir-link"] {
            let (root, home, outside) = home_and_outside("pers");
            match case {
                "rc-dangling" => std::os::unix::fs::symlink(outside.join("made"), home.join(".bashrc")).unwrap(),
                "rc-link" => {
                    fs::write(outside.join("made"), b"REAL").unwrap();
                    std::os::unix::fs::symlink(outside.join("made"), home.join(".bashrc")).unwrap();
                }
                _ => {
                    fs::create_dir_all(home.join(".config")).unwrap();
                    std::os::unix::fs::symlink(&outside, home.join(".config/autostart")).unwrap();
                }
            }
            assert!(CanaryCatalog::standard().prepare_persistence(&home, AppKind::Linux).is_err(), "{case}");
            match case {
                "rc-dangling" => assert!(!outside.join("made").exists()),
                "rc-link" => assert_eq!(fs::read(outside.join("made")).unwrap(), b"REAL"),
                _ => assert_eq!(fs::read_dir(&outside).unwrap().count(), 0),
            }
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_rc_file_the_title_wrote_is_kept() {
        let (root, home, _) = home_and_outside("rc");
        fs::write(home.join(".bashrc"), b"alias ll='ls -l'\n").unwrap();
        CanaryCatalog::standard().prepare_persistence(&home, AppKind::Linux).unwrap();
        assert_eq!(fs::read(home.join(".bashrc")).unwrap(), b"alias ll='ls -l'\n");
        assert!(home.join(".profile").is_file() && home.join(".config/autostart").is_dir());
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_managed_file_is_replaced_by_name_without_writing_through_a_link() {
        let (root, home, outside) = home_and_outside("managed");
        fs::write(outside.join("bashrc"), b"REAL").unwrap();
        std::os::unix::fs::symlink(outside.join("bashrc"), home.join(".asoundrc")).unwrap();
        replace_managed_file(&home, Path::new(".asoundrc"), b"pcm.!default fifo\n").unwrap();
        assert_eq!(fs::read(outside.join("bashrc")).unwrap(), b"REAL", "the link's target is untouched");
        let m = fs::symlink_metadata(home.join(".asoundrc")).unwrap();
        assert!(m.file_type().is_file(), "the link itself was replaced");
        assert_eq!(fs::read(home.join(".asoundrc")).unwrap(), b"pcm.!default fifo\n");
        // A link in the folders above is refused.
        std::os::unix::fs::symlink(&outside, home.join("sub")).unwrap();
        assert!(replace_managed_file(&home, Path::new("sub/x"), b"y").is_err());
        assert!(!outside.join("x").exists());
        fs::remove_dir_all(&root).unwrap();
    }
}
