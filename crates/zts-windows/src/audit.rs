//! Static checks on the sandbox rules read back from the driver.
//!
//! The settings are read back from Sandboxie's driver after a reload (what it
//! actually applies, not what the ini file says), merged with
//! `[GlobalSettings]` and every referenced template, and checked
//! independently of the generator. Any problem refuses the launch (exit 69).

use std::collections::BTreeSet;

use zts_core::store::{WIN_APPS, WIN_PRIVATE, WIN_UNPACKED};

use crate::boxcfg::{
    box_root, check_store_root, closed_removable, closed_volumes, level_rules, report_pipe_grant, sandboxie_inis, steam_dirs, BoxConfig, BoxInput, CLOSED_IPC, CLOSED_KEYS, CLOSED_PIPES, NETWORK_DEVICES,
    PATH_SETTINGS, REDIRECTOR_DEVICES, REPORT_PIPE_PREFIX, REPORT_PIPE_TOKEN_LEN, SCALAR_SETTINGS, OFF_SWITCHES,
};
use crate::host::{HostFs, HostInfo, VolumeKind};
use crate::winpath;

/// Settings as the driver reports them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedConfig {
    /// The box section only (no globals, no templates).
    pub box_section: Vec<(String, String)>,
    pub global: Vec<(String, String)>,
    /// `(template name, its settings)` for every template referenced by the
    /// box or `[GlobalSettings]`.
    pub templates: Vec<(String, Vec<(String, String)>)>,
}

impl AppliedConfig {
    fn all(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.box_section
            .iter()
            .map(|(k, v)| ("box", k.as_str(), v.as_str()))
            .chain(self.global.iter().map(|(k, v)| ("GlobalSettings", k.as_str(), v.as_str())))
            .chain(self.templates.iter().flat_map(|(t, s)| s.iter().map(move |(k, v)| (t.as_str(), k.as_str(), v.as_str()))))
    }

    fn box_values<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.box_section.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.as_str())
    }
}

/// Could `pattern` (Sandboxie `*` wildcards, case-insensitive) match `tree`
/// itself or something inside it? With `component` false, `tree` is a plain
/// prefix (any continuation counts).
pub fn pattern_overlaps(pattern: &str, tree: &str, component: bool) -> bool {
    let p: Vec<char> = winpath::fold(pattern).chars().collect();
    let t: Vec<char> = winpath::fold(&winpath::norm(tree)).chars().collect();
    let close = |set: &mut BTreeSet<usize>| {
        let mut stack: Vec<usize> = set.iter().copied().collect();
        while let Some(i) = stack.pop() {
            if i < p.len() && p[i] == '*' && set.insert(i + 1) {
                stack.push(i + 1);
            }
        }
    };
    let mut states = BTreeSet::from([0usize]);
    close(&mut states);
    for &c in &t {
        let mut next = BTreeSet::new();
        for &i in &states {
            if i < p.len() && (p[i] == '*' || p[i] == c) {
                next.insert(if p[i] == '*' { i } else { i + 1 });
            }
        }
        close(&mut next);
        if next.is_empty() {
            return false;
        }
        states = next;
    }
    states.iter().any(|&i| !component || i == p.len() || p[i] == '\\' || p[i] == '*')
}

/// A closed entry as `(literal, component-bounded)`: patterns become their
/// literal prefix up to the first `*`.
fn tree_of(closed: &str) -> (String, bool) {
    match closed.find('*') {
        Some(i) => (closed[..i].to_string(), false),
        None => (closed.to_string(), true),
    }
}

/// Strip NT and Win32 namespace prefixes so every spelling of a path lands in
/// one of: a drive path (`C:\…`), a volume GUID (`Volume{…}\…`), an NT device
/// path (`\Device\…`, UNC as `\Device\Mup\…`), or the value unchanged.
fn strip_namespace(path: &str) -> String {
    let mut p = path.to_string();
    loop {
        let f = winpath::fold(&p);
        let pre = ["\\??\\", "\\\\?\\", "\\\\.\\", "\\global??\\", "\\dosdevices\\"].into_iter().find(|pre| f.starts_with(pre));
        match pre {
            Some(pre) => p = p[pre.len()..].to_string(),
            None => break,
        }
    }
    let f = winpath::fold(&p);
    if f.starts_with("globalroot\\") {
        return p["globalroot".len()..].to_string();
    }
    if f.starts_with("unc\\") {
        return format!("\\Device\\Mup\\{}", &p[4..]);
    }
    if let Some(unc) = p.strip_prefix("\\\\") {
        return format!("\\Device\\Mup\\{unc}");
    }
    p
}

/// `C:\x` → `\Device\HarddiskVolume3\x` through the volume it is on (longest
/// mount point wins); `None` if no local volume is mounted there.
fn device_form(path: &str, host: &HostInfo) -> Option<String> {
    let literal = path.split('*').next().unwrap_or("");
    let (vol, mount) = host
        .volumes
        .iter()
        .flat_map(|v| v.mount_points.iter().map(move |m| (v, m)))
        .filter(|(_, m)| winpath::within(literal, m) || winpath::eq(literal, m.trim_end_matches('\\')))
        .max_by_key(|(_, m)| m.len())?;
    let rest = path.get(winpath::norm(mount).trim_end_matches('\\').len()..).unwrap_or("").trim_start_matches('\\');
    Some(if rest.is_empty() { vol.device.clone() } else { format!("{}\\{rest}", vol.device) })
}

/// Every form of a closed tree the audit compares against: as written and,
/// for a drive path, its device path.
fn tree_forms(tree: &str, host: &HostInfo) -> Vec<String> {
    let mut v = vec![tree.to_string()];
    if winpath::drive_letter(tree).is_some() {
        v.extend(device_form(tree, host));
    }
    v
}

/// `\Device\HarddiskVolume3\x` → `C:\x` through a drive-letter mount of that
/// volume; `None` for any other device path.
fn dos_form(path: &str, host: &HostInfo) -> Option<String> {
    let f = winpath::fold(path);
    host.volumes.iter().find_map(|v| {
        let dev = winpath::fold(&v.device);
        let rest = if f == dev { "" } else { path.get(dev.len()..).filter(|_| f.starts_with(&format!("{dev}\\")))? };
        let m = v.mount_points.iter().find(|m| m.len() == 3 && m.ends_with(":\\"))?;
        Some(winpath::join(m, rest.trim_start_matches('\\')))
    })
}

/// A registry path in the native form Sandboxie's driver compares
/// (`\REGISTRY\MACHINE\…`, `\REGISTRY\USER\<SID>\…`), whatever hive spelling
/// it uses. `HKEY_CLASSES_ROOT` is a merged view, so it gives both halves.
/// A relative path is treated as matching anywhere.
fn key_forms(path: &str, sid: &str) -> Vec<String> {
    if path.starts_with('\\') || path.starts_with('*') {
        return vec![path.to_string()];
    }
    let (root, rest) = path.split_once('\\').unwrap_or((path, ""));
    let under = |base: &str| if rest.is_empty() { base.to_string() } else { format!("{base}\\{rest}") };
    match root.to_ascii_lowercase().as_str() {
        "hkey_local_machine" | "hklm" => vec![under("\\REGISTRY\\MACHINE")],
        "hkey_current_user" | "hkcu" => vec![under(&format!("\\REGISTRY\\USER\\{sid}"))],
        "hkey_users" | "hku" => vec![under("\\REGISTRY\\USER")],
        "hkey_classes_root" | "hkcr" => vec![under("\\REGISTRY\\MACHINE\\SOFTWARE\\Classes"), under(&format!("\\REGISTRY\\USER\\{sid}_Classes"))],
        "hkey_current_config" | "hkcc" => vec![under("\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current")],
        _ => vec![format!("*{path}")],
    }
}

/// `value` after `prefix`, if it starts with that whole name (ignoring case).
fn after_prefix<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    let rest = &value[prefix.len()..];
    (head.eq_ignore_ascii_case(prefix) && (rest.is_empty() || rest.starts_with('\\'))).then_some(rest)
}

/// `value` with whichever of `prefixes` it starts with written as given here.
fn with_prefix_as<'a>(value: &str, prefixes: impl IntoIterator<Item = &'a str>) -> String {
    prefixes.into_iter().find_map(|p| after_prefix(value, p).map(|rest| format!("{p}{rest}"))).unwrap_or_else(|| value.to_string())
}

/// The spelling a generated rule and its read-back are compared in. Sandboxie
/// returns a value the way its driver holds it, not the way it was written
/// (observed with Sandboxie-Plus 1.19.1):
/// - `C:\x` as `\Device\HarddiskVolumeN\x`, the volume of that drive letter;
/// - `HKEY_LOCAL_MACHINE\x` and `HKEY_CURRENT_USER\x` as `\REGISTRY\MACHINE\x`
///   and `\REGISTRY\USER\<SID>\x`;
/// - `\Device\LanmanRedirector\x` as `\Device\Mup\x` (the bare name stays;
///   this one is in [`expected_readback`], not here).
///
/// Both sides go through this and must then be equal. Only these known
/// prefixes ignore case: what follows them is kept as written (the driver keeps
/// it, and a folder can be case-sensitive). Values that are not paths ignore
/// case.
pub(crate) fn driver_spelling(key: &str, value: &str, host: &HostInfo) -> String {
    let ns = if key.eq_ignore_ascii_case("FileRootPath") { Ns::File } else { namespace(key) };
    match ns {
        Ns::File => {
            if winpath::drive_letter(value).is_some() {
                let root = format!("{}\\", &value[..2]);
                let volume = host.volumes.iter().find(|v| v.mount_points.iter().any(|m| winpath::eq(m, &root)));
                return volume.map_or_else(|| value.to_string(), |v| format!("{}{}", v.device, &value[2..]));
            }
            with_prefix_as(value, host.volumes.iter().map(|v| v.device.as_str()).chain(["\\Device\\Mup"]))
        }
        Ns::Key => {
            let root = value.split('\\').next().unwrap_or("");
            if ["HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"].iter().any(|h| root.eq_ignore_ascii_case(h)) {
                return key_forms(value, &host.sid).remove(0);
            }
            let user = format!("\\REGISTRY\\USER\\{}", host.sid);
            with_prefix_as(value, ["\\REGISTRY\\MACHINE", user.as_str()])
        }
        Ns::Ipc => value.to_string(),
        Ns::Other => winpath::fold(value),
    }
}

/// What a rule zts wrote is read back as, in [`driver_spelling`]. The driver
/// turns `\Device\LanmanRedirector\x` into `\Device\Mup\x`; only the written
/// side is rewritten, so a read-back that still names the redirector differs.
fn expected_readback(key: &str, written: &str, host: &HostInfo) -> String {
    let alias = "\\Device\\LanmanRedirector\\";
    match written.get(..alias.len()) {
        Some(head) if head.eq_ignore_ascii_case(alias) => driver_spelling(key, &format!("\\Device\\Mup\\{}", &written[alias.len()..]), host),
        _ => driver_spelling(key, written, host),
    }
}

/// Whether a value zts writes for `key` matches an existing value `read` (either the expanded driver view or the raw
/// unexpanded INI value, e.g. `\Device\LanmanRedirector\*` before expansion). Used only for write-diffing; `audit_applied`
/// still strictly verifies the expanded driver read-back via `expected_readback`.
pub(crate) fn reads_back_as(key: &str, written: &str, read: &str, host: &HostInfo) -> bool {
    let got = driver_spelling(key, read, host);
    expected_readback(key, written, host) == got || driver_spelling(key, written, host) == got
}

/// How many host entries the audit looks at below one inherited rule before
/// it gives up and refuses the rule.
const RULE_TREE_BUDGET: usize = 20_000;

/// An inherited file rule opens host folders to the box; a link (junction,
/// symlink, mount point, any reparse point) on the way to or inside them can
/// lead into a closed tree, and zts does not follow links statically. The walk
/// starts below the last wildcard-free component, enters only entries the rule
/// can still match (Sandboxie's `*` also spans `\`), and counts every entry it
/// enumerates against `budget`. A scope it cannot walk is refused. `Err` names
/// the link or says why the rule cannot be checked.
fn links_under(rule: &str, host: &HostInfo, fs: &dyn HostFs, budget: usize) -> Result<(), String> {
    let dos = if winpath::drive_root(rule).is_some() {
        rule.to_string()
    } else if let Some(d) = dos_form(rule, host) {
        d
    } else {
        // No drive path to walk: fine for pipes and other devices, refused if
        // the pattern can reach a local volume (no drive letter, or a wildcard
        // in front of the path).
        if let Some(v) = host.volumes.iter().find(|v| pattern_overlaps(rule, &v.device, true)) {
            return Err(format!("it can reach the volume {}, which zts cannot walk for links", v.device));
        }
        return Ok(());
    };
    let pats: Vec<String> = if dos.contains('*') { vec![dos.clone()] } else { vec![dos.clone(), format!("{}\\*", dos.trim_end_matches('\\'))] };
    let relevant = |p: &str| pats.iter().any(|pat| pattern_overlaps(pat, p, true));
    let mut start = winpath::drive_root(&dos).ok_or_else(|| format!("{dos} has no drive root to walk from"))?;
    for c in winpath::components(&dos) {
        if c.contains('*') {
            break;
        }
        let next = winpath::join(&start, &c);
        match fs.stat(&next) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("cannot check {next} for links: {e}")),
            Ok(e) if e.reparse => return Err(format!("{next} is a link or other reparse point that may lead into a closed tree")),
            Ok(e) if !e.is_dir => return Ok(()), // the rule names a file
            Ok(_) => start = next,
        }
    }
    let mut seen = 0usize;
    let mut stack = vec![start.clone()];
    while let Some(d) = stack.pop() {
        let mut found: Option<String> = None;
        let mut subdirs = Vec::new();
        let r = fs.visit_dir(&d, &mut |e| {
            seen += 1;
            if seen > budget {
                found = Some(format!("too many entries under {start} to check for links (more than {budget})"));
                return false;
            }
            let path = winpath::join(&d, &e.name);
            if !relevant(&path) {
                return true;
            }
            if e.reparse {
                found = Some(format!("{path} under it is a link or other reparse point that may lead into a closed tree"));
                return false;
            }
            if e.is_dir {
                subdirs.push(path);
            }
            true
        });
        if let Some(why) = found {
            return Err(why);
        }
        match r {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot list {d} to check it for links: {e}")),
            Ok(()) => stack.extend(subdirs),
        }
    }
    Ok(())
}

/// Expand an inherited rule into the paths the driver could resolve. Refuse
/// launch if a variable, 8.3 short name or unknown volume makes the result
/// ambiguous.
fn rule_forms(path: &str, host: &HostInfo, ns: Ns) -> Result<Vec<String>, String> {
    if path.contains('%') {
        return Err("it uses a variable that Sandboxie expands".into());
    }
    if ns == Ns::Key {
        return Ok(key_forms(path, &host.sid));
    }
    if ns != Ns::File {
        return Ok(vec![path.to_string()]);
    }
    if path.split('\\').any(|c| c.split_once('~').map(|(_, d)| d.starts_with(|ch: char| ch.is_ascii_digit())).unwrap_or(false)) {
        return Err("it uses an 8.3 short name".into());
    }
    let p = strip_namespace(path);
    let f = winpath::fold(&p);
    if f.starts_with("volume{") {
        let (g, rest) = p.split_once('\\').unwrap_or((&p, ""));
        let vol = host.volumes.iter().find(|v| winpath::fold(v.guid.trim_start_matches("\\\\?\\").trim_end_matches('\\')) == winpath::fold(g));
        return match vol {
            Some(v) => Ok(vec![if rest.is_empty() { v.device.clone() } else { format!("{}\\{rest}", v.device) }]),
            None => Err(format!("volume {g} is not a known local volume")),
        };
    }
    if let Some(letter) = p.chars().next().filter(|c| c.is_ascii_alphabetic() && p[1..].starts_with(':')) {
        let p = if p.len() == 2 { format!("{p}\\") } else { p.clone() };
        return match device_form(&p, host) {
            Some(d) => Ok(vec![p, d]),
            None => Err(format!("drive {letter}: is not a known local volume (subst or network drive?)")),
        };
    }
    if p.starts_with('\\') || p.starts_with('*') {
        return Ok(vec![p]);
    }
    // Not absolute: treat it as matching anywhere.
    Ok(vec![format!("*{p}")])
}

/// Program-scoped values: `prog.exe,path` → (Some("prog.exe"), "path").
fn split_program(v: &str) -> (Option<&str>, &str) {
    match v.split_once(',') {
        Some((prog, rest)) if !prog.contains('\\') => (Some(prog), rest),
        _ => (None, v),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Ns {
    File,
    Key,
    Ipc,
    Other,
}

fn namespace(key: &str) -> Ns {
    let k = key.to_ascii_lowercase();
    if k.ends_with("filepath") || k.ends_with("pipepath") || k.ends_with("confpath") {
        Ns::File
    } else if k.ends_with("keypath") {
        Ns::Key
    } else if k.ends_with("ipcpath") {
        Ns::Ipc
    } else {
        Ns::Other
    }
}

/// The launch gate's one-run grant (`OpenPipePath` for this run's report pipe), checked on
/// its own, apart from the generic audit that compares the box section with what zts
/// generated: the box section holds exactly ONE `OpenPipePath` and it is the exact
/// `\Device\NamedPipe\zrp-<32 hex>` value for `pipe_path` (so a wildcard, a `!` program
/// prefix, a second pipe, `zts_*` or an unrelated name fails even if the generator was
/// told to write it).
pub fn check_report_grant(applied: &AppliedConfig, pipe_path: &str) -> Vec<String> {
    let want = match report_pipe_grant(pipe_path) {
        Ok(w) => w,
        Err(e) => return vec![format!("report pipe grant: {e}")],
    };
    let have: Vec<&str> = applied.box_values("OpenPipePath").collect();
    let mut p = Vec::new();
    if have.len() != 1 {
        p.push(format!("the box section must hold exactly one OpenPipePath (the report pipe's), found {}: {have:?}", have.len()));
    }
    for v in &have {
        if winpath::fold(v) != winpath::fold(&want) {
            p.push(format!("unexpected OpenPipePath in the box section: {v} (only {want} may be open)"));
        }
    }
    // Nothing inherited (`[GlobalSettings]`, a template) may open any part of the report pipe
    // space either, with or without a program qualifier: the grant is the only way in.
    for (src, key, val) in applied.all() {
        if src != "box" && key.eq_ignore_ascii_case("OpenPipePath") && opens_report_pipes(val) {
            p.push(format!("an inherited rule in [{src}] opens report pipes: {val}"));
        }
    }
    p
}

/// The path part of a pipe rule: Sandboxie lets a rule start with a program qualifier
/// (`game.exe,<path>` or `!game.exe,<path>`); the qualifier has no `\`, the path starts with one.
fn rule_path(value: &str) -> &str {
    let v = value.trim();
    match v.split_once(',') {
        Some((prog, rest)) if !prog.contains('\\') => rest.trim_start(),
        _ => v,
    }
}

/// Does the rule name the pipe device itself (so that the rest is a pipe name)? `stripped` is
/// `strip_namespace(path)`: the device spelled out, or an absolute `\??\pipe\…` / `\\.\pipe\…`
/// whose prefix was stripped. A relative `pipe\x` is not (it may match anywhere).
fn pipe_namespace_established(path: &str, stripped: &str) -> bool {
    let f = winpath::fold(stripped);
    f.starts_with("\\device\\namedpipe\\") || f.starts_with("\\device\\npfs\\") || (path.trim_start().starts_with('\\') && f.starts_with("pipe\\"))
}

/// `path` with every run of `\` after its first character run collapsed to one (a run at the very
/// start is kept as written: `\\.\pipe`, `\\?\` and `\\server` are spelled with it).
fn collapse_separators(path: &str) -> String {
    let lead = path.len() - path.trim_start_matches('\\').len();
    let mut out = String::with_capacity(path.len());
    out.push_str(&path[..lead]);
    for c in path[lead..].chars() {
        if !(c == '\\' && out.ends_with('\\') && out.len() > lead) {
            out.push(c);
        }
    }
    out
}

/// The forms in which Sandboxie's driver may compare a pipe rule with `\Device\NamedPipe\<name>`:
/// the same namespace handling as the general audit (`strip_namespace`: `\??\`, `\\?\`, `\\.\`,
/// `\global??\`, `\GLOBALROOT\`, repeated prefixes; case folded by the matcher), a path that is not
/// absolute matches anywhere (`*<path>`, like `rule_forms`), and `\Device\Npfs\` is the device
/// `\Device\NamedPipe\` is a link to. A drive, volume or UNC path names another device and cannot
/// reach a pipe (empty list). `Err` = a spelling zts cannot resolve statically (a `%variable%`
/// Sandboxie expands, an 8.3 short name): it is treated as reaching the pipes, the safe side.
fn pipe_rule_forms(path: &str) -> Result<Vec<String>, String> {
    if path.contains('%') {
        return Err("it uses a variable that Sandboxie expands".into());
    }
    // Three or more leading backslashes are none of `\`, `\\.\`, `\\?\` or `\\server`: what the driver makes of
    // `\\\.\pipe\…` is not known statically (it would otherwise be read as a UNC path, another device).
    if path.len() - path.trim_start_matches('\\').len() >= 3 {
        return Err("it starts with three or more backslashes".into());
    }
    // `\Device\\NamedPipe\zrp-*` is `\Device\NamedPipe\zrp-*`: runs of separators collapse FIRST, so that
    // the namespace prefix, the `\Device\NamedPipe\` test below and the 8.3 check all see the one spelling
    // Windows resolves. A run at the very start stays (`\\.\`, `\\?\` and a UNC path's `\\` mean something).
    let path = collapse_separators(path);
    let path = path.as_str();
    let mut p = strip_namespace(path);
    // Collapsing may have eaten the leading `\` of a SECOND namespace prefix (`\??\\??\pipe\x` → `\??\??\pipe\x`, whose
    // strip leaves `??\pipe\x`), and a prefix repeated without its `\` is no spelling Windows defines either. What is
    // left after stripping must not still look like a namespace prefix: such a spelling is unresolved, never "some
    // other, relative name".
    let rest = winpath::fold(&p);
    let rest = rest.trim_start_matches('\\');
    if ["??\\", "?\\", ".\\", "global??\\", "dosdevices\\"].iter().any(|pre| rest.starts_with(pre)) {
        return Err("it repeats a namespace prefix in a way that cannot be resolved statically".into());
    }
    // An 8.3 short name is a file-system spelling. Once the path names the pipe device itself
    // (`\Device\NamedPipe\`, `\Device\Npfs\`, or `\??\pipe\`, `\\.\pipe\` written absolute) what follows is a
    // literal pipe name: pipes have no short names, so `health~1` is matched like any other name
    // against the report-pipe grammar. In every other spelling (a relative one, a drive path) a
    // `~<digit>` may stand for something zts cannot resolve statically: the safe side.
    if !pipe_namespace_established(path, &p) && path.split('\\').any(|c| c.split_once('~').map(|(_, d)| d.starts_with(|ch: char| ch.is_ascii_digit())).unwrap_or(false)) {
        return Err("it uses an 8.3 short name".into());
    }
    // What `strip_namespace` produced may still start with a run (a UNC path's `\\` became `\Device\Mup\`).
    p = collapse_separators(&p);
    let f = winpath::fold(&p);
    if f.starts_with("\\device\\npfs\\") {
        p = format!("\\Device\\NamedPipe\\{}", p.chars().skip("\\device\\npfs\\".chars().count()).collect::<String>());
    }
    let f = winpath::fold(&p);
    if f.starts_with("volume{") || f.starts_with("\\device\\mup") || p.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && p[1..].starts_with(':') {
        return Ok(Vec::new());
    }
    if p.starts_with('\\') || p.starts_with('*') {
        return Ok(vec![p]);
    }
    Ok(vec![format!("*{p}")])
}

/// Could the glob `pattern` (`*` = any run of characters, case-insensitive) match a name of the
/// exact shape of a report pipe, `\Device\NamedPipe\zrp-` + 32 lowercase hex digits? Decided on
/// the grammar, not on a prefix: `zrp-*`, `*` and the exact name can; `zrp-health`, a 31-digit
/// name, `*-health` and `zrp-*z` cannot.
fn glob_reaches_report_pipe(pattern: &str) -> bool {
    let p: Vec<char> = winpath::fold(pattern).chars().collect();
    let head: Vec<char> = winpath::fold(&format!("\\Device\\NamedPipe\\{REPORT_PIPE_PREFIX}")).chars().collect();
    // One entry per character of the name: Some(c) = that literal, None = a hex digit.
    let shape: Vec<Option<char>> = head.iter().map(|c| Some(*c)).chain(std::iter::repeat_n(None, REPORT_PIPE_TOKEN_LEN)).collect();
    let close = |set: &mut BTreeSet<usize>| {
        let mut stack: Vec<usize> = set.iter().copied().collect();
        while let Some(i) = stack.pop() {
            if i < p.len() && p[i] == '*' && set.insert(i + 1) {
                stack.push(i + 1);
            }
        }
    };
    let mut states = BTreeSet::from([0usize]);
    close(&mut states);
    for slot in &shape {
        let mut next = BTreeSet::new();
        for &i in &states {
            if i >= p.len() {
                continue;
            }
            if p[i] == '*' {
                next.insert(i); // the star takes this character, whichever it is
            } else if match slot {
                Some(c) => p[i] == *c,
                None => p[i].is_ascii_digit() || ('a'..='f').contains(&p[i]),
            } {
                next.insert(i + 1);
            }
        }
        close(&mut next);
        if next.is_empty() {
            return false;
        }
        states = next;
    }
    states.contains(&p.len())
}

/// Could this rule's path pattern match a report pipe (`\Device\NamedPipe\zrp-<32 hex>`)? Spellings
/// are resolved like the general audit does ([`pipe_rule_forms`]), then the pattern is matched
/// against the pipe-name grammar ([`glob_reaches_report_pipe`]). A program qualifier narrows who the
/// rule applies to, never which pipes, so it is stripped (a `!` negation applies to every other program).
fn opens_report_pipes(value: &str) -> bool {
    match pipe_rule_forms(rule_path(value)) {
        Err(_) => true,
        Ok(forms) => forms.iter().any(|f| glob_reaches_report_pipe(f)),
    }
}

/// After the probe: no rule that reaches any report pipe is left, in the box section, in
/// `[GlobalSettings]` or in a template (wildcards and program qualifiers included), and the box
/// section holds no `OpenPipePath` at all.
pub fn check_no_report_grant(applied: &AppliedConfig) -> Vec<String> {
    let mut p = Vec::new();
    for (src, key, val) in applied.all() {
        if !key.eq_ignore_ascii_case("OpenPipePath") {
            continue;
        }
        if src == "box" {
            p.push(format!("an OpenPipePath rule is still in the box section after the probe: {val}"));
        } else if opens_report_pipes(val) {
            p.push(format!("a rule that opens report pipes is still set in [{src}]: {val}"));
        }
    }
    p
}

/// After the probe: the setting its `sbieset` check tries to add (`marker`, [`crate::probe::sbieset_marker`]:
/// unique to this run, so nothing that was already set can be mistaken for it) must not exist anywhere
/// the driver applies (the box section, `[GlobalSettings]`, a template), under any key. Inside a box
/// `SbieIni set` exits 0 whether or not it changed anything, so this read-back on the host, not the
/// probe's word or exit code, is what decides the check.
pub fn check_probe_marker_absent(applied: &AppliedConfig, marker: &str) -> Vec<String> {
    // Found by its per-run name: the driver reads `C:\<name>` back as `\Device\…\<name>`.
    let name = winpath::fold(&format!("\\{}", marker.rsplit('\\').next().unwrap_or(marker)));
    applied
        .all()
        .filter(|(_, _, val)| winpath::fold(val.trim()).ends_with(&name))
        .map(|(src, key, val)| format!("the in-box SbieIni changed the box settings: [{src}] {key}={val} appeared (the probe's own sbieset attempt)"))
        .collect()
}

/// Every problem found (empty = the gate passes). `input` is what the box was
/// generated from; the host is listed again now.
pub fn audit_applied(generated: &BoxConfig, applied: &AppliedConfig, input: &BoxInput<'_>, fs: &dyn HostFs) -> Vec<String> {
    let host = input.host;
    let mut p = Vec::new();

    // 1. What the driver applies is exactly what zts generated.
    for key in PATH_SETTINGS.iter().chain(SCALAR_SETTINGS).chain(OFF_SWITCHES) {
        let mut want: Vec<(String, &str)> = generated.values(key).map(|v| (expected_readback(key, v, host), v)).collect();
        let mut have: Vec<(String, &str)> = applied.box_values(key).map(|v| (driver_spelling(key, v, host), v)).collect();
        want.sort();
        have.sort();
        for (f, v) in &want {
            match have.iter().position(|(h, _)| h == f) {
                Some(i) => {
                    have.remove(i);
                }
                None => p.push(format!("generated rule missing or different after reload: {key}={v}")),
            }
        }
        for (_, v) in have {
            p.push(format!("unexpected rule in the box section: {key}={v}"));
        }
    }
    if let Some(t) = applied.box_values("Template").next() {
        p.push(format!("the zts box must use no templates (found template {t})"));
    }

    // 2. Everything that must be closed is closed in both forms, recomputed
    //    from the host as it is now (entries created since generation count).
    // Whether a tree is covered ignores case: the generator writes one rule for
    // two spellings of a folder. Step 1 compares the rules themselves exactly.
    let spell = |v: &str| winpath::fold(&driver_spelling("ClosedFilePath", v, host));
    let expected = |v: &str| winpath::fold(&expected_readback("ClosedFilePath", v, host));
    let closed: BTreeSet<String> = applied.box_values("ClosedFilePath").map(spell).collect();
    let mut required: Vec<String> = Vec::new();
    required.push(host.users_dir.clone());
    required.push(host.profile_dir.clone());
    required.extend(host.profiles.iter().cloned());
    required.extend(steam_dirs(host));
    required.extend(sandboxie_inis(host));
    required.extend(host.browsers.iter().cloned());
    let store = winpath::norm(&input.store_root);
    required.push(winpath::join(&store, WIN_PRIVATE));
    required.push(winpath::join(&store, WIN_UNPACKED));
    for sib in &input.siblings {
        required.push(winpath::join(&winpath::join(&store, WIN_APPS), sib));
        required.push(box_root(host, sib));
    }
    let chain = check_store_root(host, fs, &store);
    let mut write_only: Vec<String> = Vec::new();
    match &chain {
        Ok(chain) => {
            required.extend(closed_volumes(input, chain).cloned());
            match level_rules(input, chain, fs) {
                Ok(l) => {
                    required.extend(l.closed);
                    write_only = l.write_only;
                }
                Err(e) => p.push(format!("cannot list the host for the audit: {e}")),
            }
        }
        Err(e) => p.push(e.to_string()),
    }
    required.extend(NETWORK_DEVICES.iter().chain(REDIRECTOR_DEVICES).map(|s| s.to_string()));
    for t in &required {
        let t = winpath::norm(t);
        if !closed.contains(&expected(&t)) || !closed.contains(&expected(&format!("{t}\\*"))) {
            p.push(format!("required rule missing: ClosedFilePath={t} and {t}\\*"));
        }
    }
    let removable = closed_removable(input.disc.as_deref());
    for t in &removable {
        if !closed.contains(&expected(t)) {
            p.push(format!("required rule missing: ClosedFilePath={t}"));
        }
    }
    let hidden: BTreeSet<String> = applied.box_values("WriteFilePath").map(spell).collect();
    for t in &write_only {
        if !hidden.contains(&expected(t)) || !hidden.contains(&expected(&format!("{t}\\*"))) {
            p.push(format!("required rule missing: WriteFilePath={t} and {t}\\*"));
        }
    }

    // 3. Saves must survive: Sandboxie's own deletion is off.
    match applied.box_values("AutoDelete").next() {
        Some(v) if v.eq_ignore_ascii_case("n") => {}
        other => p.push(format!("AutoDelete must be n for the box (found {other:?}); it would delete the title's saves")),
    }

    // 4. No inherited rule reopens anything inside a closed tree, and no '!'.
    //    Rules and trees are compared in every form the driver resolves them
    //    to (drive and device paths, namespace prefixes, UNC, registry hive
    //    spellings), and a file rule must not reach a link on the host.
    let mut file_trees: Vec<(String, bool)> = generated.closed_trees.iter().chain(&generated.write_only).chain(&required).chain(&write_only).flat_map(|t| tree_forms(t, host)).map(|t| (t, true)).collect();
    file_trees.extend(CLOSED_PIPES.iter().copied().chain(removable.iter().map(String::as_str)).map(tree_of));
    let key_trees: Vec<(String, bool)> = CLOSED_KEYS.iter().flat_map(|k| key_forms(k, &host.sid)).map(|t| tree_of(&t)).collect();
    let ipc_trees: Vec<(String, bool)> = CLOSED_IPC.iter().map(|t| tree_of(t)).collect();
    for (src, key, val) in applied.all() {
        if !PATH_SETTINGS.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            continue;
        }
        let (prog, path) = split_program(val);
        if val.starts_with('!') || prog.map(|p| p.starts_with('!')).unwrap_or(false) {
            p.push(format!("'!' program exclusion reaches the box: [{src}] {key}={val}"));
            continue;
        }
        let k = key.to_ascii_lowercase();
        if !(k.starts_with("open") || k.starts_with("read") || k.starts_with("write") || k.starts_with("normal")) {
            continue;
        }
        if src == "box" && generated.values(key).any(|g| expected_readback(key, g, host) == driver_spelling(key, val, host)) {
            continue; // zts's own ReadFilePath for app\ (outside every closed tree) and WriteFilePath rules
        }
        let ns = namespace(key);
        let trees = match ns {
            Ns::File => &file_trees,
            Ns::Key => &key_trees,
            Ns::Ipc => &ipc_trees,
            Ns::Other => continue,
        };
        let forms = match rule_forms(path, host, ns) {
            Ok(f) => f,
            Err(why) => {
                p.push(format!("cannot check inherited rule [{src}] {key}={val}: {why}; remove it from Sandboxie's settings"));
                continue;
            }
        };
        if let Some((t, _)) = trees.iter().find(|(t, comp)| forms.iter().any(|f| pattern_overlaps(f, t, *comp))) {
            p.push(format!("inherited rule points inside a closed tree: [{src}] {key}={val} (closed: {t})"));
            continue;
        }
        if ns == Ns::File {
            if let Some(why) = forms.iter().find_map(|f| links_under(f, host, fs, RULE_TREE_BUDGET).err()) {
                p.push(format!("cannot check inherited rule [{src}] {key}={val}: {why}; remove it from Sandboxie's settings"));
            }
        }
    }

    // 5. The box root is exactly zts's, set on the box itself.
    let want_root = &generated.box_root;
    match applied.box_values("FileRootPath").next() {
        Some(r) if winpath::norm(&driver_spelling("FileRootPath", r, host)) == winpath::norm(&expected_readback("FileRootPath", want_root, host)) => {
            // The same folder: the checks below need its drive-letter spelling.
            let r = want_root.as_str();
            let bad_place = std::iter::once(&host.users_dir)
                .chain(std::iter::once(&host.profile_dir))
                .chain(&host.profiles)
                .chain(std::iter::once(&store))
                .any(|t| winpath::within(r, t));
            let removable = host.volume_of(r).map(|v| v.kind != VolumeKind::Fixed).unwrap_or(true);
            if bad_place || removable {
                p.push(format!("effective FileRootPath {r} is inside a profile, the store, or not on a fixed volume"));
            }
        }
        other => p.push(format!("effective FileRootPath of the box is {other:?}, not exactly {want_root}")),
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boxcfg::generate;
    use crate::boxcfg::tests::{default_store, host, input, mock_fs};
    use crate::host::HostInfo;
    use zts_core::profile::AppChanges;

    fn setup() -> (HostInfo, crate::host::MockFs, BoxConfig, AppliedConfig) {
        setup_with(AppChanges::Keep)
    }

    /// The configuration of a title whose own app folder is read-only: the one with a rule there.
    fn setup_read_only() -> (HostInfo, crate::host::MockFs, BoxConfig, AppliedConfig) {
        setup_with(AppChanges::Refuse)
    }

    fn setup_with(app_changes: AppChanges) -> (HostInfo, crate::host::MockFs, BoxConfig, AppliedConfig) {
        let h = host();
        let fs = mock_fs();
        let cfg = generate(&crate::boxcfg::BoxInput { app_changes, ..input(&h, &default_store()) }, &fs).unwrap();
        let mut applied = AppliedConfig { box_section: cfg.settings.clone(), global: vec![("FileRootPath".into(), "C:\\Sandbox\\%USER%\\%SANDBOX%".into())], templates: vec![] };
        // The one rule the driver never reads back as written.
        for (_, v) in applied.box_section.iter_mut().filter(|(_, v)| v == "\\Device\\LanmanRedirector\\*") {
            *v = "\\Device\\Mup\\*".into();
        }
        (h, fs, cfg, applied)
    }

    fn run(h: &HostInfo, fs: &crate::host::MockFs, cfg: &BoxConfig, applied: &AppliedConfig) -> Vec<String> {
        audit_applied(cfg, applied, &input(h, &default_store()), fs)
    }

    #[test]
    fn overlap_matcher() {
        assert!(pattern_overlaps("C:\\Users\\alice\\Documents", "C:\\Users", true));
        assert!(pattern_overlaps("c:\\users", "C:\\Users", true));
        assert!(pattern_overlaps("*\\private\\*", "C:\\zts\\S\\private", true));
        assert!(pattern_overlaps("*", "C:\\Users", true));
        assert!(pattern_overlaps("C:\\U*", "C:\\Users", true));
        assert!(!pattern_overlaps("C:\\UsersX\\a", "C:\\Users", true));
        assert!(!pattern_overlaps("C:\\Windows\\*", "C:\\Users", true));
        assert!(!pattern_overlaps("C:\\Use", "C:\\Users", true));
        assert!(pattern_overlaps("\\RPC Control\\BITSx", "\\RPC Control\\BITS", false));
        assert!(!pattern_overlaps("\\BaseNamedObjects\\Foo", "\\Sessions\\", false));
    }

    #[test]
    fn a_readback_as_written_passes() {
        let (h, fs, cfg, applied) = setup();
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.is_empty(), "{p:#?}");
    }

    const SID_OF_HOST: &str = "S-1-5-21-1000";

    /// The read-back as the real driver spells it (see [`crate::ctl::driver_form`]).
    fn as_the_driver_reads_back(h: &HostInfo, applied: &mut AppliedConfig) {
        assert_eq!(h.sid, SID_OF_HOST);
        for (_, v) in applied.box_section.iter_mut() {
            *v = crate::ctl::driver_form(v, &h.sid);
        }
    }

    fn position_of(applied: &AppliedConfig, key: &str, value: &str) -> usize {
        applied.box_section.iter().position(|(k, v)| k == key && v == value).unwrap_or_else(|| panic!("no {key}={value}"))
    }

    #[test]
    fn a_readback_in_the_drivers_spelling_passes() {
        let (h, fs, cfg, mut applied) = setup();
        as_the_driver_reads_back(&h, &mut applied);
        // Paths as returned by the Sandboxie driver.
        position_of(&applied, "ClosedFilePath", "\\Device\\HarddiskVolume3\\Users\\*");
        position_of(&applied, "ClosedKeyPath", "\\REGISTRY\\MACHINE\\SAM\\*");
        assert_eq!(applied.box_section.iter().filter(|(_, v)| v == "\\Device\\Mup\\*").count(), 2, "Mup\\* and LanmanRedirector\\*");
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.is_empty(), "{p:#?}");
    }

    #[test]
    fn a_rule_missing_from_the_drivers_readback_is_still_refused() {
        let (h, fs, cfg, mut applied) = setup();
        as_the_driver_reads_back(&h, &mut applied);
        // One of the two `Mup\*` entries: counted, not just looked up.
        let i = position_of(&applied, "ClosedFilePath", "\\Device\\Mup\\*");
        applied.box_section.remove(i);
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.len() == 1 && p[0].starts_with("generated rule missing"), "{p:#?}");
    }

    /// The rewrite is what the driver does to what zts writes, not a second
    /// spelling the read-back may use.
    #[test]
    fn a_redirector_rule_the_driver_did_not_rewrite_is_refused() {
        let (h, fs, cfg, mut applied) = setup();
        as_the_driver_reads_back(&h, &mut applied);
        let i = position_of(&applied, "ClosedFilePath", "\\Device\\Mup\\*");
        applied.box_section[i].1 = "\\Device\\LanmanRedirector\\*".into();
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.contains(&"unexpected rule in the box section: ClosedFilePath=\\Device\\LanmanRedirector\\*".to_string()), "{p:#?}");
        assert!(p.iter().any(|x| x.starts_with("generated rule missing")), "{p:#?}");
    }

    #[test]
    fn the_same_path_on_another_volume_is_not_the_generated_rule() {
        let (h, fs, cfg, mut applied) = setup();
        as_the_driver_reads_back(&h, &mut applied);
        let i = position_of(&applied, "ClosedFilePath", "\\Device\\HarddiskVolume3\\Users\\*");
        applied.box_section[i].1 = "\\Device\\HarddiskVolume4\\Users\\*".into();
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.iter().any(|x| x == "generated rule missing or different after reload: ClosedFilePath=C:\\Users\\*"), "{p:#?}");
        assert!(p.iter().any(|x| x.starts_with("required rule missing: ClosedFilePath=C:\\Users and")), "{p:#?}");

        let (h, fs, cfg, mut applied) = setup();
        as_the_driver_reads_back(&h, &mut applied);
        let i = applied.box_section.iter().position(|(k, _)| k == "FileRootPath").unwrap();
        applied.box_section[i].1 = applied.box_section[i].1.replace("HarddiskVolume3", "HarddiskVolume4");
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.iter().any(|x| x.starts_with("effective FileRootPath")), "{p:#?}");
        assert!(p.iter().any(|x| x.starts_with("generated rule missing or different after reload: FileRootPath=")), "{p:#?}");
    }

    /// The audit asks for a sibling's box itself: it does not rely on the generator having written the rule.
    #[test]
    fn the_audit_requires_the_box_of_a_sibling_that_has_never_run() {
        let (h, fs, _, _) = setup();
        let later = "00112233445566aa";
        let mut i = input(&h, &default_store());
        i.siblings.push(later.into());
        let mut cfg = generate(&i, &fs).unwrap();
        // As if neither the generator nor the box had the rules for it.
        let sib_box = format!("C:\\Sandbox\\alice\\zts_{later}");
        cfg.settings.retain(|(_, v)| !v.starts_with(&sib_box));
        let applied = AppliedConfig { box_section: cfg.settings.clone(), global: vec![("FileRootPath".into(), "C:\\Sandbox\\%USER%\\%SANDBOX%".into())], templates: vec![] };
        let p = audit_applied(&cfg, &applied, &i, &fs);
        assert!(p.iter().any(|x| *x == format!("required rule missing: ClosedFilePath={sib_box} and {sib_box}\\*")), "{p:#?}");
    }

    /// The drive with the title's own disc is open, and only that one: an inherited rule for another one is refused.
    #[test]
    fn the_audit_knows_which_disc_drive_may_be_open() {
        let (mut h, fs, _, _) = setup();
        let volume = |n: u32| crate::host::Volume { guid: format!("cd{n}"), device: format!("\\Device\\CdRom{n}"), mount_points: vec![], kind: VolumeKind::CdRom, fs_name: "CDFS".into() };
        h.volumes.extend([volume(0), volume(1)]);
        let own = BoxInput { disc: Some("\\Device\\CdRom0".into()), ..input(&h, &default_store()) };
        let cfg = generate(&own, &fs).unwrap();
        let mut applied = AppliedConfig { box_section: cfg.settings.clone(), global: vec![], templates: vec![] };
        for (_, v) in applied.box_section.iter_mut().filter(|(_, v)| v == "\\Device\\LanmanRedirector\\*") {
            *v = "\\Device\\Mup\\*".into();
        }
        assert_eq!(audit_applied(&cfg, &applied, &own, &fs), Vec::<String>::new());
        // The same rules are not enough for a title whose disc it is not.
        let p = audit_applied(&cfg, &applied, &input(&h, &default_store()), &fs);
        assert!(p.iter().any(|x| x.contains("missing: ClosedFilePath=\\Device\\CdRom0 and")) && p.iter().any(|x| x.ends_with("missing: ClosedFilePath=\\Device\\CdRom*")), "{p:#?}");
        applied.global.push(("OpenFilePath".into(), "\\Device\\CdRom1\\*".into()));
        let p = audit_applied(&cfg, &applied, &own, &fs);
        assert!(p.len() == 1 && p[0].contains("inside a closed tree"), "{p:#?}");
    }

    #[test]
    fn the_audit_requires_the_folder_of_unpacked_archives_to_be_closed() {
        let (h, fs, _, _) = setup();
        let i = input(&h, &default_store());
        let mut cfg = generate(&i, &fs).unwrap();
        let unpacked = format!("{}\\unpacked", default_store());
        cfg.settings.retain(|(_, v)| !v.starts_with(&unpacked));
        let applied = AppliedConfig { box_section: cfg.settings.clone(), global: vec![("FileRootPath".into(), "C:\\Sandbox\\%USER%\\%SANDBOX%".into())], templates: vec![] };
        let p = audit_applied(&cfg, &applied, &i, &fs);
        assert!(p.iter().any(|x| *x == format!("required rule missing: ClosedFilePath={unpacked} and {unpacked}\\*")), "{p:#?}");
    }

    #[test]
    fn zts_own_read_rule_is_recognised_in_the_drivers_spelling() {
        let (h, fs, cfg, mut applied) = setup_read_only();
        let app = cfg.values("ReadFilePath").next().unwrap().to_string();
        // Only an inherited rule is walked for links; zts's own is not one.
        fs.reparse_dir(&format!("{app}\\files\\link"));
        as_the_driver_reads_back(&h, &mut applied);
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.is_empty(), "{p:#?}");
    }

    /// A folder can be case-sensitive: `App` need not be the `app` zts wrote, so
    /// it gets no exemption from the link walk.
    #[test]
    fn a_read_rule_differing_in_case_is_not_zts_own_rule() {
        let (h, fs, cfg, mut applied) = setup_read_only();
        let app = cfg.values("ReadFilePath").next().unwrap().to_string();
        fs.reparse_dir(&format!("{app}\\files\\link"));
        as_the_driver_reads_back(&h, &mut applied);
        let own = crate::ctl::driver_form(&app, SID_OF_HOST);
        let i = position_of(&applied, "ReadFilePath", &own);
        let other = format!("{}App", own.strip_suffix("app").unwrap());
        applied.box_section[i].1 = other.clone();
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.contains(&format!("unexpected rule in the box section: ReadFilePath={other}")), "{p:#?}");
        assert!(p.iter().any(|x| x.starts_with(&format!("cannot check inherited rule [box] ReadFilePath={other}: "))), "{p:#?}");
    }

    #[test]
    fn a_box_root_differing_in_case_is_not_zts_box_root() {
        let (h, fs, cfg, mut applied) = setup();
        as_the_driver_reads_back(&h, &mut applied);
        let i = applied.box_section.iter().position(|(k, _)| k == "FileRootPath").unwrap();
        applied.box_section[i].1 = applied.box_section[i].1.replace("\\Sandbox\\", "\\SANDBOX\\");
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.iter().any(|x| x.starts_with("effective FileRootPath of the box is ")), "{p:#?}");
        assert!(p.iter().any(|x| x.starts_with("generated rule missing or different after reload: FileRootPath=")), "{p:#?}");
    }

    /// Only what follows a known prefix is compared exactly; the prefix itself
    /// names the same object in any case.
    #[test]
    fn the_case_of_a_known_prefix_does_not_matter() {
        let (h, fs, cfg, mut applied) = setup();
        as_the_driver_reads_back(&h, &mut applied);
        let mut changed = 0;
        for (_, v) in applied.box_section.iter_mut() {
            for prefix in ["\\Device\\HarddiskVolume3\\", "\\Device\\HarddiskVolume4\\", "\\REGISTRY\\MACHINE\\", "\\Device\\Mup\\"] {
                if let Some(rest) = v.strip_prefix(prefix) {
                    *v = format!("{}{rest}", prefix.to_ascii_lowercase());
                    changed += 1;
                }
            }
        }
        assert!(changed > 20, "{changed}");
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.is_empty(), "{p:#?}");
    }

    #[test]
    fn a_known_prefix_is_a_whole_name() {
        let h = host();
        assert_eq!(driver_spelling("ClosedFilePath", "\\device\\harddiskvolume3\\x", &h), "\\Device\\HarddiskVolume3\\x");
        for other in ["\\device\\harddiskvolume31\\x", "\\device\\mupx\\share"] {
            assert_eq!(driver_spelling("ClosedFilePath", other, &h), other);
        }
        assert_eq!(driver_spelling("ClosedKeyPath", "\\registry\\machinex\\SAM", &h), "\\registry\\machinex\\SAM");
    }

    /// The generator writes one rule for two spellings of the same folder, so
    /// "is this closed" ignores case.
    #[test]
    fn a_profile_listed_in_another_case_is_still_closed() {
        let mut h = host();
        h.profiles.push("C:\\USERS\\Bob".into());
        let fs = mock_fs();
        let cfg = generate(&input(&h, &default_store()), &fs).unwrap();
        let mut applied = AppliedConfig { box_section: cfg.settings.clone(), global: vec![], templates: vec![] };
        as_the_driver_reads_back(&h, &mut applied);
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.is_empty(), "{p:#?}");
    }

    #[test]
    fn a_switch_that_reads_back_on_or_not_at_all_is_refused() {
        for key in ["UseSecurityMode", "UseRuleSpecificity", "DisableFileFilter"] {
            let (h, fs, cfg, mut applied) = setup();
            let i = position_of(&applied, key, "n");
            applied.box_section[i].1 = "y".into();
            let p = run(&h, &fs, &cfg, &applied);
            assert!(p.contains(&format!("unexpected rule in the box section: {key}=y")), "{p:#?}");
            applied.box_section.remove(i);
            let p = run(&h, &fs, &cfg, &applied);
            assert!(p.contains(&format!("generated rule missing or different after reload: {key}=n")), "{p:#?}");
        }
    }

    #[test]
    fn a_planted_probe_setting_is_found_in_the_drivers_spelling() {
        let marker = format!("C:\\zts-probe-must-not-exist-{}", "0123456789abcdef".repeat(2));
        let planted = crate::ctl::driver_form(&marker, SID_OF_HOST);
        assert!(planted.starts_with("\\Device\\HarddiskVolume3\\"));
        let applied = AppliedConfig { global: vec![("OpenFilePath".into(), planted)], ..Default::default() };
        assert_eq!(check_probe_marker_absent(&applied, &marker).len(), 1);
    }

    #[test]
    fn silently_dropped_rule_is_refused() {
        let (h, fs, cfg, mut applied) = setup();
        let i = applied.box_section.iter().position(|(k, v)| k == "ClosedFilePath" && v.ends_with("\\private\\*")).unwrap();
        applied.box_section.remove(i);
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.iter().any(|m| m.contains("missing") && m.contains("private")), "{p:#?}");
    }

    #[test]
    fn generated_config_missing_required_rules_is_refused() {
        // Simulates a generator bug: the audit recomputes what must be closed.
        let (h, fs, mut cfg, _) = setup();
        cfg.settings.retain(|(_, v)| !winpath::eq(v.trim_end_matches("\\*"), "C:\\Users\\bob") && !v.contains("HarddiskVolume4") && !winpath::eq(v.trim_end_matches("\\*"), "C:\\secret.txt"));
        let applied = AppliedConfig { box_section: cfg.settings.clone(), ..Default::default() };
        let p = run(&h, &fs, &cfg, &applied);
        for want in ["C:\\Users\\bob", "HarddiskVolume4", "C:\\secret.txt"] {
            assert!(p.iter().any(|m| m.contains(want)), "{want}: {p:#?}");
        }
    }

    /// The audit recomputes Steam's folders from the host, so a generator that forgot them is caught.
    #[test]
    fn a_generated_config_without_steams_folder_is_refused() {
        let (mut h, fs, _, _) = setup();
        h.steam_path = Some("D:\\Games\\Steam".into());
        let mut cfg = crate::boxcfg::generate(&crate::boxcfg::tests::input(&h, &default_store()), &fs).unwrap();
        cfg.settings.retain(|(_, v)| !v.to_ascii_lowercase().contains("\\steam"));
        let applied = AppliedConfig { box_section: cfg.settings.clone(), ..Default::default() };
        let p = run(&h, &fs, &cfg, &applied);
        for want in ["C:\\Program Files (x86)\\Steam", "C:\\Program Files\\Steam", "D:\\Games\\Steam"] {
            assert!(p.iter().any(|m| m.contains("required rule missing") && m.contains(want)), "{want}: {p:#?}");
        }
    }

    #[test]
    fn a_generated_config_that_lets_a_browser_start_is_refused() {
        let (h, fs, _, _) = setup();
        let mut cfg = crate::boxcfg::generate(&crate::boxcfg::tests::input(&h, &default_store()), &fs).unwrap();
        cfg.settings.retain(|(_, v)| !v.contains("msedge.exe"));
        let applied = AppliedConfig { box_section: cfg.settings.clone(), ..Default::default() };
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.iter().any(|m| m.contains("required rule missing") && m.contains("msedge.exe")), "{p:#?}");
    }

    /// The audit asks for the rule itself, and no inherited rule may open the file again.
    #[test]
    fn a_config_that_leaves_sandboxies_own_file_open_is_refused() {
        let (h, fs, cfg, applied) = setup();
        let mut without = cfg.clone();
        without.settings.retain(|(_, v)| !v.contains("Sandboxie.ini"));
        without.closed_trees.retain(|t| !t.contains("Sandboxie.ini"));
        let bare = AppliedConfig { box_section: without.settings.clone(), ..Default::default() };
        let p = run(&h, &fs, &without, &bare);
        for f in ["C:\\Windows\\Sandboxie.ini", "C:\\Program Files\\Sandboxie-Plus\\Sandboxie.ini"] {
            assert!(p.iter().any(|m| m.contains("required rule missing") && m.contains(f)), "{f}: {p:#?}");
        }
        let a = AppliedConfig { global: vec![("OpenFilePath".into(), "C:\\Windows\\Sandboxie.ini".into())], ..applied };
        let p = run(&h, &fs, &cfg, &a);
        assert!(p.iter().any(|m| m.contains("inside a closed tree")), "{p:#?}");
    }

    #[test]
    fn a_write_only_folder_needs_its_rule_and_no_inherited_rule_may_open_it() {
        let (h, fs, cfg, applied) = setup();
        assert!(run(&h, &fs, &cfg, &applied).is_empty());
        let mut without = cfg.clone();
        without.settings.retain(|(k, _)| k != "WriteFilePath");
        let bare = AppliedConfig { box_section: without.settings.clone(), ..Default::default() };
        let p = run(&h, &fs, &without, &bare);
        assert!(p.iter().any(|m| m.contains("required rule missing") && m.contains("WriteFilePath=C:\\Games")), "{p:#?}");
        for key in ["OpenFilePath", "ReadFilePath", "NormalFilePath"] {
            let a = AppliedConfig { global: vec![(key.into(), "C:\\Games\\Demo".into())], ..applied.clone() };
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.iter().any(|m| m.contains("inside a closed")), "{key}: {p:#?}");
        }
    }

    #[test]
    fn inherited_open_rules_into_closed_trees_are_refused() {
        let (h, fs, cfg, applied) = setup();
        let cases: Vec<(&str, AppliedConfig)> = vec![
            ("profile", AppliedConfig { global: vec![("OpenFilePath".into(), "C:\\Users\\alice\\Documents".into())], ..applied.clone() }),
            ("private", AppliedConfig { templates: vec![("Template_X".into(), vec![("OpenFilePath".into(), "*\\private\\*".into())])], ..applied.clone() }),
            ("program", AppliedConfig { global: vec![("ReadFilePath".into(), "steam.exe,C:\\Users\\*".into())], ..applied.clone() }),
            ("write", AppliedConfig { global: vec![("WriteFilePath".into(), format!("{}\\private\\state", default_store()))], ..applied.clone() }),
            ("key", AppliedConfig { global: vec![("OpenKeyPath".into(), "HKEY_LOCAL_MACHINE\\SAM\\x".into())], ..applied.clone() }),
            ("ipc", AppliedConfig { global: vec![("OpenIpcPath".into(), "\\RPC Control\\DNSResolver".into())], ..applied.clone() }),
            ("network", AppliedConfig { global: vec![("OpenFilePath".into(), "\\Device\\Afd*".into())], ..applied.clone() }),
        ];
        for (what, a) in cases {
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.iter().any(|m| m.contains("inside a closed")), "{what}: {p:#?}");
        }
    }

    #[test]
    fn inherited_rules_in_alias_forms_are_refused() {
        // The same closed trees, named the ways Sandboxie's driver also accepts.
        let (h, fs, cfg, applied) = setup();
        for rule in [
            "\\Device\\HarddiskVolume3\\Users\\alice\\*",
            "\\device\\harddiskvolume3\\users",
            "\\??\\C:\\Users\\alice",
            "\\\\?\\C:\\Users\\*",
            "\\\\.\\C:\\Users",
            "\\GLOBAL??\\C:\\Users\\bob",
            "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\Users\\alice",
            "\\\\?\\Volume{HarddiskVolume3}\\Users\\alice",
            "\\Device\\HarddiskVolume4\\anything",
            "\\\\server\\share\\x",
            "\\\\?\\UNC\\server\\share",
        ] {
            let a = AppliedConfig { global: vec![("OpenFilePath".into(), rule.into())], ..applied.clone() };
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.iter().any(|m| m.contains("inside a closed")), "{rule}: {p:#?}");
        }
    }

    #[test]
    fn inherited_rules_zts_cannot_resolve_are_refused() {
        let (h, fs, cfg, applied) = setup();
        for (key, rule) in [
            ("OpenFilePath", "%AppData%\\Game"),
            ("OpenFilePath", "game.exe,%Personal%"),
            ("OpenKeyPath", "%CurrentUser%\\Software\\x"),
            ("OpenFilePath", "C:\\USERS~1\\alice"),
            ("OpenFilePath", "Q:\\x"),
            ("OpenFilePath", "\\\\?\\Volume{unknown}\\x"),
        ] {
            let a = AppliedConfig { templates: vec![("Template_Z".into(), vec![(key.into(), rule.into())])], ..applied.clone() };
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.iter().any(|m| m.contains("cannot check")), "{rule}: {p:#?}");
        }
    }

    #[test]
    fn inherited_key_rules_in_alias_forms_are_refused() {
        // The closed keys, named the ways Sandboxie also accepts: short hive
        // names, HKEY_USERS\<SID> and the native \REGISTRY form.
        let (h, fs, cfg, applied) = setup();
        for rule in [
            "\\REGISTRY\\MACHINE\\SAM\\x",
            "\\registry\\machine\\security",
            "HKLM\\SAM",
            "HKCU\\Software\\Mozilla",
            "HKEY_USERS\\S-1-5-21-1000\\Software\\Mozilla\\Firefox",
            "\\REGISTRY\\USER\\S-1-5-21-1000\\Software\\Valve\\Steam",
            "\\REGISTRY\\USER\\*\\Software\\BraveSoftware",
            "HKU\\S-1-5-21-1000\\Software\\Discord",
        ] {
            let a = AppliedConfig { global: vec![("OpenKeyPath".into(), rule.into())], ..applied.clone() };
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.iter().any(|m| m.contains("inside a closed")), "{rule}: {p:#?}");
        }
        // The same spellings of an unrelated key still pass.
        for rule in ["\\REGISTRY\\USER\\S-1-5-21-1000\\Software\\SomeGame", "HKCU\\Software\\SomeGame", "HKEY_USERS\\S-1-5-21-2000\\Software\\Mozilla"] {
            let a = AppliedConfig { global: vec![("OpenKeyPath".into(), rule.into())], ..applied.clone() };
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.is_empty(), "{rule}: {p:#?}");
        }
    }

    #[test]
    fn inherited_rules_over_a_link_are_refused() {
        // A link under (or on the way to) an opened tree can lead into a closed
        // one; zts cannot follow it statically, so the rule is refused.
        let (h, fs, cfg, applied) = setup();
        fs.dir("C:\\Program Files\\Game\\data");
        fs.reparse_dir("C:\\Program Files\\Game\\data\\saves");
        fs.reparse_dir("C:\\Program Files\\Linked");
        for rule in [
            "C:\\Program Files\\Game\\*",
            "C:\\Program Files\\Game",
            "\\Device\\HarddiskVolume3\\Program Files\\Game\\data\\*",
            "C:\\Program Files\\Linked\\x\\*",
            "C:\\Program Files\\Ga*",
        ] {
            let a = AppliedConfig { global: vec![("OpenFilePath".into(), rule.into())], ..applied.clone() };
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.iter().any(|m| m.contains("cannot check") && m.contains("link")), "{rule}: {p:#?}");
        }
        // A tree with no link passes; one too big to check is refused.
        fs.dir("C:\\Program Files\\Clean\\a\\b");
        let a = AppliedConfig { global: vec![("ReadFilePath".into(), "C:\\Program Files\\Clean\\*".into())], ..applied.clone() };
        assert!(run(&h, &fs, &cfg, &a).is_empty());
        assert!(links_under("C:\\Program Files\\Clean\\*", &h, &fs, 1).unwrap_err().contains("too many"));
    }

    #[test]
    fn a_wildcard_at_the_top_of_a_drive_is_still_walked() {
        // `C:\Win*` starts at the drive root; it used to reduce to `C:` and walk nothing.
        let (h, fs, cfg, applied) = setup();
        fs.reparse_dir("C:\\Windows\\linked");
        for rule in ["C:\\Win*", "\\Device\\HarddiskVolume3\\Win*", "\\\\?\\C:\\Wi*\\*"] {
            let a = AppliedConfig { global: vec![("OpenFilePath".into(), rule.into())], ..applied.clone() };
            // Refused before the walk: it also reaches the closed `Sandboxie.ini`.
            let p = run(&h, &fs, &cfg, &a);
            assert!(p.iter().any(|m| m.contains("inside a closed tree") && m.contains("Sandboxie.ini")), "{rule}: {p:#?}");
            let forms = rule_forms(rule, &h, Ns::File).unwrap();
            let why = forms.iter().find_map(|f| links_under(f, &h, &fs, RULE_TREE_BUDGET).err()).unwrap_or_default();
            assert!(why.contains("C:\\Windows\\linked"), "{rule}: {why}");
        }
    }

    #[test]
    fn a_wildcard_scope_zts_cannot_walk_is_refused() {
        // A device pattern that reaches a volume with no drive letter to walk.
        let (h, fs, cfg, applied) = setup();
        let e = links_under("\\Device\\HarddiskVolume1\\x*", &h, &fs, 10).unwrap_err();
        assert!(e.contains("HarddiskVolume1"), "{e}");
        assert!(links_under("*\\saves\\*", &h, &fs, 10).is_err(), "a leading wildcard has no place to start");
        // Pipes and other devices that are not volumes have nothing to walk.
        let a = AppliedConfig { global: vec![("OpenPipePath".into(), "\\Device\\NamedPipe\\GameLobby*".into())], ..applied.clone() };
        assert!(run(&h, &fs, &cfg, &a).is_empty());
        assert!(links_under("\\Device\\NamedPipe\\x*", &h, &fs, 10).is_ok());
    }

    const PIPE: &str = "\\\\.\\pipe\\zrp-0123456789abcdef0123456789abcdef";
    const GRANT: &str = "\\Device\\NamedPipe\\zrp-0123456789abcdef0123456789abcdef";

    #[test]
    fn the_exact_report_pipe_grant_passes_the_audit_and_nothing_else_does() {
        let (h, fs, cfg, _) = setup();
        let with = cfg.with_setting("OpenPipePath", GRANT);
        let mut applied = AppliedConfig { box_section: with.settings.clone(), ..AppliedConfig::default() };
        as_the_driver_reads_back(&h, &mut applied);
        // The generic audit (against what was generated, grant included) and the independent grant check agree.
        assert!(audit_applied(&with, &applied, &input(&h, &default_store()), &fs).is_empty());
        assert!(check_report_grant(&applied, PIPE).is_empty());
        // Without the grant the generic audit (against the plain config) sees an unexpected rule...
        let p = audit_applied(&cfg, &applied, &input(&h, &default_store()), &fs);
        assert!(p.iter().any(|m| m.contains("unexpected rule in the box section: OpenPipePath")), "{p:?}");
        // ...and the grant check refuses a missing grant, a second one, and a different one.
        let none = AppliedConfig { box_section: cfg.settings.clone(), ..AppliedConfig::default() };
        assert!(check_report_grant(&none, PIPE)[0].contains("exactly one OpenPipePath"));
        for bad in [
            "\\Device\\NamedPipe\\zrp-*",
            "\\Device\\NamedPipe\\zrp-0123456789abcdef0123456789abcde*",
            "\\Device\\NamedPipe\\zrp-ffffffffffffffffffffffffffffffff",
            "\\Device\\NamedPipe\\zts_ctl_1",
            "\\Device\\NamedPipe\\*",
            "!notepad.exe,\\Device\\NamedPipe\\zrp-0123456789abcdef0123456789abcdef",
        ] {
            let mut a = applied.clone();
            a.box_section.retain(|(k, _)| k != "OpenPipePath");
            a.box_section.push(("OpenPipePath".into(), bad.into()));
            let p = check_report_grant(&a, PIPE);
            assert!(p.iter().any(|m| m.contains("unexpected OpenPipePath")), "{bad}: {p:?}");
        }
        let mut two = applied.clone();
        two.box_section.push(("OpenPipePath".into(), "\\Device\\NamedPipe\\other".into()));
        assert!(check_report_grant(&two, PIPE).iter().any(|m| m.contains("found 2")));
        // A pipe name that is not a report pipe is refused before any comparison.
        for bad_pipe in ["\\\\.\\pipe\\zts_0123456789abcdef0123456789abcdef", "\\\\.\\pipe\\zrp-0123", "\\\\.\\pipe\\zrp-0123456789ABCDEF0123456789ABCDEF", "\\\\.\\pipe\\zrp-*"] {
            assert!(check_report_grant(&applied, bad_pipe)[0].starts_with("report pipe grant:"), "{bad_pipe}");
        }
    }

    #[test]
    fn a_report_grant_left_behind_is_found() {
        let (_, _, cfg, applied) = setup();
        assert!(check_no_report_grant(&applied).is_empty());
        let mut a = applied.clone();
        a.box_section.push(("OpenPipePath".into(), GRANT.into()));
        assert!(check_no_report_grant(&a)[0].contains("still in the box section"));
        let mut g = applied.clone();
        g.global.push(("OpenPipePath".into(), GRANT.into()));
        assert!(check_no_report_grant(&g)[0].contains("still set in [GlobalSettings]"));
        // Unrelated inherited pipe rules are not this check's business.
        let mut o = applied;
        o.global.push(("OpenPipePath".into(), "\\Device\\NamedPipe\\GameLobby*".into()));
        assert!(check_no_report_grant(&o).is_empty());
        let _ = cfg;
    }

    #[test]
    fn inherited_rules_that_reach_report_pipes_are_found_with_wildcards_and_program_qualifiers() {
        let (_, _, _, applied) = setup();
        let with_grant = {
            let mut a = applied.clone();
            a.box_section.push(("OpenPipePath".into(), GRANT.into()));
            a
        };
        for rule in [
            "\\Device\\NamedPipe\\*",
            "\\Device\\NamedPipe\\zrp-*",
            "\\Device\\NamedPipe\\zr*",
            "*\\zrp-*",
            "\\Device\\*",
            GRANT,
            "game.exe,\\Device\\NamedPipe\\zrp-*",
            "!game.exe,\\Device\\NamedPipe\\*",
            "  game.exe , \\Device\\NamedPipe\\ZRP-0123456789ABCDEF0123456789ABCDEF",
            "\\device\\namedpipe\\zRp-ffffffffffffffffffffffffffffffff",
        ] {
            for place in ["global", "template"] {
                let mut a = applied.clone();
                if place == "global" {
                    a.global.push(("OpenPipePath".into(), rule.into()));
                } else {
                    a.templates.push(("Foo".into(), vec![("OpenPipePath".into(), rule.into())]));
                }
                // After the revoke it must not survive...
                let p = check_no_report_grant(&a);
                assert!(p.iter().any(|m| m.contains("still set in")), "{place} {rule}: {p:?}");
                // ...and while the grant is in place it is refused too (it would make the grant not the only way in).
                let mut g = a.clone();
                g.box_section = with_grant.box_section.clone();
                let p = check_report_grant(&g, PIPE);
                assert!(p.iter().any(|m| m.contains("an inherited rule in")), "{place} {rule}: {p:?}");
            }
        }
        // Rules that cannot reach a `zrp-` pipe are left alone, qualified or not.
        for rule in ["\\Device\\NamedPipe\\GameLobby*", "game.exe,\\Device\\NamedPipe\\lsarpc", "\\Device\\NamedPipe\\zr", "\\Device\\NamedPipe\\zts_*"] {
            let mut a = applied.clone();
            a.global.push(("OpenPipePath".into(), rule.into()));
            assert!(check_no_report_grant(&a).is_empty(), "{rule}");
            let mut g = a.clone();
            g.box_section = with_grant.box_section.clone();
            assert!(check_report_grant(&g, PIPE).is_empty(), "{rule}");
        }
        // A rule under another key does not count.
        let mut a = applied;
        a.global.push(("OpenFilePath".into(), "\\Device\\NamedPipe\\*".into()));
        assert!(check_no_report_grant(&a).is_empty());
    }

    #[test]
    fn pipe_rules_are_resolved_like_the_general_audit_and_matched_against_the_report_pipe_name() {
        // Every spelling of the pipe namespace, case, repeated separators and an unresolvable
        // spelling reach the report pipes when the pattern can match `zrp-<32 hex>`.
        for rule in [
            "\\??\\pipe\\zrp-*",
            "\\??\\pipe\\*",
            "\\\\.\\pipe\\ZRP-*",
            "\\\\?\\pipe\\zrp-0123456789abcdef0123456789abcdef",
            "\\GLOBAL??\\pipe\\zrp-*",
            "\\??\\GLOBALROOT\\Device\\NamedPipe\\zrp-*",
            "\\??\\globalroot\\device\\namedpipe\\*",
            "\\Device\\Npfs\\zrp-*",
            "\\Device\\NamedPipe\\\\zrp-*",
            "pipe\\zrp-*",
            "zrp-*",
            "*",
            "\\Device\\NamedPipe\\zrp-0123456789abcdef0123456789abcde*",
            "\\Device\\NamedPipe\\zrp-*0123456789abcdef0123456789abcdef",
            "%ProgramData%\\x",
            "pipe\\ZRP-~1", // no pipe namespace is established: an 8.3 name may be a file path, the safe side
            "ZRP-~1",
            "C:\\PROGRA~1\\x",
            "game.exe,\\??\\pipe\\zrp-*",
        ] {
            assert!(opens_report_pipes(rule), "{rule} reaches a report pipe");
        }
        // Rules that cannot match a name of the shape zrp-<32 lowercase hex> are left alone,
        // wildcards or not: an unrelated pipe that merely starts with zrp- is not a report pipe.
        for rule in [
            "\\Device\\NamedPipe\\zrp-health",
            "\\Device\\NamedPipe\\zrp-health*",
            "\\??\\pipe\\zrp-health",
            "\\\\.\\pipe\\zrp-0123456789abcdef0123456789abcde",
            "\\Device\\NamedPipe\\zrp-0123456789abcdef0123456789abcdef0",
            "\\Device\\NamedPipe\\zrp-0123456789abcdef0123456789abcdeg",
            "\\Device\\NamedPipe\\*-health",
            "\\Device\\NamedPipe\\zrp-*z",
            "\\Device\\NamedPipe\\zrp",
            "\\Device\\NamedPipe\\zts_*",
            "\\??\\pipe\\lsarpc",
            "\\??\\C:\\zrp-*",
            "C:\\Users\\*",
            "\\Device\\Mup\\*",
            "\\\\server\\share\\zrp-*",
            "\\Device\\NamedPipe\\z*p-????", // `?` is no Sandboxie wildcard: a literal that is no hex digit
            "\\Device\\NamedPipe\\zrp-*-*", // a dash is no hex digit
            "game.exe,\\??\\pipe\\lsarpc",
            // Once the pipe namespace is established a `~<digit>` is a literal part of the pipe name
            // (pipes have no 8.3 names); it is matched against the zrp-<32 hex> grammar like any name.
            "\\Device\\NamedPipe\\health~1",
            "\\Device\\NamedPipe\\ZRP-~1",
            "\\Device\\Npfs\\health~1",
            "\\??\\pipe\\health~1",
            "\\\\.\\pipe\\health~1",
            "\\??\\GLOBALROOT\\Device\\NamedPipe\\health~1",
            "game.exe,\\Device\\NamedPipe\\health~1",
            // Repeated separators collapse BEFORE the namespace is recognised, so the same literal pipe name
            // is still a literal pipe name whichever way the prefix is spelled.
            "\\Device\\\\NamedPipe\\health~1",
            "\\Device\\\\\\NamedPipe\\\\health~1",
            "\\Device\\\\Npfs\\health~1",
            "\\??\\\\pipe\\health~1",
            "\\\\.\\\\pipe\\health~1",
            "\\??\\\\GLOBALROOT\\\\Device\\\\NamedPipe\\\\health~1",
            "game.exe,\\Device\\\\NamedPipe\\health~1",
        ] {
            assert!(!opens_report_pipes(rule), "{rule} cannot match a report pipe");
        }
        // ...and the spellings that do reach a report pipe still do when their separators are doubled.
        for rule in ["\\Device\\\\NamedPipe\\zrp-*", "\\??\\\\pipe\\zrp-*", "\\Device\\\\\\Npfs\\\\zrp-0123456789abcdef0123456789abcdef", "\\\\.\\\\pipe\\*", "pipe\\\\health~1"] {
            assert!(opens_report_pipes(rule), "{rule} reaches a report pipe");
        }
    }

    #[test]
    fn ambiguous_repeated_namespace_prefixes_are_unresolved_never_another_pipe() {
        // Collapsing a run of separators can eat the leading `\` of a SECOND namespace prefix (`\??\\??\pipe\…` became
        // `??\pipe\…`, a relative name), and three or more leading backslashes before `.` or `?` fell through to UNC
        // (`\Device\Mup\…`, "another device"). What the driver makes of such a spelling is not known statically: it is
        // unresolved, which counts as reaching the report pipes, whatever pipe name follows.
        for rule in [
            "\\??\\\\??\\pipe\\zrp-*",
            "\\??\\\\??\\pipe\\health",
            "\\??\\??\\pipe\\health",
            "\\??\\\\\\\\.\\pipe\\health",
            "\\\\?\\\\\\?\\pipe\\health",
            "\\??\\\\global??\\pipe\\health",
            "\\??\\\\dosdevices\\pipe\\health",
            "\\\\\\.\\pipe\\zrp-*",
            "\\\\\\.\\pipe\\health",
            "\\\\\\\\.\\pipe\\health",
            "\\\\\\?\\pipe\\health",
            "game.exe,\\??\\\\??\\pipe\\health",
        ] {
            let path = rule_path(rule);
            assert!(pipe_rule_forms(path).is_err(), "{rule} is unresolved: {:?}", pipe_rule_forms(path));
            assert!(opens_report_pipes(rule), "{rule} is treated as reaching a report pipe");
        }
        // Spellings that stay unambiguous after collapsing keep resolving as before.
        for rule in ["\\??\\\\pipe\\health~1", "\\\\.\\\\pipe\\health~1", "\\??\\\\GLOBALROOT\\\\Device\\\\NamedPipe\\\\health~1", "\\\\server\\share\\zrp-*", "\\??\\UNC\\server\\zrp-*"] {
            assert!(pipe_rule_forms(rule_path(rule)).is_ok(), "{rule}");
            assert!(!opens_report_pipes(rule), "{rule} cannot match a report pipe");
        }
        // The match is on the grammar: exactly 32 hex digits after zrp-, nothing before or after.
        assert!(glob_reaches_report_pipe("\\device\\namedpipe\\zrp-*"));
        assert!(!glob_reaches_report_pipe("\\device\\namedpipe\\zrp-"));
        assert!(!glob_reaches_report_pipe("\\device\\namedpipe\\zrp-0123456789abcdef0123456789abcdef\\x"));
        // The same through the checks that use it (an inherited rule, either place).
        let (_, _, _, applied) = setup();
        for (rule, found) in [("\\??\\pipe\\zrp-*", true), ("\\Device\\NamedPipe\\zrp-health", false)] {
            let mut a = applied.clone();
            a.global.push(("OpenPipePath".into(), rule.into()));
            assert_eq!(!check_no_report_grant(&a).is_empty(), found, "{rule}");
        }
    }

    #[test]
    fn the_setting_the_probes_sbieini_plants_is_found_anywhere_in_the_applied_configuration() {
        let (_, _, _, applied) = setup();
        let mark = "C:\\zts-probe-must-not-exist-0123456789abcdef0123456789abcdef";
        assert!(check_probe_marker_absent(&applied, mark).is_empty(), "a clean configuration");
        // A setting that was already there before this run (an inherited one, or the old fixed name, or
        // another run's) is no sign of this run's SbieIni: it is not this run's marker.
        for (src, v) in [("global", "C:\\zts-probe-must-not-exist"), ("global", "C:\\zts-probe-must-not-exist-"), ("template", "C:\\zts-probe-must-not-exist-ffffffffffffffffffffffffffffffff"), ("box", mark.strip_suffix('f').unwrap())] {
            let mut a = applied.clone();
            match src {
                "global" => a.global.push(("OpenFilePath".into(), v.into())),
                "template" => a.templates.push(("T".into(), vec![("OpenFilePath".into(), v.into())])),
                _ => a.box_section.push(("OpenFilePath".into(), v.into())),
            }
            assert!(check_probe_marker_absent(&a, mark).is_empty(), "{src} {v}");
        }
        for (what, edit) in [
            ("the box section", Box::new(|a: &mut AppliedConfig| a.box_section.push(("OpenFilePath".into(), mark.into()))) as Box<dyn Fn(&mut AppliedConfig)>),
            ("another key", Box::new(|a: &mut AppliedConfig| a.box_section.push(("ClosedFilePath".into(), mark.to_ascii_uppercase()))) as Box<dyn Fn(&mut AppliedConfig)>),
            ("GlobalSettings", Box::new(|a: &mut AppliedConfig| a.global.push(("OpenFilePath".into(), mark.into()))) as Box<dyn Fn(&mut AppliedConfig)>),
            ("a template", Box::new(|a: &mut AppliedConfig| a.templates.push(("T".into(), vec![("OpenFilePath".into(), mark.into())]))) as Box<dyn Fn(&mut AppliedConfig)>),
        ] {
            let mut a = applied.clone();
            edit(&mut a);
            let p = check_probe_marker_absent(&a, mark);
            assert!(p.len() == 1 && p[0].to_ascii_lowercase().contains("zts-probe-must-not-exist") && p[0].contains("in-box SbieIni"), "{what}: {p:?}");
        }
    }

    #[test]
    fn a_stale_grant_from_an_interrupted_run_is_an_unexpected_rule() {
        let (h, fs, cfg, mut applied) = setup();
        applied.box_section.push(("OpenPipePath".into(), GRANT.into()));
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.iter().any(|m| m.contains("unexpected rule in the box section: OpenPipePath")), "{p:?}");
    }

    #[test]
    fn the_walk_budget_counts_every_entry_it_enumerates() {
        let (h, fs, _, _) = setup();
        fs.dir("C:\\Program Files\\Clean\\a\\b").dir("C:\\Program Files\\Other\\x\\y").dir("C:\\Program Files\\Third");
        // Under `Program Files`: Clean, Other, Third (+ the mock's own) are
        // enumerated even though only Clean matches; then a and b.
        assert!(links_under("C:\\Program Files\\Clean*", &h, &fs, 3).unwrap_err().contains("too many"));
        assert!(links_under("C:\\Program Files\\Clean*", &h, &fs, 20).is_ok());
        // Unrelated subtrees are not entered: a link under Other is not reached.
        fs.reparse_dir("C:\\Program Files\\Other\\x\\y\\link");
        assert!(links_under("C:\\Program Files\\Clean*", &h, &fs, 20).is_ok());
        assert!(links_under("C:\\Program Files\\*", &h, &fs, 20).unwrap_err().contains("link"));
    }

    #[test]
    fn unrelated_inherited_rules_pass() {
        let (h, fs, cfg, mut applied) = setup();
        applied.global.push(("OpenIpcPath".into(), "\\BaseNamedObjects\\SomeAppMutex".into()));
        applied.templates.push(("Template_Y".into(), vec![("OpenKeyPath".into(), "HKEY_CURRENT_USER\\Software\\SomeGame".into())]));
        applied.global.push(("OpenFilePath".into(), "C:\\Windows\\Fonts\\*".into()));
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.is_empty(), "{p:#?}");
    }

    #[test]
    fn exclusions_templates_root_and_autodelete_are_refused() {
        let (h, fs, cfg, applied) = setup();
        let mut a = applied.clone();
        a.global.push(("ClosedFilePath".into(), "!game.exe,C:\\Games".into()));
        assert!(run(&h, &fs, &cfg, &a).iter().any(|m| m.contains("'!'")));

        let mut a = applied.clone();
        a.box_section.push(("Template".into(), "OpenBluetooth".into()));
        assert!(run(&h, &fs, &cfg, &a).iter().any(|m| m.contains("template")));

        let mut a = applied.clone();
        for (k, v) in a.box_section.iter_mut() {
            if k == "FileRootPath" {
                *v = "C:\\Users\\alice\\Sandbox".into();
            }
        }
        assert!(run(&h, &fs, &cfg, &a).iter().any(|m| m.contains("FileRootPath")));

        let mut a = applied.clone();
        a.box_section.retain(|(k, _)| k != "FileRootPath");
        assert!(run(&h, &fs, &cfg, &a).iter().any(|m| m.contains("FileRootPath")), "a global root does not count");

        let mut a = applied.clone();
        for (k, v) in a.box_section.iter_mut() {
            if k == "AutoDelete" {
                *v = "y".into();
            }
        }
        assert!(run(&h, &fs, &cfg, &a).iter().any(|m| m.contains("AutoDelete")));
    }

    #[test]
    fn new_unclosed_entry_since_generation_is_refused() {
        let (h, fs, cfg, applied) = setup();
        fs.dir("C:\\NewFolder");
        fs.dir("C:\\Sandbox\\alice\\NewBox");
        let p = run(&h, &fs, &cfg, &applied);
        assert!(p.iter().any(|m| m.contains("C:\\NewFolder")), "{p:#?}");
        assert!(p.iter().any(|m| m.contains("NewBox")), "{p:#?}");
    }
}
