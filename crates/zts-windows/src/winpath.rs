//! Windows path strings, handled the same way on every host OS.
//!
//! Box rules, host listings and Sandboxie's own paths are Windows paths; they
//! are kept as `String`s (not `PathBuf`, whose rules depend on the host OS) so
//! the rule generator and audits run unchanged in Linux CI.

/// Lower-case form used for every comparison (NTFS names are case-insensitive).
pub fn fold(p: &str) -> String {
    p.to_lowercase()
}

/// Drop a trailing `\`, except on a drive root (`C:\`) or a bare `\`.
pub fn norm(p: &str) -> String {
    let mut s = p.to_string();
    while s.len() > 1 && s.ends_with('\\') && !is_drive_root(&s) {
        s.pop();
    }
    s
}

/// The spelling Windows opens `p` by: `\Device\…` through `\\?\GLOBALROOT`, and a path that is too long for the usual
/// spelling with `\\?\` before it.
pub fn openable(p: &str) -> String {
    /// 260 with the NUL, 12 less for a folder that is to hold an 8.3 name, and a few for what a caller adds (`\*`).
    const USUAL: usize = 240;
    if p.starts_with("\\Device\\") {
        return format!("\\\\?\\GLOBALROOT{p}");
    }
    let b = p.as_bytes();
    let on_a_drive = b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/');
    if on_a_drive && p.encode_utf16().count() >= USUAL && !p.split(['\\', '/']).any(|part| part == "." || part == "..") {
        return format!("\\\\?\\{}", p.replace('/', "\\"));
    }
    p.to_string()
}

fn is_drive_root(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}

pub fn join(base: &str, name: &str) -> String {
    let base = norm(base);
    if base.ends_with('\\') {
        format!("{base}{name}")
    } else {
        format!("{base}\\{name}")
    }
}

pub fn eq(a: &str, b: &str) -> bool {
    fold(&norm(a)) == fold(&norm(b))
}

/// `path` is `root` or below it (component-wise, case-insensitive).
pub fn within(path: &str, root: &str) -> bool {
    let (p, r) = (fold(&norm(path)), fold(&norm(root)));
    if p == r {
        return true;
    }
    let prefix = if r.ends_with('\\') { r } else { format!("{r}\\") };
    p.starts_with(&prefix)
}

/// `C:\` for `C:\x\y`.
pub fn drive_root(p: &str) -> Option<String> {
    let b = p.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\')
        .then(|| format!("{}:\\", (b[0] as char).to_ascii_uppercase()))
}

pub fn drive_letter(p: &str) -> Option<char> {
    drive_root(p).map(|r| r.as_bytes()[0] as char)
}

/// Components below the drive root: `C:\a\b` → `["a", "b"]`.
pub fn components(p: &str) -> Vec<String> {
    let p = norm(p);
    p.get(3..).unwrap_or("").split('\\').filter(|c| !c.is_empty()).map(str::to_string).collect()
}

pub fn file_name(p: &str) -> Option<String> {
    components(p).pop()
}

/// The folder holding `p` (`C:\a\b.exe` → `C:\a`, `C:\a` → `C:\`); `None`
/// for a drive root or a path that is not an absolute drive path.
pub fn parent(p: &str) -> Option<String> {
    let root = drive_root(p)?;
    let mut parts = components(p);
    parts.pop()?;
    Some(parts.iter().fold(root, |acc, c| join(&acc, c)))
}

/// Where Sandboxie keeps the box's copy of a host path:
/// `C:\zts\x` in box root `R` → `R\drive\C\zts\x`.
pub fn box_copy_path(box_root: &str, host: &str) -> Option<String> {
    let letter = drive_letter(host)?;
    let mut out = join(&join(box_root, "drive"), &letter.to_string());
    for c in components(host) {
        out = join(&out, &c);
    }
    Some(out)
}

#[cfg(test)]
mod tests {

    #[test]
    fn parent_of_drive_paths() {
        assert_eq!(parent("C:\\Program Files\\Sandboxie-Plus\\SbieSvc.exe").as_deref(), Some("C:\\Program Files\\Sandboxie-Plus"));
        assert_eq!(parent("c:\\a\\").as_deref(), Some("C:\\"));
        assert_eq!(parent("C:\\"), None);
        assert_eq!(parent("SbieSvc.exe"), None);
    }

    use super::*;

    #[test]
    fn basics() {
        assert_eq!(join("C:\\", "Users"), "C:\\Users");
        assert_eq!(join("C:\\zts\\", "x"), "C:\\zts\\x");
        assert!(eq("c:\\USERS\\", "C:\\Users"));
        assert!(within("C:\\Users\\alice\\x", "c:\\users"));
        assert!(within("C:\\Users", "C:\\Users"));
        assert!(!within("C:\\UsersX", "C:\\Users"));
        assert!(within("C:\\x", "C:\\"));
        assert_eq!(components("C:\\a\\b\\"), ["a", "b"]);
        assert_eq!(components("D:\\"), Vec::<String>::new());
        assert_eq!(drive_root("d:\\games"), Some("D:\\".into()));
        assert_eq!(drive_root("\\Device\\X"), None);
        assert_eq!(
            box_copy_path("C:\\Sandbox\\alice\\zts_1", "C:\\zts\\S-1\\apps").as_deref(),
            Some("C:\\Sandbox\\alice\\zts_1\\drive\\C\\zts\\S-1\\apps")
        );
        assert_eq!(norm("C:\\"), "C:\\");
        assert_eq!(norm("C:\\a\\"), "C:\\a");
    }

    /// Games have folders in folders, and the store's own path comes before them. Windows refuses a path of 260 characters
    /// (248 for a folder) unless it is spelled `\\?\`, and then takes it exactly as written.
    #[test]
    fn a_long_path_is_spelled_so_that_windows_takes_it() {
        let deep = |n: usize| format!("C:\\zts\\{}", "x".repeat(n - 7));
        assert_eq!(openable("C:\\zts\\app"), "C:\\zts\\app");
        assert_eq!(openable(&deep(239)), deep(239));
        assert_eq!(openable(&deep(240)), format!("\\\\?\\{}", deep(240)));
        let mixed = format!("C:\\zts/{}\\a/b.dat", "x".repeat(300));
        assert_eq!(openable(&mixed), format!("\\\\?\\{}", mixed.replace('/', "\\")));
        assert_eq!(openable("\\Device\\HarddiskVolume3\\x"), "\\\\?\\GLOBALROOT\\Device\\HarddiskVolume3\\x");
        // spelled already, not on a drive, or with a part that only the usual spelling resolves: left alone
        for other in [format!("\\\\?\\{}", deep(300)), format!("\\\\server\\{}", "x".repeat(300)), format!("C:\\a\\..\\{}", "x".repeat(300))] {
            assert_eq!(openable(&other), other);
        }
    }
}
