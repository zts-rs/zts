//! Known folders and environment of a boxed title. After `reg import` runs
//! inside the box, every per-user folder a game saves to
//! points into the title's private home, so saves never touch the real
//! profile (which is closed anyway). Values are written into the *box's*
//! registry, so the host's own shell folders are never changed.

use crate::host::HostInfo;
use crate::winpath;

/// `(value name, path relative to the home)`, written under both
/// `User Shell Folders` and `Shell Folders`.
pub const KNOWN_FOLDERS: &[(&str, &str)] = &[
    ("AppData", "AppData\\Roaming"),
    ("Local AppData", "AppData\\Local"),
    ("{A520A1A4-1780-4FF6-BD18-167343C5AF16}", "AppData\\LocalLow"),
    ("Personal", "Documents"),
    ("{F42EE2D3-909F-4907-8871-4C22FC0BF756}", "Documents"),
    ("{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}", "Saved Games"),
    ("Desktop", "Desktop"),
    ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
    ("My Pictures", "Pictures"),
    ("My Music", "Music"),
    ("My Video", "Videos"),
    ("Favorites", "Favorites"),
    ("Templates", "AppData\\Roaming\\Microsoft\\Windows\\Templates"),
    ("Recent", "AppData\\Roaming\\Microsoft\\Windows\\Recent"),
    ("SendTo", "AppData\\Roaming\\Microsoft\\Windows\\SendTo"),
    ("Start Menu", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu"),
    ("Programs", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"),
    ("Startup", "AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
    ("Cache", "AppData\\Local\\Microsoft\\Windows\\INetCache"),
    ("Cookies", "AppData\\Local\\Microsoft\\Windows\\INetCookies"),
    ("History", "AppData\\Local\\Microsoft\\Windows\\History"),
];

pub const SHELL_FOLDER_KEYS: &[&str] = &[
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\User Shell Folders",
    "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders",
];

/// Folders created in the private home before launch (relative).
pub fn home_folders() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for (_, rel) in KNOWN_FOLDERS.iter().chain(&[("", "AppData\\Local\\Temp")]) {
        if !v.contains(rel) {
            v.push(rel);
        }
    }
    v
}

/// `(value name, absolute path)` for the home `home`.
pub fn known_folders(home: &str) -> Vec<(String, String)> {
    KNOWN_FOLDERS.iter().map(|(name, rel)| (name.to_string(), winpath::join(home, rel))).collect()
}

/// `(key under HKEY_CURRENT_USER, value name, path)` for every value
/// [`reg_file`] sets: what the probe reads back inside the box.
pub fn registry_values(home: &str) -> Vec<(&'static str, String, String)> {
    SHELL_FOLDER_KEYS
        .iter()
        .flat_map(|key| {
            let sub = key.strip_prefix("HKEY_CURRENT_USER\\").unwrap_or(key);
            known_folders(home).into_iter().map(move |(name, path)| (sub, name, path))
        })
        .collect()
}

fn reg_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// `.reg` text (UTF-16 is not needed: `reg import` accepts this ASCII form
/// with CRLF line ends) for both shell-folder keys.
pub fn reg_file(home: &str) -> String {
    let mut r = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for key in SHELL_FOLDER_KEYS {
        r.push_str(&format!("[{key}]\r\n"));
        for (name, path) in known_folders(home) {
            r.push_str(&format!("\"{}\"=\"{}\"\r\n", reg_escape(&name), reg_escape(&path)));
        }
        r.push_str("\r\n");
    }
    r
}

/// The boxed program's whole environment (the host environment is never
/// inherited): system locations, plus every per-user variable pointing into
/// the private home.
pub fn box_env(host: &HostInfo, home: &str) -> Vec<(String, String)> {
    let sys = host.system_root();
    let windir = winpath::join(&sys, "Windows");
    let system32 = winpath::join(&windir, "system32");
    let pf = winpath::join(&sys, "Program Files");
    let pf86 = winpath::join(&sys, "Program Files (x86)");
    let h = |rel: &str| winpath::join(home, rel);
    let temp = h("AppData\\Local\\Temp");
    let (home_drive, home_path) = match home.get(..2) {
        Some(d) if d.ends_with(':') => (d.to_string(), home[2..].to_string()),
        _ => (String::new(), home.to_string()),
    };
    let v = |k: &str, val: String| (k.to_string(), val);
    vec![
        v("SystemDrive", format!("{}:", host.system_drive)),
        v("SystemRoot", windir.clone()),
        v("windir", windir.clone()),
        v("ComSpec", winpath::join(&system32, "cmd.exe")),
        v("PATH", format!("{system32};{windir};{};{}", winpath::join(&system32, "Wbem"), winpath::join(&system32, "WindowsPowerShell\\v1.0"))),
        v("PATHEXT", ".COM;.EXE;.BAT;.CMD".into()),
        v("OS", "Windows_NT".into()),
        v("ProgramFiles", pf.clone()),
        v("ProgramW6432", pf.clone()),
        v("ProgramFiles(x86)", pf86.clone()),
        v("CommonProgramFiles", winpath::join(&pf, "Common Files")),
        v("CommonProgramW6432", winpath::join(&pf, "Common Files")),
        v("CommonProgramFiles(x86)", winpath::join(&pf86, "Common Files")),
        v("ProgramData", host.program_data.clone()),
        v("ALLUSERSPROFILE", host.program_data.clone()),
        v("PUBLIC", h("Public")),
        v("USERNAME", host.user.clone()),
        v("USERPROFILE", home.to_string()),
        v("HOMEDRIVE", home_drive),
        v("HOMEPATH", home_path),
        v("APPDATA", h("AppData\\Roaming")),
        v("LOCALAPPDATA", h("AppData\\Local")),
        v("TEMP", temp.clone()),
        v("TMP", temp),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boxcfg::tests::host;

    const HOME: &str = "C:\\zts\\S-1-5-21-1000\\apps\\0123456789abcdef\\home";

    #[test]
    fn every_known_folder_is_inside_the_home() {
        let kf = known_folders(HOME);
        assert_eq!(kf.len(), KNOWN_FOLDERS.len());
        for (_, p) in &kf {
            assert!(winpath::within(p, HOME), "{p}");
        }
        let get = |n: &str| kf.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str()).unwrap();
        assert_eq!(get("AppData"), format!("{HOME}\\AppData\\Roaming"));
        assert_eq!(get("Personal"), format!("{HOME}\\Documents"));
        assert_eq!(get("{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}"), format!("{HOME}\\Saved Games"));
        let dirs = home_folders();
        assert!(dirs.contains(&"AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"));
        assert!(dirs.contains(&"AppData\\Local\\Temp"));
        let mut sorted = dirs.clone();
        sorted.dedup();
        assert_eq!(sorted.len(), dirs.len(), "no duplicates");
    }

    #[test]
    fn reg_file_format() {
        let r = reg_file(HOME);
        assert!(r.starts_with("Windows Registry Editor Version 5.00\r\n\r\n"));
        for k in SHELL_FOLDER_KEYS {
            assert!(r.contains(&format!("[{k}]\r\n")), "{k}");
        }
        assert!(r.contains("\"AppData\"=\"C:\\\\zts\\\\S-1-5-21-1000\\\\apps\\\\0123456789abcdef\\\\home\\\\AppData\\\\Roaming\"\r\n"), "{r}");
        assert!(!r.replace("\r\n", "").contains('\n'), "CRLF only");
        // A quote in a path can't break out of the value.
        assert!(reg_file("C:\\a\"b").contains("C:\\\\a\\\"b"));
    }

    #[test]
    fn environment_points_into_the_home_only() {
        let h = host();
        let env = box_env(&h, HOME);
        let get = |n: &str| env.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.clone()).unwrap_or_else(|| panic!("{n} missing"));
        assert_eq!(get("USERPROFILE"), HOME);
        assert_eq!(get("APPDATA"), format!("{HOME}\\AppData\\Roaming"));
        assert_eq!(get("LOCALAPPDATA"), format!("{HOME}\\AppData\\Local"));
        assert_eq!(get("TEMP"), format!("{HOME}\\AppData\\Local\\Temp"));
        assert_eq!(get("TMP"), get("TEMP"));
        assert_eq!(get("HOMEDRIVE"), "C:");
        assert_eq!(get("HOMEPATH"), "\\zts\\S-1-5-21-1000\\apps\\0123456789abcdef\\home");
        assert_eq!(get("SystemRoot"), "C:\\Windows");
        assert_eq!(get("ProgramData"), "C:\\ProgramData");
        assert!(get("PATH").starts_with("C:\\Windows\\system32;"));
        for (k, v) in &env {
            assert!(!winpath::within(v, &h.profile_dir) && !v.contains("C:\\Users"), "{k}={v} leaks the real profile");
        }
        let mut keys: Vec<String> = env.iter().map(|(k, _)| k.to_ascii_lowercase()).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), env.len(), "unique names");
    }
}
