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

/// Windows' list of user profiles.
const PROFILE_LIST: &str = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
/// The box's own `C:\Users\Public` (`PUBLIC`): shared documents, and the shortcuts of an install "for all users".
const PUBLIC: &str = "Public";

/// Where the box's `C:\Users\Public` is, for the home `home`.
pub fn public_folder(home: &str) -> String {
    winpath::join(home, PUBLIC)
}

/// Folders created in the private home before launch (relative).
pub fn home_folders() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    for (_, rel) in KNOWN_FOLDERS.iter().chain(&[("", "AppData\\Local\\Temp"), ("", "Public\\Desktop"), ("", "Public\\Documents")]) {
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

/// `s` as the `REG_EXPAND_SZ` data of a `.reg` file.
fn reg_expand_sz(s: &str) -> String {
    let bytes: Vec<String> = s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).map(|b| format!("{b:02x}")).collect();
    format!("hex(2):{}", bytes.join(","))
}

/// `.reg` text (UTF-16 is not needed: `reg import` accepts this ASCII form
/// with CRLF line ends) for both shell-folder keys, and for where the user's
/// profile (`sid`) and the shared one are. Before Windows creates a known folder
/// (`KF_FLAG_CREATE`) it opens the profile folder, and the real one is closed:
/// every such call of an installer or a game failed with "access denied".
pub fn reg_file(home: &str, sid: &str) -> String {
    let mut r = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for key in SHELL_FOLDER_KEYS {
        r.push_str(&format!("[{key}]\r\n"));
        for (name, path) in known_folders(home) {
            r.push_str(&format!("\"{}\"=\"{}\"\r\n", reg_escape(&name), reg_escape(&path)));
        }
        r.push_str("\r\n");
    }
    r.push_str(&format!("[{PROFILE_LIST}]\r\n\"Public\"={}\r\n\r\n", reg_expand_sz(&winpath::join(home, PUBLIC))));
    r.push_str(&format!("[{PROFILE_LIST}\\{sid}]\r\n\"ProfileImagePath\"={}\r\n\r\n", reg_expand_sz(home)));
    r
}

/// Links the box opens with zts's own message instead of a browser, next to what the user chose ([`HostInfo::link_classes`]).
const LINK_CLASSES: &[&str] = &["http", "https", "microsoft-edge", "MSEdgeHTM"];

/// `.reg` text (below [`reg_file`]'s) that makes a web link in the box start `helper` (`zts-probe.exe link <address>`),
/// and a browser started by its name (`start msedge <address>`) too. The box is offline, so a browser there shows
/// nothing; one started by its full path is refused (`HostInfo::browsers` are closed, see [`crate::boxcfg::generate`]).
pub fn link_reg(host: &HostInfo, helper: &str) -> String {
    let command = reg_escape(&format!("\"{helper}\" link \"%1\""));
    let mut classes: Vec<&str> = LINK_CLASSES.to_vec();
    classes.extend(host.link_classes.iter().map(String::as_str).filter(|c| !LINK_CLASSES.contains(c)));
    let links = classes.iter().map(|c| format!("[HKEY_CURRENT_USER\\Software\\Classes\\{c}\\shell\\open\\command]\r\n@=\"{command}\"\r\n\r\n"));
    let names: std::collections::BTreeSet<String> = host.browsers.iter().filter_map(|b| b.rsplit('\\').next()).map(str::to_lowercase).collect();
    let by_name = names.iter().map(|name| format!("[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{name}]\r\n@=\"{}\"\r\n\r\n", reg_escape(helper)));
    links.chain(by_name).collect()
}

/// The environment of the whole machine, which Sandboxie's `Start.exe` reads in the box.
const SYSTEM_ENVIRONMENT: &str = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

/// `.reg` text (below [`reg_file`]'s) with the title's temp folder. `Start.exe` sets every variable of the machine's
/// environment again right before it starts the title, over the ones zts gave it, so TEMP was `C:\Windows\TEMP`: a
/// normal user cannot list the files there, and it is nobody's private folder.
pub fn temp_reg(env: &[(String, String)]) -> String {
    let values: String = ["TEMP", "TMP"]
        .iter()
        .filter_map(|name| env.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| format!("\"{name}\"=\"{}\"\r\n", reg_escape(v))))
        .collect();
    format!("[{SYSTEM_ENVIRONMENT}]\r\n{values}\r\n")
}

/// The environment zts starts the title with (the user's own variables are never inherited; the machine's are added in
/// the box, see [`temp_reg`]): system locations, plus every per-user variable pointing into the private home.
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
        v("PUBLIC", h(PUBLIC)),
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
    use crate::boxcfg::tests::{host, SID};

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
        let r = reg_file(HOME, SID);
        assert!(r.starts_with("Windows Registry Editor Version 5.00\r\n\r\n"));
        for k in SHELL_FOLDER_KEYS {
            assert!(r.contains(&format!("[{k}]\r\n")), "{k}");
        }
        assert!(r.contains("\"AppData\"=\"C:\\\\zts\\\\S-1-5-21-1000\\\\apps\\\\0123456789abcdef\\\\home\\\\AppData\\\\Roaming\"\r\n"), "{r}");
        assert!(!r.replace("\r\n", "").contains('\n'), "CRLF only");
        // A quote in a path can't break out of the value.
        assert!(reg_file("C:\\a\"b", SID).contains("C:\\\\a\\\"b"));
    }

    /// Windows creates a known folder (`KF_FLAG_CREATE`: installers, saves) only after it opened the user's profile
    /// folder, which is closed: every such call failed with "access denied". In the box the profile is the home.
    #[test]
    fn the_profile_the_box_sees_is_the_home() {
        let r = reg_file(HOME, SID);
        let list = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
        let hex = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(",");
        assert!(r.contains(&format!("[{list}\\{SID}]\r\n\"ProfileImagePath\"=hex(2):{}\r\n", hex(HOME))), "{r}");
        assert!(r.contains(&format!("[{list}]\r\n\"Public\"=hex(2):{}\r\n", hex(&format!("{HOME}\\Public")))), "{r}");
        for d in ["Public\\Desktop", "Public\\Documents"] {
            assert!(home_folders().contains(&d), "{d}");
        }
    }

    #[test]
    fn a_web_link_in_the_box_starts_no_browser() {
        let r = link_reg(&host(), "C:\\Program Files\\zts\\zts-probe.exe");
        for class in ["http", "https", "MSEdgeHTM", "ChromeHTML"] {
            let want = format!("[HKEY_CURRENT_USER\\Software\\Classes\\{class}\\shell\\open\\command]\r\n@=\"\\\"C:\\\\Program Files\\\\zts\\\\zts-probe.exe\\\" link \\\"%1\\\"\"\r\n");
            assert!(r.contains(&want), "{class}: {r}");
        }
        assert!(r.contains("[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe]\r\n@=\"C:\\\\Program Files\\\\zts\\\\zts-probe.exe\"\r\n"), "{r}");
    }

    /// Sandboxie's `Start.exe` sets every variable of the box's SYSTEM environment again right before it starts the
    /// title, over what zts gave it: TEMP was `C:\\Windows\\TEMP`, whose files a normal user cannot list.
    #[test]
    fn the_temp_folder_is_set_in_the_boxs_system_environment_too() {
        let mut env = box_env(&host(), HOME);
        let r = temp_reg(&env);
        let key = "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment]\r\n";
        let temp = reg_escape(&format!("{HOME}\\AppData\\Local\\Temp"));
        assert_eq!(r, format!("{key}\"TEMP\"=\"{temp}\"\r\n\"TMP\"=\"{temp}\"\r\n\r\n"));
        // The profile's own value (`[sandbox.env]`) counts.
        env.retain(|(k, _)| k != "TMP");
        env.push(("Tmp".into(), "D:\\t".into()));
        assert!(temp_reg(&env).contains("\"TMP\"=\"D:\\\\t\"\r\n"), "{}", temp_reg(&env));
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
