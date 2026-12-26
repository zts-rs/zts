//! What a release ships besides the binaries, checked against the version of this build: the website, the install command
//! it shows and the scripts. v0.1.1 went out with a program that called itself 0.1.0, needed a Visual C++ runtime that a
//! new Windows does not have, and a "Download for Linux" button that led to a Windows zip.

use std::fs;
use std::path::{Path, PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The value of `$name = '...'` in a PowerShell script.
fn assigned<'a>(script: &'a str, name: &str) -> &'a str {
    let start = format!("${name} = '");
    let at = script.find(&start).unwrap_or_else(|| panic!("no {start}")) + start.len();
    script[at..].split('\'').next().unwrap()
}

#[test]
fn the_windows_programs_carry_their_c_runtime() {
    // Without it zts.exe and zts-ui.exe do not start on a new Windows 11: "VCRUNTIME140.dll was not found".
    let config = read(".cargo/config.toml");
    let msvc = config.split("[target.x86_64-pc-windows-msvc]").nth(1).expect("a section for the Windows release target");
    assert!(msvc.contains("target-feature=+crt-static"), "{config}");
    #[cfg(all(windows, target_env = "msvc"))]
    assert!(cfg!(target_feature = "crt-static"), "this build ignored .cargo/config.toml (is RUSTFLAGS set?)");
}

#[test]
fn every_part_of_the_release_has_the_same_version() {
    let desktop = read("crates/zts-ui/desktop/Cargo.toml");
    assert!(desktop.contains(&format!("\nversion = \"{VERSION}\"\n")), "desktop Cargo.toml is not {VERSION}");
    let tauri: serde_json::Value = serde_json::from_str(&read("crates/zts-ui/desktop/tauri.conf.json")).unwrap();
    assert_eq!(tauri["version"], VERSION);
    assert_eq!(assigned(&read("docs/install.ps1"), "version"), VERSION);
}

#[test]
fn the_install_command_checks_what_it_downloads() {
    let script = read("docs/install.ps1");
    let hash = assigned(&script, "sha256");
    assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{hash}");
    // `irm | iex` runs in the user's own window: `exit` would close it with the message in it.
    for line in script.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        assert!(!line.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w.eq_ignore_ascii_case("exit")), "exit in: {line}");
    }
}

/// A download that is neither the file of its maker's release nor checked must not be installed.
#[test]
fn what_the_windows_installer_downloads_is_pinned() {
    let script = read("scripts/install-windows-ui.ps1");
    for (version, url, hash) in [("sandboxieVersion", "sandboxieUrl", "sandboxieSha256"), ("sevenZipVersion", "sevenZipUrl", "sevenZipSha256")] {
        let (version, url, hash) = (assigned(&script, version), assigned(&script, url), assigned(&script, hash));
        assert!(url.starts_with("https://github.com/") && url.contains("/releases/download/") && url.replace('.', "").contains(&version.replace('.', "")), "{url}");
        assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{hash}");
    }
    // What it puts there, the uninstaller takes away.
    let entries = |rel: &str| read(rel).lines().find(|l| l.starts_with("$classesKeys = ")).expect("the Explorer entries").to_string();
    let explorer = entries("scripts/install-windows-ui.ps1");
    assert_eq!(explorer, entries("scripts/uninstall-windows-ui.ps1"));
    assert!([".zip", ".rar", ".7z", ".iso", ".msi"].iter().all(|kind| explorer.contains(&format!("'{kind}'"))), "{explorer}");
    for file in ["7-Zip\\7z.exe", "7-Zip\\7z.dll", "7-Zip\\License.txt"] {
        assert!(read("scripts/uninstall-windows-ui.ps1").contains(file), "{file} stays");
    }
}

/// Windows PowerShell 5.1 reads a script without a byte order mark in the ANSI code page, and `irm | iex` chokes on the mark.
#[test]
fn the_windows_scripts_are_plain_ascii() {
    for rel in ["docs/install.ps1", "scripts/install-windows-ui.ps1", "scripts/uninstall-windows-ui.ps1", "scripts/Install-zts.cmd"] {
        let bytes = fs::read(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        assert!(bytes.is_ascii(), "{rel} has a character outside ASCII");
    }
}

/// PowerShell reads a script with a piece cut out of it without a complaint (a stray `catch` is a command to it), and
/// fails only when it gets there. A function nobody calls is the trace of such a cut.
#[test]
fn every_function_of_the_windows_scripts_is_used() {
    for rel in ["scripts/install-windows-ui.ps1", "scripts/uninstall-windows-ui.ps1"] {
        let script = read(rel);
        let code: Vec<&str> = script.lines().filter(|l| !l.trim_start().starts_with('#')).collect();
        for def in code.iter().filter_map(|l| l.strip_prefix("function ")) {
            let name = def.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).next().unwrap();
            let used = code.iter().any(|l| !l.starts_with("function ") && l.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).any(|w| w == name));
            assert!(used, "{rel}: {name} is never called");
        }
    }
}

#[test]
fn the_website_offers_this_release() {
    let page = read("docs/index.html");
    let zip = format!("https://github.com/zts-rs/zts/releases/download/v{VERSION}/zts-v{VERSION}-windows-x86_64.zip");
    assert!(page.contains(&zip), "the page does not link {zip}");
    for link in page.match_indices("releases/download/v").map(|(at, _)| &page[at..at + 60]) {
        assert!(link.starts_with(&format!("releases/download/v{VERSION}/")), "an old download: {link}");
    }
    let command = "powershell -ExecutionPolicy Bypass -c \"irm https://zts-rs.github.io/zts/install.ps1 | iex\"";
    assert!(page.contains(&command.replace('"', "&quot;")) || page.contains(&format!("<code>{command}</code>")), "the page does not show {command}");
    assert!(read("README.md").contains(command) && read("scripts/README-windows.md").contains(command), "a README does not show {command}");
}

/// There is no Linux package: a button for it must lead to the instructions that work.
#[test]
fn the_linux_button_does_not_lead_to_the_windows_zip() {
    let page = read("docs/index.html");
    let button = page.lines().find(|l| l.contains("#i-linux") && l.contains("class=\"btn")).expect("a Linux button");
    assert!(!button.contains("/releases/"), "{button}");
}

/// systemd-run names a scope after its own process. `systemd-run --scope zts run app` keeps that process, so the scope
/// of `zts` got the name of the one it was already in: "Unit run-p….scope was already loaded".
#[test]
fn the_linux_command_names_its_scope_itself() {
    let script = read("scripts/zts-linux");
    let call = script.lines().find(|l| l.contains("systemd-run")).expect("a systemd-run call");
    assert!(call.contains("--unit=\"zts-run-$$-$RANDOM$RANDOM\""), "{call}");
}
