//! Whether this computer lets zts make a sandbox at all, and what to change if not. The settings that decide it differ by
//! distribution and look fine one by one: only making one tells.

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::bwrap::{bwrap_supports, BwrapBuilder, HostGuard};

/// Makes an empty sandbox with the namespaces of a real one. `Err`: why not, for the user.
pub fn sandbox(bwrap: &Path, zts: Option<&Path>) -> Result<(), String> {
    let mut b = BwrapBuilder::new(bwrap.to_path_buf(), HostGuard::from_env(vec![]));
    b.isolation(bwrap_supports(bwrap, "--disable-userns"));
    let argv = b.system_base().map(|_| ()).and_then(|_| b.finish(&["/usr/bin/true".into()])).map_err(|e| e.to_string())?.argv;
    let out = Command::new(&argv[0]).args(&argv[1..]).env_clear().stdin(Stdio::null()).output().map_err(|e| format!("{}: {e}", argv[0]))?;
    if out.status.success() {
        return Ok(());
    }
    let is = |file: &str, value: &str| fs::read_to_string(format!("/proc/sys/{file}")).is_ok_and(|s| s.trim() == value);
    let rules = Rules {
        apparmor: is("kernel/apparmor_restrict_unprivileged_userns", "1"),
        none: is("user/max_user_namespaces", "0"),
        not_for_users: is("kernel/unprivileged_userns_clone", "0"),
    };
    Err(why(&rules, &String::from_utf8_lossy(&out.stderr), &zts.map_or("zts".into(), |z| z.display().to_string())))
}

/// The settings that keep a program without rights from making a namespace.
#[derive(Debug, Clone, Copy, Default)]
struct Rules {
    /// Ubuntu from 23.10 on: only programs that an AppArmor profile names may.
    apparmor: bool,
    /// `user.max_user_namespaces = 0`
    none: bool,
    /// `kernel.unprivileged_userns_clone = 0` (Debian before 11, hardened kernels)
    not_for_users: bool,
}

/// Where the profile of [`apparmor_profile`] goes.
const PROFILE: &str = "/etc/apparmor.d/zts";

fn why(rules: &Rules, said: &str, zts: &str) -> String {
    let set = |setting: &str| format!("this computer is set up so that no program can make a sandbox. Allow it with: echo '{setting}' | sudo tee /etc/sysctl.d/90-zts.conf && sudo sysctl --system");
    if rules.none {
        set("user.max_user_namespaces = 15000")
    } else if rules.not_for_users {
        set("kernel.unprivileged_userns_clone = 1")
    } else if rules.apparmor {
        format!("this computer (Ubuntu's AppArmor rules) lets only programs it knows make a sandbox. Allow zts, once: {} apparmor | sudo tee {PROFILE} && sudo apparmor_parser -r {PROFILE}", in_shell(zts))
    } else {
        let line = said.lines().map(str::trim).rfind(|l| !l.is_empty()).unwrap_or("it gave no reason");
        format!("bubblewrap could not make a sandbox: {}", line.chars().filter(|c| !c.is_control()).take(300).collect::<String>())
    }
}

/// `path` as one word of a shell's command line.
fn in_shell(path: &str) -> String {
    if path.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-+".contains(&b)) {
        path.into()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// The AppArmor profile that lets the program at `zts`, and what it starts, make namespaces; it changes nothing else.
/// (bubblewrap by itself stays as restricted as it was.)
pub fn apparmor_profile(zts: &Path) -> Result<String, String> {
    let path = zts.to_str().filter(|p| !p.chars().any(char::is_control)).ok_or("the path of zts has characters that a profile cannot hold")?;
    let literal: String = path.chars().flat_map(|c| ['\\'].into_iter().filter(move |_| "*?[]{}^\\\"@".contains(c)).chain([c])).collect();
    Ok(format!(
        "# Lets zts make its sandboxes (made by `zts apparmor`).\nabi <abi/4.0>,\ninclude <tunables/global>\n\nprofile zts \"{literal}\" flags=(unconfined) {{\n  userns,\n  include if exists <local/zts>\n}}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setting_in_the_way_is_named_with_the_command_that_changes_it() {
        let said = "bwrap: setting up uid map: Permission denied\n";
        let e = why(&Rules { apparmor: true, ..Default::default() }, said, "/home/u/.local/bin/zts-bin");
        assert!(e.contains("/home/u/.local/bin/zts-bin apparmor | sudo tee /etc/apparmor.d/zts && sudo apparmor_parser -r /etc/apparmor.d/zts"), "{e}");
        assert!(why(&Rules { none: true, apparmor: true, ..Default::default() }, said, "zts").contains("user.max_user_namespaces"));
        assert!(why(&Rules { not_for_users: true, apparmor: true, ..Default::default() }, said, "zts").contains("unprivileged_userns_clone = 1"));
        // Nothing known is in the way: what bubblewrap said itself.
        let e = why(&Rules::default(), "x\nbwrap: No permissions to create new namespace\n\n", "zts");
        assert!(e.ends_with("bwrap: No permissions to create new namespace"), "{e}");
        assert!(why(&Rules::default(), "", "zts").contains("no reason"));
    }

    #[test]
    fn the_command_can_be_pasted_whatever_the_path_is() {
        assert_eq!(in_shell("/opt/zts/zts-bin"), "/opt/zts/zts-bin");
        assert_eq!(in_shell("/home/a b/it's/zts"), "'/home/a b/it'\\''s/zts'");
    }

    #[test]
    fn the_profile_names_this_file_and_no_pattern() {
        let p = apparmor_profile(Path::new("/home/u/my {games}*/zts-bin")).unwrap();
        assert!(p.contains("profile zts \"/home/u/my \\{games\\}\\*/zts-bin\" flags=(unconfined) {"), "{p}");
        assert!(p.contains("\n  userns,\n"));
        assert!(apparmor_profile(Path::new("/a\n}\nprofile x /** {")).is_err());
    }

    /// The tests of the sandbox itself need one, so this computer can make it.
    #[test]
    fn a_computer_that_can_make_a_sandbox_is_told_so() {
        let bwrap = Path::new("/usr/bin/bwrap");
        if bwrap.exists() && Command::new(bwrap).args(["--unshare-all", "--ro-bind", "/", "/", "/usr/bin/true"]).status().is_ok_and(|s| s.success()) {
            assert_eq!(sandbox(bwrap, None), Ok(()));
        }
    }
}
