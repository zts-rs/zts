//! A shortcut of an app: it opens the launcher and plays the app, inside zts as always.
//!
//! On Windows it goes to the desktop, on Linux to the menu of programs and, where there is one, the desktop. The name says
//! "(zts)", so nobody takes it for a game that is installed on the PC itself.

use std::io;
use std::path::{Path, PathBuf};

/// The name of `app` as the launcher shows it, and that it runs in zts.
pub fn title(app: &str) -> String {
    let words = app.split(['-', '_']).filter(|w| !w.is_empty()).map(|w| w[..1].to_uppercase() + &w[1..]);
    format!("{} (zts)", words.collect::<Vec<_>>().join(" "))
}

/// Says in an entry which app it is for, and that zts made it.
const MARK: &str = "X-Zts-App=";

/// A Linux entry for `app` that starts `launcher`.
pub fn entry(app: &str, launcher: &str, icon: &str) -> String {
    let text = |value: &str| value.replace('\\', "\\\\");
    // The command is read twice: as a text like every other line, then for its quotes. A `%` stands for a file there.
    let mut command = String::new();
    for c in launcher.replace('%', "%%").chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            command.push('\\');
        }
        command.push(c);
    }
    let lines = [
        ("Type=", "Application".to_string()),
        ("Name=", title(app)),
        ("Comment=", "Runs in the zts sandbox".into()),
        ("Exec=", format!("\"{}\" --play {app}", text(&command))),
        ("TryExec=", text(launcher)),
        ("Icon=", text(icon)),
        ("Terminal=", "false".into()),
        ("Categories=", "Game;".into()),
        (MARK, app.to_string()),
    ];
    lines.iter().fold("[Desktop Entry]\n".to_string(), |all, (key, value)| all + key + value + "\n")
}

/// A Windows icon file of one PNG picture.
pub fn ico(side: u32, png: &[u8]) -> Vec<u8> {
    let side = u8::try_from(side).unwrap_or(0); // 0 stands for 256
    let mut file = vec![0, 0, 1, 0, 1, 0, side, side, 0, 0, 1, 0, 32, 0];
    file.extend((png.len() as u32).to_le_bytes());
    file.extend(22u32.to_le_bytes());
    file.extend(png);
    file
}

/// Where a Linux desktop looks for entries and pictures.
#[derive(Debug, Clone)]
pub struct Places {
    /// `~/.local/share`.
    pub data: PathBuf,
    /// The folder of the desktop, if there is one.
    pub desktop: Option<PathBuf>,
}

impl Places {
    fn entries(&self, app: &str) -> Vec<PathBuf> {
        let name = format!("zts-app-{app}.desktop");
        [Some(self.data.join("applications")), self.desktop.clone()].into_iter().flatten().map(|dir| dir.join(&name)).collect()
    }

    fn picture(&self, app: &str) -> PathBuf {
        self.data.join("icons").join(format!("zts-app-{app}.png"))
    }

    /// Puts the shortcut of `app` in its places and says where. `picture` writes the app's picture into a file and says
    /// whether it has one.
    pub fn add(&self, app: &str, launcher: &Path, picture: &dyn Fn(&Path) -> bool) -> io::Result<Vec<PathBuf>> {
        let launcher = launcher.to_str().filter(|l| !l.chars().any(char::is_control)).ok_or_else(|| io::Error::other("the path of zts has letters that no shortcut can hold"))?;
        let entries = self.entries(app);
        if let Some(other) = entries.iter().find(|e| e.exists() && !is_ours(e, app)) {
            return Err(io::Error::other(format!("{} is there already, and zts did not make it", other.display())));
        }
        let icon = self.picture(app);
        std::fs::create_dir_all(self.data.join("icons"))?;
        let icon = if picture(&icon) {
            icon.to_str().ok_or_else(|| io::Error::other("the picture's path is no text"))?.to_string()
        } else {
            let _ = std::fs::remove_file(icon);
            "zts".to_string()
        };
        let text = entry(app, launcher, &icon);
        for path in &entries {
            std::fs::create_dir_all(path.parent().expect("it is in a folder"))?;
            std::fs::write(path, &text)?;
            #[cfg(unix)]
            std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        }
        Ok(entries)
    }

    /// Takes the shortcut of `app` away, if it is still the one that zts made.
    pub fn remove(&self, app: &str) {
        for entry in self.entries(app).iter().filter(|e| is_ours(e, app)) {
            let _ = std::fs::remove_file(entry);
        }
        let _ = std::fs::remove_file(self.picture(app));
    }
}

/// The folder that `user-dirs.dirs` names for the desktop. `None`: there is to be none.
#[cfg(not(windows))]
fn desktop_folder(user_dirs: &str, home: &Path) -> Option<PathBuf> {
    let Some(named) = user_dirs.lines().find_map(|line| line.trim().strip_prefix("XDG_DESKTOP_DIR=")) else { return Some(home.join("Desktop")) };
    let named = named.trim_matches('"');
    let folder = match named.strip_prefix("$HOME") {
        Some(below) => home.join(below.trim_matches('/')),
        None => PathBuf::from(named),
    };
    (folder.is_absolute() && folder != home).then_some(folder)
}

#[cfg(not(windows))]
mod here {
    use super::*;

    fn places() -> Option<Places> {
        let absolute = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
        let home = absolute("HOME")?;
        let dirs = std::fs::read_to_string(absolute("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config")).join("user-dirs.dirs")).unwrap_or_default();
        Some(Places {
            data: absolute("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local/share")),
            desktop: desktop_folder(&dirs, &home).filter(|d| d.is_dir()),
        })
    }

    pub fn make(app: &str, launcher: &Path, picture: &dyn Fn(&Path) -> bool) -> Result<String, String> {
        let places = places().ok_or("zts could not find your folder.")?;
        places.add(app, launcher, picture).map_err(|e| format!("The shortcut could not be made: {e}."))?;
        let desktop = if places.desktop.is_some() { " and on the desktop" } else { "" };
        Ok(format!("{} is in the menu of your programs{desktop} now.", title(app)))
    }

    pub fn forget(app: &str) {
        if let Some(places) = places() {
            places.remove(app);
        }
    }
}

#[cfg(windows)]
mod here {
    use super::*;
    use std::process::Command;

    /// Windows has no other way to make one than its shell objects, and PowerShell brings them along. The text is always
    /// the same: what belongs to an app goes in by the environment, so no name or path is ever read as a command.
    const START: &str = "$ErrorActionPreference='Stop'; $path=Join-Path ([Environment]::GetFolderPath('Desktop')) ($env:ZTS_LINK+'.lnk'); \
        $there=Test-Path -LiteralPath $path; $link=(New-Object -ComObject WScript.Shell).CreateShortcut($path); $ours=$link.Arguments -eq $env:ZTS_ARGS; ";
    const MAKE: &str = "if($there -and -not $ours){ [Console]::Error.Write('taken'); exit 3 } \
        $link.TargetPath=$env:ZTS_TARGET; $link.Arguments=$env:ZTS_ARGS; $link.IconLocation=$env:ZTS_ICON; $link.WorkingDirectory=$env:ZTS_FOLDER; $link.Description='Runs in the zts sandbox'; $link.Save()";
    const FORGET: &str = "if($there -and $ours){ Remove-Item -LiteralPath $path }";

    fn shell(app: &str, does: &str, values: &[(&str, &Path)]) -> Result<Option<i32>, String> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let windows = std::env::var_os("SystemRoot").map(PathBuf::from).ok_or("zts could not find Windows' folder.")?;
        let mut command = Command::new(windows.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"));
        command.args(["-NoProfile", "-NonInteractive", "-Command", &format!("{START}{does}")]);
        command.env("ZTS_LINK", title(app)).env("ZTS_ARGS", format!("--play {app}")).envs(values.iter().copied()).creation_flags(CREATE_NO_WINDOW);
        crate::cli::output_within(command, std::time::Duration::from_secs(30)).map(|o| o.status.code())
    }

    /// The app's icon; it is there as long as zts made a shortcut (an empty file for an app without a picture).
    fn icon(app: &str) -> Option<PathBuf> {
        Some(crate::single::default_dir()?.join("icons").join(format!("{app}.ico")))
    }

    pub fn make(app: &str, launcher: &Path, picture: &dyn Fn(&Path) -> bool) -> Result<String, String> {
        const NOT_MADE: &str = "The shortcut could not be made.";
        let icon = icon(app).ok_or(NOT_MADE)?;
        let png = icon.with_extension("png");
        std::fs::create_dir_all(icon.parent().ok_or(NOT_MADE)?).map_err(|e| format!("{NOT_MADE} {e}"))?;
        let bytes = if picture(&png) { std::fs::read(&png).unwrap_or_default() } else { Vec::new() };
        let _ = std::fs::remove_file(&png);
        // (The width is in the picture itself, after its mark and the length and name of its first part.)
        let side = bytes.get(16..20).map_or(0, |b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        let shown = if bytes.is_empty() { launcher } else { &icon };
        std::fs::write(&icon, if bytes.is_empty() { Vec::new() } else { ico(side, &bytes) }).map_err(|e| format!("{NOT_MADE} {e}"))?;
        match shell(app, MAKE, &[("ZTS_TARGET", launcher), ("ZTS_FOLDER", launcher.parent().unwrap_or(launcher)), ("ZTS_ICON", shown)])? {
            Some(0) => Ok(format!("{} is on the desktop now.", title(app))),
            Some(3) => Err(format!("There is another shortcut with the name {} on the desktop already.", title(app))),
            _ => Err(format!("{NOT_MADE} Windows did not let zts put it on the desktop.")),
        }
    }

    pub fn forget(app: &str) {
        let Some(icon) = icon(app).filter(|i| i.exists()) else { return };
        if shell(app, FORGET, &[]).is_ok_and(|code| code == Some(0)) {
            let _ = std::fs::remove_file(icon);
        }
    }
}

/// `make` puts the shortcut of an app that `launcher` plays where the user finds it, and says where that is; `forget`
/// takes it away again.
pub use here::{forget, make};

fn is_ours(entry: &Path, app: &str) -> bool {
    std::fs::read_to_string(entry).is_ok_and(|text| text.lines().any(|line| line.strip_prefix(MARK) == Some(app)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shortcut_says_what_it_is() {
        assert_eq!(title("my-game_2"), "My Game 2 (zts)");
    }

    /// The path of the launcher is the user's: no letter of it may end the command or start another one.
    #[test]
    fn an_entry_starts_the_launcher_whatever_its_path() {
        let text = entry("my-game", "/home/a b/.local/bin/zts-ui", "/i/x.png");
        assert!(text.starts_with("[Desktop Entry]\nType=Application\nName=My Game (zts)\n"), "{text}");
        for line in ["Exec=\"/home/a b/.local/bin/zts-ui\" --play my-game", "TryExec=/home/a b/.local/bin/zts-ui", "Icon=/i/x.png", "Terminal=false", "X-Zts-App=my-game"] {
            assert!(text.lines().any(|l| l == line), "{line}: {text}");
        }
        let odd = entry("g", "/a%f\"$x`\\y/zts-ui", "i");
        assert!(odd.lines().any(|l| l == r#"Exec="/a%%f\\"\\$x\\`\\\\y/zts-ui" --play g"#), "{odd}");
        assert!(odd.lines().any(|l| l == r#"TryExec=/a%f"$x`\\y/zts-ui"#), "{odd}");
    }

    #[test]
    fn an_icon_file_holds_the_picture() {
        let file = ico(96, b"png");
        assert_eq!(file, [&[0, 0, 1, 0, 1, 0, 96, 96, 0, 0, 1, 0, 32, 0, 3, 0, 0, 0, 22, 0, 0, 0][..], b"png"].concat());
    }

    /// The folder can have any name in the user's language, and be switched off by naming the home folder itself.
    #[cfg(unix)]
    #[test]
    fn the_folder_of_the_desktop_is_the_users_choice() {
        let home = Path::new("/home/u");
        let named = |line: &str| desktop_folder(&format!("# comment\nXDG_DOWNLOAD_DIR=\"$HOME/D\"\n{line}\n"), home);
        assert_eq!(named("XDG_DESKTOP_DIR=\"$HOME/سطح المكتب\""), Some(home.join("سطح المكتب")));
        assert_eq!(named("XDG_DESKTOP_DIR=\"/data/desk\""), Some("/data/desk".into()));
        assert_eq!(named("XDG_DESKTOP_DIR=\"$HOME/\""), None);
        assert_eq!(named("XDG_DESKTOP_DIR=\"$HOME\""), None);
        assert_eq!(named(""), Some(home.join("Desktop")));
    }

    #[cfg(unix)]
    #[test]
    fn a_shortcut_is_put_and_taken_away() {
        let root = std::env::temp_dir().join(format!("zts-ui-shortcut-{}", zts_core::canary::random_token()));
        let places = Places { data: root.join("share"), desktop: Some(root.join("Desktop")) };
        std::fs::create_dir_all(root.join("Desktop")).unwrap();
        let launcher = Path::new("/opt/zts-ui");
        let put = places.add("game", launcher, &|to| std::fs::write(to, "png").is_ok()).unwrap();
        let (menu, desktop, picture) = (root.join("share/applications/zts-app-game.desktop"), root.join("Desktop/zts-app-game.desktop"), root.join("share/icons/zts-app-game.png"));
        assert_eq!(put, [menu.clone(), desktop.clone()]);
        assert!(std::fs::read_to_string(&menu).unwrap().contains(&format!("Icon={}\n", picture.display())));
        let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&desktop).unwrap().permissions());
        assert_eq!(mode & 0o111, 0o111, "desktops start only what may run");
        // Again: the picture may be another one by now, or none.
        places.add("game", launcher, &|_| false).unwrap();
        assert!(std::fs::read_to_string(&menu).unwrap().contains("Icon=zts\n") && !picture.exists());
        places.add("game", launcher, &|to| std::fs::write(to, "png").is_ok()).unwrap();
        // One that the user made of it is theirs.
        std::fs::write(&desktop, "[Desktop Entry]\nName=Mine\n").unwrap();
        places.remove("game");
        assert!(!menu.exists() && !picture.exists() && desktop.exists());
        assert!(places.add("game", launcher, &|_| false).is_err(), "nothing of the user's is written over");
        std::fs::remove_dir_all(root).unwrap();
    }
}
