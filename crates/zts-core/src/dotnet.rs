//! A program made for Microsoft's .NET that did not find it.
//!
//! Many small games, trainers and mod managers leave .NET out of their download. Without it they only show a window
//! with a link, which opens nothing in a sandbox, and end with a number.

use std::path::Path;

use serde_json::Value;

use crate::needs;

/// Where the program ran, which decides how .NET gets there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Under {
    Windows,
    /// Its .NET is its own: Wine's folder is the app's.
    Wine,
    Linux,
}

/// "There is no .NET" and "there is one, but not this version", as the starter of these programs ends.
const NO_HOST: u32 = 0x8000_8083;
const NO_FRAMEWORK: u32 = 0x8000_8096;
/// The largest `.runtimeconfig.json` that is read.
const MAX_CONFIG: u64 = 256 * 1024;

/// `Microsoft.WindowsDesktop.App` and `8.0`.
type Framework = (String, String);

/// What the program asks for in the file next to it. One that brings its own .NET asks for nothing.
fn asked_for(program: &Path) -> Vec<Framework> {
    let name = if program.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) { program.file_stem() } else { program.file_name() };
    let config = program.with_file_name(format!("{}.runtimeconfig.json", name.unwrap_or_default().to_string_lossy()));
    let Some(text) = std::fs::metadata(&config).ok().filter(|m| m.is_file() && m.len() <= MAX_CONFIG).and_then(|_| std::fs::read_to_string(&config).ok()) else {
        return Vec::new();
    };
    let config: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).unwrap_or_default();
    let options = |name: &str| config.get("runtimeOptions").and_then(|options| options.get(name));
    let several = options("frameworks").and_then(Value::as_array).into_iter().flatten();
    several.chain(options("framework")).filter_map(|f| Some((f["name"].as_str()?.into(), short(f["version"].as_str()?)?))).collect()
}

/// What the starter said is missing: `Framework: 'Microsoft.NETCore.App', version '8.0.0' (x64)`.
fn named(said: &str) -> Vec<Framework> {
    let quoted = |text: &str| text.split('\'').nth(1).map(str::to_string);
    let line = |line: &str| {
        let (name, version) = line.trim().strip_prefix("Framework:")?.split_once(", version ")?;
        Some((quoted(name)?, short(&quoted(version)?)?))
    };
    said.lines().filter_map(line).collect()
}

/// `8.0` of `8.0.11`.
fn short(version: &str) -> Option<String> {
    let mut parts = version.split('.');
    let mut number = || parts.next().filter(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()));
    Some(format!("{}.{}", number()?, number()?))
}

/// Why `program`, which ended with `code`, did not run, if it was for want of .NET. `said` is the end of its output,
/// `brought` the programs in its files.
pub fn why(program: &Path, code: i32, said: &str, brought: &[String], under: Under) -> Option<String> {
    let is = |end: u32| code as u32 == end || (under != Under::Windows && code as u32 == end & 0xff);
    if !is(NO_HOST) && !is(NO_FRAMEWORK) {
        return None;
    }
    let (asked, named) = (asked_for(program), named(said));
    // (On Linux the number is also that of a program that was ended with Ctrl+\.)
    if under == Under::Linux && asked.is_empty() && named.is_empty() && !said.contains(".NET location:") {
        return None;
    }
    let wanted = if named.is_empty() { asked } else { named };
    let version = wanted.first().map(|(_, version)| version.as_str()).unwrap_or_default();
    let spaced = if version.is_empty() { String::new() } else { format!(" {version}") };
    if under == Under::Linux {
        let package = if version.is_empty() { String::new() } else { format!(" (the package dotnet-runtime-{version})") };
        return Some(format!("it needs .NET{spaced}, which is not on this computer: install it{package}"));
    }
    let web = wanted.iter().any(|(name, _)| name == "Microsoft.AspNetCore.App");
    let (kind, setup) = if web { ("ASP.NET Core Runtime", "aspnetcore-runtime-") } else { (".NET Desktop Runtime", "windowsdesktop-runtime-") };
    let is_64 = needs::is_64(program).unwrap_or(true);
    let name = format!("Microsoft's {kind}{spaced} ({})", if is_64 { "x64" } else { "x86" });
    let how = needs::how_to_get(needs::setup_among(brought, &[&format!("{setup}{version}")]), "dotnet.microsoft.com", under == Under::Windows);
    Some(format!("it needs {name}{how}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::needs::sample::pe;

    struct Game(std::path::PathBuf);
    impl Game {
        fn with(config: &str, is_64: bool) -> Game {
            let folder = std::env::temp_dir().join(format!("zts-dotnet-{}", crate::canary::random_token()));
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("Game.exe"), pe(is_64, &["kernel32.dll"])).unwrap();
            if !config.is_empty() {
                std::fs::write(folder.join("Game.runtimeconfig.json"), config).unwrap();
            }
            Game(folder)
        }
        fn why(&self, code: u32, said: &str, brought: &[&str], under: Under) -> String {
            why(&self.0.join("Game.exe"), code as i32, said, &brought.iter().map(|b| b.to_string()).collect::<Vec<_>>(), under).unwrap_or_default()
        }
    }
    impl Drop for Game {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const DESKTOP: &str = r#"{"runtimeOptions":{"tfm":"net8.0","frameworks":[{"name":"Microsoft.NETCore.App","version":"8.0.0"},{"name":"Microsoft.WindowsDesktop.App","version":"8.0.0"}]}}"#;

    #[test]
    fn a_program_without_its_dotnet_says_which_one_and_where_it_is_to_be_had() {
        let game = Game::with(DESKTOP, true);
        let on_windows = game.why(NO_HOST, "", &["Game.exe"], Under::Windows);
        assert_eq!(on_windows, "it needs Microsoft's .NET Desktop Runtime 8.0 (x64): install that on this PC from dotnet.microsoft.com");
        // Wine hands on the last byte of the number.
        let under_wine = game.why(131, "", &["Game.exe"], Under::Wine);
        assert!(under_wine.starts_with("it needs Microsoft's .NET Desktop Runtime 8.0 (x64): ") && under_wine.contains("dotnet.microsoft.com") && under_wine.contains("Add files"), "{under_wine}");
        let brought = game.why(150, "", &["redist/windowsdesktop-runtime-6.0.1-win-x64.exe", "redist/windowsdesktop-runtime-8.0.3-win-x64.exe"], Under::Wine);
        assert!(brought.contains("choose redist/windowsdesktop-runtime-8.0.3-win-x64.exe"), "{brought}");
        assert_eq!(game.why(0, "", &[], Under::Wine) + &game.why(1, "", &[], Under::Wine) + &game.why(131, "", &[], Under::Windows), "", "ended for another reason");
    }

    #[test]
    fn it_is_known_without_the_file_next_to_the_program_too() {
        let game = Game::with("", false);
        let said = "You must install or update .NET to run this application.\n\nArchitecture: x86\nFramework: 'Microsoft.AspNetCore.App', version '6.0.0' (x86)\n.NET location: C:\\Program Files (x86)\\dotnet\\";
        assert!(game.why(NO_FRAMEWORK, said, &[], Under::Windows).starts_with("it needs Microsoft's ASP.NET Core Runtime 6.0 (x86): "));
        // Of one that is a single file and has a window, only the number is known.
        assert!(game.why(NO_HOST, "", &[], Under::Windows).starts_with("it needs Microsoft's .NET Desktop Runtime (x86): "));
        for broken in ["{", r#"{"runtimeOptions":{"framework":{"name":"Microsoft.NETCore.App","version":"; rm -rf /"}}}"#, "[]"] {
            assert!(Game::with(broken, true).why(NO_HOST, "", &[], Under::Windows).starts_with("it needs Microsoft's .NET Desktop Runtime (x64): "), "{broken}");
        }
    }

    #[test]
    fn a_linux_program_needs_the_package_of_the_system() {
        let game = Game::with(r#"{"runtimeOptions":{"tfm":"net9.0","framework":{"name":"Microsoft.NETCore.App","version":"9.0.1"}}}"#, true);
        assert_eq!(game.why(131, "", &[], Under::Linux), "it needs .NET 9.0, which is not on this computer: install it (the package dotnet-runtime-9.0)");
        std::fs::rename(game.0.join("Game.runtimeconfig.json"), game.0.join("My.Game.runtimeconfig.json")).unwrap();
        assert!(why(&game.0.join("My.Game"), 131, "", &[], Under::Linux).unwrap().contains("9.0"));
        let other = Game::with("", true);
        assert_eq!(other.why(131, "", &[], Under::Linux), "", "Ctrl+\\ ends a program with this number as well");
        assert_eq!(other.why(131, ".NET location: Not found", &[], Under::Linux), "it needs .NET, which is not on this computer: install it");
    }
}
