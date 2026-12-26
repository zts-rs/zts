//! `zts edit`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zts_core::backend::SandboxBackend;
use zts_core::profile::AppKind;
use zts_core::programs::{inside, is_in_the_box, words};
use zts_core::put::{put, Done, Place, Source};
use zts_core::saves::find;
use zts_core::store::Store;
use zts_core::texts::{self, Text};
use zts_core::{Result, ZtsError};

use crate::{backend, open_store, open_store_for, Flags, USAGE};

const HOW: &str = "zts edit <app> [<file> [--show | --from <file>]] [--json]";

/// `zts edit`: the settings files of an app that are text, and what the user changes in one.
pub fn cmd_edit(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--from"], &["--show", "--json"])?;
    let json = |answer: serde_json::Value| zts_core::say!("{answer}");
    let backend = backend()?;
    let (app, file) = match (f.positional.as_slice(), f.get("--from")) {
        ([app], None) if !f.has("--show") => {
            let files = list(&open_store_for(true)?, &*backend, app)?;
            if f.has("--json") {
                json(files.into());
                return Ok(0);
            }
            if files.is_empty() {
                zts_core::say!("{app} has no settings file (that zts could tell from its other files)");
                return Ok(0);
            }
            zts_core::say!("settings files of {app}:");
            files.iter().for_each(|file| zts_core::say!("  {file}"));
            zts_core::say!("(`zts edit {app} <file>` opens one)");
            return Ok(0);
        }
        ([app, file], from) if from.is_none() || !f.has("--show") => (app, file),
        _ => return Err(ZtsError::Usage(format!("{HOW}\n\n{USAGE}"))),
    };
    if f.get("--from").is_none() && (f.has("--show") || f.has("--json")) {
        let (path, text) = read(&open_store_for(true)?, &*backend, app, file)?;
        if f.has("--json") {
            json(serde_json::json!({ "path": path, "text": text.text }));
        } else {
            zts_core::say!("{}", text.text.trim_end_matches('\n'));
        }
        return Ok(0);
    }
    let store = open_store()?;
    let done = match f.get("--from") {
        Some(from) => {
            let text = texts::open(Path::new(from))?.text;
            change(&store, &*backend, app, file, None, &text)?
        }
        None => in_the_editor(&store, &*backend, app, file, &mut open_in_editor)?,
    };
    if f.has("--json") {
        json(serde_json::to_value(&done).map_err(|e| ZtsError::Usage(e.to_string()))?);
        return Ok(0);
    }
    match done {
        Some(done) => zts_core::say!("changed {file} in {} (`zts put {app} --undo` takes this back)", done.into),
        None => zts_core::say!("nothing changed"),
    }
    Ok(0)
}

/// The settings files of an app, as it calls them: the ones around its program, then what it wrote into the user's folders.
fn list(store: &Store, backend: &dyn SandboxBackend, app: &str) -> Result<Vec<String>> {
    let profile = store.load_profile(app)?;
    let around = backend.start_folder(store, &profile).and_then(|folder| backend.place_of(store, &profile, &folder)).and_then(|place| texts::around(&place));
    let mut all = around.as_ref().cloned().unwrap_or_default();
    for (spot, folder) in backend.save_folders(store, &profile)? {
        let place = match backend.place_of(store, &profile, &folder) {
            Ok(place) => place,
            // (An app that never ran has no folders of a user yet.)
            Err(_) if around.is_ok() => break,
            Err(e) => return Err(e),
        };
        let written = find(spot, &place)?.into_files();
        let small = |at: &Path| std::fs::symlink_metadata(at).is_ok_and(|meta| meta.len() <= texts::LONGEST);
        for (_, path) in written.iter().filter(|(at, path)| texts::is_setting(path) && small(at)).take(texts::MOST) {
            let name = place.name_of(&[&place.folder[..], path].concat());
            // (An app can be installed into the user's folder.)
            if !all.contains(&name) {
                all.push(name);
            }
        }
    }
    Ok(all)
}

/// The folder a file is in, and its name there. `file` is its whole path, or the one from the app's folder.
fn place_of(store: &Store, backend: &dyn SandboxBackend, app: &str, file: &str) -> Result<(Place, String)> {
    let profile = store.load_profile(app)?;
    let sep = if profile.app.kind == AppKind::Windows { "\\" } else { "/" };
    let whole = if is_in_the_box(file) {
        file.to_string()
    } else {
        format!("{}{sep}{}", backend.start_folder(store, &profile)?, inside(file, profile.app.kind))
    };
    let whole = if profile.app.kind == AppKind::Windows { whole.replace('/', "\\") } else { whole };
    let (folder, name) = whole.rsplit_once(sep).filter(|(_, name)| !name.is_empty()).ok_or_else(|| ZtsError::Usage(format!("{file} names no file")))?;
    // (`C:` alone is no folder; its root is.)
    let folder = if folder.is_empty() || folder.ends_with(':') { format!("{folder}{sep}") } else { folder.to_string() };
    Ok((backend.place_of(store, &profile, &folder)?, name.to_string()))
}

/// The whole path of a file of the app, as the app calls it, and what is in it.
fn read(store: &Store, backend: &dyn SandboxBackend, app: &str, file: &str) -> Result<(String, Text)> {
    let (place, name) = place_of(store, backend, app, file)?;
    let there = place.file(&name)?.ok_or_else(|| ZtsError::NotFound(format!("{file} in the sandbox of {app} (`zts edit {app}` lists its settings files)")))?;
    let found = there.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(name);
    Ok((place.name_of(&[&place.folder[..], &[found]].concat()), texts::open(&there)?))
}

/// Puts `text` in place of what is in the file. `None`: that is what it has. `seen` is what the user began with: refused
/// if the file has something else by now.
fn change(store: &Store, backend: &dyn SandboxBackend, app: &str, file: &str, seen: Option<&Text>, text: &str) -> Result<Option<Done>> {
    store.while_it_does_not_run(app, || {
        let (path, now) = read(store, backend, app, file)?;
        if seen.is_some_and(|seen| *seen != now) {
            return Err(ZtsError::Usage(format!("{path} was changed meanwhile; nothing was done")));
        }
        let bytes = now.with(text)?;
        if bytes == now.with(&now.text)? {
            return Ok(None);
        }
        let (place, _) = place_of(store, backend, app, &path)?;
        let name = path.rsplit(['\\', '/']).next().unwrap_or(&path);
        let new = Scratch::new(name, &bytes)?;
        put(&[Source { path: new.file.clone(), contents: false }], &place, true, &|_, _| {}).map(Some)
    })
}

/// Lets the user change a copy of the file with `edit`, and puts it back.
fn in_the_editor(store: &Store, backend: &dyn SandboxBackend, app: &str, file: &str, edit: &mut dyn FnMut(&Path) -> Result<()>) -> Result<Option<Done>> {
    let (path, seen) = store.while_it_does_not_run(app, || read(store, backend, app, file))?;
    let mut copy = Scratch::new(path.rsplit(['\\', '/']).next().unwrap_or(&path), seen.text.as_bytes())?;
    edit(&copy.file)?;
    let text = texts::open(&copy.file)?.text;
    // (What the user wrote is not lost with the refusal.)
    change(store, backend, app, &path, Some(&seen), &text).map_err(|e| {
        copy.keep = true;
        ZtsError::Usage(format!("{e}\nwhat you wrote is in {}", copy.file.display()))
    })
}

fn open_in_editor(file: &Path) -> Result<()> {
    let chosen = ["VISUAL", "EDITOR"].iter().filter_map(|name| std::env::var(name).ok()).find(|line| !line.trim().is_empty());
    let mut tried: Vec<Vec<String>> = chosen.iter().map(|line| words(line)).collect::<Result<_>>()?;
    let usual: &[&str] = if cfg!(windows) { &["notepad.exe"] } else { &["nano", "vim", "vi"] };
    tried.extend(usual.iter().map(|name| vec![name.to_string()]));
    let began = Instant::now();
    let mut ended = None;
    for line in &tried {
        match std::process::Command::new(&line[0]).args(&line[1..]).arg(file).status() {
            Ok(status) => {
                ended = Some(status);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(ZtsError::io(format!("starting {}", line[0]), e)),
        }
    }
    let Some(status) = ended else {
        return Err(ZtsError::NotFound("an editor (the variable EDITOR names one)".into()));
    };
    if !status.success() {
        return Err(ZtsError::Usage(format!("the editor ended with an error ({status}); nothing was changed")));
    }
    // (One with a window may hand the file over to a window that is open already, and end.)
    if began.elapsed() < Duration::from_secs(2) {
        zts_core::say_err!("zts: press Enter here when you have saved the file");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    Ok(())
}

/// A file in a new folder that is only the user's. Both go when this goes.
struct Scratch {
    folder: PathBuf,
    file: PathBuf,
    keep: bool,
}

impl Scratch {
    fn new(name: &str, bytes: &[u8]) -> Result<Scratch> {
        let folder = std::env::temp_dir().join(format!("zts-edit-{}", zts_core::canary::random_token()));
        let writing = |e| ZtsError::io(format!("writing into {}", folder.display()), e);
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut maker = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut maker, 0o700);
        maker.create(&folder).map_err(writing)?;
        let this = Scratch { file: folder.join(name), folder: folder.clone(), keep: false };
        std::fs::File::create_new(&this.file).and_then(|mut file| file.write_all(bytes)).map_err(writing)?;
        Ok(this)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::take_files_back;
    use crate::tests::Fake;
    use std::fs;

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn the_language_of_a_game_is_changed_in_its_sandbox_and_back() {
        let root = std::env::temp_dir().join(format!("zts-cli-edit-{}", zts_core::canary::random_token()));
        for (file, text) in [
            ("src/game.exe", "MZ"),
            ("box/g/Games/G/bin/steam_emu.ini", "[Settings]\r\nLanguage=russian\r\n"),
            ("box/g/Games/G/bin/logo.cfg", "\0\u{1}\u{2}"),
            ("box/g/users/me/Documents/G/options.ini", "volume=1\n"),
            ("box/g/users/me/Documents/G/1.dat", "level 1"),
        ] {
            fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            fs::write(root.join(file), text).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        for app in ["g", "new"] {
            store.add_app(app, &root.join("src"), Some("game.exe"), AppKind::Windows).unwrap();
        }
        let mut b = Fake::default();
        b.drive_c = root.join("box");
        let ini = "C:\\Games\\G\\bin\\steam_emu.ini";
        assert_eq!(list(&store, &b, "g").unwrap(), [ini, "C:\\Games\\G\\bin\\logo.cfg", "C:\\users\\me\\Documents\\G\\options.ini"]);

        let now = || fs::read_to_string(root.join("box/g/Games/G/bin/steam_emu.ini")).unwrap();
        for file in [ini, "steam_emu.ini", ".\\STEAM_emu.ini", "c:/games/g/BIN/steam_emu.ini"] {
            let (path, text) = read(&store, &b, "g", file).unwrap();
            assert_eq!((path.to_lowercase(), text.text.as_str()), (ini.to_lowercase(), "[Settings]\nLanguage=russian\n"), "{file}");
        }
        assert_eq!(change(&store, &b, "g", "steam_emu.ini", None, "[Settings]\nLanguage=russian\n").unwrap(), None);
        let done = change(&store, &b, "g", "Steam_Emu.ini", None, "[Settings]\nLanguage=arabic\n").unwrap().unwrap();
        assert_eq!((done.files, done.replaced), (1, 1));
        assert_eq!(now(), "[Settings]\r\nLanguage=arabic\r\n");
        assert_eq!(fs::read_dir(root.join("box/g/Games/G/bin")).unwrap().count(), 2, "its name stays as it is");
        assert_eq!(take_files_back(&store, &b, "g").unwrap().restored, 1);
        assert_eq!(now(), "[Settings]\r\nLanguage=russian\r\n");

        // In an editor: a copy that is gone afterwards, unless the text could not go back.
        let mut seen = PathBuf::new();
        let mut types = |copy: &Path| {
            seen = copy.to_path_buf();
            fs::write(copy, fs::read_to_string(copy).unwrap().replace("russian", "english")).map_err(|e| ZtsError::io("x", e))
        };
        in_the_editor(&store, &b, "g", "steam_emu.ini", &mut types).unwrap().unwrap();
        assert_eq!(now(), "[Settings]\r\nLanguage=english\r\n");
        assert!(seen.ends_with("steam_emu.ini") && !seen.parent().unwrap().exists());
        assert_eq!(in_the_editor(&store, &b, "g", "steam_emu.ini", &mut |_| Ok(())).unwrap(), None);
        let mut meanwhile = |copy: &Path| {
            fs::write(root.join("box/g/Games/G/bin/steam_emu.ini"), "other").unwrap();
            fs::write(copy, "mine").map_err(|e| ZtsError::io("x", e))
        };
        let e = in_the_editor(&store, &b, "g", "steam_emu.ini", &mut meanwhile).unwrap_err().to_string();
        assert!(e.contains("changed meanwhile"), "{e}");
        let kept = PathBuf::from(e.split("what you wrote is in ").nth(1).unwrap());
        assert_eq!((fs::read_to_string(&kept).unwrap(), now()), ("mine".into(), "other".into()));
        fs::remove_dir_all(kept.parent().unwrap()).unwrap();

        for (file, why) in [("gone.ini", "gone.ini"), ("logo.cfg", "not a text"), ("C:\\Games\\", "no file"), ("..\\..\\x.ini", "..")] {
            let e = change(&store, &b, "g", file, None, "a").unwrap_err().to_string();
            assert!(e.contains(why), "{file}: {e}");
        }
        fs::remove_dir_all(&root).unwrap();
    }
}
