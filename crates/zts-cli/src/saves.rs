//! `zts saves`.

use std::path::{Path, PathBuf};

use zts_core::backend::SandboxBackend;
use zts_core::profile::Profile;
use zts_core::put::{put_all, Done};
use zts_core::saves::{copy_out, find, jobs, open_copy, About, Copied, Files, Save, Spot};
use zts_core::store::{Step, Store};
use zts_core::{Result, ZtsError};

use crate::{backend, open_store, open_store_for, telling, Flags, USAGE};

const HOW: &str = "zts saves <app> [--from <app or copy> | --to <folder>] [--json]";

/// `zts saves`: what an app saved, copied out of its sandbox or into another one.
pub fn cmd_saves(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--from", "--to"], &["--progress", "--json"])?;
    let [app] = f.positional.as_slice() else { return Err(ZtsError::Usage(format!("{HOW}\n\n{USAGE}"))) };
    let json = |answer: serde_json::Result<String>| answer.map(|text| zts_core::say!("{text}")).map_err(|e| ZtsError::Usage(e.to_string())).map(|()| 0);
    let backend = backend()?;
    match (f.get("--from"), f.get("--to")) {
        (Some(_), Some(_)) => Err(ZtsError::Usage(format!("--from and --to exclude each other\n\n{HOW}"))),
        (None, None) => {
            let saves = list(&open_store_for(true)?, &*backend, app)?;
            if f.has("--json") {
                return json(serde_json::to_string(&saves));
            }
            if saves.is_empty() {
                zts_core::say!("{app} has saved nothing yet (that zts could tell from its other files)");
                return Ok(0);
            }
            let width = saves.iter().map(|s| s.name.chars().count()).max().unwrap_or(0);
            zts_core::say!("saved games and settings of {app}:");
            for s in &saves {
                zts_core::say!("  {:width$}  {} file(s), {}", s.name, s.files, size(s.bytes));
            }
            zts_core::say!("(`zts saves {app} --to <folder>` copies them out; `zts saves <other app> --from {app}` copies them into another app)");
            Ok(0)
        }
        (Some(from), None) => {
            let store = telling(open_store()?, f.has("--progress"));
            let done = bring(&store, &*backend, app, from)?;
            if f.has("--json") {
                return json(serde_json::to_string(&done));
            }
            let (files, replaced) = done.iter().fold((0, 0), |n, d| (n.0 + d.files, n.1 + d.replaced));
            zts_core::say!("{app} has the saved games and settings of {from} now: {files} file(s), {replaced} of them in place of its own (`zts put {app} --undo` takes this back)");
            Ok(0)
        }
        (None, Some(to)) => {
            let copied = take_out(&open_store()?, &*backend, app, Path::new(to))?;
            if f.has("--json") {
                return json(serde_json::to_string(&copied));
            }
            zts_core::say!("copied {} file(s) to {}", copied.files, copied.to.display());
            zts_core::say!("(`zts saves <app> --from {}` brings them back)", zts_core::quoted(copied.to.to_string_lossy()));
            Ok(0)
        }
    }
}

fn size(bytes: u64) -> String {
    if bytes < 1_000_000 { format!("{} KB", bytes.div_ceil(1000)) } else { zts_core::disk::readable_size(bytes) }
}

/// The folder of every [`Spot`] of the title, as it calls them.
fn folders(store: &Store, backend: &dyn SandboxBackend, profile: &Profile) -> Result<Vec<(Spot, String)>> {
    let mut all = backend.save_folders(store, profile)?;
    let game = backend.start_folder(store, profile)?;
    // (An app that was installed into the user's folder is looked through already.)
    let low = |path: &str| path.to_lowercase().replace('\\', "/") + "/";
    if !all.iter().any(|(_, folder)| low(&game).starts_with(&low(folder))) {
        all.push((Spot::Game, game));
    }
    Ok(all)
}

fn found_in(store: &Store, backend: &dyn SandboxBackend, profile: &Profile) -> Result<Vec<(Spot, zts_core::saves::Found)>> {
    let mut all = Vec::new();
    for (spot, folder) in folders(store, backend, profile)? {
        match backend.place_of(store, profile, &folder) {
            Ok(place) => all.push((spot, find(spot, &place)?)),
            // (An app that cannot change its own folder has saved nothing there.)
            Err(_) if spot == Spot::Game => {}
            Err(e) => return Err(e),
        }
    }
    Ok(all)
}

fn list(store: &Store, backend: &dyn SandboxBackend, app: &str) -> Result<Vec<Save>> {
    let profile = store.load_profile(app)?;
    Ok(found_in(store, backend, &profile)?.into_iter().flat_map(|(_, found)| found.saves).collect())
}

fn take_out(store: &Store, backend: &dyn SandboxBackend, app: &str, to: &Path) -> Result<Copied> {
    if !to.is_dir() {
        return Err(ZtsError::NotFound(format!("the folder {}", to.display())));
    }
    store.while_it_does_not_run(app, || {
        let profile = store.load_profile(app)?;
        copy_out(&About { app: app.into(), kind: profile.app.kind }, files_of(store, backend, &profile)?, to)
    })
}

fn files_of(store: &Store, backend: &dyn SandboxBackend, profile: &Profile) -> Result<Vec<Files>> {
    let found = found_in(store, backend, profile)?;
    let programs: usize = found.iter().map(|(_, f)| f.programs).sum();
    if programs > 0 {
        zts_core::say_err!("zts: note: {programs} program(s) between the saves stay in the sandbox");
    }
    Ok(found.into_iter().map(|(spot, found)| (spot, found.into_files())).collect())
}

/// Copies what `from` (another app, or the folder of a copy) saved into `app`.
fn bring(store: &Store, backend: &dyn SandboxBackend, app: &str, from: &str) -> Result<Vec<Done>> {
    store.while_it_does_not_run(app, || {
        let profile = store.load_profile(app)?;
        let into = |(about, found): (About, Vec<Files>)| {
            if about.kind != profile.app.kind {
                return Err(ZtsError::Usage(format!("{} is a program for {:?} and {app} one for {:?}: they save in different places", about.app, about.kind, profile.app.kind)));
            }
            if found.iter().all(|(_, files)| files.is_empty()) {
                return Err(ZtsError::NotFound(format!("{} has saved nothing that zts could copy", about.app)));
            }
            let folders = folders(store, backend, &profile)?;
            let place_of = |spot: Spot| {
                // (Where the app lies in the user's own folder, that is the place for what lay next to the other one.)
                let folder = folders.iter().find(|(s, _)| *s == spot).map(|(_, folder)| folder.clone());
                backend.place_of(store, &profile, &folder.map_or_else(|| backend.start_folder(store, &profile), Ok)?)
            };
            put_all(jobs(found, &place_of)?, &|done, total| store.tell(Step::Copying, done, total))
        };
        if from == app {
            return Err(ZtsError::Usage(format!("{app} has its own saves already")));
        }
        if store.list_apps()?.iter().any(|a| a == from) {
            return store.while_it_does_not_run(from, || {
                let other = store.load_profile(from)?;
                into((About { app: from.into(), kind: other.app.kind }, files_of(store, backend, &other)?))
            });
        }
        let folder = PathBuf::from(from);
        if !folder.is_dir() {
            return Err(ZtsError::NotFound(format!("{from}: neither an app in zts nor a folder")));
        }
        into(open_copy(&folder)?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Fake;
    use crate::take_files_back;
    use zts_core::profile::AppKind;

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn a_newer_version_gets_the_saves_of_the_older_one() {
        let root = std::env::temp_dir().join(format!("zts-cli-saves-{}", zts_core::canary::random_token()));
        for (file, text) in [
            ("src/game.exe", "MZ"),
            ("lin/game.sh", "#!/bin/sh\n"),
            ("box/old/users/me/Documents/G/1.dat", "level 9"),
            ("box/old/Games/G/bin/save/2.dat", "level 3"),
            ("box/new/users/me/Documents/G/1.dat", "level 1"),
            ("box/new/Games/G/bin/game.exe", "MZ"),
            ("out/x", ""),
        ] {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), text).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        for app in ["old", "new", "empty"] {
            store.add_app(app, &root.join("src"), Some("game.exe"), AppKind::Windows).unwrap();
            std::fs::create_dir_all(root.join("box").join(app)).unwrap();
        }
        store.add_app("linux", &root.join("lin"), Some("game.sh"), AppKind::Linux).unwrap();
        let mut b = Fake::default();
        b.drive_c = root.join("box");
        let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap_or_default();

        let names: Vec<_> = list(&store, &b, "old").unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["Documents\\G", "the app's folder\\save"]);

        let done = bring(&store, &b, "new", "old").unwrap();
        assert_eq!(done.iter().map(|d| (d.files, d.replaced)).collect::<Vec<_>>(), [(1, 1), (1, 0)]);
        assert_eq!((read("box/new/users/me/Documents/G/1.dat"), read("box/new/Games/G/bin/save/2.dat")), ("level 9".into(), "level 3".into()));
        assert_eq!(take_files_back(&store, &b, "new").unwrap().restored, 1);
        assert_eq!((read("box/new/users/me/Documents/G/1.dat"), read("box/new/Games/G/bin/save/2.dat")), ("level 1".into(), String::new()));

        // Out to a folder of the user's, and back.
        let copied = take_out(&store, &b, "old", &root.join("out")).unwrap();
        assert_eq!(copied.to, root.join("out/old saves"));
        bring(&store, &b, "new", copied.to.to_str().unwrap()).unwrap();
        assert_eq!(read("box/new/users/me/Documents/G/1.dat"), "level 9");

        for (app, from, why) in [("new", "new", "its own"), ("new", "empty", "saved nothing"), ("linux", "old", "different places"), ("new", "gone", "neither"), ("gone", "old", "gone")] {
            let e = bring(&store, &b, app, from).unwrap_err().to_string();
            assert!(e.contains(why), "{app} from {from}: {e}");
        }
        assert!(take_out(&store, &b, "empty", &root.join("out")).unwrap_err().to_string().contains("saved nothing"));
        assert!(take_out(&store, &b, "old", &root.join("nowhere")).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
