//! `zts icon`.

use std::path::PathBuf;

use zts_core::backend::SandboxBackend;
use zts_core::icon::{base64, of, Icon};
use zts_core::profile::AppKind;
use zts_core::store::Store;
use zts_core::{Result, ZtsError};

use crate::{backend, open_store_for, Flags};

/// `zts icon`: the picture of the program that Play starts, for the launcher's cards.
pub fn cmd_icon(args: &[String]) -> Result<u8> {
    let f = Flags::parse(args, &["--to"], &["--json"])?;
    let app = &f.exactly(1, "zts icon <app> (--to <file.png> | --json)")?[0];
    let icon = icon_of(&open_store_for(true)?, &*backend()?, app)?;
    match (f.get("--to"), icon) {
        (Some(to), Some(icon)) => {
            std::fs::write(to, icon.png()).map_err(|e| ZtsError::io(format!("writing {to}"), e))?;
            zts_core::say!("{to}");
        }
        (None, icon) if f.has("--json") => {
            let icon = icon.map(|i| serde_json::json!({ "side": i.side, "rgba": base64(&i.rgba) }));
            zts_core::say!("{}", serde_json::Value::from(icon));
        }
        (None, Some(icon)) => zts_core::say!("{} x {}", icon.side, icon.side),
        (_, None) => return Err(ZtsError::NotFound(format!("a picture in the program of {app:?}"))),
    }
    Ok(0)
}

/// `None`: the program has none (only one for Windows can).
fn icon_of(store: &Store, backend: &dyn SandboxBackend, app: &str) -> Result<Option<Icon>> {
    let profile = store.load_profile(app)?;
    if profile.app.kind != AppKind::Windows {
        return Ok(None);
    }
    let program: Option<PathBuf> = match &profile.app.program {
        // (It can be gone, or somewhere zts does not look into.)
        Some(program) => program.rsplit('\\').next().and_then(|name| backend.place_of(store, &profile, &backend.start_folder(store, &profile).ok()?).ok()?.file(name).ok()?),
        None => Some(store.files_dir(app)?.join(&profile.app.executable)),
    };
    Ok(program.and_then(|p| of(&p)))
}

#[cfg(test)]
#[path = "../../zts-core/tests/support/pe.rs"]
mod sample;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Fake;

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn the_picture_is_the_one_of_the_program_that_starts() {
        let root = std::env::temp_dir().join(format!("zts-cli-icon-{}", zts_core::canary::random_token()));
        let with = |side: u32| sample::with_pictures(&[(side, 32, sample::bitmap(side, 32, &[], &[9].repeat((side * side * 4) as usize), &[]))]);
        for (file, bytes) in [("src/setup.exe", with(1)), ("src/game.txt", vec![]), ("lin/game.sh", b"#!/bin/sh\n".to_vec()), ("box/demo/Games/G/bin/Game.exe", with(2))] {
            std::fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
            std::fs::write(root.join(file), bytes).unwrap();
        }
        let store = Store::under(&root.join("zts"));
        store.add_app("demo", &root.join("src"), Some("setup.exe"), AppKind::Windows).unwrap();
        store.add_app("lin", &root.join("lin"), Some("game.sh"), AppKind::Linux).unwrap();
        let mut backend = Fake::default();
        backend.drive_c = root.join("box");
        let side = || icon_of(&store, &backend, "demo").unwrap().map(|i| i.side);
        assert_eq!(side(), Some(1), "the installer that was added");
        store.set_program("demo", Some("C:\\Games\\G\\bin\\game.exe")).unwrap();
        assert_eq!(side(), Some(2), "the game it installed");
        store.set_program("demo", Some("C:\\Games\\G\\bin\\gone.exe")).unwrap();
        assert_eq!(side(), None);
        assert_eq!(icon_of(&store, &backend, "lin").unwrap(), None);
        assert!(icon_of(&store, &backend, "no-such-app").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }
}
