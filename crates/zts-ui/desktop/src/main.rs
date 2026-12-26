#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

use std::path::Path;
use std::sync::{Arc, Mutex};

use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use zts_core::profile::AppKind;
use zts_ui::{import, shortcut, single, startup, Added, Adding, Alert, Answer, Back, Brought, Check, CloseDecision, Copied, Done, Drive, Dxvk, Library, NewApp, NewFiles, Note, Picture, Room, Programs, Readiness, Save, Settings, Start, Ui};

type SharedUi = Arc<Mutex<Ui>>;

/// What the command line asked to open ("Run in zts" starts `zts-ui.exe "<file>"`), handed to the page once.
struct Startup(Mutex<Option<single::Handoff>>);

async fn blocking<T: Send + 'static>(operation: impl FnOnce() -> Result<T, String> + Send + 'static) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(operation)
        .await
        .map_err(|_| "The desktop app could not finish that action.".to_owned())?
}

async fn with_ui<T: Send + 'static>(ui: SharedUi, operation: impl FnOnce(&mut Ui) -> Result<T, String> + Send + 'static) -> Result<T, String> {
    blocking(move || {
        let mut ui = ui.lock().map_err(|_| "The desktop app could not open its session.")?;
        operation(&mut ui)
    }).await
}

async fn command<T: Send + 'static>(operation: impl FnOnce(Ui) -> Result<T, String> + Send + 'static) -> Result<T, String> {
    blocking(move || {
        let exe = std::env::current_exe().map_err(|_| "Could not find the desktop app installation.")?;
        operation(Ui::beside(&exe)?)
    }).await
}

#[tauri::command]
async fn library(ui: State<'_, SharedUi>) -> Result<Library, String> {
    with_ui(ui.inner().clone(), Ui::library).await
}

#[tauri::command]
async fn doctor() -> Result<Readiness, String> {
    command(|ui| ui.doctor()).await
}

/// The file the app was started with, once: the page asks after its listeners exist (an event sent from `setup`
/// could be lost before the page is listening), then opens the Add flow with it exactly as a dropped file does.
/// A start with no argument answers `None`; an argument that cannot be opened answers an error the page shows.
#[tauri::command]
fn initial_target(startup: State<'_, Startup>) -> Option<single::Handoff> {
    startup.0.lock().ok().and_then(|mut target| target.take())
}

#[tauri::command]
async fn inspect_source(path: String, only_file: Option<bool>, taken: Vec<String>) -> Result<import::Selection, String> {
    blocking(move || {
        let mut selection = import::inspect(Path::new(&path), only_file.unwrap_or(false))?;
        selection.name = import::free_name(&selection.name, &taken);
        Ok(selection)
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn add_app(window: tauri::WebviewWindow, adding: State<'_, Arc<Adding>>, path: String, name: String, executable: String, kind: AppKind, silent: bool, gpu: bool, parts: Vec<String>) -> Result<Added, String> {
    let adding = adding.inner().clone();
    command(move |ui| {
        let name = zts_ui::import::name_from(&name, Path::new(&path));
        let app = NewApp { source: Path::new(&path), name: &name, executable: &executable, kind, silent, gpu, parts: &parts };
        ui.add(&app, &adding, &|progress| {
            let _ = window.emit("zts-adding", progress);
        })
        .map(|check| Added { name, check })
    })
    .await
}

/// Has zts take an archive apart for the Add flow, which then goes on with the folder that this answers.
#[tauri::command]
async fn unpack_source(window: tauri::WebviewWindow, adding: State<'_, Arc<Adding>>, path: String, password: Option<String>) -> Result<Answer<String>, String> {
    let adding = adding.inner().clone();
    command(move |ui| {
        ui.unpack(Path::new(&path), password.as_deref(), &adding, &|progress| {
            let _ = window.emit("zts-adding", progress);
        })
    })
    .await
}

/// The unpacked files are not added after all.
#[tauri::command]
async fn forget_unpacked(folder: String) -> Result<(), String> {
    command(move |ui| ui.forget_unpacked(Path::new(&folder))).await
}

/// Puts files of the user's (or some that were `added` with the app) over the ones in the app's sandbox. zts itself refuses
/// while the app runs.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn put_files(window: tauri::WebviewWindow, adding: State<'_, Arc<Adding>>, name: String, files: Vec<String>, added: bool, into: Option<String>, password: Option<String>) -> Result<Answer<Done>, String> {
    let adding = adding.inner().clone();
    command(move |ui| {
        let new = NewFiles { files: &files, added, into: into.as_deref(), password: password.as_deref() };
        ui.put(&name, &new, &adding, &|progress| {
            let _ = window.emit("zts-adding", progress);
        })
    })
    .await
}

#[tauri::command]
async fn take_back(name: String) -> Result<Back, String> {
    command(move |ui| ui.take_back(&name)).await
}

#[tauri::command]
async fn picture(name: String) -> Result<Option<Picture>, String> {
    command(move |ui| ui.picture(&name)).await
}

#[tauri::command]
async fn notes(name: String) -> Result<Vec<Note>, String> {
    command(move |ui| ui.notes(&name)).await
}

#[tauri::command]
async fn texts(name: String) -> Result<Vec<String>, String> {
    command(move |ui| ui.texts(&name)).await
}

#[tauri::command]
async fn text(name: String, file: String) -> Result<String, String> {
    command(move |ui| ui.text(&name, &file)).await
}

#[tauri::command]
async fn save_text(name: String, file: String, text: String) -> Result<bool, String> {
    command(move |ui| ui.save_text(&name, &file, &text)).await
}

#[tauri::command]
async fn room(name: String) -> Result<Room, String> {
    command(move |ui| ui.room(&name)).await
}

#[tauri::command]
async fn free(name: String) -> Result<String, String> {
    command(move |ui| ui.free(&name)).await
}

#[tauri::command]
async fn saves(name: String) -> Result<Vec<Save>, String> {
    command(move |ui| ui.saves(&name)).await
}

#[tauri::command]
async fn bring_saves(name: String, from: String) -> Result<Brought, String> {
    command(move |ui| ui.bring_saves(&name, &from)).await
}

#[tauri::command]
async fn copy_saves(name: String, to: String) -> Result<Copied, String> {
    command(move |ui| ui.copy_saves(&name, &to)).await
}

/// Ends the add or the unpacking that is running, which then answers that it was cancelled.
#[tauri::command]
async fn cancel_add(adding: State<'_, Arc<Adding>>) -> Result<(), String> {
    adding.cancel();
    Ok(())
}

#[tauri::command]
async fn verify_app(name: String, quick: bool) -> Result<Check, String> {
    command(move |ui| ui.verify(&name, quick)).await
}

/// Starts the title; `quiet` ("Play quietly") runs a title that is not silent in silent mode this once. A quiet start
/// gets the launcher out of its way once the title runs: the window is minimized, which leaves the focus to the title.
/// Until then the card shows "Starting…". Closing the idle launcher later exits cleanly.
#[tauri::command]
async fn play(window: tauri::WebviewWindow, ui: State<'_, SharedUi>, name: String, quiet: bool) -> Result<(), String> {
    let watched = name.clone();
    let quiet = with_ui(ui.inner().clone(), move |ui| ui.play(&name, quiet)).await?;
    if quiet {
        // A minimized launcher must not hide a stop: if the title ends with something the user has to see (a kill by
        // policy above all), the window comes back.
        let ui = ui.inner().clone();
        tauri::async_runtime::spawn_blocking(move || watch_quiet_title(&ui, &window, &watched));
    }
    Ok(())
}

/// Starts another program of the title's this one time: an update that was put into its sandbox, a settings tool.
#[tauri::command]
async fn play_once(ui: State<'_, SharedUi>, name: String, program: String, options: String) -> Result<(), String> {
    with_ui(ui.inner().clone(), move |ui| ui.play_once(&name, &program, &options)).await
}

/// Starts a Linux installer in the user's terminal, where it can ask its questions.
#[tauri::command]
async fn play_in_terminal(ui: State<'_, SharedUi>, name: String) -> Result<(), String> {
    with_ui(ui.inner().clone(), move |ui| ui.play_in_terminal(&name)).await
}

/// Looks at the library once a second until the quiet title ends. Minimizes the launcher once the title runs; shows it
/// again if the title ended with a notice, is paused by an alert, or can no longer be watched (a few failed looks in a
/// row, or a broken lock): a watcher that gave up silently would leave a stopped title behind a minimized window with
/// nothing to tell the user.
fn watch_quiet_title(ui: &SharedUi, window: &tauri::WebviewWindow, name: &str) {
    let mut failures = 0;
    let mut minimized = false;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let mut running = false;
        let look = match ui.lock() {
            // The page lists the library every 2.5 s: reuse its answer rather than starting a second `zts list`.
            Ok(mut ui) => ui
                .library_reusing(zts_ui::QUIET_WATCH_LIST_AGE)
                .map(|library| {
                    running = zts_ui::ready_to_minimize(&library, name);
                    zts_ui::quiet_watch(&library, name)
                })
                .map_err(|_| ()),
            // A poisoned lock never recovers: show the launcher now.
            Err(_) => Ok(zts_ui::QuietWatch::ShowLauncher),
        };
        match zts_ui::quiet_step(look, &mut failures) {
            zts_ui::QuietWatch::Keep => {
                if running && !minimized {
                    let _ = window.minimize();
                    minimized = true;
                }
            }
            zts_ui::QuietWatch::ShowLauncher => {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
                return;
            }
            // The title ended with nothing to show.
            zts_ui::QuietWatch::Done => return,
        }
    }
}

#[tauri::command]
async fn programs(name: String) -> Result<Programs, String> {
    command(move |ui| ui.programs(&name)).await
}

/// `program`: a program from the title's box; `file`: one of the added files; neither: the added file as it is. `options`:
/// what it is started with; `beside`: what runs beside it (empty: nothing). Under the launcher's mutex, like Play.
#[tauri::command]
async fn choose_program(ui: State<'_, SharedUi>, name: String, program: Option<String>, file: Option<String>, options: Option<String>, beside: Option<String>) -> Result<(), String> {
    with_ui(ui.inner().clone(), move |ui| {
        let start = match (&program, &file) {
            (Some(program), _) => Start::InBox(program),
            (None, Some(file)) => Start::OfTheAdded(file),
            (None, None) => Start::Added,
        };
        ui.choose_program(&name, start, options.as_deref(), beside.as_deref())
    })
    .await
}

#[tauri::command]
async fn settings(name: String) -> Result<Settings, String> {
    command(move |ui| ui.settings(&name)).await
}

#[tauri::command]
async fn change_settings(ui: State<'_, SharedUi>, name: String, settings: Settings) -> Result<(), String> {
    with_ui(ui.inner().clone(), move |ui| ui.change_settings(&name, &settings)).await
}

#[tauri::command]
async fn take_dxvk(files: Vec<String>) -> Result<Dxvk, String> {
    command(move |ui| ui.take_dxvk(&files)).await
}

/// The drives that can hold apps (none to choose from on Linux).
#[tauri::command]
async fn drives() -> Result<Vec<Drive>, String> {
    command(|ui| ui.drives()).await
}

#[tauri::command]
async fn use_drive(ui: State<'_, SharedUi>, drive: String) -> Result<(), String> {
    with_ui(ui.inner().clone(), move |ui| ui.use_drive(&drive)).await
}

#[tauri::command]
async fn stop(ui: State<'_, SharedUi>, instance: String) -> Result<(), String> {
    let ui = ui.inner().clone();
    blocking(move || Ui::stop_shared(&ui, &instance)).await
}

#[tauri::command]
async fn resume_once(instance: String) -> Result<(), String> {
    command(move |ui| ui.resume_once(&instance)).await
}

/// Removes a title and its saves; the page asks the user first. Runs under the launcher's mutex, so a Play of the same
/// title cannot start in between the running check and `zts remove`.
#[tauri::command]
async fn remove_app(ui: State<'_, SharedUi>, name: String) -> Result<(), String> {
    with_ui(ui.inner().clone(), move |ui| {
        ui.remove(&name)?;
        shortcut::forget(&name);
        Ok(())
    }).await
}

#[tauri::command]
async fn add_shortcut(name: String) -> Result<String, String> {
    command(move |ui| {
        let launcher = std::env::current_exe().map_err(|_| "Could not find the desktop app installation.")?;
        ui.add_shortcut(&name, &launcher)
    }).await
}

#[tauri::command]
async fn alerts() -> Result<Vec<Alert>, String> {
    command(|ui| ui.alerts()).await
}

#[tauri::command]
async fn confirm_close(app: AppHandle, ui: State<'_, SharedUi>, stop_apps: bool) -> Result<CloseDecision, String> {
    let decision = with_ui(ui.inner().clone(), move |ui| {
        if stop_apps { ui.stop_and_close() } else { Ok(ui.close_ui_only()) }
    }).await?;
    if decision == CloseDecision::Exit {
        app.exit(0);
    }
    Ok(decision)
}

/// Passes what a later start of the launcher asked for (see `zts_ui::single`) to this window: it comes to the front, and
/// a file opens the Add flow as a dropped one does. The guard lives in this thread, so the lock is held until exit.
fn forward_later_starts(guard: single::Guard, app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let Some(request) = guard.take() else { continue };
        let Some(window) = app.get_webview_window("main") else { continue };
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = window.emit("zts-asked", request);
    });
}

fn main() {
    let target = startup::target(std::env::args_os()).handoff();
    // One launcher per account: a later start hands its request to the running one and ends. When the guard cannot be
    // checked (no private folder, an error) or the request cannot be handed over, this start runs as before.
    let mut guard = None;
    if let Some(dir) = single::default_dir() {
        match single::acquire(&dir) {
            Ok(single::Start::First(held)) => guard = Some(held),
            Ok(single::Start::Running) => {
                if single::hand_over(&dir, target.clone()).is_ok() {
                    return;
                }
            }
            Err(_) => {}
        }
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let exe = std::env::current_exe()?;
            let ui = Ui::beside(&exe).map_err(std::io::Error::other)?;
            app.manage(Arc::new(Mutex::new(match single::default_dir() {
                Some(dir) => ui.reporting_in(&dir),
                None => ui,
            })));
            app.manage(Arc::new(Adding::default()));
            app.manage(Startup(Mutex::new(Some(target))));
            if let Some(guard) = guard.take() {
                forward_later_starts(guard, app.handle().clone());
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![library, doctor, initial_target, inspect_source, unpack_source, forget_unpacked, add_app, cancel_add, put_files, take_back, notes, texts, text, save_text, room, free, picture, saves, bring_saves, copy_saves, verify_app, play, play_once, play_in_terminal, programs, choose_program, settings, change_settings, take_dxvk, drives, use_drive, stop, resume_once, remove_app, add_shortcut, alerts, confirm_close])
        .on_window_event(|window, event| match event {
            WindowEvent::DragDrop(tauri::DragDropEvent::Drop { paths, .. }) => {
                if let Some(path) = paths.first().and_then(|path| path.to_str()) {
                    let _ = window.emit("zts-import", path);
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let window = window.clone();
                let ui = window.state::<SharedUi>().inner().clone();
                tauri::async_runtime::spawn_blocking(move || {
                    let decision = ui.lock().map_or(CloseDecision::Ask, |mut ui| ui.request_close());
                    if decision == CloseDecision::Exit {
                        window.app_handle().exit(0);
                    } else {
                        let _ = window.emit("zts-close", ());
                    }
                });
            }
            _ => {}
        })
        .run(tauri::generate_context!())
        .expect("could not start the zts desktop app");
}
