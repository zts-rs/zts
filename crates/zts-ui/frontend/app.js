"use strict";

const byId = (id) => document.getElementById(id);
const bridge = window.__TAURI__;
const call = (name, args = {}) => {
  if (!bridge) return Promise.reject("Open the zts desktop app to manage protected apps.");
  return bridge.core.invoke(name, args);
};

const ratings = new Map();
const busy = new Set();
// Titles that are not silent but whose next Play is quiet ("Play quietly" on the card); the profile is not changed.
const quietRuns = new Set();
let removing = null;
// The title whose program is being chosen, and the titles seen running at the last look (to notice an installer's end).
let choosing = null;
let wasRunning = new Set();
const justEnded = new Set();
// What was found in the box of a title without a chosen program (app name -> program paths).
const installed = new Map();
let lookingForPrograms = false;
// The title whose window, sound and graphics card are being changed.
let configuring = null;
let library = null;
let selected = null;
let readiness = null;
let alertInstance = null;
let refreshPending = false;
// Looks at the library that failed in a row. One alone (a computer busy with a big installation) is no news.
let failedLooks = 0;
let importBusy = false;
let quitBusy = false;
let rendered = "";

function make(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function button(label, style, onClick, disabled = false) {
  const node = make("button", label, style);
  node.type = "button";
  node.disabled = disabled;
  node.addEventListener("click", onClick);
  return node;
}

function message(id, text, tone = "") {
  const node = byId(id);
  node.textContent = text;
  node.hidden = !text;
  node.dataset.tone = tone;
}

function show(id) {
  const node = byId(id);
  if (!node.open) node.showModal();
}

function readable(name) {
  return name.replace(/[-_]+/g, " ").replace(/\b[a-z]/g, (letter) => letter.toUpperCase());
}

async function action(key, command, args) {
  if (busy.has(key)) return;
  busy.add(key);
  message("notice", "");
  renderLibrary();
  try {
    await call(command, args);
  } catch (error) {
    message("notice", String(error), "bad");
  } finally {
    busy.delete(key);
    await refreshLibrary();
    renderLibrary();
  }
}

function badge(text, tone) {
  const span = make("span", text, "badge");
  if (tone) span.classList.add(tone);
  return span;
}

function appCard(app, instances, leftovers) {
  const name = readable(app.name);
  const rating = ratings.get(app.name);
  const node = make("article", "", "card");
  const head = make("div", "", "card-head");
  const icon = make("span", "", "card-mark");
  icon.setAttribute("aria-hidden", "true");
  if (app.kind === "windows" || app.kind === "linux") icon.classList.add(app.kind);
  const info = make("div");
  const platform = app.kind === "windows" ? "Windows" : app.kind === "linux" ? "Linux" : "Platform unavailable";
  info.append(make("h3", name), make("span", platform, "platform"));
  if (app.program) info.append(make("span", `Plays ${fileName(app.program)}`, "platform card-program"));
  const meta = make("div", "", "meta");
  meta.append(badge(rating ? (rating.ok ? "Checks passed" : "Check failed") : "Checking app", rating ? (rating.ok ? "good" : "attention") : ""));
  if (app.silent) meta.append(badge("Quiet mode"));
  head.append(icon, info);
  node.append(head, meta);
  const note = library.notices[app.name] || (rating && !rating.ok ? rating.message : "");
  if (note) node.append(make("p", note, "card-note"));
  // An installer without a chosen program is still to be run (`toInstall`), or it has been and the game is to be chosen (`ready`).
  const toInstall = Boolean(app.installer) && !app.program && canChooseProgram(app);
  const ready = toInstall && Boolean(installed.get(app.name)?.length);
  const inTerminal = toInstall && Boolean(library.terminal) && app.kind === "linux";
  if (toInstall && !instances.length && !library.pending.includes(app.name)) {
    node.append(make("p", ready
      ? "Installed inside the sandbox. Choose the game, then Play starts it there."
      : `This is an installer. It installs inside the sandbox; nothing is installed on this computer.${inTerminal ? " If nothing appears after Install, press Stop and use the terminal: some installers ask their questions in text." : ""}`, "card-note"));
  }
  // What zts says about a run that needs the user (not supervised, unknown, or a stale leftover), each once.
  const shown = instances.length ? instances : library.pending.includes(app.name) ? [] : leftovers;
  for (const why of new Set(shown.map((instance) => instance.status?.note).filter(Boolean))) node.append(make("p", why, "card-note"));
  const controls = make("div", "", "actions");
  const frozen = instances.find((instance) => instance.state === "frozen");
  const primary = instances[0];
  if (frozen) {
    controls.append(make("span", "Frozen — Action Needed", "tone-warn"));
    controls.append(button("Details", "quiet", () => openAlerts(frozen)));
  } else if (primary) {
    const status = primary.status || { label: "Check status", warn: true };
    controls.append(make("span", status.label, status.warn ? "tone-warn" : ""));
    for (const instance of instances) {
      controls.append(button(instance.status?.action || "Stop", "danger", () => action(instance.id, "stop", { instance: instance.id }), busy.has(instance.id)));
    }
  } else if (library.pending.includes(app.name)) {
    controls.append(make("span", "Starting…"));
  } else if (app.listed === false) {
    // A record of a title the library no longer lists: only its leftover can be dealt with here.
    for (const stale of leftovers) {
      controls.append(button(stale.status?.action || "Clean up", "quiet", () => action(stale.id, "stop", { instance: stale.id }), busy.has(stale.id)));
    }
  } else {
    // A stale record does not block Play (zts checks it again at launch); Clean up removes it (`zts kill`).
    for (const stale of leftovers) {
      controls.append(button(stale.status?.action || "Clean up", "quiet", () => action(stale.id, "stop", { instance: stale.id }), busy.has(stale.id)));
    }
    if (rating && !rating.ok) controls.append(button("Check again", "quiet", () => verifyApp(app.name, true)));
    if (canChooseProgram(app) && !toInstall) controls.append(button("Programs", "quiet", () => openPrograms(app.name), busy.has(app.name)));
    if (library.settings && app.kind) controls.append(button("Settings", "quiet", () => openSettings(app.name), busy.has(app.name)));
    controls.append(button("Remove", "quiet remove-app", () => askRemove(app.name), busy.has(app.name)));
    if (!app.silent && app.kind) {
      const toggle = make("label", "", "check");
      const box = make("input");
      box.type = "checkbox";
      box.checked = quietRuns.has(app.name);
      box.addEventListener("change", () => {
        if (box.checked) quietRuns.add(app.name); else quietRuns.delete(app.name);
        renderLibrary();
      });
      toggle.append(box, make("span", "Play quietly"));
      meta.append(toggle);
    }
    const quiet = quietRuns.has(app.name);
    const play = () => action(app.name, "play", { name: app.name, quiet });
    const blocked = !rating?.ok || !readiness?.ready || busy.has(app.name);
    // Install -> choose the game -> Play, all in the same sandbox.
    if (ready) controls.append(button("Run installer again", "quiet", play, blocked), button("Choose the game", "primary", () => openPrograms(app.name), busy.has(app.name)));
    else {
      if (inTerminal) controls.append(button("Install in a terminal", "quiet", () => action(app.name, "play_in_terminal", { name: app.name }), blocked));
      controls.append(button(toInstall ? "Install" : "▶  Play", "primary", play, blocked));
    }
  }
  node.append(controls);
  return node;
}

function frozenBanner(instance) {
  const banner = make("article", "", "frozen");
  banner.append(make("strong", `${readable(instance.app)} is frozen`));
  const controls = make("div", "", "actions");
  const disabled = busy.has(instance.id);
  controls.append(
    button("Kill", "danger", () => action(instance.id, "stop", { instance: instance.id }), disabled),
    button("Resume once", "quiet", () => action(instance.id, "resume_once", { instance: instance.id }), disabled),
    button("Details", "quiet", () => openAlerts(instance))
  );
  banner.append(controls);
  return banner;
}

function renderLibrary() {
  if (!library) return;
  const signature = JSON.stringify([library, [...ratings], [...busy], [...quietRuns], [...installed], readiness?.ready]);
  if (signature === rendered) return;
  rendered = signature;
  const grouped = new Map();
  const stale = new Map();
  const live = library.instances.filter((instance) => instance.state !== "stale");
  for (const instance of library.instances) {
    const into = instance.state === "stale" ? stale : grouped;
    if (!into.has(instance.app)) into.set(instance.app, []);
    into.get(instance.app).push(instance);
  }
  const apps = new Map(library.apps.map((app) => [app.name, app]));
  for (const name of [...grouped.keys(), ...stale.keys()]) if (!apps.has(name)) apps.set(name, { name, kind: null, listed: false });
  byId("frozen").replaceChildren(...live.filter((instance) => instance.state === "frozen").map(frozenBanner));
  byId("cards").replaceChildren(...[...apps.values()].map((app) => appCard(app, grouped.get(app.name) || [], stale.get(app.name) || [])));
  byId("empty").hidden = apps.size > 0;
}

const verifying = new Set();
async function verifyApp(name, force = false) {
  if (verifying.has(name) || (!force && ratings.has(name))) return;
  verifying.add(name);
  try {
    ratings.set(name, await call("verify_app", { name, quick: !force }));
  } catch (error) {
    ratings.set(name, { ok: false, message: String(error) });
  } finally {
    verifying.delete(name);
    renderLibrary();
  }
}

let checkingApps = false;
async function checkLibraryApps() {
  if (checkingApps) return;
  checkingApps = true;
  try {
    for (const app of library.apps) await verifyApp(app.name);
  } finally {
    checkingApps = false;
  }
}

async function refreshLibrary() {
  if (refreshPending) return;
  refreshPending = true;
  try {
    library = await call("library");
    // The library answers again: what an earlier look could not do is no longer news.
    if (failedLooks > 1) message("notice", "");
    failedLooks = 0;
    renderLibrary();
    void checkLibraryApps();
    void offerInstalledPrograms();
  } catch (error) {
    failedLooks += library ? 1 : 2;
    if (failedLooks > 1) message("notice", String(error), "bad");
  } finally {
    refreshPending = false;
  }
}

// Windows: the drive that holds the apps. Shown when there is more than one to choose from, or none is in use (the chosen
// one is not connected).
async function refreshDrives() {
  const select = byId("drive");
  if (select.disabled || document.activeElement === select) return;
  const drives = await call("drives").catch(() => []);
  const current = drives.find((drive) => drive.current);
  byId("drive-row").hidden = !(drives.length > 1 || (drives.length && !current));
  select.replaceChildren(...drives.map((drive) => new Option(drive.label, drive.drive)));
  if (!current) select.prepend(new Option("Not connected", ""));
  select.value = current?.drive || "";
}

async function chooseDrive() {
  const select = byId("drive");
  if (!select.value) return;
  select.disabled = true;
  message("notice", "");
  try {
    await call("use_drive", { drive: select.value });
    ratings.clear();
    installed.clear();
    wasRunning = new Set();
  } catch (error) {
    message("notice", String(error), "bad");
  }
  select.disabled = false;
  select.blur();
  await refreshDrives();
  await refreshLibrary();
}

async function checkProtection() {
  const control = byId("protection");
  control.dataset.status = "checking";
  control.lastChild.textContent = "Checking protection";
  byId("recheck").disabled = true;
  byId("diagnostics").textContent = "Checking…";
  try {
    readiness = await call("doctor");
  } catch (error) {
    readiness = { ready: false, issues: [String(error)] };
  }
  control.lastChild.textContent = readiness.ready ? "Protected · Ready" : "Protection needs setup";
  control.dataset.status = readiness.ready ? "ready" : "issue";
  byId("diagnostics").replaceChildren(
    ...(readiness.ready ? ["Your computer is ready to run protected apps."] : readiness.issues).map((hint) => make("p", hint))
  );
  byId("recheck").disabled = false;
  renderLibrary();
}

async function selectSource(path, onlyFile = false, keepChoices = false) {
  if (importBusy) return;
  show("import");
  message("import-result", "");
  try {
    selected = await call("inspect_source", { path, onlyFile, taken: (library?.apps || []).map((app) => app.name) });
    if (selected.warning) message("import-result", selected.warning, "warn");
    byId("selection").textContent = selected.label;
    // A game picked by its .exe: add its whole folder (DLLs, data) unless the user wants the file alone.
    const whole = selected.whole_folder;
    byId("whole-folder-row").hidden = !whole;
    if (whole) {
      byId("app-whole-folder").checked = whole.chosen;
      const others = whole.others === 1 ? "1 other file or folder" : `${whole.others} other files and folders`;
      byId("whole-folder-text").textContent = `Copy the whole game folder (${others} next to the .exe). Without it most games do not start.`;
    }
    // An installer added alone cannot unpack anything without the archives next to it.
    byId("parts-row").hidden = !selected.parts.length;
    byId("app-parts").checked = selected.parts.length > 0;
    byId("parts-text").textContent = partsText(selected.parts);
    byId("app-name").value = selected.name;
    showStartChoices();
    // Only the platforms this computer runs (no Linux on Windows); one choice needs no question.
    const kinds = Array.isArray(selected.kinds) && selected.kinds.length ? selected.kinds : ["linux", "windows"];
    byId("app-platform").replaceChildren(...kinds.map((kind) => {
      const option = make("option", kind === "windows" ? "Windows" : "Linux");
      option.value = kind;
      return option;
    }));
    byId("app-platform").closest("label").hidden = kinds.length < 2;
    byId("app-platform").value = selected.kind;
    byId("app-gpu-row").hidden = !library?.settings;
    if (!keepChoices) {
      byId("app-quiet").checked = false;
      byId("app-gpu").checked = true;
    }
    byId("import-form").hidden = false;
    byId(selected.executable ? "app-name" : "app-executable").focus();
  } catch (error) {
    // The dialog is about what was chosen now, not about the choice before it.
    selected = null;
    byId("import-form").hidden = true;
    byId("selection").textContent = fileName(path) || path;
    message("import-result", String(error), "bad");
  }
}

function partsText(parts) {
  const names = parts.length > 4 ? `${parts.slice(0, 3).join(", ")} and ${parts.length - 3} more` : parts.join(", ");
  return parts.length === 1
    ? `Copy the installer's data file too (${names}). Without it the installation fails.`
    : `Copy the installer's ${parts.length} data files too (${names}). Without them the installation fails.`;
}

const ROLES = {
  installer: "Installer: runs inside the sandbox, then you choose the installed game",
  program: "Program",
  tool: "Helper tool, not the app itself",
};

// Every file of the folder that can start is shown with what it is; anything else can be typed.
function showStartChoices() {
  byId("start-row").hidden = !selected.directory;
  byId("app-executable").value = selected.executable;
  const rows = selected.choices.map((choice) => {
    const folder = choice.path.includes("/") ? ` · in ${choice.path.slice(0, choice.path.lastIndexOf("/"))}` : "";
    return radioChoice("start", choice.path, fileName(choice.path), `${ROLES[choice.role]}${folder}`, choice.path === selected.executable);
  });
  rows.push(radioChoice("start", "", "Another file…", "Type its name", !selected.executable));
  byId("start-choices").replaceChildren(...rows);
  byId("start-choices").scrollTop = 0;
  byId("other-file").hidden = Boolean(selected.executable);
}

function pickStart(event) {
  const other = !event.target.value;
  byId("other-file").hidden = !other;
  byId("app-executable").value = event.target.value;
  if (other) byId("app-executable").focus();
  matchPlatform();
}

// An .exe (.msi, .bat) is for Windows, also when its name is typed after the folder was picked.
function matchPlatform() {
  if (/\.(exe|msi|bat|cmd)$/i.test(byId("app-executable").value.trim())) byId("app-platform").value = "windows";
}

async function pick(directory) {
  if (importBusy) return;
  try {
    const path = await call("plugin:dialog|open", { options: { directory, multiple: false } });
    if (typeof path === "string") await selectSource(path);
  } catch (error) {
    message("import-result", String(error), "bad");
  }
}

function showProgress({ step, percent }) {
  if (!importBusy || byId("cancel-add").disabled) return;
  message("import-result", step === "copying" ? `Step 1 of 2: copying the app's files into zts… ${percent}%` : `Step 2 of 2: checking the copy… ${percent}%`);
}

async function cancelAdd() {
  byId("cancel-add").disabled = true;
  message("import-result", "Cancelling…");
  await call("cancel_add").catch(() => {});
}

async function addApp(event) {
  event.preventDefault();
  if (!selected || importBusy) return;
  importBusy = true;
  byId("add-app").disabled = true;
  byId("cancel-add").disabled = false;
  byId("cancel-add").hidden = false;
  message("import-result", "Copying and checking app files…");
  try {
    const result = await call("add_app", {
      path: selected.path,
      name: byId("app-name").value.trim(),
      executable: byId("app-executable").value.trim(),
      kind: byId("app-platform").value,
      silent: byId("app-quiet").checked,
      gpu: byId("app-gpu").checked,
      parts: byId("app-parts").checked ? selected.parts : [],
    });
    // (zts makes a name it takes of what was typed.)
    const name = result.name;
    ratings.set(name, result);
    installed.delete(name);
    await refreshLibrary();
    renderLibrary();
    const next = library?.apps.find((app) => app.name === name)?.installer ? " Now press Install on its card." : "";
    message("import-result", result.ok ? `App added. Security checks passed.${next}` : `App added. ${result.message}`, result.ok ? "good" : "bad");
    byId("import-form").hidden = true;
    selected = null;
  } catch (error) {
    message("import-result", String(error), "bad");
  } finally {
    importBusy = false;
    byId("cancel-add").hidden = true;
    byId("add-app").disabled = false;
  }
}

function fileName(path) {
  return path.split(/[\\/]/).pop();
}

function canChooseProgram(app) {
  return Boolean(library.installed_programs) && Boolean(app.kind) && app.listed !== false;
}

function radioChoice(group, value, title, detail, checked) {
  const row = make("label", "", "choice");
  const input = make("input");
  input.type = "radio";
  input.name = group;
  input.value = value;
  input.checked = checked;
  const text = make("span");
  text.append(make("strong", title), make("small", detail));
  row.append(input, text);
  return row;
}

// `found`: the answer of `programs`, when the caller already has it (after an installer ended).
async function openPrograms(name, found = null) {
  choosing = name;
  const installer = Boolean(library.apps.find((app) => app.name === name)?.installer);
  byId("programs-title").textContent = !found ? "What should Play start?" : installer ? "Installed. What should Play start?" : `${readable(name)} finished. What should Play start?`;
  byId("programs-form").hidden = true;
  message("programs-error", "");
  byId("programs-text").textContent = "Looking for programs…";
  show("programs");
  try {
    found = found || (await call("programs", { name }));
    if (choosing !== name) return;
    const paths = [...found.programs];
    if (found.chosen && !paths.includes(found.chosen)) paths.unshift(found.chosen);
    // The wrong program picked at Add is changed here, without adding the app again.
    const files = (found.files || []).filter((path) => path !== found.added);
    byId("programs-text").textContent = paths.length
      ? "These programs were installed inside this app's sandbox. The one you choose runs there too, with the same protection."
      : installer
        ? "Nothing is installed in this app's sandbox yet. Press Install, finish the installation, then choose here what to play."
        : files.length
          ? "These programs are in the folder you added. If Play opens the wrong one, choose the game here."
          : "No other program was found in this app. If this app is an installer, play it, finish the installation, then come back here.";
    // zts lists the likeliest game first. After an installation that is the answer, not the installer again.
    const preset = found.chosen || (installer && paths[0]) || "";
    byId("program-choices").replaceChildren(
      ...paths.map((path) => radioChoice("program", path, fileName(path), path, path === preset)),
      radioChoice("program", "", fileName(found.added), installer ? "The installer you added: choose it to run it again" : "The file you added", !preset),
      ...files.map((path) => {
        const row = radioChoice("program", path, fileName(path), `In the added folder: ${path}`, false);
        row.firstChild.dataset.added = "yes";
        return row;
      })
    );
    byId("programs-form").hidden = !paths.length && !files.length;
  } catch (error) {
    byId("programs-text").textContent = "";
    message("programs-error", String(error), "bad");
  }
}

async function savePrograms(event) {
  event.preventDefault();
  const name = choosing;
  const picked = document.querySelector('input[name="program"]:checked');
  if (!name || !picked) return;
  byId("programs-save").disabled = true;
  message("programs-error", "");
  try {
    const added = Boolean(picked.dataset.added);
    await call("choose_program", { name, program: added ? null : picked.value || null, file: added ? picked.value : null });
    byId("programs").close();
    await refreshLibrary();
    renderLibrary();
  } catch (error) {
    message("programs-error", String(error), "bad");
  } finally {
    byId("programs-save").disabled = false;
  }
}

// What was offered after a run is remembered, so a title that is no installer by its name is not asked about again
// until something else was installed.
function offeredBefore(name, programs) {
  const key = `zts-offered-${name}`;
  const value = JSON.stringify(programs);
  try {
    if (localStorage.getItem(key) === value) return true;
    localStorage.setItem(key, value);
  } catch {
    // Without storage it may ask again; nothing is lost.
  }
  return false;
}

// A title that just ended without a chosen program may have been an installer: offer what it put in its box. A known
// installer is also looked at once when the launcher starts: its run may have ended while the launcher was closed.
async function offerInstalledPrograms() {
  const running = new Set([...library.instances.filter((i) => i.state !== "stale").map((i) => i.app), ...library.pending]);
  for (const name of wasRunning) if (!running.has(name)) justEnded.add(name);
  wasRunning = running;
  if (lookingForPrograms) return;
  lookingForPrograms = true;
  try {
    for (const app of library.apps) {
      const { name } = app;
      if (running.has(name) || app.program || !canChooseProgram(app)) continue;
      const ended = justEnded.delete(name);
      if (!ended && !(app.installer && !installed.has(name))) continue;
      let programs = [];
      try {
        const found = await call("programs", { name });
        programs = found.programs;
        installed.set(name, programs);
        renderLibrary();
        if (!ended || !programs.length || (!app.installer && offeredBefore(name, programs))) continue;
        if (!document.querySelector("dialog[open]")) return void openPrograms(name, found);
      } catch {
        // The card still has a button that asks again and says what is wrong.
        installed.set(name, programs);
      }
    }
  } finally {
    lookingForPrograms = false;
  }
}

function fillSelect(id, options, value) {
  byId(id).replaceChildren(...options.map(([key, text]) => {
    const option = make("option", text);
    option.value = key;
    return option;
  }));
  byId(id).value = value;
}

const SIZES = ["1280x720", "1366x768", "1600x900", "1920x1080", "2560x1440", "3840x2160"];

async function openSettings(name) {
  configuring = name;
  byId("settings-title").textContent = `Settings for ${readable(name)}`;
  byId("settings-form").hidden = true;
  message("settings-error", "");
  show("settings");
  try {
    const now = await call("settings", { name });
    if (configuring !== name) return;
    byId("set-window").checked = now.window;
    byId("set-fullscreen").checked = now.fullscreen;
    byId("set-sound").checked = now.sound;
    const size = `${now.width}x${now.height}`;
    fillSelect("set-size", (SIZES.includes(size) ? SIZES : [size, ...SIZES]).map((s) => [s, s.replace("x", " × ")]), size);
    const cards = now.cards.map((card) => [card.id, `${card.maker}${card.main ? " (main card)" : ""}`]);
    if (now.gpu === "custom") cards.push(["custom", "As written in the app's profile"]);
    fillSelect("set-gpu", [...cards, ["off", "None: draw in software (slow in 3D)"]], now.gpu);
    byId("settings-form").hidden = false;
  } catch (error) {
    message("settings-error", String(error), "bad");
  }
}

async function saveSettings(event) {
  event.preventDefault();
  const name = configuring;
  if (!name) return;
  const [width, height] = byId("set-size").value.split("x").map(Number);
  byId("settings-save").disabled = true;
  message("settings-error", "");
  try {
    await call("change_settings", {
      name,
      settings: {
        window: byId("set-window").checked,
        width,
        height,
        fullscreen: byId("set-fullscreen").checked,
        sound: byId("set-sound").checked,
        gpu: byId("set-gpu").value,
      },
    });
    byId("settings").close();
  } catch (error) {
    message("settings-error", String(error), "bad");
  } finally {
    byId("settings-save").disabled = false;
  }
}

function askRemove(name) {
  removing = name;
  byId("remove-title").textContent = `Remove ${readable(name)}?`;
  message("remove-error", "");
  byId("remove-confirm").disabled = false;
  show("remove");
}

async function confirmRemove() {
  const name = removing;
  if (!name || busy.has(name)) return;
  busy.add(name);
  byId("remove-confirm").disabled = true;
  message("remove-error", "Removing…");
  try {
    await call("remove_app", { name });
    ratings.delete(name);
    quietRuns.delete(name);
    installed.delete(name);
    removing = null;
    byId("remove").close();
  } catch (error) {
    message("remove-error", String(error), "bad");
  } finally {
    busy.delete(name);
    byId("remove-confirm").disabled = false;
    await refreshLibrary();
    renderLibrary();
  }
}

async function openAlerts(instance = null) {
  alertInstance = instance?.id ?? null;
  const expected = alertInstance;
  byId("alerts-title").textContent = instance ? `Alerts for ${readable(instance.app)}` : "Alerts";
  byId("timeline").replaceChildren();
  message("alert-summary", "Reading alerts…");
  show("alerts");
  try {
    const records = (await call("alerts")).filter((alert) => !expected || alert.instance === expected);
    if (alertInstance !== expected) return;
    message("alert-summary", records.length ? "" : "No alerts to show.");
    byId("timeline").replaceChildren(...records.map((alert) => {
      const row = make("li");
      row.append(make("strong", alert.title, alert.critical ? "critical" : ""));
      row.append(make("p", `${readable(alert.app)} · ${alert.result}`));
      const time = new Date(alert.time);
      if (Number.isFinite(time.valueOf())) {
        const timestamp = make("time", time.toLocaleString());
        timestamp.dateTime = time.toISOString();
        row.append(timestamp);
      }
      return row;
    }));
  } catch (error) {
    if (alertInstance === expected) message("alert-summary", String(error), "bad");
  }
}

async function quit(stopApps) {
  if (quitBusy) return;
  quitBusy = true;
  byId("stop-quit").disabled = true;
  byId("close-only").disabled = true;
  try {
    if (stopApps) message("quit-error", "Waiting for the apps to stop…");
    for (let attempt = 0; attempt < 12; attempt++) {
      const reply = await call("confirm_close", { stopApps });
      if (reply === "exit") return;
      if (reply !== "wait") break;
      await new Promise((resolve) => setTimeout(resolve, 450));
    }
    message("quit-error", "An app is still starting or stopping. Try again in a moment.", "bad");
  } catch (error) {
    message("quit-error", String(error), "bad");
  } finally {
    quitBusy = false;
    byId("stop-quit").disabled = false;
    byId("close-only").disabled = false;
  }
}

for (const control of document.querySelectorAll("[data-dismiss]")) {
  control.addEventListener("click", () => byId(control.dataset.dismiss).close());
}
byId("open-import").addEventListener("click", () => show("import"));
byId("pick-file").addEventListener("click", () => pick(false));
byId("pick-folder").addEventListener("click", () => pick(true));
byId("import-form").addEventListener("submit", addApp);
byId("cancel-add").addEventListener("click", cancelAdd);
byId("app-executable").addEventListener("input", matchPlatform);
byId("start-choices").addEventListener("change", pickStart);
byId("app-whole-folder").addEventListener("change", (event) => {
  const whole = selected?.whole_folder;
  if (whole) void selectSource(whole.file, !event.target.checked, true);
});
byId("open-alerts").addEventListener("click", () => openAlerts());
byId("protection").addEventListener("click", () => show("readiness"));
byId("recheck").addEventListener("click", checkProtection);
byId("drive").addEventListener("change", chooseDrive);
byId("remove-confirm").addEventListener("click", confirmRemove);
byId("programs-form").addEventListener("submit", savePrograms);
byId("settings-form").addEventListener("submit", saveSettings);
byId("stop-quit").addEventListener("click", () => quit(true));
byId("close-only").addEventListener("click", () => quit(false));

// "Run in zts" starts the app with the chosen file as its argument. Ask once, after the listeners exist, and open
// the Add flow with that file exactly as if it had been dropped on the window; nothing is added until Add is pressed.
async function openStartupTarget() {
  try {
    const path = await call("initial_target");
    if (typeof path === "string" && path) await selectSource(path);
  } catch (error) {
    message("notice", String(error), "bad");
  }
}

if (bridge) {
  bridge.event.listen("zts-adding", ({ payload }) => showProgress(payload)).catch(() => {});
  bridge.event.listen("zts-import", ({ payload }) => selectSource(payload)).catch((error) => message("notice", String(error), "bad"));
  // A later "Run in zts" whose argument could not be taken (see `zts_ui::single`) says why here.
  bridge.event.listen("zts-notice", ({ payload }) => message("notice", String(payload), "bad")).catch((error) => message("notice", String(error), "bad"));
  bridge.event.listen("zts-close", () => {
    if (!quitBusy) message("quit-error", "");
    show("quit");
  }).catch((error) => message("notice", String(error), "bad"));
  void openStartupTarget();
  void refreshLibrary();
  void refreshDrives();
  void checkProtection();
  setInterval(refreshLibrary, 2500);
  setInterval(refreshDrives, 30000);
} else {
  message("notice", "Open the zts desktop app to manage protected apps.");
  void checkProtection();
}
