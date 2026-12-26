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
// The settings files of an app: whose they are, the one that is shown, and what is in it.
let editing = null;
// The title whose program is being chosen, and the titles seen running at the last look (to notice an installer's end).
let choosing = null;
let wasRunning = new Set();
const justEnded = new Set();
// What was found in the box of a title without a chosen program (app name -> program paths).
const installed = new Map();
let lookingForPrograms = false;
// The pictures of the apps' programs (`null`: it has none).
const pictures = new Map();
let lookingForPictures = false;
// The title whose window, sound and graphics card are being changed.
let configuring = null;
// What zts has for fast 3D: `{ dx11, dx12 }`.
let dxvk = { dx11: false, dx12: false };
let library = null;
let selected = null;
let readiness = null;
let alertInstance = null;
let refreshPending = false;
// Looks at the library that failed in a row. One alone (a computer busy with a big installation) is no news.
let failedLooks = 0;
let importBusy = false;
// What zts unpacked for the Add dialog and nobody added yet: { folder, archive }.
let unpacked = null;
// The title that files are put into, what was picked for it ({ files, added }), and whether they are on their way.
let putting = null;
let freeing = null;
let picked = null;
let putBusy = false;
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
  node.dataset.app = app.name;
  const head = make("div", "", "card-head");
  const icon = make("span", "", "card-mark");
  icon.setAttribute("aria-hidden", "true");
  const picture = pictures.get(pictureOf(app));
  if (picture) {
    const canvas = make("canvas");
    canvas.width = canvas.height = picture.width;
    canvas.getContext("2d").putImageData(picture, 0, 0);
    icon.classList.add("own");
    icon.append(canvas);
  } else if (app.kind === "windows" || app.kind === "linux") icon.classList.add(app.kind);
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
  if (app.spare >= WORTH_FREEING && !instances.length && !library.pending.includes(app.name)) {
    const line = make("p", "The game is installed. ", "card-note");
    line.append(button(`Free ${readableSize(app.spare)} that only its installer needed`, "link", () => askFree(app)));
    node.append(line);
  }
  // What zts says about a run that needs the user (not supervised, unknown, or a stale leftover), each once.
  const shown = instances.length ? instances : library.pending.includes(app.name) ? [] : leftovers;
  for (const why of new Set(shown.flatMap((instance) => [instance.status?.note, instance.about]).filter(Boolean))) node.append(make("p", why, "card-note"));
  const tried = library.tried?.[app.name];
  if (tried && !instances.length && !library.pending.includes(app.name)) node.append(make("p", tried, "card-note"));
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
    if (canChooseProgram(app) && !toInstall) controls.append(button("Add files", "quiet", () => openPut(app.name), busy.has(app.name)));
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

// The box above the list appears when the list is longer than a look.
const MANY_APPS = 6;
// Less room than this is not worth a line on the card.
const WORTH_FREEING = 100_000_000;

// The app is called so, or the program that Play starts is.
function isFound(app, wanted) {
  const texts = [app.name, readable(app.name), app.program ? fileName(app.program) : ""].map((text) => text.toLowerCase());
  return wanted.toLowerCase().split(/\s+/).every((word) => texts.some((text) => text.includes(word)));
}

// Brings an app's card into view (after its shortcut was opened, or it was added), also if the list showed only others.
function showCard(name) {
  if (byId("find").value) {
    byId("find").value = "";
    renderLibrary();
  }
  const card = [...byId("cards").children].find((node) => node.dataset.app === name);
  card?.scrollIntoView({ block: "center" });
}

function renderLibrary() {
  if (!library) return;
  const signature = JSON.stringify([byId("find").value, library, [...ratings], [...busy], [...quietRuns], [...installed], [...pictures.keys()], readiness?.ready]);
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
  byId("find-row").hidden = apps.size <= MANY_APPS;
  const wanted = apps.size > MANY_APPS ? byId("find").value.trim() : "";
  const listed = [...apps.values()].filter((app) => isFound(app, wanted));
  message("none-found", listed.length || !apps.size ? "" : `None of your ${apps.size} apps is called “${wanted}”.`);
  byId("cards").replaceChildren(...listed.map((app) => appCard(app, grouped.get(app.name) || [], stale.get(app.name) || [])));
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

// (Another program that Play starts has another picture.)
const pictureOf = (app) => JSON.stringify([app.name, app.program || ""]);

// zts reads the picture out of the program; the page gets nothing but its pixels.
async function lookForPictures() {
  if (lookingForPictures) return;
  lookingForPictures = true;
  try {
    const wanted = new Set(library.apps.map(pictureOf));
    for (const key of pictures.keys()) if (!wanted.has(key)) pictures.delete(key);
    for (const app of library.apps) {
      if (app.kind !== "windows" || pictures.has(pictureOf(app))) continue;
      const found = await call("picture", { name: app.name }).catch(() => null);
      const pixels = found && Uint8ClampedArray.from(atob(found.rgba), (c) => c.charCodeAt(0));
      pictures.set(pictureOf(app), found?.side >= 16 ? new ImageData(pixels, found.side, found.side) : null);
      renderLibrary();
    }
  } finally {
    lookingForPictures = false;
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
    void lookForPictures();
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
  if (unpacked && !path.startsWith(unpacked.folder)) forgetUnpacked();
  show("import");
  message("import-result", "");
  byId("import-notes").hidden = true;
  try {
    selected = await call("inspect_source", { path, onlyFile, taken: (library?.apps || []).map((app) => app.name) });
    if (selected.warning) message("import-result", selected.warning, "warn");
    byId("selection").textContent = selected.label;
    byId("unpack-form").hidden = !selected.archive;
    if (selected.archive) {
      const { parts, size } = selected.archive;
      byId("import-form").hidden = true;
      byId("unpack-text").textContent = `This is an archive (${parts > 1 ? `${parts} parts, ` : ""}${readableSize(size)}). zts unpacks it for you, then you choose what to start. Your download is not changed.`;
      byId("unpack-password-row").hidden = true;
      byId("unpack-password").value = "";
      byId("unpack").focus();
      return;
    }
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
    byId("unpack-form").hidden = true;
    byId("selection").textContent = fileName(path) || path;
    message("import-result", String(error), "bad");
  }
}

function readableSize(bytes) {
  const units = ["bytes", "KB", "MB", "GB", "TB"];
  let unit = 0;
  while (bytes >= 1000 && unit < units.length - 1) {
    bytes /= 1000;
    unit += 1;
  }
  return `${bytes < 10 && unit ? bytes.toFixed(1) : Math.round(bytes)} ${units[unit]}`;
}

function askPassword(row, field, result, wrong) {
  byId(row).hidden = false;
  byId(field).select();
  message(result, wrong ? "That is not the password. Capital and small letters count." : "This archive needs a password. It is usually on the page the file came from, or in a text file next to it.", "warn");
}

async function unpackSource(event) {
  event.preventDefault();
  if (!selected?.archive || importBusy) return;
  const { path, name } = selected;
  importBusy = true;
  byId("unpack").disabled = true;
  byId("cancel-add").disabled = false;
  byId("cancel-unpack").disabled = false;
  byId("cancel-unpack").hidden = false;
  message("import-result", "Unpacking…");
  let folder = null;
  try {
    const answer = await call("unpack_source", { path, password: byId("unpack-password").value || null });
    if (answer.password) askPassword("unpack-password-row", "unpack-password", "import-result", answer.password.wrong);
    else folder = answer.done;
  } catch (error) {
    message("import-result", String(error), "bad");
  } finally {
    importBusy = false;
    byId("cancel-unpack").hidden = true;
    byId("unpack").disabled = false;
  }
  if (!folder) return;
  unpacked = { folder, archive: path };
  await selectSource(folder);
  // The folder that was picked says more than one inside the archive.
  if (selected) byId("app-name").value = name;
}

// (What is left is also taken away by zts itself after a day.)
function forgetUnpacked() {
  if (!unpacked) return;
  call("forget_unpacked", { folder: unpacked.folder }).catch(() => {});
  unpacked = null;
}

function closedImport() {
  // A choice that is not added yet stays, unless zts unpacked it; what was added is done with.
  if (importBusy || (selected && !unpacked)) return;
  forgetUnpacked();
  selected = null;
  byId("import-form").hidden = true;
  byId("selection").textContent = "Choose the app: its file, its folder, or the archive you downloaded.";
  message("import-result", "");
  byId("import-notes").hidden = true;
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

// An .exe (.msi, .bat, a DOS game's .com) is for Windows, also when its name is typed after the folder was picked.
function matchPlatform() {
  if (/\.(exe|com|msi|bat|cmd)$/i.test(byId("app-executable").value.trim())) byId("app-platform").value = "windows";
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
  if (putBusy) {
    // Copying over the app's files goes on to its end.
    if (step !== "unpacking") byId("put-cancel").hidden = true;
    if (!byId("put-cancel").disabled) message("put-result", step === "unpacking" ? `Unpacking… ${percent}%` : `Copying the files into the app… ${percent}%`);
  } else if (importBusy && !byId("cancel-add").disabled && !byId("cancel-unpack").disabled) {
    const steps = { unpacking: "Unpacking…", copying: "Step 1 of 2: copying the app's files into zts…", checking: "Step 2 of 2: checking the copy…" };
    message("import-result", `${steps[step] || "Working…"} ${percent}%`);
  }
}

async function cancelWork(control, result) {
  byId(control).disabled = true;
  message(result, "Cancelling…");
  await call("cancel_add").catch(() => {});
}

async function addApp(event) {
  event.preventDefault();
  if (!selected || importBusy) return;
  importBusy = true;
  byId("add-app").disabled = true;
  byId("cancel-unpack").disabled = false;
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
    unpacked = null;
    showCard(name);
    void offerNotes("import-notes", name, () => !selected && byId("import-form").hidden);
  } catch (error) {
    importBusy = false;
    if (unpacked) await afterFailedAdd();
    message("import-result", String(error), "bad");
  } finally {
    importBusy = false;
    byId("cancel-add").hidden = true;
    byId("add-app").disabled = false;
  }
}

// zts moves what it unpacked instead of copying it: an add that was cancelled may have taken it with it.
async function afterFailedAdd() {
  const { folder, archive } = unpacked;
  try {
    await call("inspect_source", { path: folder, onlyFile: false, taken: [] });
  } catch {
    unpacked = null;
    await selectSource(archive);
  }
}

// A path in an app's sandbox, short enough to be read: on Windows its added files and its user folder lie deep in zts's own.
function shown(path) {
  return path
    .replace(/^[a-z]:\\zts\\[^\\]+\\apps\\[^\\]+\\(app\\files|home)(?=\\|$)/i, (_, folder) => (folder.toLowerCase() === "home" ? "the app's user folder" : "the app's folder"))
    .replace(/^(Z:\\app|\/app)(?=[\\/]|$)/i, "the app's folder");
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

// A link to the readme that came with an app, in the row `id` of a dialog. `still` says whether the dialog is still about it.
async function offerNotes(id, name, still) {
  const row = byId(id);
  row.hidden = true;
  const notes = await call("notes", { name }).catch(() => []);
  if (!still() || !notes.length) return;
  row.replaceChildren(button(notes.length > 1 ? "Read the notes that came with it" : `Read ${fileName(notes[0].name)}, which came with it`, "link", () => openNotes(name, notes)));
  row.hidden = false;
}

function openNotes(name, notes) {
  byId("notes-title").textContent = `What came with ${readable(name)}`;
  byId("note-edit").onclick = () => openEdit(name);
  byId("note").replaceChildren(...notes.map((note, n) => new Option(note.name, n)));
  byId("note-row").hidden = notes.length < 2;
  const showNote = () => {
    byId("note-text").textContent = notes[byId("note").value].text;
    byId("note-text").scrollTo(0, 0);
  };
  byId("note").onchange = showNote;
  showNote();
  show("notes");
}

// The settings files of an app, as text: { name, file, text }.
async function openEdit(name) {
  const mine = { name, file: "", text: "" };
  editing = mine;
  byId("edit-title").textContent = `Settings files of ${readable(name)}`;
  byId("edit-about").textContent = "Looking for them…";
  byId("edit-form").hidden = byId("edit-undo").hidden = true;
  message("edit-result", "");
  show("edit");
  try {
    const files = await call("texts", { name });
    if (editing !== mine) return;
    byId("edit-about").textContent = files.length
      ? "Text files in the app's sandbox that hold its settings, such as the language or your name in the game. What you save is only for this app."
      : "zts found no settings file in this app. Many games make theirs when you play them for the first time.";
    if (!files.length) return;
    byId("edit-file").replaceChildren(...files.map((file) => new Option(shown(file), file)));
    byId("edit-form").hidden = false;
    await openText();
  } catch (error) {
    if (editing !== mine) return;
    byId("edit-about").textContent = "";
    message("edit-result", String(error), "bad");
  }
}

const textChanged = () => Boolean(editing?.file) && byId("edit-text").value !== editing.text;

// Shows the chosen file.
async function openText() {
  const mine = editing;
  const file = byId("edit-file").value;
  mine.file = "";
  byId("edit-text").value = "";
  editControls(false);
  try {
    const text = await call("text", { name: mine.name, file });
    if (editing !== mine) return;
    byId("edit-text").value = text;
    byId("edit-text").scrollTo(0, 0);
    // (As the page has it: a browser changes the ends of lines.)
    Object.assign(mine, { file, text: byId("edit-text").value });
  } catch (error) {
    if (editing === mine) message("edit-result", String(error), "bad");
  } finally {
    if (editing === mine) editControls(true);
  }
}

function editControls(on) {
  byId("edit-undo").disabled = byId("edit-file").disabled = !on;
  byId("edit-text").disabled = !on || !editing.file;
  byId("edit-save").disabled = !on || !textChanged();
}

async function saveText(event) {
  event.preventDefault();
  const mine = editing;
  if (!mine || !textChanged()) return;
  const text = byId("edit-text").value;
  editControls(false);
  message("edit-result", "Saving…");
  try {
    await call("save_text", { name: mine.name, file: mine.file, text });
    if (editing !== mine) return;
    mine.text = text;
    byId("edit-undo").hidden = false;
    message("edit-result", "Saved. The app reads it the next time it starts.", "good");
  } catch (error) {
    if (editing === mine) message("edit-result", String(error), "bad");
  } finally {
    if (editing === mine) editControls(true);
  }
}

async function undoText() {
  if (!mayLeaveText()) return;
  const mine = editing;
  editControls(false);
  try {
    await call("take_back", { name: mine.name });
    if (editing !== mine) return;
    byId("edit-undo").hidden = true;
    message("edit-result", "The file is as it was before.", "good");
    await openText();
  } catch (error) {
    if (editing !== mine) return;
    message("edit-result", String(error), "bad");
    editControls(true);
  }
}

// What was typed and not saved is kept until the user says otherwise: closing or another file asks once.
let warnedOfText = false;
function mayLeaveText() {
  if (!textChanged() || warnedOfText) return true;
  warnedOfText = true;
  message("edit-result", "Your changes are not saved. Press Save, or do that again to drop them.", "bad");
  return false;
}

// `found`: the answer of `programs`, when the caller already has it (after an installer ended). `beside`: marked as what is
// to start together with the app.
async function openPrograms(name, found = null, beside = "") {
  choosing = name;
  void offerNotes("programs-notes", name, () => choosing === name);
  const installer = Boolean(library.apps.find((app) => app.name === name)?.installer);
  byId("programs-title").textContent = !found ? "What should Play start?" : installer ? "Installed. What should Play start?" : `${readable(name)} finished. What should Play start?`;
  byId("programs-form").hidden = byId("shortcut-row").hidden = true;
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
      ...paths.map((path) => radioChoice("program", path, fileName(path), shown(path), path === preset)),
      radioChoice("program", "", fileName(found.added), installer ? "The installer you added: choose it to run it again" : "The file you added", !preset),
      ...files.map((path) => {
        const row = radioChoice("program", path, fileName(path), `In the added folder: ${path}`, false);
        row.firstChild.dataset.added = "yes";
        return row;
      }),
      ...(found.registry || []).map((path) => {
        const row = radioChoice("program", path, fileName(path), "Registry entries that came with it. Run it once brings them into this app's sandbox", false);
        row.firstChild.dataset.once = "yes";
        return row;
      })
    );
    byId("programs-save").disabled = byId("program-options").disabled = false;
    playsNow = { added: found.added, program: found.chosen || "", options: found.options || "" };
    byId("program-options").value = preset === playsNow.program ? playsNow.options : "";
    // (Windows Installer packages and the like end by themselves; nothing runs beside a game with them.)
    besides = [...found.programs, ...(found.files || [])].filter((path, i, all) => all.indexOf(path) === i && !/\.(msi|reg)$/i.test(path));
    if (found.beside && !besides.includes(found.beside)) besides.push(found.beside);
    offerBesides(preset || found.added, beside || found.beside || "");
    byId("programs-form").hidden = false;
    // (One that would only start an installer again helps nobody.)
    byId("shortcut-row").hidden = installer && !found.chosen;
  } catch (error) {
    byId("programs-text").textContent = "";
    message("programs-error", String(error), "bad");
  }
}

async function makeShortcut() {
  const name = choosing;
  if (!name) return;
  byId("make-shortcut").disabled = true;
  message("programs-error", "Making it…");
  try {
    const where = await call("add_shortcut", { name });
    if (choosing === name) message("programs-error", where, "good");
  } catch (error) {
    if (choosing === name) message("programs-error", String(error), "bad");
  } finally {
    byId("make-shortcut").disabled = false;
  }
}

// The title in the Programs dialog: its added file, what Play starts now, and with what.
let playsNow = { added: "", program: "", options: "" };
// What can run beside what Play starts.
let besides = [];

// Everything but what Play starts itself.
function offerBesides(starts, chosen) {
  const others = besides.filter((path) => path !== starts);
  const option = (path, text) => {
    const row = make("option", text);
    row.value = path;
    return row;
  };
  byId("program-beside").replaceChildren(option("", "Nothing"), ...others.map((path) => option(path, shown(path))));
  byId("program-beside").value = others.includes(chosen) ? chosen : "";
  byId("beside-row").hidden = !others.length;
}

async function runOnce(name, program, options, dialog) {
  byId(dialog).close();
  await action(name, "play_once", { name, program, options });
}

// Another program does not take the options of this one.
function pickProgram(event) {
  byId("programs-save").disabled = byId("program-options").disabled = Boolean(event.target.dataset.once);
  byId("program-options").value = event.target.value === playsNow.program ? playsNow.options : "";
  offerBesides(event.target.value || playsNow.added, byId("program-beside").value);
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
    await call("choose_program", { name, program: added ? null : picked.value || null, file: added ? picked.value : null, options: byId("program-options").value, beside: byId("program-beside").value });
    byId("programs").close();
    await refreshLibrary();
    renderLibrary();
  } catch (error) {
    message("programs-error", String(error), "bad");
  } finally {
    byId("programs-save").disabled = false;
  }
}

async function openPut(name) {
  putting = name;
  picked = null;
  byId("put-title").textContent = `Add files to ${readable(name)}`;
  byId("put-extras-row").hidden = true;
  byId("put-into").value = "";
  byId("put-programs").hidden = true;
  showPicked();
  message("put-result", "");
  show("put");
  void offerNotes("put-notes", name, () => putting === name);
  // An update or a patch often comes in the same download as the setup.
  const extras = await call("programs", { name }).then((found) => found.extras || [], () => []);
  if (putting !== name || !extras.length) return;
  byId("put-extras").replaceChildren(new Option("Choose…", ""), ...extras.map((path) => new Option(path, path)));
  byId("put-extras-row").hidden = false;
}

function showPicked() {
  const names = (picked?.files || []).map((path) => (picked.added ? path : fileName(path)));
  byId("put-selection").textContent = names.length > 3 ? `${names.slice(0, 3).join(", ")} and ${names.length - 3} more` : names.join(", ");
  byId("put-selection").hidden = !names.length || picked.added;
  byId("put-save").disabled = !names.length;
  byId("put-password-row").hidden = true;
  byId("put-password").value = "";
  if (!picked?.added) byId("put-extras").value = "";
}

async function pickForPut(directory) {
  if (putBusy) return;
  try {
    const answer = await call("plugin:dialog|open", { options: { directory, multiple: !directory } });
    const files = Array.isArray(answer) ? answer : answer ? [answer] : [];
    if (!files.length) return;
    picked = { files, added: false };
    message("put-result", "");
    byId("put-programs").hidden = true;
    showPicked();
  } catch (error) {
    message("put-result", String(error), "bad");
  }
}

function putControls(on) {
  for (const id of ["put-files", "put-folder", "put-extras", "put-into", "put-undo"]) byId(id).disabled = !on;
  byId("put-save").disabled = !on || !picked;
  byId("put-cancel").hidden = on;
  byId("put-cancel").disabled = false;
}

async function putFiles(event) {
  event.preventDefault();
  if (!picked || !putting || putBusy) return;
  const name = putting;
  putBusy = true;
  putControls(false);
  byId("put-programs").hidden = true;
  message("put-result", "Copying the files into the app…");
  try {
    const answer = await call("put_files", { name, files: picked.files, added: picked.added, into: byId("put-into").value || null, password: byId("put-password").value || null });
    if (answer.password) {
      askPassword("put-password-row", "put-password", "put-result", answer.password.wrong);
      return;
    }
    const { into, files, replaced, programs, warnings = [] } = answer.done;
    const count = files === 1 ? "1 file is" : `${files} files are`;
    message("put-result", `${count} in ${shown(into)} now${replaced ? `, ${replaced === files ? (files === 1 ? "in place of the old one" : "all in place of old ones") : `${replaced} in place of ${replaced === 1 ? "an old one" : "old ones"}`}` : ""}.${warnings.map((w) => ` ${w}.`).join("")}`, warnings.length ? "bad" : "good");
    picked = null;
    showPicked();
    // An update or a patch is a program that has to run; the app's own program is started by Play.
    const own = library?.apps.find((app) => app.name === name)?.program?.toLowerCase();
    const others = programs.filter((path) => path.toLowerCase() !== own).slice(0, 4);
    const each = button("Start it with the app each time…", "quiet", () => {
      byId("put").close();
      void openPrograms(name, null, others[0]);
    });
    byId("put-programs").replaceChildren(...others.map((path) => button(`Run ${fileName(path)} once`, "quiet", () => runOnce(name, path, "", "put"))), ...(others.length === 1 ? [each] : []));
    byId("put-programs").hidden = !others.length;
  } catch (error) {
    message("put-result", String(error), "bad");
  } finally {
    putBusy = false;
    putControls(true);
  }
}

async function takeBack() {
  if (putBusy || !putting) return;
  putBusy = true;
  putControls(false);
  byId("put-cancel").hidden = true;
  byId("put-programs").hidden = true;
  try {
    const { into, restored, removed } = await call("take_back", { name: putting });
    message("put-result", `Everything in ${shown(into)} is as it was before (${restored} put back, ${removed} taken away).`, "good");
  } catch (error) {
    message("put-result", String(error), "bad");
  } finally {
    putBusy = false;
    putControls(true);
  }
}

// The saved games of an app: what it has, the ones of another app or of a copy, and a copy for the user.
let saving = null;
let savesBusy = false;

async function openSaves(name) {
  saving = name;
  byId("saves-title").textContent = `Saved games of ${readable(name)}`;
  message("saves-result", "");
  byId("saves-undo").hidden = true;
  const kind = library?.apps.find((app) => app.name === name)?.kind;
  const others = (library?.apps || []).filter((app) => app.name !== name && app.kind === kind).map((app) => app.name);
  byId("saves-from").replaceChildren(new Option("Choose…", ""), ...others.map((other) => new Option(readable(other), other)));
  byId("saves-from-row").hidden = byId("saves-bring").hidden = !others.length;
  byId("saves-list").hidden = true;
  byId("saves-text").textContent = "Looking…";
  savesControls(true);
  show("saves");
  await listSaves();
}

async function listSaves() {
  const name = saving;
  try {
    const saves = await call("saves", { name });
    if (saving !== name) return;
    byId("saves-text").textContent = saves.length ? "zts found saves and settings in these folders of its sandbox:" : "It has saved nothing yet.";
    byId("saves-list").replaceChildren(...saves.map((save) => make("li", `${save.name} · ${save.files === 1 ? "1 file" : `${save.files} files`} · ${new Date(save.changed).toLocaleDateString()}`)));
    byId("saves-list").hidden = !saves.length;
    byId("saves-out").hidden = !saves.length;
  } catch (error) {
    if (saving !== name) return;
    byId("saves-text").textContent = String(error);
    byId("saves-out").hidden = true;
  }
}

function savesControls(on) {
  for (const id of ["saves-from", "saves-out", "saves-back", "saves-undo"]) byId(id).disabled = !on;
  byId("saves-bring").disabled = !on || !byId("saves-from").value;
}

// Runs `work` for the app of the dialog and shows what it answers.
async function withSaves(doing, work) {
  if (savesBusy || !saving) return;
  savesBusy = true;
  savesControls(false);
  message("saves-result", doing);
  try {
    message("saves-result", await work(saving), "good");
    await listSaves();
  } catch (error) {
    message("saves-result", String(error), "bad");
  } finally {
    savesBusy = false;
    savesControls(true);
  }
}

function bringSaves(from) {
  return withSaves("Copying the saves…", async (name) => {
    const { files, replaced } = await call("bring_saves", { name, from });
    byId("saves-undo").hidden = false;
    return `${files === 1 ? "1 file was" : `${files} files were`} copied into ${readable(name)}${replaced ? `, ${replaced} in place of its own` : ""}.`;
  });
}

async function chooseSavesFolder(use) {
  if (savesBusy) return;
  try {
    const folder = await call("plugin:dialog|open", { options: { directory: true, multiple: false } });
    if (folder) await use(folder);
  } catch (error) {
    message("saves-result", String(error), "bad");
  }
}

function copySavesTo(to) {
  return withSaves("Copying the saves…", async (name) => {
    const copied = await call("copy_saves", { name, to });
    return `${copied.files === 1 ? "1 file is" : `${copied.files} files are`} in ${copied.to} now.`;
  });
}

function undoSaves() {
  return withSaves("Taking them back…", async (name) => {
    await call("take_back", { name });
    byId("saves-undo").hidden = true;
    return "The app's own saves are back.";
  });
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
    byId("set-controller").checked = now.controller;
    const size = `${now.width}x${now.height}`;
    fillSelect("set-size", (SIZES.includes(size) ? SIZES : [size, ...SIZES]).map((s) => [s, s.replace("x", " × ")]), size);
    const cards = now.cards.map((card) => [card.id, `${card.maker}${card.main ? " (main card)" : ""}`]);
    if (now.gpu === "custom") cards.push(["custom", "As written in the app's profile"]);
    fillSelect("set-gpu", [...cards, ["off", "None: draw in software (slow in 3D)"]], now.gpu);
    byId("set-dxvk").checked = now.dxvk !== false;
    byId("set-dxvk-row").hidden = now.dxvk === null;
    showDxvk(now.dxvk_there);
    fillSelect("set-language", now.languages.map((language) => [language.id, language.name]), now.language);
    byId("set-language-row").hidden = now.language === null;
    byId("settings-form").hidden = false;
  } catch (error) {
    message("settings-error", String(error), "bad");
  }
}

// What is missing for fast 3D and where to get it: zts downloads nothing.
function showDxvk(there) {
  dxvk = there;
  const missing = [];
  if (!there.dx11) missing.push("dxvk-….tar.gz from github.com/doitsujin/dxvk/releases");
  if (!there.dx12) missing.push("vkd3d-proton-….tar.zst from github.com/HansKristian-Work/vkd3d-proton/releases");
  byId("dxvk-how").textContent = `zts does not have ${there.dx11 ? "the part for DirectX 12" : "DXVK"} yet. Download ${missing.join(" and ")}, once for all apps.`;
  offerDxvk();
}

function offerDxvk() {
  const row = byId("set-dxvk-row");
  byId("dxvk-get").hidden = row.hidden || !byId("set-dxvk").checked || byId("set-gpu").value === "off" || (dxvk.dx11 && dxvk.dx12);
}

async function takeDxvk() {
  try {
    const answer = await call("plugin:dialog|open", { options: { directory: false, multiple: true } });
    const files = Array.isArray(answer) ? answer : answer ? [answer] : [];
    if (!files.length) return;
    byId("dxvk-take").disabled = true;
    message("settings-error", "Unpacking…");
    showDxvk(await call("take_dxvk", { files }));
    message("settings-error", dxvk.dx11 && dxvk.dx12 ? "DXVK is ready, for all apps." : "That was one of the two. The other one is still missing.", "good");
  } catch (error) {
    message("settings-error", String(error), "bad");
  } finally {
    byId("dxvk-take").disabled = false;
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
        controller: byId("set-controller").checked,
        gpu: byId("set-gpu").value,
        dxvk: byId("set-dxvk-row").hidden ? null : byId("set-dxvk").checked,
        language: byId("set-language-row").hidden ? null : byId("set-language").value,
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
  byId("remove-room").hidden = true;
  show("remove");
  call("room", { name }).then((room) => {
    if (removing !== name) return;
    byId("remove-room").textContent = `This frees ${readableSize(room.added + room.written)}.`;
    byId("remove-room").hidden = false;
  }, () => {});
}

function askFree(app) {
  freeing = app.name;
  byId("free-title").textContent = `Free ${readableSize(app.spare)}?`;
  message("free-error", "");
  byId("free-confirm").disabled = false;
  show("free");
}

async function confirmFree() {
  const name = freeing;
  if (!name) return;
  byId("free-confirm").disabled = true;
  try {
    const freed = await call("free", { name });
    byId("free").close();
    message("notice", `${freed} freed. ${readable(name)} plays as before.`, "good");
  } catch (error) {
    message("free-error", String(error), "bad");
  } finally {
    byId("free-confirm").disabled = false;
    await refreshLibrary();
    renderLibrary();
  }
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
  control.addEventListener("click", () => {
    if (control.dataset.dismiss !== "edit" || mayLeaveText()) byId(control.dataset.dismiss).close();
  });
}
byId("open-import").addEventListener("click", () => show("import"));
byId("pick-file").addEventListener("click", () => pick(false));
byId("pick-folder").addEventListener("click", () => pick(true));
byId("import-form").addEventListener("submit", addApp);
byId("cancel-add").addEventListener("click", () => cancelWork("cancel-add", "import-result"));
byId("unpack-form").addEventListener("submit", unpackSource);
byId("cancel-unpack").addEventListener("click", () => cancelWork("cancel-unpack", "import-result"));
byId("import").addEventListener("close", closedImport);
byId("put-files").addEventListener("click", () => pickForPut(false));
byId("put-folder").addEventListener("click", () => pickForPut(true));
byId("put-extras").addEventListener("change", (event) => {
  picked = event.target.value ? { files: [event.target.value], added: true } : null;
  message("put-result", "");
  byId("put-programs").hidden = true;
  showPicked();
});
byId("put-form").addEventListener("submit", putFiles);
byId("put-cancel").addEventListener("click", () => cancelWork("put-cancel", "put-result"));
byId("put-undo").addEventListener("click", takeBack);
byId("put-saves").addEventListener("click", () => {
  if (putBusy) return;
  byId("put").close();
  openSaves(putting);
});
byId("put-edit").addEventListener("click", () => {
  if (putBusy) return;
  byId("put").close();
  openEdit(putting);
});
byId("edit-form").addEventListener("submit", saveText);
byId("edit-undo").addEventListener("click", undoText);
byId("edit-text").addEventListener("input", () => {
  warnedOfText = false;
  editControls(true);
});
byId("edit-file").addEventListener("change", () => {
  if (!mayLeaveText()) {
    byId("edit-file").value = editing.file;
    return;
  }
  message("edit-result", "");
  void openText();
});
byId("edit").addEventListener("cancel", (event) => {
  if (!mayLeaveText()) event.preventDefault();
});
byId("edit").addEventListener("close", () => {
  editing = null;
});
byId("remove-saves").addEventListener("click", () => {
  if (!removing || busy.has(removing)) return;
  byId("remove").close();
  openSaves(removing);
});
byId("saves-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (byId("saves-from").value) bringSaves(byId("saves-from").value);
});
byId("saves-from").addEventListener("change", () => savesControls(true));
byId("saves-out").addEventListener("click", () => chooseSavesFolder(copySavesTo));
byId("saves-back").addEventListener("click", () => chooseSavesFolder(bringSaves));
byId("saves-undo").addEventListener("click", undoSaves);
byId("app-executable").addEventListener("input", matchPlatform);
byId("start-choices").addEventListener("change", pickStart);
byId("app-whole-folder").addEventListener("change", (event) => {
  const whole = selected?.whole_folder;
  if (whole) void selectSource(whole.file, !event.target.checked, true);
});
byId("find").addEventListener("input", renderLibrary);
byId("open-alerts").addEventListener("click", () => openAlerts());
byId("protection").addEventListener("click", () => show("readiness"));
byId("recheck").addEventListener("click", checkProtection);
byId("drive").addEventListener("change", chooseDrive);
byId("remove-confirm").addEventListener("click", confirmRemove);
byId("free-confirm").addEventListener("click", confirmFree);
byId("programs-form").addEventListener("submit", savePrograms);
byId("program-choices").addEventListener("change", pickProgram);
byId("programs-once").addEventListener("click", () => {
  const choice = document.querySelector('input[name="program"]:checked');
  if (choosing && choice) void runOnce(choosing, choice.value || playsNow.added, byId("program-options").value, "programs");
});
byId("settings-form").addEventListener("submit", saveSettings);
byId("set-dxvk").addEventListener("change", offerDxvk);
byId("set-gpu").addEventListener("change", offerDxvk);
byId("dxvk-take").addEventListener("click", takeDxvk);
byId("make-shortcut").addEventListener("click", makeShortcut);
byId("stop-quit").addEventListener("click", () => quit(true));
byId("close-only").addEventListener("click", () => quit(false));

// "Run in zts" starts the app with the chosen file as its argument. Ask once, after the listeners exist, and open
// the Add flow with that file exactly as if it had been dropped on the window; nothing is added until Add is pressed.
async function openStartupTarget() {
  try {
    await asked(await call("initial_target"));
  } catch (error) {
    message("notice", String(error), "bad");
  }
}

// What this start or a later one asked for: `{ open }`, `{ play }`, `{ notice }`, or only to come to the front.
async function asked(request) {
  if (request?.notice) message("notice", request.notice, "bad");
  else if (request?.open) await selectSource(request.open);
  else if (request?.play) await playAsked(request.play);
}

// The shortcut of an app was opened: Play, as soon as zts knows whether it may.
async function playAsked(name) {
  for (let tries = 0; tries < 240 && !(library && readiness); tries++) await new Promise((done) => setTimeout(done, 250));
  if (!library?.apps.some((app) => app.name === name)) {
    message("notice", `${readable(name)} is not among your apps${library?.apps.length ? " here" : ""}. If you removed it, delete its shortcut too.`, "bad");
  } else if (!readiness?.ready) {
    show("readiness");
  } else if (!library.pending.includes(name) && !library.instances.some((instance) => instance.app === name && instance.state !== "stale")) {
    showCard(name);
    await action(name, "play", { name, quiet: false });
  }
}

if (bridge) {
  bridge.event.listen("zts-adding", ({ payload }) => showProgress(payload)).catch(() => {});
  bridge.event.listen("zts-import", ({ payload }) => selectSource(payload)).catch((error) => message("notice", String(error), "bad"));
  // A later start ("Run in zts", the shortcut of an app) hands what it was asked for to this window (see `zts_ui::single`).
  bridge.event.listen("zts-asked", ({ payload }) => asked(payload)).catch((error) => message("notice", String(error), "bad"));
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
