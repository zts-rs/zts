# zts — Zero-Trust Sandbox

`zts` runs an untrusted application in a private, offline sandbox on Linux or Windows.
It checks the imported files before each launch and can log, freeze or stop the app when a monitor reports a policy violation.

[Website](https://zts-rs.github.io/zts/) · [Latest release](https://github.com/zts-rs/zts/releases/latest) · [Source](https://github.com/zts-rs/zts)

## Quick start

After [installing zts](#installation), run these commands as your regular user.
Replace `./demo` with a Linux executable or `.\Demo.exe` on Windows.

```sh
zts doctor
zts add demo ./demo
zts run demo
zts alerts --app demo --verify
```

`zts add` copies the application into the store and prints the path to its TOML
profile. If the executable needs adjacent files, import the directory instead.
zts picks the likeliest program in it and says which; `--exe bin/Demo.exe` names
another. An installer goes into zts too: running it on the host first defeats the sandbox.

```sh
zts add demo ./Demo.zip
zts run demo
zts programs demo
zts programs demo --use 'C:\Games\Demo\Demo.exe'
zts run demo
```

The first run installs inside the sandbox. `zts programs` lists what the installer
put there, and `--use` picks the program that `zts run` starts from then on. The
desktop launcher does the same with **Install**, **Choose the game** and **Play**.

What can be added:

| | |
| --- | --- |
| Windows | `.exe`, `.msi`, `.bat` and `.cmd`; on Linux they start through Wine |
| Older | on Linux: games for DOS (`.exe`, `.com`, `.bat`) if DOSBox is installed, and for Windows 3 through Wine. 64-bit Windows starts neither |
| Linux | programs, AppImages, scripts, installers (`.run`, `.sh`), and Java (`.jar`), LÖVE (`.love`) and Python (`.py`) games if the computer has what runs them |
| Archives and discs | `.zip`, `.rar`, `.7z`, `.tar.gz`, `.iso` and others, also in parts, with a password, or one inside another. Images of old discs too: `.bin` with `.cue`, `.mdf`, `.img`, `.nrg`; the discs of one game (`Game CD1.iso`, `Game CD2.iso`) go into one folder. zts unpacks them and picks the program |
| Not | desktop shortcuts: add the app they start |

zts has 7-Zip or another program of the computer unpack an archive, and an archive can be made
to attack that program. On Linux it runs in a sandbox of its own, which sees the archive and
one empty folder. On Windows it runs with low integrity: it can read your files, but write to
nothing except the folder it unpacks to. If you unpack an archive yourself, do not start
anything in it there.

Old games ask for the disc they came on. On Linux the app finds the disc image you added in a
disc drive, with the name it had. On Windows, open the image in Explorer before Play, so that
it gets a drive letter: that drive is open to the app if it holds nothing but files the app
has already, and every other drive stays closed. Copy protections that look for marks on a
real disc still refuse to start.

The app may lie on any drive, a USB disk or a shared folder; zts makes its own copy. If
the folder you choose is a link, what it leads to is added. An installer that comes with
data files (`setup-1.bin`, `data.cab`) needs them: add its folder or its archive, or name
each file with `--with <file>` if the folder holds other things. An installer that asks its
questions in text needs a terminal: use `zts run` or **Install in a terminal** in the launcher.

### Updates, patches and mods

`zts put` copies files over those of the app, in its sandbox. It finds the folder they fit,
and `--undo` takes the last ones back. In the launcher it is **Add files**. For a mod whose
guide names a folder: `--into Game/Content/Paks`.

```sh
zts put demo ./Demo-Update-1.2.zip
zts put demo --undo
zts run demo --once 'C:\Games\Demo\update.exe'
zts programs demo --args "-windowed"
```

`--once` starts another program this time, `--args` hands the app options at each start, and
`zts programs demo --use-file bin/Demo.exe` picks another of the added files. `zts notes demo`
prints the text files (`READ ME.txt`, `.nfo`) that came with the download; the launcher links
to them in **Add app**, **Programs** and **Add files**. `--once "language fix.reg"` brings the
entries of a `.reg` file into the registry of that app's sandbox; the one of your computer is
not touched.

`zts edit demo` lists the app's settings files (`steam_emu.ini`, `config.json`), and
`zts edit demo steam_emu.ini` opens one in your editor and puts it back into the sandbox. In
the launcher it is **Change a settings file**, under **Add files**.

A trainer, a mod loader or a local server can start together with the game:

```sh
zts put demo ./Demo-Trainer.exe
zts programs demo --beside Demo-Trainer.exe
```

It runs in the same sandbox, offline like the game, and closes when the game does. On Linux it
gets a window of its own next to the game's; its hotkeys work while you play. In the launcher
choose it in **Programs**, under **Start together with it**. Name the program itself, not a
script that starts it: a program that the script leaves running keeps the app open. Many
virus scanners report trainers, because they change another program's memory; in zts it
can reach only the programs in the app's sandbox.

### Saved games

`zts saves demo` lists what the app saved. `zts saves demo --to <folder>` makes a copy, and
`zts saves demo2 --from demo` (or `--from <folder>`) brings the saves into a newer version
of the game. In the launcher it is **Saved games**, under **Add files** and **Remove**.

### Room on the drive

An installer and the game it installed both lie in zts, and your download is a third copy.
Once the game is installed, `zts space demo --free` deletes the installer's packed data from
zts; in the launcher it is **Free ...** on the app's card. `zts space` lists what each app takes.

### If an app does not start

If an app closes at once, the launcher and `zts run` say why when they can tell: a
missing library or .NET and the setup that brings it, a missing graphics driver, a file that
the antivirus took away, or something that no sandbox can give it. `zts run --report <file>`
writes the same as JSON. A program that is left running when the app has ended is named, and
**Stop** or `zts kill demo` ends it. On Linux, an app that you stop or whose window you close has a
few seconds at most to save; one that a security alert stops has none.

### Desktop shortcut

**Programs** in the launcher can put a shortcut to an app on the desktop. It opens zts, which
plays the app in its sandbox after the usual checks (`zts-ui --play demo`).

Use `zts run demo --silent` for Quiet Mode. Routine blocks go to the log and
critical stops still show up. From another terminal, use `zts list` to check
the session, `zts kill demo` to stop it or `zts resume demo` to resume a freeze
after investigating the alert.

## Installation

### Linux

Use Linux 5.14 or later with bubblewrap, unprivileged user namespaces,
seccomp user notification and cgroup v2 delegation. The supplied launcher uses
`systemd-run --user` to request a delegated scope. [Build and install from source](#building-from-source)
and put `~/.local/bin` on your `PATH`. Then `zts doctor` makes a real sandbox and names
what is missing, with the command that installs it on your distribution.

Ubuntu 23.10 and later let only programs they know make a sandbox. Allow zts there, once:

```sh
zts apparmor | sudo tee /etc/apparmor.d/zts && sudo apparmor_parser -r /etc/apparmor.d/zts
```

A title added in the desktop launcher gets a window, sound and the graphics card.
From a terminal they are off until you ask for them, with
`zts add <name> <file> --window --sound --gpu` or later with `zts settings <name>`.
`zts settings` also chooses the card on a PC with two of them, and turns on game controllers
(**Settings** in the launcher). Connect the controller before Play. An app can read its
buttons and sticks and nothing else: it cannot make it vibrate or press buttons for the
programs outside, and it gets no keyboard or mouse this way. That needs a kernel with Landlock.

| For | zts uses |
| --- | --- |
| The window | gamescope, or else Xwayland (in a Wayland session) or Xephyr (in an X11 session, where 3D is slow) |
| Sound | `pw-cat` from PipeWire, or `pacat` where PulseAudio plays the sound |
| Windows programs | Wine, from your distribution or from WineHQ |
| Videos in Windows games | GStreamer with `gst-libav` and `gst-plugins-ugly`; without them a first video is skipped or stays black, and zts says so |
| Archives | 7-Zip (`7z` or `7zz`), or else `unrar`, `bsdtar` and `unzip` for what they can open |

AppImages unpack themselves into the app's private home.

Windows games draw with DirectX, and Wine's own translation of it is slow. With
[DXVK](https://github.com/doitsujin/dxvk/releases) and
[VKD3D-Proton](https://github.com/HansKristian-Work/vkd3d-proton/releases) most games draw several
times faster, on a card whose driver has Vulkan 1.3. The installer of zts downloads both and checks
them. zts itself downloads nothing: to add them later, download the two archives and run
`zts dxvk <file> <file>`, or use **Settings** of a Windows app in the launcher. They are for all apps
that have the graphics card. If a game shows errors with them, turn them off for that game there, or
with `zts settings <name> --dxvk off`. Xephyr cannot show what they draw, so they are not used in it.

Threads of a Windows game also wait for one another all the time. Linux 6.14 and later does that in the
kernel for Wine 10.16 and later, more than twice as fast. zts passes that device on to Windows apps; if
there is no `/dev/ntsync` on your computer, `sudo modprobe ntsync` makes it until the next restart.

Old games made for a Japanese, Russian or Arabic Windows show rubbish instead of letters on an English
one, or do not find their own files. `zts settings <name> --language ja` (**Settings** in the launcher)
gives such a game a Windows of its language. If it then shows boxes, a font with these letters is
missing: zts says so, and what to do.

### Windows setup

On 64-bit Windows 11, run this in Terminal or PowerShell from the account that will use zts:

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://zts-rs.github.io/zts/install.ps1 | iex"
```

Or download the zip from the [latest release](https://github.com/zts-rs/zts/releases/latest),
choose **Extract All** and open `Install-zts.cmd`. Either way Windows asks for
administrator rights once. The installer adds Sandboxie-Plus if it is missing,
prepares your account and asks for a restart. After that `zts doctor` says `ready`.
The [Windows guide](scripts/README-windows.md) lists every change it makes.

## Architecture

The Rust core checks the SHA-256 manifest, evaluates the app's policy and
writes a hash-chained alert log. The Tauri desktop launcher (`zts-ui`) calls
the same CLI you can use from a terminal.

| | Linux | Windows |
| --- | --- | --- |
| Isolation | bubblewrap creates private namespaces and a separate home. | zts writes and audits a Sandboxie-Plus box configuration, then runs a probe inside the box before starting the app. |
| Monitoring | seccomp user notifications for selected system calls, inotify for decoys and startup files. | ETW process and file events, Sandboxie trace records, registry and Startup folder checks. |
| Enforcement | cgroup v2 freezes or kills the process tree and limits memory and process count. | Job Objects cover launcher helpers. zts suspends boxed processes to freeze them and asks Sandboxie to terminate the box, with a direct process fallback. |

## Threat model

The default policy blocks network access and restricts access to host files.
A detected read of a decoy credential kills the sandbox by default. A detected
startup write freezes it. The alert chain lets you check recorded events with
`zts alerts --verify`. A clean log cannot prove that no access was attempted.

The app shares the host kernel. A kernel, driver or sandbox escape can defeat
isolation, as can a compromised host or an administrator outside the sandbox.
Only grant access to devices the app needs.

The sandbox is always offline. Online play and in-game downloads do not work, and
a web link in an app is not opened in your browser.

Windows testing used Windows 11 with Sandboxie-Plus 1.19.2.

- **Short-lived processes.** In three tests with a 0 ms delay between a closed-path
  access and exit, the file was denied every time. Only one attempt produced an
  alert. Sandboxie's asynchronous trace can arrive too late to record a policy kill.
  Registry changes reverted between polls can also go unseen.
- **Folders an installer may use.** An app may put things of its own into a plain folder
  that the PC already has, such as `C:\Games`. Its files go to the box. The files that are
  really there answer "not found", and a read of them mostly raises no alert.
- **Copy-on-write (CoW).** A write to `C:\Program Files\zts\zts.exe` succeeded
  inside the box. Sandboxie redirected it to a private copy, and the host file
  stayed byte-identical. `Sandboxie.ini`, which lists every box and its rules, is
  closed: the app can neither read nor write it.
- **Shared resources.** Sandboxie starts the app outside the launcher's Job
  Object, so its memory and process limits do not apply to the app. The box
  shares the desktop and GPU. Screen capture and keyboard monitoring remain possible.
- **Saved data.** Saves live in the Sandboxie box. Deleting the box deletes
  them. `zts remove` leaves the box data in place unless you add `--delete-box`;
  Remove in the launcher deletes it.

On Linux, saves are below `~/.local/share/zts/apps/<name>`: the app's private home in
`home`, and what it changes in its own folder in `changes`. The imported files stay as they
were checked. `zts remove` deletes all of it.

Programs with a browser engine inside (Electron, NW.js, Chromium) try io_uring at their
start. zts refuses it, and for these programs alone that is no reason to end them.

### Big games

`zts add` copies the app, so it needs the size of the app in free space, and an installer
needs room for what it unpacks as well. zts looks at the free space before it copies.

- **Windows:** `zts drive D:`, or **Keep apps on** in the launcher, keeps new apps, their
  saves and what they install on another drive. It has to be a fixed NTFS drive. Each drive
  has its own apps.
- **Linux:** set `ZTS_HOME` to a folder on the other disk, or move `~/.local/share/zts`
  there and leave a link in its place. The disk needs a Linux file system.

### What does not work

No sandbox without the internet can run these, and zts says so when it recognises one:

- online games, and games that sign in to a store or a launcher of their maker;
- games that need Steam to be running. A copy that needs no store works;
- games whose anti-cheat installs a driver (Easy Anti-Cheat, BattlEye and others);
- downloads that need a driver of their own in Windows, such as a "hypervisor" one. zts names
  the driver when you add them. Never start such a download outside zts: a driver that is
  loaded can do anything on the PC;
- on a PC or a virtual machine without a driver for its graphics card: most 3D games.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Building from source

Use stable Rust (workspace minimum 1.89). Run commands from the repository root.
The desktop shell has its own Cargo workspace and lockfile.

### Linux build

The desktop build needs GTK 3, WebKitGTK 4.1, librsvg and pkg-config development files.
The sound plugin needs a C compiler and the ALSA headers, and their 32-bit versions
for the sound of 32-bit Windows games.

```sh
# Arch
sudo pacman -S --needed base-devel rust gtk3 webkit2gtk-4.1 librsvg alsa-lib lib32-alsa-lib bubblewrap
# Ubuntu 24.04 or later, Debian 13
sudo apt install build-essential pkg-config rustup libgtk-3-dev libwebkit2gtk-4.1-dev librsvg2-dev libasound2-dev bubblewrap
rustup default stable
# Fedora
sudo dnf install gcc pkgconf-pkg-config cargo gtk3-devel webkit2gtk4.1-devel librsvg2-devel alsa-lib-devel bubblewrap
```

Then, in the folder of the source:

```sh
cargo build --release --locked -p zts-cli -p zts-linux --bins
cargo build --release --locked --manifest-path crates/zts-ui/desktop/Cargo.toml \
  --features custom-protocol --target-dir target
bash scripts/install-linux-ui.sh
```

The installer copies the CLI wrapper, supervisor, `zts-init`, desktop launcher
and desktop entry under `~/.local`, and builds the sound plugin into
`~/.local/lib/zts`. Without the plugin an app can play only one sound stream at a time. It also
downloads DXVK and VKD3D-Proton (fixed versions, checked by their SHA-256); set `ZTS_NO_DXVK=1` to
leave them out. Set `ZTS_UI_PREFIX` to change the prefix.

### Windows build

Use the Windows Rust toolchain with the Visual C++ build tools. The C probe
needs MinGW-w64. From PowerShell, with MinGW-w64's `gcc` on `PATH`, run

```powershell
cargo build --release --locked -p zts-cli
cargo build --release --locked --manifest-path crates/zts-ui/desktop/Cargo.toml --features custom-protocol --target-dir target
gcc -O2 -Wall -Wextra -Werror -municode -o target/release/zts-probe.exe lab/decoys/win_probe.c -lws2_32
Copy-Item crates/zts-ui/desktop/icons/zts.ico target/release/
```

Then install that build with
`powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-ui.ps1 -SourceDir "$PWD\target\release"`.
The programs carry their C runtime (`.cargo/config.toml`); a `RUSTFLAGS` variable would switch that off.

### Tests

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The default suite uses mocks for Windows platform calls. The opt-in tests
under [lab/](lab/) exercise real sandbox tools and require `ZTS_LAB=1` and
the `lab` feature.

## License

Available under either the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
