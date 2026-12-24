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
profile. If the executable needs adjacent files, import the directory instead,
for example `zts add demo ./Demo --exe bin/Demo.exe`. Import untrusted installers
the same way. Running an installer on the host first defeats the sandbox.
After an installer has run, `zts programs demo` lists what it put in the box and
`zts programs demo --use <path>` makes `zts run` start that program from now on.
The desktop launcher offers the same choice.

Use `zts run demo --silent` for Quiet Mode. Routine blocks go to the log and
critical stops still show up. From another terminal, use `zts list` to check
the session, `zts kill demo` to stop it or `zts resume demo` to resume a freeze
after investigating the alert.

## Installation

### Linux

Use Linux 5.14 or later with bubblewrap, unprivileged user namespaces,
seccomp user notification and cgroup v2 delegation. The supplied launcher uses
`systemd-run --user` to request a delegated scope. [Build and install from source](#building-from-source)
and put `~/.local/bin` on your `PATH`.

A title added in the desktop launcher gets a window, sound and the graphics card.
From a terminal they are off until you ask for them, with
`zts add <name> <file> --window --sound --gpu` or later with `zts settings <name>`.
`zts settings` also chooses the card on a PC with two of them. The window needs
gamescope, sound needs PipeWire (`pw-cat`), and Windows programs need Wine.
AppImages work; they unpack themselves into the app's private home.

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
a web link in an app is not opened in your browser. On Linux, game controllers are
not passed into the sandbox.

Windows testing used Windows 11 with Sandboxie-Plus 1.19.2.

- **Short-lived processes.** In three tests with a 0 ms delay between a closed-path
  access and exit, the file was denied every time. Only one attempt produced an
  alert. Sandboxie's asynchronous trace can arrive too late to record a policy kill.
  Registry changes reverted between polls can also go unseen.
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

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Building from source

Use stable Rust (workspace minimum 1.89). Run commands from the repository root.
The desktop shell has its own Cargo workspace and lockfile.

### Linux build

The desktop build needs GTK 3, WebKitGTK 4.1, librsvg and pkg-config development files.
The sound plugin needs a C compiler and the ALSA headers, and their 32-bit versions
for the sound of 32-bit Windows games.

```sh
cargo build --release --locked -p zts-cli -p zts-linux --bins
cargo build --release --locked --manifest-path crates/zts-ui/desktop/Cargo.toml \
  --features custom-protocol --target-dir target
bash scripts/install-linux-ui.sh
```

The installer copies the CLI wrapper, supervisor, `zts-init`, desktop launcher
and desktop entry under `~/.local`, and builds the sound plugin into
`~/.local/lib/zts`. Without the plugin an app can play only one sound stream at a time. Set `ZTS_UI_PREFIX` to change the prefix.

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
