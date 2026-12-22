# zts for Windows

The Windows bundle contains `zts.exe`, `zts-probe.exe`, `zts-ui.exe`, `zts.ico`,
the two PowerShell scripts and `SHA256SUMS.txt`. The executables are unsigned.
Check the hashes against the release checksums before running the installer.

## Before you install

Use an NTFS system drive, WebView2 and Sandboxie-Plus. The tested combination
is Windows 11 with Sandboxie-Plus 1.19.1.

Run `whoami /user` in a regular terminal and note the SID of the account
that will run apps. From an elevated PowerShell window, add that account
to **Performance Log Users** for ETW access. Sign out and back in after the
group change. **Event Log Readers** is also needed if you use Sysmon.

Create the store **once** on the system drive. Use the SID of the app user,
which may differ from the administrator's SID. For an existing store, check
its permissions with `zts doctor` instead of recreating it.

```powershell
$sid = [System.Security.Principal.SecurityIdentifier]::new((Read-Host 'App user SID')).Value
$store = Join-Path "$env:SystemDrive\zts" $sid
New-Item -ItemType Directory -Path $store -ErrorAction Stop
icacls $store /inheritance:r /grant:r "*${sid}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
if ($LASTEXITCODE -ne 0) { throw 'Could not protect the store' }
icacls $store /setowner "*$sid"
if ($LASTEXITCODE -ne 0) { throw 'Could not set the store owner' }
```

The root grants access only to the app user, SYSTEM and Administrators.
zts applies a narrower access list to private state.

## Install

From an elevated PowerShell window in the unpacked release directory, run

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows-ui.ps1
```

The installer also lets **Performance Log Users** turn on the two Windows trace
providers zts monitors apps with. Windows 11 reserves them for administrators,
and zts runs without administrator rights. Members of that group can then see
which programs start and which files are opened on this PC. The uninstaller
removes the entry again; Windows applies that at the next restart.

For a [source build](https://github.com/zts-rs/zts#building-from-source),
run this from the repository root instead.

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-ui.ps1 -SourceDir "$PWD\target\release"
```

The installer copies the binaries and icon to `C:\Program Files\zts`.
Keep the probe next to `zts.exe`. The probe must run inside the box before
each launch, and the box cannot access your user profile. The installer
refuses writable or redirected installation paths that could let another
user replace the executable.

The PATH entry, shortcuts and Explorer verbs belong to the account that
runs the installer. If you elevate as a different administrator, use
`C:\Program Files\zts\zts.exe` and `zts-ui.exe` directly from your usual
account. Run `zts doctor` without elevation before importing an app.

## Run in zts

Right-click an executable or folder and choose **Run in zts**. Check the
suggested entry point and whether the app needs its whole directory. Select
**Add & check** to import it, then **Play** to launch it. The same form opens
when you pass a path to `zts-ui.exe`.

## Installers

Import the installer like any other app and press **Play**. What it installs
stays in the app's box. When it is done, open **Programs** in the launcher (or
`zts programs <app>`) and choose the installed game; Play starts it from then on.
`C:\Games` and `C:\GOG Games` work as install folders: the box cannot see what your
PC has there, and the installed copy stays in the box.

The box is offline. When a program opens a web address, a message says so instead
of a browser. A program that starts Microsoft Edge by itself can be stopped, because
the browser files in the box are decoys.

## Remove

Close zts and its desktop launcher. From an elevated PowerShell window
in the release directory, run

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-windows-ui.ps1
```

If you chose a custom `-InstallDir`, pass the same value to the uninstaller.
It removes the installed files and its own shortcuts, Explorer verbs and
PATH entry. It leaves the store, Sandboxie-Plus and box contents alone.

To remove one app, stop it with `zts kill <app>` if needed, then run
`zts remove <app> --yes`. This removes the imported app and its Sandboxie
configuration. The box folder contains your saves and installed games and
stays on disk; add `--delete-box` to delete it too. Remove in the launcher
always deletes it.
If Sandboxie is unavailable, `--leave-box` also keeps the configuration.
It cannot bypass a running box or an unconfirmed shutdown.
