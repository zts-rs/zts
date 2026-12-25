# zts for Windows

You need 64-bit Windows 11 on an NTFS system drive, and administrator rights once.

## Install

Start from the account that will use zts. In Terminal or PowerShell, run

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://zts-rs.github.io/zts/install.ps1 | iex"
```

Or download `zts-v…-windows-x86_64.zip` from the
[latest release](https://github.com/zts-rs/zts/releases/latest), right-click it,
choose **Extract All**, and open `Install-zts.cmd` in the new folder.

Approve the Windows prompt. When the installer asks for it, restart Windows (or sign
out and in again). Then open **zts** from the desktop. In a terminal, `zts doctor`
should end with `doctor: ready`.

The programs are not signed yet. If Windows warns about `Install-zts.cmd`, choose **Run**,
or **More info** and then **Run anyway**. Smart App Control, which some new PCs have on,
blocks every unsigned program and has no such button; the installer says so and stops.

## What the installer changes

| | |
| --- | --- |
| Programs | `zts.exe`, `zts-probe.exe`, `zts-ui.exe` and `zts.ico` in `C:\Program Files\zts`, after checking them against `SHA256SUMS.txt` |
| Sandboxie-Plus | Version 1.19.2 from its GitHub release, run only if its SHA-256 matches the one in the script. One you already have stays as it is |
| Group | Your account joins **Performance Log Users**. Windows applies that at the next sign-in, which is why it asks for a restart |
| Trace access | That group may turn on the two Windows trace providers zts monitors apps with |
| Store | `C:\zts\<your SID>`, open only to you, SYSTEM and Administrators |
| Your account | A PATH entry, a desktop and a Start menu shortcut, and **Run in zts** in Explorer. Sandboxie's one-time "Software Compatibility" question is turned off |

Windows 11 reserves the trace providers for administrators, and zts runs without
administrator rights. Members of Performance Log Users can then see which programs start
and which files are opened on this PC.

While an app runs, you see Sandboxie's icon next to the clock. Its trace log, which zts
reads, works only while that program runs. If you close it, zts stops the app.

The installer refuses writable or redirected installation paths that could let another
user replace the programs. It keeps an existing store with everything in it, and refuses
one that another account made. Run it again at any time to update zts or repair the setup.
Close zts first.

If a different administrator approves the prompt, zts is still set up for the account that
started the installer. For **Event Log Readers**, which only the optional Sysmon support
needs, add the account yourself.

`install-windows-ui.ps1` does the work and takes options: `-InstallDir` for another
folder, and `-SkipSetup` to leave out Sandboxie-Plus, the group and the store. For a
[source build](https://github.com/zts-rs/zts#windows-build), run it from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-ui.ps1 -SourceDir "$PWD\target\release"
```

Keep the probe next to `zts.exe`. It runs inside the box before each launch, and the box
cannot see your user profile, so an install folder in there does not work.

## Run in zts

Right-click an executable or folder and choose **Run in zts**. Check the
suggested entry point and whether the app needs its whole directory. Select
**Add & check** to import it, then **Play** to launch it. The same form opens
when you pass a path to `zts-ui.exe`.

## Installers

Never run an untrusted `setup.exe` outside zts. In zts it takes four steps:

1. Choose **Add app**, then the folder that holds `setup.exe` and its data files, and
   check that `setup.exe` is the file zts should start. If you choose `setup.exe` itself,
   zts finds the data files next to it and offers to copy them too. Without them the
   installation fails.
2. Choose **Add & check**, then **Install** on the app's card. The installer runs in the
   app's box, and what it installs stays there.
3. When it ends, zts asks what Play should start. Choose the game. **Programs** on the
   card changes that later.
4. Choose **Play**. The game runs in the same box.

`C:\Games` and other plain folders work as install folders: the box cannot see what your
PC has there, and nothing is written to the real folder. In a terminal, use
`zts add <app> <folder> --exe setup.exe`, `zts run <app>`, `zts programs <app>` and
`zts programs <app> --use <path>`.

**Remove** deletes the app with its box, including the installed game and its saves.

The box is offline. When a program opens a web address, a message with the address
appears instead of a browser.

If a game needs a runtime that your PC does not have (Visual C++, DirectX 9), zts names
it when the game ends. Many games bring its setup along, often in a folder called
`_CommonRedist` or `Redist`: choose that setup in **Programs**, install it with **Play**,
then choose the game again.

## Another drive

Apps, their saves and what they install take up room on the system drive. **Keep apps
on** in the launcher, or `zts drive D:` in a terminal, uses another fixed NTFS drive for
new apps. Each drive has its own apps; choosing the first one again shows those again.

## Remove

Close zts and its desktop launcher. In PowerShell, in the extracted release folder, run

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-windows-ui.ps1
```

If you chose a custom `-InstallDir`, pass the same value to the uninstaller.
It removes the installed files, its own shortcuts, Explorer verbs and PATH entry, the
trace access, and the group membership if the installer added it. It leaves the store,
Sandboxie-Plus and box contents alone.

To remove one app, stop it with `zts kill <app>` if needed, then run
`zts remove <app> --yes`. This removes the imported app and its Sandboxie
configuration. The box folder contains your saves and installed games and
stays on disk; add `--delete-box` to delete it too. Remove in the launcher
always deletes it.
If Sandboxie is unavailable, `--leave-box` also keeps the configuration.
It cannot bypass a running box or an unconfirmed shutdown.
