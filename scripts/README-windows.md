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
| 7-Zip | `7z.exe` and `7z.dll` of version 26.06 in `C:\Program Files\zts\7-Zip`, taken out of its GitHub release after the same check, so that zts can open `.rar` and `.7z` archives. Not if you have 7-Zip already. It is free software under the GNU LGPL and other licenses (`License.txt` next to it, [www.7-zip.org](https://www.7-zip.org)) |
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
folder, and `-SkipSetup` to leave out Sandboxie-Plus, 7-Zip, the group and the store. For a
[source build](https://github.com/zts-rs/zts#windows-build), run it from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-ui.ps1 -SourceDir "$PWD\target\release"
```

Keep the probe next to `zts.exe`. It runs inside the box before each launch, and the box
cannot see your user profile, so an install folder in there does not work.

## Run in zts

Right-click an executable, a folder or an archive (`.zip`, `.rar`, `.7z`, `.iso`) and
choose **Run in zts** (on Windows 11 it is under **Show more options**). Check the
suggested entry point and whether the app needs its whole directory. Select
**Add & check** to import it, then **Play** to launch it. The same form opens
when you pass a path to `zts-ui.exe`.

## Installers

Never run an untrusted `setup.exe` outside zts. In zts it takes four steps:

1. Choose **Add app**, then the archive or disc image you downloaded, or the folder that
   holds `setup.exe` and its data files. Check that `setup.exe` is the file zts should
   start. If you choose `setup.exe` itself, zts finds the data files next to it and offers
   to copy them too. Without them the installation fails.
2. Choose **Add & check**, then **Install** on the app's card. The installer runs in the
   app's box, and what it installs stays there.
3. When it ends, zts asks what Play should start. Choose the game. **Programs** on the
   card changes that later.
4. Choose **Play**. The game runs in the same box.

`C:\Games` and other plain folders work as install folders: the box cannot see what your
PC has there, and nothing is written to the real folder. In a terminal, use
`zts add <app> <folder> --exe setup.exe`, `zts run <app>`, `zts programs <app>` and
`zts programs <app> --use <path>`.

**Programs** can also put a shortcut to the game on the desktop. It plays the game in its
box, never outside. Do not look for a shortcut of the installer: that one stays in the box.

If the game asks for its disc, open the disc image in Explorer (double-click) and choose
**Play** again. The game can read that drive only if it is the disc you added.

A big installer keeps its packed data in zts. When the game is installed, the app's card offers
to free that room. You can delete your own download, too, once you no longer need it.

**Remove** deletes the app with its box, including the installed game and its saves. It
offers to keep a copy of the saves first.

## Updates, patches and mods

**Add files** on the app's card copies files or an archive over those of the game in its box.
zts finds the folder they fit and shows it first; **Take the last files back** undoes it. An update that
is a program of its own is put there the same way; zts then offers to start it once. For a
newer version of a game that you added as another app, **Saved games** brings the saves over.

A download often says in a text file what to do. zts shows such files as plain text: look for
**Read the notes that came with it** in **Add app**, **Programs** and **Add files**.
A `.reg` file that came with it is listed in **Programs**: **Run it once** brings its entries into the
registry of that app's box. The registry of your PC is not touched.
If a readme asks you to change a file such as `steam_emu.ini` (the language, your name), use
**Change a settings file** in **Add files**. It opens the file as text, saves it in the box, and **Undo**
takes that back.

A trainer or a mod loader can start together with the game: put it in with **Add files**, then choose it in
**Programs** under **Start together with it**. It runs in the same box, so it reaches the game and nothing
else on your PC, and it closes when the game does. Click the game's window if the keys go to the trainer. Sandboxie
refuses one way of listening for hotkeys (`RegisterHotKey`): if a trainer's keys do nothing, use its buttons.

The box is offline. When a program opens a web address, a message with the address
appears instead of a browser.

If a game needs a runtime that your PC does not have (Visual C++, DirectX 9), zts names
it when the game ends. Many games bring its setup along, often in a folder called
`_CommonRedist` or `Redist`: choose that setup in **Programs**, install it with **Play**,
then choose the game again.

If a file is missing after an installation, look in Windows Security under **Protection
history**: the antivirus checks what programs write inside the box, too. zts says so when a
file was refused for that reason. A warning about a file you downloaded is worth taking
seriously. The box keeps it away from your files, and zts cannot tell you that it is harmless.

An old game that shows rubbish instead of Japanese, Russian or Arabic letters needs a Windows of
that language. Windows has one setting for all programs: **Settings > Time & language > Language &
region > Administrative language settings > Change system locale**, then a restart. zts cannot
change that for one app.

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
It removes the installed files, its own shortcuts and those of apps, Explorer verbs and PATH entry, the
trace access, and the group membership if the installer added it. It leaves the store,
Sandboxie-Plus and box contents alone.

To remove one app, stop it with `zts kill <app>` if needed, then run
`zts remove <app> --yes`. This removes the imported app and its Sandboxie
configuration. The box folder contains your saves and installed games and
stays on disk; add `--delete-box` to delete it too. Remove in the launcher
always deletes it.
If Sandboxie is unavailable, `--leave-box` also keeps the configuration.
It cannot bypass a running box or an unconfirmed shutdown.
