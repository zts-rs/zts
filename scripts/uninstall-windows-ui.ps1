<#
.SYNOPSIS
  Removes what install-windows-ui.ps1 put on this account (PowerShell 5.1 or later).

.DESCRIPTION
  Removes the Explorer entries "Run in zts" for .exe files, folders and archives (each only if its label, icon and command are, as plain strings, what the
  installer wrote for this install's zts-ui.exe), the Desktop and Start menu shortcuts that point at the
  installed zts-ui.exe, the shortcuts of single apps that the launcher put on the Desktop, the install folder from the user PATH (only if the installer recorded that it put it
  there, and only the piece that is exactly the text it recorded, and only if that text is this install's folder:
  a folder that was already on the PATH, an install with no record, a record that names another folder, another
  spelling of the folder, or an entry that is there twice is left; a PATH value the install created is deleted
  again if nothing else is in it), and
  the installed files (zts.exe, zts-probe.exe, zts-ui.exe, zts.ico, and the three in 7-Zip). The folder is removed if nothing else is
  in it. It deletes nothing through a link: an install folder that is (or lies under) a junction, a symbolic link
  or a mount point is refused before anything is changed, and an installed file that is a link, a folder, or is
  owned by anyone but the system, the administrators, TrustedInstaller or you is kept and named.

  It never touches the zts store (C:\zts\<your SID>: profiles, saves, the alert log), Sandboxie-Plus or its
  boxes. Remove an app and its data with `zts remove <app>` before uninstalling if you want them gone.
  It refuses while zts.exe or zts-ui.exe of the install folder is running, and says which one.

  Run it from the account that installed zts. Like the installer it needs administrator rights for a folder outside your
  user profile (the default, C:\Program Files\zts, is one) and asks for them once if it does not have them; if the
  Windows prompt is declined, nothing is changed. The PATH entry, the shortcuts and the Explorer entry are the ones of
  the account that starts the script.

  With the last install recorded on this account it also takes out the access entries the installer added for
  Performance Log Users on the two Windows trace providers (recorded in HKLM\SOFTWARE\zts\TraceAccess), and only
  those, and the account's membership in that group if the installer added it (HKLM\SOFTWARE\zts\GroupMembers).
  Windows applies that at the next restart.

.PARAMETER InstallDir
  Where zts was installed. Default: C:\Program Files\zts (the Program Files folder of this Windows).

.PARAMETER MachineOnly
  Only the part that needs administrator rights. The script starts itself with this after the Windows prompt, with the
  account it is for (-AppUser, a SID) and how many other zts installs that account has (-OtherInstalls).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'zts'),
    [switch]$MachineOnly,
    [string]$AppUser = '',
    [int]$OtherInstalls = 0
)

$ErrorActionPreference = 'Stop'
$self = $MyInvocation.MyCommand.Path

$files = @('zts.exe', 'zts-probe.exe', 'zts-ui.exe', 'zts.ico', '7-Zip\7z.exe', '7-Zip\7z.dll', '7-Zip\License.txt')
$classesKeys = @('Software\Classes\exefile\shell\RunInZts', 'Software\Classes\Directory\shell\RunInZts') + @('.zip', '.rar', '.7z', '.iso', '.msi' | ForEach-Object { "Software\Classes\SystemFileAssociations\$_\shell\RunInZts" })

function Normalize-Dir([string]$path) {
    return ([IO.Path]::GetFullPath($path)).TrimEnd('\')
}

function Test-Elevated {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-InsideProfile([string]$dir) {
    $profileDir = [string]$env:USERPROFILE
    return [bool]($profileDir -and $dir.StartsWith($profileDir.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase))
}

# What the installer recorded on this account (HKCU\Software\zts\Installer\<folder>): PathAdded, a DWORD, 1 = it put the
# folder on the PATH, 0 = the entry was the user's own; PathEntry, a string, the exact text it appended. $null: no record
# the uninstaller can rely on (an install made before records existed, none at all, or a PathAdded that is not a DWORD
# and so was not written by the installer), in which case nothing can be said about who added the entry.
$recordRoot = 'Software\zts\Installer'
function Get-RecordName([string]$dir) { return $recordRoot + '\' + $dir.ToLowerInvariant().Replace('\', '|') }

function Get-PathRecord([string]$dir) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey((Get-RecordName $dir))
    if (-not $key) { return $null }
    try {
        $names = @($key.GetValueNames())
        if ($names -notcontains 'PathAdded') { return $null }
        if ($key.GetValueKind('PathAdded') -ne [Microsoft.Win32.RegistryValueKind]::DWord) { return $null }
        $added = [int]$key.GetValue('PathAdded')
        $entry = $null
        if (($names -contains 'PathEntry') -and ($key.GetValueKind('PathEntry') -eq [Microsoft.Win32.RegistryValueKind]::String)) {
            $entry = [string]$key.GetValue('PathEntry', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        # PathValueAbsent (DWORD 1): the account had no user PATH value before the install created it.
        $absent = $false
        if (($names -contains 'PathValueAbsent') -and ($key.GetValueKind('PathValueAbsent') -eq [Microsoft.Win32.RegistryValueKind]::DWord)) {
            $absent = ([int]$key.GetValue('PathValueAbsent') -eq 1)
        }
        return [pscustomobject]@{ Added = $added; Entry = $entry; ValueWasAbsent = $absent }
    } finally {
        $key.Close()
    }
}

# Deletes this install's record, and the parent keys if that leaves them empty.
function Remove-InstallRecord([string]$dir) {
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    # Only the record the installer writes: no sub-keys, and no value but PathAdded, PathEntry and PathValueAbsent.
    # Anything else under this key is not ours.
    $mine = $hkcu.OpenSubKey((Get-RecordName $dir))
    if ($mine) {
        $ours = ($mine.SubKeyCount -eq 0) -and (@($mine.GetValueNames() | Where-Object { $_ -ne 'PathAdded' -and $_ -ne 'PathEntry' -and $_ -ne 'PathValueAbsent' }).Count -eq 0)
        $mine.Close()
        if ($ours) {
            $hkcu.DeleteSubKeyTree((Get-RecordName $dir), $false)
        } else {
            # The key holds something that is not ours, so it stays; but what the installer recorded is spent: the PATH
            # entry it described is gone, and a second uninstall must not read the same record and take another.
            $rw = $hkcu.OpenSubKey((Get-RecordName $dir), $true)
            if ($rw) { try { $rw.DeleteValue('PathAdded', $false); $rw.DeleteValue('PathEntry', $false); $rw.DeleteValue('PathValueAbsent', $false) } finally { $rw.Close() } }
        }
    }
    foreach ($parent in @($recordRoot, 'Software\zts')) {
        $key = $hkcu.OpenSubKey($parent)
        if (-not $key) { continue }
        $empty = ($key.SubKeyCount -eq 0) -and ($key.ValueCount -eq 0)
        $key.Close()
        if ($empty) { $hkcu.DeleteSubKey($parent, $false) }
    }
}

# One lock for this account's user PATH and the install records, taken by the zts installer and uninstaller (a named
# mutex, one per account, the same name in both scripts) and held for the whole transaction: here from reading this
# install's record, through the hand-off of the "the install created the PATH value" mark to the other records and the
# PATH edit, to the removal of the record. So no install writes its PATH entry or its record in between. It cannot stop
# another program from editing the PATH at the same moment; it stops two zts scripts from losing each other's edit.
# A lock left behind by a script that was killed is taken over (AbandonedMutexException); one held for 30 s is an error
# taken BEFORE anything of this install is changed: the script stops with nothing changed, and running it again later
# completes. The lock is created with the creator's default access: one created by an elevated run may not be openable by
# a non-elevated one, which is an error (exit 1), never an unlocked edit.
function Enter-PathLock {
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $mutex = New-Object System.Threading.Mutex($false, ('Global\zts-user-path-' + $sid))
    $got = $false
    try {
        $got = $mutex.WaitOne(30000)
    } catch [System.Threading.AbandonedMutexException] {
        $got = $true
    }
    if (-not $got) {
        $mutex.Dispose()
        throw 'Another zts install or uninstall is editing the user PATH. Try again when it has finished.'
    }
    return $mutex
}

# The PATH entry is taken out only if the installer added it, and the value keeps its kind (REG_EXPAND_SZ or REG_SZ).
# `$entry` is the exact text the installer recorded. Answers (a string):
#   'removed'   - exactly one piece of the value was that text, and only it was taken out
#   'absent'    - nothing of the folder is on the PATH
#   'ambiguous' - the exact text is there more than once: which one is zts's cannot be told, so nothing was changed
#   'loose'     - the folder is there, but not spelled as zts wrote it (another case, a trailing slash, spaces): it is
#                 somebody's own entry, so nothing was changed
#   'present'   - with -WhatIfOnly: the folder is on the PATH in some spelling (nothing is written)
function Remove-UserPath([string]$entry, [string]$dir, [switch]$WhatIfOnly, [bool]$DeleteIfEmpty = $false) {
    # The value is read, changed and written back, so two zts installs or uninstalls running at once would each write
    # back the text they read and one of the two edits would be lost (both read 'A;B', one writes 'B', the other 'A').
    # The caller holds the lock every zts script takes for the whole PATH-and-record transaction (Enter-PathLock).
    return (Edit-UserPath $entry $dir ([bool]$WhatIfOnly) $DeleteIfEmpty)
}

function Edit-UserPath([string]$entry, [string]$dir, [bool]$WhatIfOnly, [bool]$DeleteIfEmpty) {
    $envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        if (@($envKey.GetValueNames()) -notcontains 'Path') { return 'absent' }
        $raw = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = $envKey.GetValueKind('Path')
        # The value is split as it is written: nothing but the one entry that goes is changed (empty pieces, spaces,
        # %VARIABLES% and the spelling of every other entry stay exactly as they are, so the text that was there before the
        # install comes back to the character).
        $parts = @($raw -split ';')
        $want = $dir.TrimEnd('\')
        $exactAt = @()
        $looseAt = @()
        for ($i = 0; $i -lt $parts.Count; $i++) {
            if ($parts[$i] -ceq $entry) { $exactAt += $i }
            elseif ($parts[$i].Trim().TrimEnd('\') -ieq $want) { $looseAt += $i }
        }
        if ($WhatIfOnly) { return $(if (($exactAt.Count + $looseAt.Count) -gt 0) { 'present' } else { 'absent' }) }
        if ($exactAt.Count -gt 1) { return 'ambiguous' }
        if ($exactAt.Count -eq 0) { return $(if ($looseAt.Count -gt 0) { 'loose' } else { 'absent' }) }
        $at = $exactAt[0]
        $keep = @(for ($i = 0; $i -lt $parts.Count; $i++) { if ($i -ne $at) { $parts[$i] } })
        $rest = ($keep -join ';')
        # The install created the value (the account had none): if nothing else is left in it, the value goes again, so
        # the account is as it was and not left with an empty user PATH.
        if ($DeleteIfEmpty -and $rest -eq '') { $envKey.DeleteValue('Path', $false) }
        else { $envKey.SetValue('Path', $rest, $kind) }
        $script:otherPathEntries = $looseAt.Count
        return 'removed'
    } finally {
        $envKey.Close()
    }
}

# The record of the install that created the user PATH value says so (PathValueAbsent), and only that record. If this
# install goes first while another install (another folder) still has its entry in the value, the value stays and the
# mark would be lost with this record: the last install to go would then leave an empty user PATH behind. The mark is
# handed to every other record of an install that added its folder (PathAdded = 1), so whichever goes last deletes the
# value if nothing else is in it. It runs BEFORE anything of this install is touched (shortcuts, Explorer entry, PATH
# entry, record), and again on a retry: giving a record the mark twice changes nothing, and a failure here (an error,
# which stops the script) changes nothing of this install. It works in two phases so that a recipient that cannot be
# written is found before ANY record is changed: first every eligible record is opened for writing (a denied key stops
# the script with no mark written), then the marks are written through the keys already open. What the two phases
# cannot rule out: a write that fails AFTER the keys were opened (another uninstall deleting a recipient's key in
# between). Marks written before that stay on their records; this is harmless, because a mark only lets that install
# delete the user PATH value when removing its own entry leaves it EMPTY, and the value was created by this install
# (the account had none before it), so an empty one is the state the account started in. Returns how many records got
# it. Records of installs that did not add their folder are not touched: the entry in the value is the user's own, so
# the value is the user's too.
function Move-ValueAbsentMark([string]$dir) {
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $root = $hkcu.OpenSubKey($recordRoot)
    if (-not $root) { return 0 }
    $others = @()
    try {
        $mine = (Get-RecordName $dir).Substring($recordRoot.Length + 1)
        $others = @($root.GetSubKeyNames() | Where-Object { $_ -ine $mine })
    } finally {
        $root.Close()
    }
    $open = @()
    try {
        # Open every recipient for writing. Nothing is written yet.
        foreach ($name in $others) {
            $key = $hkcu.OpenSubKey($recordRoot + '\' + $name, $true)
            if (-not $key) { continue }
            $keep = $false
            try {
                $names = @($key.GetValueNames())
                if (($names -contains 'PathAdded') -and ($key.GetValueKind('PathAdded') -eq [Microsoft.Win32.RegistryValueKind]::DWord) -and ([int]$key.GetValue('PathAdded') -eq 1)) {
                    $open += ,$key
                    $keep = $true
                }
            } finally {
                if (-not $keep) { $key.Close() }
            }
        }
        # Write the marks.
        foreach ($key in $open) { $key.SetValue('PathValueAbsent', 1, [Microsoft.Win32.RegistryValueKind]::DWord) }
        return $open.Count
    } finally {
        foreach ($key in $open) { $key.Close() }
    }
}

# The shapes of the Explorer entry this installer has written, for the install of `$ui` / `$icon`. Every shape is a
# whole entry: the display label (the key's default value), its icon and its command, each a REG_SZ with this raw text
# (read without expanding %variables%), and nothing else.
function Get-InstallerVerbShapes([string]$ui, [string]$icon) {
    $label = 'Run in zts'
    return @(
        [pscustomobject]@{ Name = 'current';  Label = $label; Icon = ('"' + $icon + '"'); Command = ('"' + $ui + '" "%1"') },
        [pscustomobject]@{ Name = 'earlier';  Label = $label; Icon = ('"' + $icon + '"'); Command = ('"' + $ui + '"') }
    )
}

# One registry value read raw: $null when it is not there, else its kind and its text exactly as stored.
function Get-RawValue($key, [string]$name) {
    if (@($key.GetValueNames()) -notcontains $name) { return $null }
    $kind = $key.GetValueKind($name)
    $text = $null
    if ($kind -eq [Microsoft.Win32.RegistryValueKind]::String -or $kind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) {
        $text = [string]$key.GetValue($name, '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    }
    return [pscustomobject]@{ Kind = $kind; Text = $text }
}

# '' when the Explorer entry is, in every part, one of the shapes the installer writes for THIS install: the label,
# the icon and the command each present, a REG_SZ, with exactly the installer's text (case-insensitive paths, as
# Windows treats them); no other value on the key or on `command`, no other sub-key (DelegateExecute, ddeexec, a
# user's own addition). Otherwise the reason it is not ours, as text; the whole entry then stays, because deleting
# the key would delete what was changed or added to it.
function Test-InstallerVerb([string]$keyPath, [string]$ui, [string]$icon) {
    $hkcu = [Microsoft.Win32.Registry]::CurrentUser
    $string = [Microsoft.Win32.RegistryValueKind]::String
    $verb = $hkcu.OpenSubKey($keyPath)
    if (-not $verb) { return 'it is gone' }
    try {
        $names = @($verb.GetValueNames() | Where-Object { $_ -ne '' -and $_ -ne 'Icon' })
        if ($names.Count -gt 0) { return 'it has values the installer did not write: ' + ($names -join ', ') }
        $subs = @($verb.GetSubKeyNames())
        if ($subs.Count -ne 1 -or $subs[0] -ine 'command') { return 'it has sub-keys the installer did not write: ' + ($subs -join ', ') }
        $has = [pscustomobject]@{ Label = (Get-RawValue $verb ''); Icon = (Get-RawValue $verb 'Icon') }
    } finally {
        $verb.Close()
    }
    $command = $hkcu.OpenSubKey($keyPath + '\command')
    if (-not $command) { return 'it has no command' }
    try {
        $others = @($command.GetValueNames() | Where-Object { $_ -ne '' })
        if ($others.Count -gt 0 -or $command.SubKeyCount -gt 0) { return 'its command key holds more than the installer wrote' }
        $has | Add-Member -NotePropertyName Command -NotePropertyValue (Get-RawValue $command '')
    } finally {
        $command.Close()
    }
    $why = @()
    foreach ($shape in (Get-InstallerVerbShapes $ui $icon)) {
        $mismatch = @()
        foreach ($part in @('Label', 'Icon', 'Command')) {
            $got = $has.$part
            $want = $shape.$part
            if ($null -eq $got) { $mismatch += ($part.ToLowerInvariant() + ' is missing') }
            elseif ($got.Kind -ne $string) { $mismatch += ($part.ToLowerInvariant() + ' is a ' + $got.Kind + ' value, not a string') }
            elseif (-not [string]::Equals($got.Text, $want, [StringComparison]::OrdinalIgnoreCase)) { $mismatch += ($part.ToLowerInvariant() + ' is ' + $got.Text) }
        }
        if ($mismatch.Count -eq 0) { return '' }
        if ($why.Count -eq 0) { $why = $mismatch }   # the reasons are those against the current shape
    }
    return 'it is not what the installer wrote: ' + ($why -join '; ')
}

# A shortcut is removed only if it points at this install; a zts.lnk that is somebody else's stays.
function Remove-ZtsShortcut([string]$linkPath, [string]$target) {
    if (-not (Test-Path -LiteralPath $linkPath -PathType Leaf)) { return 'absent' }
    $shell = New-Object -ComObject WScript.Shell
    try {
        $link = $shell.CreateShortcut($linkPath)
        $points = [string]$link.TargetPath
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link)
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
    if ($points -ine $target) { return 'kept (it points at ' + $points + ')' }
    Remove-Item -LiteralPath $linkPath -Force
    return 'removed'
}

# The shortcuts of single apps that the launcher made ("Some Game (zts)", they start zts-ui.exe with "--play <app>"), and
# their icons. How many were removed.
function Remove-AppShortcuts([string]$desktop, [string]$target) {
    $removed = 0
    $shell = New-Object -ComObject WScript.Shell
    try {
        foreach ($file in @(Get-ChildItem -LiteralPath $desktop -Filter '*(zts).lnk' -File -ErrorAction SilentlyContinue)) {
            $link = $shell.CreateShortcut($file.FullName)
            $ours = (([string]$link.TargetPath) -ieq $target) -and (([string]$link.Arguments) -cmatch '^--play ([a-z0-9][a-z0-9_-]*)$')
            $app = $(if ($ours) { $Matches[1] })
            [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link)
            if (-not $ours) { continue }
            Remove-Item -LiteralPath $file.FullName -Force
            Remove-Item -LiteralPath (Join-Path $env:LOCALAPPDATA "zts-ui\icons\$app.ico") -Force -ErrorAction SilentlyContinue
            $removed++
        }
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
    return $removed
}

# The WM_SETTINGCHANGE "Environment" broadcast, sent directly (as the installer does), each window given at most 5 s.
# No user variable is created for it. Best effort.
function Send-EnvironmentChange {
    try {
        if (-not ('ZtsNative.Broadcast' -as [type])) {
            Add-Type -Namespace ZtsNative -Name Broadcast -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
        }
        $result = [UIntPtr]::Zero
        # HWND_BROADCAST = 0xffff, WM_SETTINGCHANGE = 0x1A, SMTO_ABORTIFHUNG = 0x2.
        $sent = [ZtsNative.Broadcast]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 0x2, 5000, [ref]$result)
        if ($sent -eq [IntPtr]::Zero) { Write-Host 'note: running programs could not be told that the PATH changed; open a new terminal after signing in again.' }
    } catch {
        Write-Host ('note: running programs could not be told that the PATH changed (' + $_.Exception.Message + '); open a new terminal after signing in again.')
    }
}

# Whose files the uninstaller deletes: the system, the administrators, TrustedInstaller, and the account that runs it
# (the owners an install leaves behind). A file owned by anyone else is not one this installer put there.
$ownerSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

# The first folder on the way to $dir (the folder itself included) that is a reparse point (a junction, a symbolic link,
# a mount point), else $null. Deleting through one would delete in the place it points at, with this script's rights.
function Get-LinkComponent([string]$dir) {
    $p = $dir
    while ($p) {
        if (Test-Path -LiteralPath $p) {
            $attrs = (Get-Item -LiteralPath $p -Force).Attributes
            if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $p }
        }
        $parent = Split-Path -Parent $p
        if (-not $parent -or $parent -eq $p) { break }
        $p = $parent
    }
    return $null
}

# '' when $file may be deleted: a plain file (no reparse point, not a folder) owned by the system, the administrators,
# TrustedInstaller or this account. Otherwise why it stays, as text.
function Test-OwnFile([string]$file) {
    $item = Get-Item -LiteralPath $file -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return 'it is a link' }
    if ($item.PSIsContainer) { return 'it is a folder' }
    $owner = (Get-Acl -LiteralPath $file).GetOwner([Security.Principal.SecurityIdentifier])
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if (-not $owner) { return 'its owner cannot be read' }
    if (($ownerSids -notcontains $owner.Value) -and ($owner.Value -ne $me)) {
        $name = $owner.Value
        try { $name = $owner.Translate([Security.Principal.NTAccount]).Value } catch { }
        return ('it is owned by ' + $name + ', not by the administrators or you')
    }
    return ''
}

# Takes out the access entry the installer added on each recorded trace provider: Allow, Performance Log Users, exactly
# TRACELOG_GUID_ENABLE (0x80). Any other entry stays, and so does everything when another zts install is recorded on
# this account (it needs the entry). Returns what happened, as text for the summary.
function Remove-TraceAccess([int]$others) {
    $record = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\zts\TraceAccess')
    if (-not $record) { return 'absent' }
    try { $guids = @($record.GetValueNames()) } finally { $record.Close() }
    if ($others -gt 0) { return 'kept (another zts install uses it)' }
    if (-not (Test-Elevated)) { return 'kept (needs an elevated PowerShell)' }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\WMI\Security', $true)
    try {
        foreach ($guid in $guids) {
            $bytes = $key.GetValue($guid)
            if (-not $bytes) { continue }
            $sd = New-Object Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$bytes), 0
            for ($i = $sd.DiscretionaryAcl.Count - 1; $i -ge 0; $i--) {
                $ace = $sd.DiscretionaryAcl[$i]
                if (($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) -and ($ace.SecurityIdentifier.Value -eq 'S-1-5-32-559') -and ($ace.AccessMask -eq 0x80)) {
                    $sd.DiscretionaryAcl.RemoveAce($i)
                    $out = New-Object byte[] $sd.BinaryLength
                    $sd.GetBinaryForm($out, 0)
                    $key.SetValue($guid, $out, [Microsoft.Win32.RegistryValueKind]::Binary)
                    break
                }
            }
        }
    } finally { $key.Close() }
    [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree('SOFTWARE\zts\TraceAccess', $false)
    return 'removed (Windows applies it at the next restart)'
}

# How many installs are recorded on this account, not counting the one in $dir.
function Get-OtherInstalls([string]$dir) {
    $installs = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($recordRoot)
    if (-not $installs) { return 0 }
    $mine = (Get-RecordName $dir).Substring($recordRoot.Length + 1)
    try { return @($installs.GetSubKeyNames() | Where-Object { $_ -ine $mine }).Count } finally { $installs.Close() }
}

# Takes the account out of Performance Log Users, only if the installer put it there.
function Remove-TraceGroupMember([string]$sid, [int]$others) {
    $record = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\zts\GroupMembers')
    if (-not $record) { return 'not added by zts' }
    try { $added = (@($record.GetValueNames()) -contains $sid) } finally { $record.Close() }
    if (-not $added) { return 'not added by zts' }
    if ($others -gt 0) { return 'kept (another zts install uses it)' }
    if (-not (Test-Elevated)) { return 'kept (needs an elevated PowerShell)' }
    try {
        Remove-LocalGroupMember -SID 'S-1-5-32-559' -Member $sid -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'MemberNotFound*') { throw }
    }
    $record = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\zts\GroupMembers', $true)
    try { $record.DeleteValue($sid, $false); $empty = ($record.ValueCount -eq 0) } finally { $record.Close() }
    if ($empty) { [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey('SOFTWARE\zts\GroupMembers', $false) }
    return 'removed'
}

# Everything that needs administrator rights: the trace access, the group membership and the installed files.
function Remove-Machine([int]$others) {
    $traceState = Remove-TraceAccess $others
    $groupState = Remove-TraceGroupMember $AppUser $others

    # Only the installer's own files go: each is looked at first (not a link, not a folder, owned by the system, the
    # administrators, TrustedInstaller or this account), and the folder is checked for links again right before.
    $left = @()
    $link = Get-LinkComponent $InstallDir
    if ($link) { throw "$link became a link while the uninstaller ran; nothing in it was deleted." }
    $sevenZip = Join-Path $InstallDir '7-Zip'
    $sevenZipIsLink = [bool](Get-LinkComponent $sevenZip)
    foreach ($name in $files) {
        $file = Join-Path $InstallDir $name
        if ($sevenZipIsLink -and $name -like '7-Zip\*') { continue }
        if (Test-Path -LiteralPath $file) {
            $why = Test-OwnFile $file
            if ($why -ne '') { $left += ($name + ' (kept: ' + $why + ')'); continue }
            try { Remove-Item -LiteralPath $file -Force } catch { $left += $name }
        }
    }
    if (-not $sevenZipIsLink -and (Test-Path -LiteralPath $sevenZip -PathType Container) -and @(Get-ChildItem -LiteralPath $sevenZip -Force).Count -eq 0) {
        Remove-Item -LiteralPath $sevenZip -Force
    }
    $folderState = 'absent'
    if (Test-Path -LiteralPath $InstallDir -PathType Container) {
        if ((Get-LinkComponent $InstallDir)) {
            $folderState = 'kept (it is a link now)'
        } elseif (@(Get-ChildItem -LiteralPath $InstallDir -Force).Count -eq 0) {
            Remove-Item -LiteralPath $InstallDir -Force
            $folderState = 'removed'
        } else {
            $folderState = 'kept (other files are in it)'
        }
    }

    Write-Host "  Install folder:     $folderState"
    Write-Host "  Trace access:       $traceState"
    Write-Host "  Group membership:   $groupState"
    if ($left.Count -gt 0) { throw ('could not delete: ' + ($left -join ', ')) }
}

# Runs this script again with administrator rights, in a window of its own, and waits for it.
function Invoke-Elevated {
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -MachineOnly -InstallDir "{1}" -AppUser {2} -OtherInstalls {3}' -f $self, $InstallDir, $AppUser, (Get-OtherInstalls $InstallDir)
    Write-Host 'Windows asks for permission now: removing the programs needs administrator rights.'
    try {
        $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -PassThru -ArgumentList $arguments
    } catch {
        throw "administrator rights were not given ($($_.Exception.Message)). Nothing was changed."
    }
    [void]$p.Handle
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { throw 'the part that needs administrator rights did not finish; its window said why. Run this again after fixing it.' }
}

try {
    if ([string]::IsNullOrWhiteSpace($InstallDir) -or $InstallDir -notmatch '^[A-Za-z]:\\' -or $InstallDir -match '[\x00-\x1F"<>|*?]') {
        throw "InstallDir must be an absolute path such as C:\Program Files\zts: $InstallDir"
    }
    $InstallDir = Normalize-Dir $InstallDir

    if (-not $AppUser) { $AppUser = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    $elevated = Test-Elevated
    if ($MachineOnly -and -not $elevated) { throw 'this part needs administrator rights. Nothing was changed.' }

    # Nothing is deleted through a link: an install folder (or a folder above it) that is a junction or a symbolic link
    # would make this script delete in the place it points at, with an administrator's rights.
    $link = Get-LinkComponent $InstallDir
    if ($link) {
        throw "$link is a link (a junction, a symbolic link or a mount point), so the files there are not in $InstallDir itself. The uninstaller deletes nothing through a link; remove the files yourself. Nothing was changed."
    }

    $running = @()
    foreach ($name in @('zts', 'zts-ui', 'zts-probe')) {
        foreach ($p in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
            $path = $null
            try { $path = $p.MainModule.FileName } catch { }
            if ($path -and ((Split-Path -Parent $path) -ieq $InstallDir)) { $running += ($name + '.exe (process ' + $p.Id + ')') }
        }
    }
    if ($running.Count -gt 0) {
        throw ('still running from ' + $InstallDir + ': ' + ($running -join ', ') + '. Close zts, or stop its apps with `zts kill <app>`, then run this again.')
    }

    if ($MachineOnly) {
        Remove-Machine $OtherInstalls
        exit 0
    }
    # Asked for before anything is changed: a declined prompt leaves the install as it is. Inside the profile the files
    # are the user's own.
    $split = -not $elevated -and -not (Test-InsideProfile $InstallDir)
    if ($split) { Invoke-Elevated }

    # What this install's record says is read, and the "the PATH value was created by an install" mark handed to the
    # other installs, BEFORE anything of this install is changed (shortcuts, Explorer entry, PATH, record). The hand-off
    # is the one step that can fail on records this install does not own (a key that refuses to be written), and a
    # failure there stops the script with nothing of THIS install changed (marks already written to other installs' records
    # by a write that failed later stay; they are harmless, see Move-ValueAbsentMark): running the uninstall again repeats
    # it. Done after the shortcuts and the Explorer entry were removed, a failure would have left a half-uninstalled account.
    # A mark handed on when this uninstall then deletes the value itself is harmless: the account is as it was before
    # any install. All of it, up to the removal of the record, runs under the PATH-and-record lock (Enter-PathLock),
    # taken before anything is changed.
    $lock = Enter-PathLock
    try {
        $record = Get-PathRecord $InstallDir
        $script:otherPathEntries = 0
        $recordedEntry = $null
        $recordNamesThisInstall = $false
        if (($null -ne $record) -and ($record.Added -eq 1)) {
            $recordedEntry = $(if ($record.Entry) { $record.Entry } else { $InstallDir })
            # The record sits under this install folder's key, so its entry must name this folder (the installer writes
            # the folder itself). One that names anything else (a stale or hand-edited record) is not zts's to take out:
            # the exact-text match below would otherwise remove another tool's folder from the PATH.
            $recordNamesThisInstall = (($recordedEntry.Trim().TrimEnd('\')) -ieq $InstallDir.TrimEnd('\'))
        }
        if ($recordNamesThisInstall -and $record.ValueWasAbsent) { [void](Move-ValueAbsentMark $InstallDir) }

        $ui = Join-Path $InstallDir 'zts-ui.exe'
        $desktopLink = Join-Path ([Environment]::GetFolderPath('Desktop')) 'zts.lnk'
        $menuLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'zts.lnk'
        $desktopState = Remove-ZtsShortcut $desktopLink $ui
        $menuState = Remove-ZtsShortcut $menuLink $ui
        $appShortcuts = Remove-AppShortcuts ([Environment]::GetFolderPath('Desktop')) $ui

        # The Explorer entries (.exe and folder) are one per account: each is removed only if it runs THIS install's
        # zts-ui.exe. After installs into two folders, uninstalling the older one leaves the newer one's entries alone.
        $icon = Join-Path $InstallDir 'zts.ico'
        $verbStates = @()
        foreach ($classesKey in $classesKeys) {
            $state = 'absent'
            $existing = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($classesKey)
            if ($existing) {
                $existing.Close()
                $verdict = Test-InstallerVerb $classesKey $ui $icon
                if ($verdict -eq '') {
                    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($classesKey, $false)
                    $state = 'removed'
                } else {
                    $state = 'kept (' + $verdict + ')'
                }
            }
            $verbStates += $state
        }
        $menuEntry = if ($verbStates[0] -eq $verbStates[1]) { $verbStates[0] } else { ".exe: $($verbStates[0]); folder: $($verbStates[1])" }

        # The PATH entry is removed only if the installer put it there (a PathAdded DWORD of 1 in its record) and only
        # the entry whose text is exactly the one it recorded (PathEntry; a record from before that value existed names
        # the folder as the installer then always wrote it). A loose match (another case, a trailing slash) or a text
        # that is there twice is left: it may be the user's own.
        if ($null -eq $record) {
            $pathState = $(if ((Remove-UserPath $InstallDir $InstallDir -WhatIfOnly) -eq 'present') { 'kept (no install record: zts cannot tell whether it added the entry; remove it from the PATH yourself if it did)' } else { 'absent' })
        } elseif ($record.Added -ne 1) {
            $pathState = $(if ((Remove-UserPath $InstallDir $InstallDir -WhatIfOnly) -eq 'present') { 'kept (it was on your PATH before zts was installed)' } else { 'absent' })
        } elseif (-not $recordNamesThisInstall) {
            $pathState = 'kept (the install record names another folder than this install, so it is not taken out of the PATH)'
        } else {
            # The hand-off of the "this install created the value" mark already happened, before anything was changed.
            switch (Remove-UserPath $recordedEntry $InstallDir -DeleteIfEmpty $record.ValueWasAbsent) {
                'removed' {
                    $pathState = 'removed' + $(if ($script:otherPathEntries -gt 0) { " (one entry, the text zts wrote; $($script:otherPathEntries) more for this folder $(if ($script:otherPathEntries -eq 1) { 'is' } else { 'are' }) left, as they are not spelled as zts wrote it)" } else { '' }) }
                'ambiguous' { $pathState = 'kept (the exact entry zts added is on the PATH more than once, so which one is zts''s cannot be told; remove the one you do not want yourself)' }
                'loose' { $pathState = 'kept (the folder is on the PATH, but not spelled as zts wrote it, so it looks like your own entry)' }
                default { $pathState = 'absent' }
            }
        }
        Remove-InstallRecord $InstallDir
    } finally {
        $lock.ReleaseMutex()
        $lock.Dispose()
    }
    Send-EnvironmentChange

    Write-Host "zts uninstalled from $InstallDir"
    Write-Host "  Explorer entry:     $menuEntry"
    Write-Host "  Desktop shortcut:   $desktopState"
    Write-Host "  Start menu entry:   $menuState"
    if ($appShortcuts -gt 0) { Write-Host "  Shortcuts of apps:  $appShortcuts removed" }
    Write-Host "  PATH entry:         $pathState"
    if (-not $split) { Remove-Machine (Get-OtherInstalls $InstallDir) }
    Write-Host 'The zts store (C:\zts\<your SID>) and Sandboxie-Plus were not touched.'
    exit 0
} catch {
    Write-Host ('uninstall failed: ' + $_.Exception.Message)
    if ($MachineOnly -and -not [Console]::IsInputRedirected) { [void](Read-Host 'Press Enter to close this window') }
    exit 1
}
