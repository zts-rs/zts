<#
.SYNOPSIS
  Installs zts and the zts desktop app on Windows (PowerShell 5.1 or later), by default into C:\Program Files\zts.

.DESCRIPTION
  Copies zts.exe, zts-probe.exe, zts-ui.exe and zts.ico into the install folder, adds that folder to the
  user PATH, creates a Desktop and a Start menu shortcut for zts-ui.exe, and registers the per-user Explorer
  entry "Run in zts" for .exe files and folders (HKCU\Software\Classes\exefile\shell\RunInZts and
  HKCU\Software\Classes\Directory\shell\RunInZts, command
  "<folder>\zts-ui.exe" "%1").

  Run it from an ELEVATED PowerShell (Run as administrator): C:\Program Files is writable only by
  administrators, and that is also why a program there cannot be replaced by an unprivileged process. The
  check is the first thing the script does; without elevation it stops before changing anything. The PATH
  entry, the shortcuts and the Explorer entry are per user and belong to the account that runs the script (the
  one that is signed in, when you start an elevated PowerShell from your own session).

  It also refuses (before it creates or copies anything) a folder that someone who is not an administrator
  could write to, a folder under which someone else could delete or replace it (the folders above it are
  checked too), a folder reached through a junction or symbolic link, and one of its own files that is already
  there with such an access list: zts.exe and zts-ui.exe run with the rights of whoever starts them, and a
  program an ordinary account can replace is a way into every account that uses it. A folder inside your own
  profile passes only if it is yours alone. A folder name with ; or % in it is refused too (they would break
  the PATH entry).

  It does not touch the zts store, Sandboxie-Plus or any protected app. Running it again updates the files
  and leaves one PATH entry, one shortcut of each kind and one Explorer entry. It records in
  HKCU\Software\zts\Installer whether it put the folder on the PATH, so that the uninstaller takes out only
  an entry the installer added.

  zts.exe starts zts-probe.exe from its own folder inside the sandbox before every launch, so the two must
  stay together, and the sandbox must be able to read that folder. The sandbox closes the whole user profile,
  so a folder inside it (for example %LOCALAPPDATA%) cannot work: zts then refuses to start any app.

  Run elevated, it also allows the group Performance Log Users to turn on the two Windows trace providers zts
  monitors apps with (Microsoft-Windows-Kernel-Process and Microsoft-Windows-Kernel-File). Windows 11 lets only
  administrators do that by default, and zts runs without administrator rights. It is one added access entry per
  provider, for the whole machine: members of that group (none by default) can then see which programs start
  and which files are opened on this PC. HKLM\SOFTWARE\zts\TraceAccess records what was added, and the
  uninstaller takes exactly that out again.

.PARAMETER SourceDir
  Folder that holds zts.exe, zts-probe.exe, zts-ui.exe and zts.ico. Default: the folder this script is in.

.PARAMETER InstallDir
  Where to install. Default: C:\Program Files\zts (the Program Files folder of this Windows).
#>
[CmdletBinding()]
param(
    [string]$SourceDir = '',
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'zts')
)

$ErrorActionPreference = 'Stop'
# $PSScriptRoot is not reliable inside a param() default on Windows PowerShell 5.1, so the default is set here.
if ([string]::IsNullOrWhiteSpace($SourceDir)) { $SourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path }

$required = @('zts.exe', 'zts-probe.exe', 'zts-ui.exe', 'zts.ico')
# "Run in zts" for .exe files and for folders (a multi-file game is added as its folder).
$classesKeys = @('Software\Classes\exefile\shell\RunInZts', 'Software\Classes\Directory\shell\RunInZts')

# The folder zts is installed INTO also goes on the PATH: `;` would split it into several entries and `%` would be
# expanded there, so neither is allowed in it. The folder the files are read FROM is only ever read.
function Test-AbsoluteDir([string]$path, [bool]$onPath) {
    if ([string]::IsNullOrWhiteSpace($path)) { return $false }
    if ($path -match '[\x00-\x1F"<>|*?]') { return $false }
    if ($onPath -and $path -match '[;%]') { return $false }
    return [IO.Path]::IsPathRooted($path) -and ($path -match '^[A-Za-z]:\\')
}

# Who may change a program that is registered for every Explorer right-click and for the PATH: the system and
# the administrators (and the creator-owner placeholder, and the administrator who runs this script).
$safeSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$writeRights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions, TakeOwnership'
# What lets someone replace a folder (or what is in it) without writing into it: delete a child, delete it, change who may.
$replaceRights = [Security.AccessControl.FileSystemRights]'DeleteSubdirectoriesAndFiles, Delete, ChangePermissions, TakeOwnership'
$genericWrite = 0x10000000 -bor 0x40000000   # GenericAll, GenericWrite: raw masks that carry no specific bits

function Get-AccountName([Security.Principal.SecurityIdentifier]$sid) {
    try { return $sid.Translate([Security.Principal.NTAccount]).Value } catch { return $sid.Value }
}

# What is wrong with the access list of a file or folder, as text; an empty list means only the system, the
# administrators and this administrator can change it. With -Ancestor the object is a folder ABOVE the install
# folder: what matters there is only whether someone else can delete, replace or re-permission what is below it
# (a right that is inherit-only applies to its children, not to the folder itself, and is judged on the child).
function Get-UnsafeAccess([string]$path, [switch]$Ancestor) {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $mask = $(if ($Ancestor) { [int]$replaceRights } else { [int]$writeRights })
    $problems = @()
    $acl = Get-Acl -LiteralPath $path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    if ($owner -and ($safeSids -notcontains $owner.Value) -and ($owner.Value -ne $me)) {
        $problems += ($path + ' is owned by ' + (Get-AccountName $owner) + ', who can change who may write to it')
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        if ($Ancestor -and (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0)) { continue }
        $sid = [Security.Principal.SecurityIdentifier]$rule.IdentityReference
        if (($safeSids -contains $sid.Value) -or ($sid.Value -eq $me)) { continue }
        $bits = [int]$rule.FileSystemRights
        if (($bits -band $mask) -ne 0 -or ($bits -band $genericWrite) -ne 0) {
            $problems += ($path + ': ' + (Get-AccountName $sid) + ' may ' + $(if ($Ancestor) { 'delete or replace what is below it' } else { 'write' }) + ' (' + $rule.FileSystemRights + ')')
        }
    }
    return $problems
}

# The first folder or link on the way to $dir (the folder itself included) that is a reparse point, else $null.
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

# Before anything is created or copied: the folder must be a real one that nobody but the administrators (and
# the account that runs this) can write to, and so must any of our files that is already in it (a copy over an
# existing file keeps its access list). A new folder takes its list from the nearest folder that exists, so that
# one is checked instead. Every folder above it is checked too, for who could delete or replace what is below it.
# It runs for a folder inside the user profile as well: a subfolder there can be shared or redirected.
function Assert-SafeInstallLocation([string]$dir, [string[]]$names) {
    $link = Get-LinkComponent $dir
    if ($link) {
        throw "$link is a link (a junction or symbolic link), so the files would be installed somewhere else than $dir. Choose a real folder. Nothing was changed."
    }
    $probe = $dir
    while (-not (Test-Path -LiteralPath $probe)) {
        $parent = Split-Path -Parent $probe
        if (-not $parent -or $parent -eq $probe) { break }
        $probe = $parent
    }
    $problems = @()
    if (Test-Path -LiteralPath $probe) {
        $problems += Get-UnsafeAccess $probe
        for ($up = Split-Path -Parent $probe; $up; $up = Split-Path -Parent $up) {
            $problems += Get-UnsafeAccess $up -Ancestor
        }
    }
    foreach ($name in $names) {
        $file = Join-Path $dir $name
        if (Test-Path -LiteralPath $file) {
            # A copy over a link would write through it, and the access list of a link says nothing about its target.
            $item = Get-Item -LiteralPath $file -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "$file is a link (a symbolic link, a junction or another reparse point), so the copy would write somewhere else than $dir. Remove it, or choose another folder. Nothing was changed."
            }
            if ($item.PSIsContainer) {
                throw "$file is a folder, not the file zts would put there. Remove it, or choose another folder. Nothing was changed."
            }
            $problems += Get-UnsafeAccess $file
        }
    }
    if ($problems.Count -gt 0) {
        throw ("installing into $dir is refused, because a program installed there could be replaced by someone who is not an administrator:`n  " + ($problems -join "`n  ") + "`nzts.exe and zts-ui.exe are started with the rights of whoever runs them, and are registered for Explorer and the PATH. Install into the default folder (C:\Program Files\zts), or into a folder that only administrators can change. Nothing was changed.")
    }
}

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

# The account that owns the desktop (explorer.exe), if there is one to ask; $null when it cannot be told.
function Get-DesktopUser {
    try {
        $explorer = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop | Select-Object -First 1)
        if ($explorer.Count -eq 0) { return $null }
        $owner = Invoke-CimMethod -InputObject $explorer[0] -MethodName GetOwner -ErrorAction Stop
        if ($owner.User) { return ($owner.Domain + '\' + $owner.User) }
    } catch { }
    return $null
}

function New-ZtsShortcut([string]$linkPath, [string]$target, [string]$icon) {
    $shell = New-Object -ComObject WScript.Shell
    try {
        $link = $shell.CreateShortcut($linkPath)
        $link.TargetPath = $target
        $link.WorkingDirectory = Split-Path -Parent $target
        $link.IconLocation = $icon + ',0'
        $link.Description = 'zts - run apps in a protected sandbox'
        $link.Save()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($link)
    } finally {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
    }
}

# One lock for this account's user PATH and the install records (HKCU\Software\zts\Installer), taken by the zts
# installer and uninstaller (a named mutex, one per account, the same name in both scripts) and held for the whole
# transaction: reading the PATH, writing it, and writing the record that says what was done. So an uninstall never reads
# the records (or hands on the "the install created the PATH value" mark) between an install's PATH edit and its record.
# It cannot stop another program from editing the PATH at the same moment; it stops two zts scripts from losing each
# other's edit. A lock left behind by a script that was killed is taken over; one held for 30 s is an error (the script
# stops, and the PATH is not touched; the files are ALREADY copied by then, no PATH entry, record, shortcut or Explorer
# entry is written yet, and running the installer again completes: it copies over its own files). The lock is created with
# the creator's default access: one created by an elevated run may not be openable by a non-elevated one, which is an
# error (exit 1), never an unlocked edit.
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

# The user PATH is edited in the registry and keeps the kind it has (REG_EXPAND_SZ, or REG_SZ), so a
# %VARIABLE% in it neither starts nor stops being expanded. True if this call added the folder. A read-change-write of
# the value: the caller holds Enter-PathLock (two zts scripts running at once would each write back the text they read,
# and one edit would be lost).
function Edit-UserPath([string]$dir) {
    $envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    try {
        $raw = ''
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        # Whether the account had no user PATH value at all (not an empty one): the record keeps that, so that taking the
        # folder out again can delete the value it created instead of leaving an empty one behind.
        $script:pathValueAbsent = $true
        if (@($envKey.GetValueNames()) -contains 'Path') {
            $script:pathValueAbsent = $false
            $raw = [string]$envKey.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $kind = $envKey.GetValueKind('Path')
        }
        $want = $dir.TrimEnd('\')
        if (@($raw -split ';' | Where-Object { $_.Trim().TrimEnd('\') -ieq $want }).Count -gt 0) { return $false }
        # Appended to the value as it is written: the entries the user has (their spelling, empty pieces, %VARIABLES%)
        # are not rewritten. The folder always gets a delimiter of its own, even after a trailing ';' (that one is an
        # empty piece of the user's value, not ours), so that taking the folder out again gives back exactly the text
        # that was there before: 'A;' becomes 'A;;dir' and returns to 'A;'.
        $value = $(if ($raw -eq '') { $dir } else { $raw + ';' + $dir })
        $envKey.SetValue('Path', $value, $kind)
        return $true
    } finally {
        $envKey.Close()
    }
}

# What this install did on this account, so that the uninstaller takes back only that: HKCU\Software\zts\Installer\<folder>,
# PathAdded (a DWORD) = 1 when the installer put the folder on the PATH, 0 when it was already there (the user's own
# entry); PathEntry (a string) = the exact text it appended, which is the only entry the uninstaller will take out;
# PathValueAbsent (a DWORD, only written as 1) = the account had no user PATH value before, so the uninstaller deletes
# the value again if taking the entry out leaves it empty.
$recordRoot = 'Software\zts\Installer'
function Save-PathRecord([string]$dir, [bool]$addedNow, [string]$entry, [bool]$valueWasAbsent) {
    $name = $recordRoot + '\' + $dir.ToLowerInvariant().Replace('\', '|')
    $existing = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($name)
    $known = $false
    if ($existing) { $known = (@($existing.GetValueNames()) -contains 'PathAdded'); $existing.Close() }
    # A run that finds the entry already there keeps what the first run recorded; with no record it was not ours.
    if ($known -and -not $addedNow) { return }
    $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($name)
    try {
        $key.SetValue('PathAdded', [int]$addedNow, [Microsoft.Win32.RegistryValueKind]::DWord)
        if ($addedNow) { $key.SetValue('PathEntry', $entry, [Microsoft.Win32.RegistryValueKind]::String) }
        else { $key.DeleteValue('PathEntry', $false) }
        if ($addedNow -and $valueWasAbsent) { $key.SetValue('PathValueAbsent', 1, [Microsoft.Win32.RegistryValueKind]::DWord) }
        else { $key.DeleteValue('PathValueAbsent', $false) }
    } finally { $key.Close() }
}

# Tell running programs (Explorer, so new terminals started from it) that the user environment changed: the
# WM_SETTINGCHANGE "Environment" broadcast, sent directly, each window given at most 5 s (SMTO_ABORTIFHUNG). No user
# variable is created for it. Best effort: if it fails, a new terminal opened after signing in again sees the PATH.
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

# Allow Performance Log Users (S-1-5-32-559) to turn on the two kernel trace providers: TRACELOG_GUID_ENABLE (0x80) and
# nothing else, added to the access list Windows already has for each. Returns what happened, as text for the summary.
$traceProviders = @('22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716', 'edd08927-9cc4-4e65-b970-c2560fb5c289')
function Test-TraceAccess([string]$guid) {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\WMI\Security')
    if (-not $key) { return $false }
    try { $bytes = $key.GetValue($guid) } finally { $key.Close() }
    if (-not $bytes) { return $false }
    $sd = New-Object Security.AccessControl.RawSecurityDescriptor -ArgumentList ([byte[]]$bytes), 0
    foreach ($ace in $sd.DiscretionaryAcl) {
        if (($ace.AceType -eq [Security.AccessControl.AceType]::AccessAllowed) -and ($ace.SecurityIdentifier.Value -eq 'S-1-5-32-559') -and (($ace.AccessMask -band 0x80) -ne 0)) { return $true }
    }
    return $false
}
function Grant-TraceAccess {
    if (-not (Test-Elevated)) { return 'NOT set (needs an elevated PowerShell): zts cannot start apps from an account without administrator rights' }
    if (-not ('ZtsNative.Etw' -as [type])) {
        Add-Type -Namespace ZtsNative -Name Etw -MemberDefinition @'
[DllImport("advapi32.dll")]
public static extern uint EventAccessControl(ref Guid Guid, uint Operation, byte[] Sid, uint Rights, [MarshalAs(UnmanagedType.U1)] bool AllowOrDeny);
'@
    }
    $sid = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-559'
    $sidBytes = New-Object byte[] $sid.BinaryLength
    $sid.GetBinaryForm($sidBytes, 0)
    $added = 0
    foreach ($guid in $traceProviders) {
        if (Test-TraceAccess $guid) { continue }
        # The record first: an entry with no record would never be taken out again.
        $record = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\zts\TraceAccess')
        try { $record.SetValue($guid, 1, [Microsoft.Win32.RegistryValueKind]::DWord) } finally { $record.Close() }
        $g = [Guid]$guid
        # EventSecurityAddDACL = 2: adds one entry to the list that is there.
        $code = [ZtsNative.Etw]::EventAccessControl([ref]$g, 2, $sidBytes, 0x80, $true)
        if ($code -ne 0 -or -not (Test-TraceAccess $guid)) { throw "could not allow Performance Log Users to use the trace provider $guid (Windows error $code). zts is installed, but it cannot start apps without administrator rights. Run this script again." }
        $added++
    }
    return $(if ($added -gt 0) { 'Performance Log Users may now turn on the process and file trace providers' } else { 'already allowed for Performance Log Users' })
}

try {
    if (-not (Test-AbsoluteDir $InstallDir $true)) { throw "InstallDir must be an absolute path such as C:\Program Files\zts: $InstallDir" }
    if (-not (Test-AbsoluteDir $SourceDir $false)) { throw "SourceDir must be an absolute path: $SourceDir" }
    $InstallDir = Normalize-Dir $InstallDir
    $SourceDir = Normalize-Dir $SourceDir

    # First, before anything is changed: outside the user profile only an administrator can write.
    if (-not (Test-InsideProfile $InstallDir) -and -not (Test-Elevated)) {
        throw "installing into $InstallDir needs an elevated PowerShell. Close this window, open PowerShell with 'Run as administrator', and run this script again. Nothing was changed."
    }

    foreach ($name in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $SourceDir $name) -PathType Leaf)) {
            throw "$name was not found in $SourceDir. Run this script from the folder that holds the zts files, or pass -SourceDir."
        }
    }

    # The programs run with the rights of whoever starts them, so the folder must be one that nobody but the
    # administrators (and this account) can change, and not a link (checked before anything is created or copied).
    Assert-SafeInstallLocation $InstallDir $required

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    foreach ($name in $required) {
        $from = Join-Path $SourceDir $name
        $to = Join-Path $InstallDir $name
        if ((Normalize-Dir $from) -ieq (Normalize-Dir $to)) { continue }
        try {
            Copy-Item -LiteralPath $from -Destination $to -Force
        } catch {
            throw "Could not copy $name to $InstallDir. If zts or zts-ui is still running, close it (or run 'zts kill <app>') and try again. $($_.Exception.Message)"
        }
    }

    $ui = Join-Path $InstallDir 'zts-ui.exe'
    $icon = Join-Path $InstallDir 'zts.ico'

    # The PATH edit and the record of it are one transaction under the lock (see Enter-PathLock).
    $script:pathValueAbsent = $false
    $lock = Enter-PathLock
    try {
        $pathAdded = Edit-UserPath $InstallDir
        Save-PathRecord $InstallDir $pathAdded $InstallDir $script:pathValueAbsent
    } finally {
        $lock.ReleaseMutex()
        $lock.Dispose()
    }

    $desktopLink = Join-Path ([Environment]::GetFolderPath('Desktop')) 'zts.lnk'
    $menuLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'zts.lnk'
    New-ZtsShortcut $desktopLink $ui $icon
    New-ZtsShortcut $menuLink $ui $icon

    foreach ($classesKey in $classesKeys) {
        $menu = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($classesKey)
        try {
            $menu.SetValue('', 'Run in zts')
            $menu.SetValue('Icon', ('"' + $icon + '"'))
            $command = $menu.CreateSubKey('command')
            try { $command.SetValue('', ('"' + $ui + '" "%1"')) } finally { $command.Close() }
        } finally {
            $menu.Close()
        }
    }

    Send-EnvironmentChange
    $traceState = Grant-TraceAccess

    Write-Host "zts installed in $InstallDir"
    Write-Host ('  PATH:       ' + $(if ($pathAdded) { 'added to your user PATH (open a new terminal to use `zts`)' } else { 'already on your user PATH' }))
    Write-Host "  Shortcuts:  $desktopLink"
    Write-Host "              $menuLink"
    Write-Host '  Explorer:   right-click an .exe or a game folder and choose "Run in zts"'
    Write-Host "  Monitoring: $traceState"
    Write-Host 'Windows setup (Sandboxie-Plus, the zts store, Performance Log Users) is not done by this script: see README.md.'

    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $desktopUser = Get-DesktopUser
    if ($desktopUser -and ($desktopUser -ine $me)) {
        Write-Host ''
        Write-Host "WARNING: this PowerShell runs as $me, but the desktop belongs to $desktopUser."
        Write-Host "  The PATH entry, the shortcuts and the Explorer entry were created for $me, not for $desktopUser."
        Write-Host "  Run this script again from an elevated PowerShell started in $desktopUser's own session."
    }
    if (Test-InsideProfile $InstallDir) {
        Write-Host ''
        Write-Host "WARNING: $InstallDir is inside your user profile."
        Write-Host '  The zts sandbox closes the whole profile, so zts-probe.exe cannot run in the box from here and zts will'
        Write-Host '  refuse to start any app from this install (the launch gate times out). `zts doctor`, `zts add` and the'
        Write-Host '  desktop app itself work. To start apps, install into the default folder from an elevated PowerShell:'
        Write-Host '    powershell -ExecutionPolicy Bypass -File .\install-windows-ui.ps1'
    }
    exit 0
} catch {
    Write-Host ('install failed: ' + $_.Exception.Message)
    exit 1
}
