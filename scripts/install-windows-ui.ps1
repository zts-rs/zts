<#
.SYNOPSIS
  Installs zts and everything it needs on Windows (PowerShell 5.1 or later), by default into C:\Program Files\zts.

.DESCRIPTION
  Start it from your own account, with or without administrator rights; Install-zts.cmd next to it does that with a
  double-click. Without them it asks for them once (the Windows prompt), does what needs them in a second window, and
  does the rest as you. That also works when somebody else's administrator password is typed into the prompt: the apps
  folder, the group membership, the PATH and the shortcuts are still yours.

  As administrator it sets up, once and only what is missing:
    - the programs in the install folder;
    - Sandboxie-Plus, the version zts is tested with: the installer from its GitHub release, run only if its SHA-256 is
      the one written in this script. One that is already there stays as it is;
    - 7-Zip's 7z.exe and 7z.dll, for the .rar and .7z archives games are downloaded in, unless this PC has 7-Zip: taken
      out of the installer of its GitHub release (SHA-256 checked, never run) into the folder 7-Zip of the install folder.
      7-Zip is free software under the GNU LGPL and other licenses, see License.txt there and https://www.7-zip.org;
    - your account's membership in Performance Log Users, which Windows applies at the next sign-in;
    - the zts store C:\zts\<your SID>, open to you, the system and the administrators.
  -SkipSetup leaves out all but the programs.

  While an app runs, Sandboxie's control program runs too, hidden in the tray: the monitoring needs it. At its first start
  it would ask to add settings for other programs to every sandbox. The setup turns that question off for your account.

  Copies zts.exe, zts-probe.exe, zts-ui.exe and zts.ico into the install folder, adds that folder to the
  user PATH, creates a Desktop and a Start menu shortcut for zts-ui.exe, and registers the per-user Explorer
  entry "Run in zts" for .exe files, folders and .zip, .rar, .7z, .iso and .msi files
  (HKCU\Software\Classes\exefile\shell\RunInZts, HKCU\Software\Classes\Directory\shell\RunInZts and
  HKCU\Software\Classes\SystemFileAssociations\<.zip ...>\shell\RunInZts, command
  "<folder>\zts-ui.exe" "%1").

  C:\Program Files is writable only by administrators, and that is also why a program there cannot be replaced by an
  unprivileged process. If the prompt is declined, nothing is changed. The PATH entry, the shortcuts and the Explorer
  entry are per user and belong to the account that starts the script.

  It also refuses (before it creates or copies anything) a folder that someone who is not an administrator
  could write to, a folder under which someone else could delete or replace it (the folders above it are
  checked too), a folder reached through a junction or symbolic link, and one of its own files that is already
  there with such an access list: zts.exe and zts-ui.exe run with the rights of whoever starts them, and a
  program an ordinary account can replace is a way into every account that uses it. A folder inside your own
  profile passes only if it is yours alone. A folder name with ; or % in it is refused too (they would break
  the PATH entry).

  It does not touch any protected app. If the folder it installs from has a SHA256SUMS.txt (a release has one), every
  file must match it. Running it again updates the files and leaves one PATH entry, one shortcut of each kind and one
  Explorer entry. It records in
  HKCU\Software\zts\Installer whether it put the folder on the PATH, so that the uninstaller takes out only
  an entry the installer added.

  zts.exe starts zts-probe.exe from its own folder inside the sandbox before every launch, so the two must
  stay together, and the sandbox must be able to read that folder. The sandbox closes the whole user profile,
  so a folder inside it (for example %LOCALAPPDATA%) cannot work: zts then refuses to start any app.

  As administrator it also allows the group Performance Log Users to turn on the two Windows trace providers zts
  monitors apps with (Microsoft-Windows-Kernel-Process and Microsoft-Windows-Kernel-File). Windows 11 lets only
  administrators do that by default, and zts runs without administrator rights. It is one added access entry per
  provider, for the whole machine: members of that group (none by default) can then see which programs start
  and which files are opened on this PC. HKLM\SOFTWARE\zts\TraceAccess records what was added, and the
  uninstaller takes exactly that out again.

.PARAMETER SourceDir
  Folder that holds zts.exe, zts-probe.exe, zts-ui.exe and zts.ico. Default: the folder this script is in.

.PARAMETER InstallDir
  Where to install. Default: C:\Program Files\zts (the Program Files folder of this Windows).

.PARAMETER SkipSetup
  Install the files, the PATH entry, the shortcuts and the Explorer entry only: no Sandboxie-Plus, 7-Zip, group or store.

.PARAMETER AppUser
  The SID of the account that will run apps (it gets the group membership and the store). Default: the account that starts
  the script. The script passes it to its own administrator part.

.PARAMETER MachineOnly
  Only the part that needs administrator rights. The script starts itself with this after the Windows prompt.
#>
[CmdletBinding()]
param(
    [string]$SourceDir = '',
    [string]$InstallDir = (Join-Path $env:ProgramFiles 'zts'),
    [switch]$SkipSetup,
    [string]$AppUser = '',
    [switch]$MachineOnly
)

$ErrorActionPreference = 'Stop'
# $PSScriptRoot is not reliable inside a param() default on Windows PowerShell 5.1, so the default is set here.
$self = $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($SourceDir)) { $SourceDir = Split-Path -Parent $self }

$required = @('zts.exe', 'zts-probe.exe', 'zts-ui.exe', 'zts.ico')
# The Sandboxie-Plus zts is tested with. The same file and hash as the Sandboxie.Plus 1.19.2 package of winget, which is
# not used here: a new Windows may not have winget ready yet, and it can stop to ask about its sources.
$sandboxieVersion = '1.19.2'
$sandboxieUrl = 'https://github.com/sandboxie-plus/Sandboxie/releases/download/v1.19.2/Sandboxie-Plus-x64-v1.19.2.exe'
$sandboxieSha256 = '5ae95088171a4b57fc0263add36a576e3218abc2ab2e93197d82b84f2892773d'
$sevenZipVersion = '26.06'
$sevenZipUrl = 'https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe'
$sevenZipSha256 = '9b697f65ecc2d9b0152f5ee96d72dde522a7827690349d9307935dacf40f42ec'
$sevenZipFiles = @('7z.exe', '7z.dll', 'License.txt')
$traceGroup = 'S-1-5-32-559'   # Performance Log Users
# "Run in zts" for .exe files, for folders (a multi-file game is added as its folder) and for what games are downloaded in.
$classesKeys = @('Software\Classes\exefile\shell\RunInZts', 'Software\Classes\Directory\shell\RunInZts') + @('.zip', '.rar', '.7z', '.iso', '.msi' | ForEach-Object { "Software\Classes\SystemFileAssociations\$_\shell\RunInZts" })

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

# A release says what its files must be. A folder without SHA256SUMS.txt (a source build) has nothing to compare with.
function Assert-BundleHashes([string]$dir, [string[]]$names) {
    $list = Join-Path $dir 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $list -PathType Leaf)) { return }
    $want = @{}
    foreach ($line in (Get-Content -LiteralPath $list)) {
        if ($line -match '^([0-9a-fA-F]{64}) [ *](.+)$') { $want[$Matches[2].Trim()] = $Matches[1] }
    }
    foreach ($name in $names) {
        if (-not $want.ContainsKey($name)) { throw "SHA256SUMS.txt in $dir does not list $name. Download zts again. Nothing was changed." }
        if ((Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash -ine $want[$name]) {
            throw "$name in $dir is not the file of the release (its SHA-256 is different), so the download is damaged or was changed. Download zts again. Nothing was changed."
        }
    }
}

# Smart App Control blocks every unsigned program, without a way to allow one. Found before anything is changed.
function Assert-ProgramsMayRun {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\CI\Policy')
    if (-not $key) { return }
    try { $state = $key.GetValue('VerifiedAndReputablePolicyState') } finally { $key.Close() }
    if ($state -eq 1) { throw 'Smart App Control is on. It blocks every program that is not signed, and zts is not signed yet. You can turn it off in Windows Security > App & browser control > Smart App Control, and then run this again. Nothing was changed.' }
}

# Sandboxie-Plus, unless there is one. The download lands in a folder only administrators can write to, so the file that
# was checked is the file that runs. Returns what happened, as text for the summary.
function Install-Sandboxie {
    if (Get-Service -Name 'SbieSvc' -ErrorAction SilentlyContinue) {
        Start-Service -Name 'SbieSvc'
        return 'already installed'
    }
    Write-Host "Downloading Sandboxie-Plus $sandboxieVersion (25 MB)..."
    $dir = Join-Path $InstallDir ('setup-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    try {
        $setup = Join-Path $dir 'Sandboxie-Plus.exe'
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'   # the progress bar of Windows PowerShell makes a download many times slower
        try { Invoke-WebRequest -UseBasicParsing -Uri $sandboxieUrl -OutFile $setup }
        catch { throw "Sandboxie-Plus could not be downloaded from $sandboxieUrl ($($_.Exception.Message)). Check the internet connection and run this again, or install Sandboxie-Plus yourself first." }
        $hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
        if ($hash -ine $sandboxieSha256) { throw "the Sandboxie-Plus download is not the expected file (SHA-256 $hash), so it was not run. Run this again, or install Sandboxie-Plus yourself first." }
        Write-Host 'Installing Sandboxie-Plus...'
        $p = Start-Process -FilePath $setup -PassThru -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', '/ALLUSERS', '/MERGETASKS=!DesktopIcon,!RefreshBuild'
        [void]$p.Handle   # without this Windows PowerShell does not keep the exit code
        if (-not $p.WaitForExit(600000)) { throw 'the Sandboxie-Plus installer has not finished after 10 minutes. Restart Windows and run this again.' }
        if ($p.ExitCode -ne 0) { throw "the Sandboxie-Plus installer failed (exit code $($p.ExitCode)). Restart Windows and run this again, or install Sandboxie-Plus yourself first." }
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
    for ($i = 0; $i -lt 60; $i++) {
        if (@(Get-Service -Name 'SbieSvc', 'SbieDrv' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }).Count -eq 2) { return "installed ($sandboxieVersion)" }
        Start-Sleep -Milliseconds 500
    }
    return "installed ($sandboxieVersion); its driver starts at the next restart"
}

# What takes .rar and .7z archives apart, unless the PC has it. The installer of 7-Zip is not run: Windows' own tar.exe
# takes the three files out of it. Without them zts works, only those archives do not, so nothing here is an error.
function Install-SevenZip {
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\7-Zip')
    $theirs = $null
    if ($key) { try { $theirs = $key.GetValue('Path') } finally { $key.Close() } }
    if ($theirs -and (Test-Path -LiteralPath (Join-Path $theirs '7z.exe') -PathType Leaf)) { return 'already installed' }
    $to = Join-Path $InstallDir '7-Zip'
    $exe = Join-Path $to '7z.exe'
    if ((Test-Path -LiteralPath $exe -PathType Leaf) -and ((Get-Item -LiteralPath $exe).VersionInfo.FileVersion -eq $sevenZipVersion)) { return "already there ($sevenZipVersion)" }
    $dir = Join-Path $InstallDir ('setup-' + [Guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $dir | Out-Null
        $setup = Join-Path $dir '7-Zip.exe'
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -UseBasicParsing -Uri $sevenZipUrl -OutFile $setup
        $hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
        if ($hash -ine $sevenZipSha256) { throw "the download is not the expected file (SHA-256 $hash)" }
        & "$env:SystemRoot\System32\tar.exe" -xf $setup -C $dir @sevenZipFiles
        if ($LASTEXITCODE -ne 0) { throw "tar.exe could not take it apart (code $LASTEXITCODE)" }
        Assert-SafeInstallLocation $to $sevenZipFiles
        New-Item -ItemType Directory -Force -Path $to | Out-Null
        foreach ($name in $sevenZipFiles) { Copy-Item -LiteralPath (Join-Path $dir $name) -Destination (Join-Path $to $name) -Force }
        return "$sevenZipVersion, for .rar and .7z archives (free software, www.7-zip.org)"
    } catch {
        return ('NOT there (' + $_.Exception.Message + '). zts opens .zip archives without it; for .rar and .7z run this again, or install 7-Zip from www.7-zip.org')
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Sandboxie's control program (it comes up with the first app) opens its "Software Compatibility" window once, which offers
# to open every sandbox, those of zts too, for other programs. Sandboxie writes a UserSettings_* value into the section of
# the account that asks, so this runs as the user.
function Disable-CompatibilityQuestion {
    try {
        $service = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SbieSvc').ImagePath
        & (Join-Path (Split-Path -Parent $service.Trim('"')) 'SbieIni.exe') set UserSettings_Default SbieCtrl_AutoRunSoftCompat n | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "SbieIni exit code $LASTEXITCODE" }
    } catch {
        Write-Host ('note: Sandboxie may show a "Software Compatibility" window with the first app; close it (' + $_.Exception.Message + ').')
    }
}

# HKLM\SOFTWARE\zts\GroupMembers records an account this script added, so the uninstaller takes out only that.
function Add-TraceGroupMember([string]$sid) {
    try {
        Add-LocalGroupMember -SID $traceGroup -Member $sid -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -like 'MemberExists*') { return 'already a member of Performance Log Users' }
        throw "could not add your account to Performance Log Users: $($_.Exception.Message)"
    }
    $record = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\zts\GroupMembers')
    try { $record.SetValue($sid, 1, [Microsoft.Win32.RegistryValueKind]::DWord) } finally { $record.Close() }
    return 'added to Performance Log Users'
}

# Gives a folder exactly this protected access list. One that has it is left alone: writing it again would go through
# every file below.
function Set-FolderAccess([string]$dir, [string]$sddl) {
    $want = New-Object Security.AccessControl.DirectorySecurity
    $want.SetSecurityDescriptorSddlForm($sddl)
    $has = (Get-Acl -LiteralPath $dir).GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)
    if ($has -cne $want.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Access)) { Set-Acl -LiteralPath $dir -AclObject $want }
}

# The store: C:\zts, which only administrators can change, and in it one folder per account. A folder that is there keeps
# what is in it, and must be a real one that this account or the administrators made (anyone may create a folder in C:\).
function Initialize-Store([string]$sid) {
    $drive = "$env:SystemDrive\"
    if ((New-Object IO.DriveInfo $drive).DriveFormat -ne 'NTFS') { throw "the zts store needs an NTFS drive, and $drive is not one." }
    $top = Join-Path $drive 'zts'
    $store = Join-Path $top $sid
    $existed = Test-Path -LiteralPath $store
    foreach ($dir in @($top, $store)) {
        if (Test-Path -LiteralPath $dir) {
            $item = Get-Item -LiteralPath $dir -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "$dir is a link, so the store would be somewhere else. Remove or rename it and run this again." }
            if (-not $item.PSIsContainer) { throw "$dir is a file. Remove or rename it and run this again." }
            $owner = (Get-Acl -LiteralPath $dir).GetOwner([Security.Principal.SecurityIdentifier])
            if (-not $owner -or (($safeSids -notcontains $owner.Value) -and ($owner.Value -ne $sid))) { throw "$dir belongs to another account ($(if ($owner) { Get-AccountName $owner })), so it is not used as the store. Look at what is in it, rename it, and run this again." }
        } else {
            New-Item -ItemType Directory -Path $dir | Out-Null
        }
        if ($dir -eq $top) {
            Set-FolderAccess $top 'D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)'
            & "$env:SystemRoot\System32\icacls.exe" $top /setowner '*S-1-5-32-544' /q | Out-Null
        } else {
            Set-FolderAccess $store "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$sid)"
            & "$env:SystemRoot\System32\icacls.exe" $store /setowner "*$sid" /q | Out-Null
        }
        if ($LASTEXITCODE -ne 0) { throw "could not set the owner of $dir (icacls exit code $LASTEXITCODE)." }
    }
    return $store + $(if ($existed) { ' (kept)' } else { ' (created)' })
}

# Everything that needs administrator rights.
function Install-Machine {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    foreach ($name in $required) {
        $from = Join-Path $SourceDir $name
        $to = Join-Path $InstallDir $name
        if ((Normalize-Dir $from) -ine (Normalize-Dir $to)) {
            try {
                Copy-Item -LiteralPath $from -Destination $to -Force
            } catch {
                throw "Could not copy $name to $InstallDir. If zts or zts-ui is still running, close it (or run 'zts kill <app>') and try again. $($_.Exception.Message)"
            }
        }
        # A copy keeps the "came from the internet" mark, and SmartScreen would ask at every start of the installed program.
        Unblock-File -LiteralPath $to
    }
    Write-Host "zts installed in $InstallDir"
    Write-Host "  Monitoring: $(Grant-TraceAccess)"
    if ($SkipSetup) { return }
    & (Join-Path $InstallDir 'zts.exe') --version | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "zts.exe is installed but does not start on this PC (code $LASTEXITCODE)." }
    # The downloads are last: a store or an account that cannot be used is found before it.
    Write-Host "  Store:      $(Initialize-Store $AppUser)"
    Write-Host "  Account:    $(Add-TraceGroupMember $AppUser)"
    Write-Host "  Sandboxie:  $(Install-Sandboxie)"
    Write-Host "  7-Zip:      $(Install-SevenZip)"
}

# Runs this script again with administrator rights, in a window of its own, and waits for it.
function Invoke-Elevated {
    $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -MachineOnly -SourceDir "{1}" -InstallDir "{2}" -AppUser {3}' -f $self, $SourceDir, $InstallDir, $AppUser
    if ($SkipSetup) { $arguments += ' -SkipSetup' }
    Write-Host 'Windows asks for permission now: the setup needs administrator rights once. A second window shows its progress.'
    try {
        $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -PassThru -ArgumentList $arguments
    } catch {
        throw "administrator rights were not given ($($_.Exception.Message)). Nothing was changed."
    }
    [void]$p.Handle
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { throw 'the part that needs administrator rights did not finish; its window said why. Run this again after fixing it.' }
}

# Whether this sign-in has the group already. Windows puts a new membership in the token at the next sign-in only.
function Test-TraceGroupActive {
    return (@([Security.Principal.WindowsIdentity]::GetCurrent().Groups | Where-Object { $_.Value -eq $traceGroup }).Count -gt 0)
}

try {
    if (-not (Test-AbsoluteDir $InstallDir $true)) { throw "InstallDir must be an absolute path such as C:\Program Files\zts: $InstallDir" }
    if (-not (Test-AbsoluteDir $SourceDir $false)) { throw "SourceDir must be an absolute path: $SourceDir" }
    $InstallDir = Normalize-Dir $InstallDir
    $SourceDir = Normalize-Dir $SourceDir
    if (-not $AppUser) { $AppUser = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    if ($AppUser -notmatch '^S-1-(5-21|12-1)(-[0-9]+)+$') { throw "$AppUser is not the SID of a user account. Run this from the account that will use zts." }

    foreach ($name in $required) {
        if (-not (Test-Path -LiteralPath (Join-Path $SourceDir $name) -PathType Leaf)) {
            throw "$name was not found in $SourceDir. Extract the whole zip first and run this script from the extracted folder, or pass -SourceDir."
        }
    }
    Assert-BundleHashes $SourceDir $required
    if (-not $SkipSetup) { Assert-ProgramsMayRun }

    # The programs run with the rights of whoever starts them, so the folder must be one that nobody but the
    # administrators (and this account) can change, and not a link (checked before anything is created or copied).
    Assert-SafeInstallLocation $InstallDir $required

    # Outside the user profile only an administrator can write. Inside it the files need no rights, but the setup does.
    $elevated = Test-Elevated
    if ($MachineOnly -and -not $elevated) { throw 'this part needs administrator rights. Nothing was changed.' }
    if ($elevated) {
        Install-Machine
        if ($MachineOnly) { exit 0 }
    } elseif (Test-InsideProfile $InstallDir) {
        $SkipSetup = $true
        Install-Machine
    } else {
        Invoke-Elevated
        Write-Host "zts installed in $InstallDir"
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

    Write-Host ('  PATH:       ' + $(if ($pathAdded) { 'added to your user PATH (open a new terminal to use `zts`)' } else { 'already on your user PATH' }))
    Write-Host "  Shortcuts:  $desktopLink"
    Write-Host "              $menuLink"
    Write-Host '  Explorer:   right-click an .exe, a game folder or an archive and choose "Run in zts"'

    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $desktopUser = Get-DesktopUser
    if ($desktopUser -and ($desktopUser -ine $me)) {
        Write-Host ''
        Write-Host "WARNING: this PowerShell runs as $me, but the desktop belongs to $desktopUser."
        Write-Host "  zts was set up for $me, not for $desktopUser. Run this script again as $desktopUser, without elevating first."
    }
    if (Test-InsideProfile $InstallDir) {
        Write-Host ''
        Write-Host "WARNING: $InstallDir is inside your user profile."
        Write-Host '  The zts sandbox closes the whole profile, so zts-probe.exe cannot run in the box from here and zts will'
        Write-Host '  refuse to start any app from this install (the launch gate times out). `zts doctor`, `zts add` and the'
        Write-Host '  desktop app itself work. To start apps, install into the default folder:'
        Write-Host '    powershell -ExecutionPolicy Bypass -File .\install-windows-ui.ps1'
    }
    if (-not $SkipSetup) {
        Disable-CompatibilityQuestion
        Write-Host ''
        if (Test-TraceGroupActive) {
            & (Join-Path $InstallDir 'zts.exe') doctor
            if ($LASTEXITCODE -ne 0) { throw 'zts is installed, but the check above found a problem.' }
            Write-Host 'zts is ready. Open it from the desktop.'
        } else {
            Write-Host 'ONE STEP LEFT: restart Windows (or sign out and in again), then open zts from the desktop.'
            Write-Host '  Your account is new in the group that may monitor apps, and Windows applies that at the next sign-in.'
            if (-not [Console]::IsInputRedirected -and (Read-Host 'Restart now? Save your work first. [y/N]') -match '^\s*y') { & "$env:SystemRoot\System32\shutdown.exe" /r /t 5 }
        }
    }
    exit 0
} catch {
    Write-Host ('install failed: ' + $_.Exception.Message)
    if ($MachineOnly -and -not [Console]::IsInputRedirected) { [void](Read-Host 'Press Enter to close this window') }
    exit 1
}
