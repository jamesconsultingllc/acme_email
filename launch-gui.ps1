<#
.SYNOPSIS
Starts ACME Email S/MIME. Double-click launch-gui.bat (or the Start menu entry) instead of running this file.

.DESCRIPTION
The first time, asks where to keep certificates and private keys and remembers
the answer. Sets up a private Python environment and installs this checkout into
it (again only when the dependencies change), and adds an "ACME Email S-MIME"
entry to the Start menu that you can pin to Start or the taskbar.

The interface then runs in the background with administrator rights, which
certbot requires on Windows, and shows an icon in the notification area to open
or stop it. Your browser opens it already signed in, with your normal rights.
If it is already running, the launcher just opens it again.

Everything that runs as administrator comes from this checkout and the private
Python environment, so keep the checkout in a folder that only you can change.

.PARAMETER ChooseFolder
Pick the certificate folder again instead of using the remembered one.

.PARAMETER Uninstall
Stop ACME Email and remove its Start menu entry, settings and private Python
environment. Your certificates and this checkout are kept.
#>
[CmdletBinding()]
param([switch]$ChooseFolder, [switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$Repo = $PSScriptRoot
$AppData = Join-Path $env:LOCALAPPDATA 'acme-email'
$Venv = Join-Path $AppData 'venv'
$VenvPython = Join-Path $Venv 'Scripts\python.exe'
$VenvPythonw = Join-Path $Venv 'Scripts\pythonw.exe'
$Stamp = Join-Path $Venv 'acme-email-install.txt'
$SettingFile = Join-Path $AppData 'storage-dir.txt'
$RunningFile = Join-Path $AppData 'running-url.txt'
$Shortcut = Join-Path ([Environment]::GetFolderPath('Programs')) 'ACME Email S-MIME.lnk'
$UrlPattern = '^http://127\.0\.0\.1:\d+/signin/[A-Za-z0-9_-]+$'

function Stop-Launcher([string]$Message) {
    Write-Host ''
    Write-Host $Message -ForegroundColor Red
    exit 1
}

function Resolve-FinalPath([string]$Path) {
    # Where a path really is, following junctions and symbolic links anywhere in it, so a
    # link cannot disguise which folder it is. A missing tail is kept as written. Throws
    # when the existing part cannot be opened.
    if (-not ('AcmeEmailFinalPath' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class AcmeEmailFinalPath {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);
    public static string Get(string path) {
        // Share read, write and delete; open existing; folders too (backup semantics).
        using (SafeFileHandle file = CreateFileW(path, 0, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
            if (file.IsInvalid) throw new Win32Exception();
            StringBuilder result = new StringBuilder(32767);
            uint length = GetFinalPathNameByHandleW(file, result, (uint)result.Capacity, 0);
            if (length == 0 || length >= result.Capacity) throw new Win32Exception();
            string text = result.ToString();
            if (text.StartsWith(@"\\?\UNC\")) return @"\\" + text.Substring(8);
            if (text.StartsWith(@"\\?\")) return text.Substring(4);
            return text;
        }
    }
}
'@
    }
    $existing = [System.IO.Path]::GetFullPath($Path)
    $rest = ''
    while (-not (Test-Path -LiteralPath $existing)) {
        $parent = [System.IO.Path]::GetDirectoryName($existing.TrimEnd('\'))
        if (-not $parent) { return [System.IO.Path]::GetFullPath($Path) }
        $rest = '\' + [System.IO.Path]::GetFileName($existing.TrimEnd('\')) + $rest
        $existing = $parent
    }
    return ([AcmeEmailFinalPath]::Get($existing)).TrimEnd('\') + $rest
}

function Test-Inside([string]$Path, [string]$Folder) {
    $p = (Resolve-FinalPath $Path).TrimEnd('\') + '\'
    $f = (Resolve-FinalPath $Folder).TrimEnd('\') + '\'
    return $p.StartsWith($f, [System.StringComparison]::OrdinalIgnoreCase)
}

function Invoke-Instance([string]$Action) {
    # The interface's own helper checks that the server holding the link really is
    # ACME Email, without sending it the secret. Returns its exit code and output.
    if (-not (Test-Path -LiteralPath $VenvPython)) { return @{ Code = -1; Output = @() } }
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& $VenvPython -m certbot_castle.gui.instance $Action $RunningFile 2>$null)
        return @{ Code = $LASTEXITCODE; Output = $out }
    } catch {
        return @{ Code = -1; Output = @() }
    }
}

function Get-RunningUrl {
    # The link of the interface that is running, or $null.
    $result = Invoke-Instance 'check'
    if ($result.Code -eq 0 -and $result.Output.Count -ge 1 -and $result.Output[-1] -match $UrlPattern) {
        return $result.Output[-1]
    }
    return $null
}

function Read-Setting([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8).Trim()
}

function Test-Python([string]$Exe, [string[]]$Prefix) {
    # Returns the interpreter path when it is Python 3.10 or newer (certbot's minimum).
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& $Exe @Prefix -c 'import sys; print(sys.executable); print(int(sys.version_info >= (3, 10)))' 2>$null)
    } catch {
        return $null
    }
    if ($LASTEXITCODE -eq 0 -and $out.Count -ge 2 -and $out[1] -eq '1') { return $out[0] }
    return $null
}

function Find-Python {
    foreach ($candidate in @(@('py', '-3'), @('python'), @('python3'))) {
        $cmd = Get-Command $candidate[0] -CommandType Application -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if (-not $cmd) { continue }
        $found = Test-Python $cmd.Source @($candidate | Select-Object -Skip 1)
        if ($found) { return $found }
    }
    return $null
}

function Install-Environment {
    if ((Test-Path -LiteralPath $Venv) -and -not (Test-Python $VenvPython @())) {
        Write-Host 'The private Python environment is missing or broken; recreating it.'
        Remove-Item -LiteralPath $Venv -Recurse -Force
    }
    if (-not (Test-Path -LiteralPath $VenvPython)) {
        $base = Find-Python
        if (-not $base) {
            Stop-Launcher ('Python 3.10 or newer is required. Install it from https://www.python.org/downloads/ ' +
                '(tick "Add python.exe to PATH"), then start the launcher again.')
        }
        Write-Host "Creating a private Python environment in $Venv"
        New-Item -ItemType Directory -Force -Path $AppData | Out-Null
        & $base -m venv $Venv
        if ($LASTEXITCODE) { Stop-Launcher 'Could not create the Python environment.' }
    }
    $hashes = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Repo 'pyproject.toml'),
        (Join-Path $Repo 'setup.py') | ForEach-Object Hash) -join ','
    $want = "$hashes|$Repo|tray"
    $have = if (Test-Path -LiteralPath $Stamp) { (Get-Content -LiteralPath $Stamp -Raw).Trim() } else { '' }
    if ($have -ne $want) {
        Write-Host 'Installing the client and its dependencies. The first time this can take a few minutes.'
        & $VenvPython -m pip install --quiet --disable-pip-version-check -e "$Repo[tray]"
        if ($LASTEXITCODE) { Stop-Launcher 'Installing the client failed; see the messages above.' }
        Set-Content -LiteralPath $Stamp -Value $want -Encoding UTF8
    }
}

function Get-FolderProblem([string]$Dir) {
    try {
        if (Test-Inside $Dir $Repo) {
            return 'Choose a folder outside the program folder, so private keys can never be committed by accident.'
        }
        if (Test-Inside $Dir $AppData) {
            return "Choose a folder outside $AppData; the launcher keeps its own files there."
        }
    } catch {
        return "The folder $Dir could not be opened: $($_.Exception.Message)"
    }
    return $null
}

function Select-StorageFolder([string]$Problem) {
    Add-Type -AssemblyName System.Windows.Forms
    $suggested = Join-Path $HOME 'acme-email'
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $text = 'Choose the folder for your S/MIME certificates and private keys. Keep it private and backed up. ' +
        '"Make New Folder" creates one, for example acme-email.'
    $dialog.Description = if ($Problem) { "$Problem $text" } else { $text }
    $dialog.ShowNewFolderButton = $true
    $dialog.SelectedPath = if (Test-Path -LiteralPath $suggested) { $suggested } else { $HOME }
    $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false }
    try {
        if ($dialog.ShowDialog($owner) -ne [System.Windows.Forms.DialogResult]::OK) { return $null }
        return $dialog.SelectedPath
    } finally {
        $owner.Dispose()
        $dialog.Dispose()
    }
}

function Get-StorageFolder {
    $dir = $null
    $problem = $null
    if (-not $ChooseFolder -and (Test-Path -LiteralPath $SettingFile)) {
        $dir = Read-Setting $SettingFile
        if ($dir -and -not (Test-Path -LiteralPath $dir -PathType Container)) {
            $problem = "The certificate folder $dir no longer exists."
            $dir = $null
        } elseif ($dir) {
            $problem = Get-FolderProblem $dir
            if ($problem) { $dir = $null }
        }
    }
    while (-not $dir) {
        if ($problem) { Write-Host $problem }
        $dir = Select-StorageFolder $problem
        if (-not $dir) { Stop-Launcher 'No folder was chosen, so ACME Email was not started.' }
        $problem = Get-FolderProblem $dir
        if ($problem) { $dir = $null }
    }
    New-Item -ItemType Directory -Force -Path $AppData | Out-Null
    Set-Content -LiteralPath $SettingFile -Value $dir -Encoding UTF8
    return $dir
}

function Update-StartMenuEntry {
    # Rewritten on every run so that it always points at this checkout.
    try {
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($Shortcut)
        $link.TargetPath = Join-Path $env:SystemRoot 'System32\cmd.exe'
        $link.Arguments = '/c ""' + (Join-Path $Repo 'launch-gui.bat') + '""'
        $link.WorkingDirectory = $Repo
        $link.IconLocation = (Join-Path $Repo 'certbot_castle\gui\static\icon.ico') + ',0'
        $link.Description = 'Request, renew and revoke S/MIME email certificates'
        $link.Save()
    } catch {
        Write-Host "Could not add ACME Email to the Start menu: $($_.Exception.Message)"
    }
}

function ConvertTo-Argument([string]$Value) {
    # A trailing backslash would escape the closing quote, so double it.
    if ($Value.EndsWith('\')) { $Value += '\' }
    return '"' + $Value + '"'
}

function Get-ServerArguments([string]$Storage) {
    return @((ConvertTo-Argument (Join-Path $Repo 'gui.py')),
        '-c', (ConvertTo-Argument $Storage), '-w', (ConvertTo-Argument (Join-Path $Storage 'work')),
        '-l', (ConvertTo-Argument (Join-Path $Storage 'logs')), '--tray', '--no-open',
        '--url-file', (ConvertTo-Argument $RunningFile), '--folder-setting', (ConvertTo-Argument $SettingFile),
        '--log-file', (ConvertTo-Argument (Join-Path $Storage 'logs\gui.log'))) -join ' '
}

function Lock-Launcher {
    # One launcher at a time, so two cannot install or start the interface at once.
    $script:LauncherMutex = New-Object System.Threading.Mutex($false, 'Local\acme-email-launcher')
    try {
        $owned = $script:LauncherMutex.WaitOne(120000)
    } catch {
        if ($_.Exception.GetBaseException() -isnot [System.Threading.AbandonedMutexException]) { throw }
        $owned = $true  # a launcher that crashed left it behind
    }
    if (-not $owned) { Stop-Launcher 'Another ACME Email launcher is still busy. Try again in a moment.' }
}

function Confirm-Removal([string]$Question) {
    Add-Type -AssemblyName System.Windows.Forms
    $answer = [System.Windows.Forms.MessageBox]::Show($Question, 'ACME Email S/MIME', 'YesNo', 'Question', 'Button2')
    return $answer -eq [System.Windows.Forms.DialogResult]::Yes
}

function Show-Message([string]$Text) {
    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($Text, 'ACME Email S/MIME', 'OK', 'Information')
}

function Test-InterfaceStopped {
    # A running interface locks the first byte of this file for as long as it runs. This
    # works even when the Python environment is broken.
    $lockFile = "$RunningFile.lock"
    if (-not (Test-Path -LiteralPath $lockFile)) { return $true }
    try {
        $stream = [System.IO.File]::Open($lockFile, 'Open', 'ReadWrite', 'ReadWrite')
    } catch {
        return $false
    }
    try {
        $stream.Lock(0, 1)
        $stream.Unlock(0, 1)
        return $true
    } catch {
        return $false
    } finally {
        $stream.Dispose()
    }
}

function Get-Tree([System.IO.DirectoryInfo]$Folder) {
    # Everything in the folder, without going through junctions or links.
    foreach ($item in $Folder.GetFileSystemInfos()) {
        $item
        if ($item -is [System.IO.DirectoryInfo] -and -not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            Get-Tree $item
        }
    }
}

function Assert-SafeToRemove {
    # Never delete certificates or the program, wherever links make them appear to be.
    $top = Get-Item -LiteralPath $AppData -Force
    if ($top.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        Stop-Launcher "$AppData is a link to another folder. Nothing was removed; delete the link yourself."
    }
    $folder = Read-Setting $SettingFile
    try {
        if (Test-Inside $Repo $AppData) {
            Stop-Launcher "The program folder $Repo is inside $AppData, so nothing was removed."
        }
        if ($folder -and (Test-Inside $folder $AppData)) {
            Stop-Launcher ("Your certificate folder $folder is inside $AppData, so nothing was removed. " +
                'Move your certificates under Certificate folder in ACME Email first.')
        }
    } catch {
        Stop-Launcher "Could not check where your certificates are, so nothing was removed: $($_.Exception.Message)"
    }
    $venvPrefix = $Venv.TrimEnd('\') + '\'
    $tree = @(Get-Tree $top)
    $keys = @($tree | Where-Object {
        -not $_.FullName.StartsWith($venvPrefix, [System.StringComparison]::OrdinalIgnoreCase) -and
        $_.Name -match '^(privkey.*\.pem|.*\.(pfx|p12|key))$' })
    if ($keys.Count) {
        Stop-Launcher "$AppData holds private keys, such as $($keys[0].FullName), so nothing was removed. Move them out first."
    }
    return @($tree | Where-Object { $_.Attributes -band [System.IO.FileAttributes]::ReparsePoint })
}

function Remove-AcmeEmail {
    $folder = Read-Setting $SettingFile
    $kept = if ($folder) { "Your certificates and private keys in $folder are kept." } else { 'Your certificates and private keys are kept.' }
    $question = "Remove ACME Email from this computer?`n`nThis stops it if it is running, and removes its Start menu " +
        "entry, its settings and its private Python environment in $AppData.`n`n$kept So is the program folder $Repo."
    if (-not (Confirm-Removal $question)) {
        Write-Host 'Nothing was removed.'
        return
    }
    $links = if (Test-Path -LiteralPath $AppData) { @(Assert-SafeToRemove) } else { @() }
    $code = (Invoke-Instance 'stop').Code
    if ($code -eq 2) {
        Stop-Launcher 'A certificate request, renewal or revocation is still running in ACME Email. Wait for it to finish, then try again.'
    }
    # Without a working helper, the interface's lock still shows whether it runs.
    if ($code -ne 0 -and -not (Test-InterfaceStopped)) {
        Stop-Launcher 'ACME Email did not stop. Stop it from its notification-area icon, then try again.'
    }
    Remove-Item -LiteralPath $Shortcut -Force -ErrorAction SilentlyContinue
    # Links are removed as links first, so deleting cannot reach what they point to.
    foreach ($link in $links) {
        if ($link -is [System.IO.DirectoryInfo]) { [System.IO.Directory]::Delete($link.FullName) }
        else { [System.IO.File]::Delete($link.FullName) }
    }
    # A stopped interface can take a moment to release its files.
    for ($attempt = 1; Test-Path -LiteralPath $AppData; $attempt++) {
        try {
            Remove-Item -LiteralPath $AppData -Recurse -Force -ErrorAction Stop
        } catch {
            if ($attempt -ge 20) {
                Stop-Launcher "Could not remove $AppData. If ACME Email is still running, stop it from its notification-area icon, then try again."
            }
            Start-Sleep -Milliseconds 500
        }
    }
    Show-Message "ACME Email was removed. $kept To remove the program too, delete the folder $Repo."
}

Lock-Launcher

if ($Uninstall) {
    Remove-AcmeEmail
    exit 0
}

Update-StartMenuEntry

$running = Get-RunningUrl
if ($running) {
    if ($ChooseFolder) {
        Stop-Launcher 'ACME Email is running. Stop it from its notification-area icon first, then choose the folder again. You can also change the folder in ACME Email itself, under Certificate folder.'
    }
    Start-Process $running
    exit 0
}

$storage = Get-StorageFolder
Install-Environment

$log = Join-Path $storage 'logs\gui.log'
$arguments = Get-ServerArguments $storage

Write-Host 'Starting ACME Email. Windows will ask for administrator approval; certbot needs it.'
try {
    $server = Start-Process -FilePath $VenvPythonw -Verb RunAs -WindowStyle Hidden -ArgumentList $arguments -PassThru
} catch {
    Stop-Launcher 'Administrator approval was not given, so ACME Email was not started.'
}

# A link left by an interface that crashed is ignored, because it does not answer.
$deadline = (Get-Date).AddSeconds(90)
while (-not ($url = Get-RunningUrl)) {
    $exited = try { $server -and $server.HasExited } catch { $false }
    if ($exited -or (Get-Date) -gt $deadline) {
        Write-Host ''
        if (Test-Path -LiteralPath $log) {
            Write-Host "Last lines of $($log):"
            Get-Content -LiteralPath $log -Tail 20 -Encoding UTF8 | ForEach-Object { $_ -replace '/signin/[A-Za-z0-9_-]+', '/signin/...' }
        }
        Stop-Launcher 'ACME Email did not start. The messages above, from its log file, show why.'
    }
    Start-Sleep -Milliseconds 300
}
Start-Process $url
Write-Host 'ACME Email is running. Use its icon in the notification area to open it again or stop it.'
