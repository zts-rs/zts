# Installs zts on Windows 11 (x86-64):
#
#   powershell -ExecutionPolicy Bypass -c "irm https://zts-rs.github.io/zts/install.ps1 | iex"
#
# It downloads the zip of this release from GitHub, checks its SHA-256 against the one below, and runs the installer in it
# (scripts/install-windows-ui.ps1 in the source), which asks for administrator rights once.

& {
    $version = '0.1.4'
    $sha256 = 'fbfae9bf424abfa8794a105926b47a05b0afb7197b1f5261b080a1413a610453'

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'   # the progress bar of Windows PowerShell makes a download many times slower
    $name = "zts-v$version-windows-x86_64"
    $url = "https://github.com/zts-rs/zts/releases/download/v$version/$name.zip"
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('zts-setup-' + [Guid]::NewGuid().ToString('N'))
    try {
        if (-not [Environment]::Is64BitOperatingSystem) { throw 'zts needs a 64-bit Windows.' }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        New-Item -ItemType Directory -Path $dir | Out-Null
        $zip = Join-Path $dir "$name.zip"
        Write-Host "Downloading zts $version..."
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
        $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($hash -ine $sha256) { throw "the download is not the file of this release (SHA-256 $hash), so nothing was installed. Try again later." }
        $files = Join-Path $dir $name
        Expand-Archive -LiteralPath $zip -DestinationPath $files
        # Windows PowerShell in a process of its own: the execution policy of this one stays as it is.
        & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File (Join-Path $files 'install-windows-ui.ps1')
    } catch {
        Write-Host ('zts was not installed: ' + $_.Exception.Message) -ForegroundColor Red
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
