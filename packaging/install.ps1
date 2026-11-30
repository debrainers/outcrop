param(
  [switch]$Quiet
)
$ErrorActionPreference = 'Stop'

$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest = Join-Path $env:LOCALAPPDATA 'Programs\Outcrop'
$exe = Join-Path $dest 'outcrop.exe'
$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
$shortcut = Join-Path $startMenu 'Outcrop.lnk'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Outcrop'

if (-not (Test-Path (Join-Path $src 'outcrop.exe'))) {
  throw "outcrop.exe is missing next to install.ps1"
}

# Replace a running copy during an upgrade.
Get-Process outcrop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

New-Item -ItemType Directory -Force -Path $dest | Out-Null
Copy-Item (Join-Path $src 'outcrop.exe') $exe -Force
Copy-Item (Join-Path $src 'README.md') $dest -Force
Copy-Item (Join-Path $src 'THIRD-PARTY-NOTICES.txt') $dest -Force
Copy-Item (Join-Path $src 'uninstall.ps1') $dest -Force

New-Item -ItemType Directory -Force -Path $startMenu | Out-Null
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($shortcut)
$lnk.TargetPath = $exe
$lnk.WorkingDirectory = $dest
$lnk.IconLocation = "$exe,0"
$lnk.Description = 'Outcrop PE hex and resource editor'
$lnk.Save()

$size = [int]((Get-Item $exe).Length / 1KB)
New-Item -Path $uninstallKey -Force | Out-Null
Set-ItemProperty $uninstallKey DisplayName 'Outcrop'
Set-ItemProperty $uninstallKey DisplayVersion '0.1.0'
Set-ItemProperty $uninstallKey Publisher 'debrainers'
Set-ItemProperty $uninstallKey InstallLocation $dest
Set-ItemProperty $uninstallKey DisplayIcon "$exe,0"
Set-ItemProperty $uninstallKey UninstallString "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dest\uninstall.ps1`""
Set-ItemProperty $uninstallKey QuietUninstallString "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dest\uninstall.ps1`" -Quiet"
New-ItemProperty -Path $uninstallKey -Name EstimatedSize -Value $size -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path $uninstallKey -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null

if (-not $Quiet) {
  Add-Type -AssemblyName System.Windows.Forms
  [void][System.Windows.Forms.MessageBox]::Show(
    "Outcrop 0.1.0 is installed.`n`nLaunch it from the Start Menu.",
    'Outcrop',
    [System.Windows.Forms.MessageBoxButtons]::OK,
    [System.Windows.Forms.MessageBoxIcon]::Information
  )
}
