param(
  [switch]$Quiet
)
$ErrorActionPreference = 'SilentlyContinue'

$dest = Split-Path -Parent $MyInvocation.MyCommand.Path
$expected = Join-Path $env:LOCALAPPDATA 'Programs\Outcrop'
$startMenu = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
$shortcut = Join-Path $startMenu 'Outcrop.lnk'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Outcrop'

if ([IO.Path]::GetFullPath($dest).TrimEnd('\') -ine [IO.Path]::GetFullPath($expected).TrimEnd('\')) {
  throw "This uninstaller only removes the installed copy under $expected"
}

Get-Process outcrop | Stop-Process -Force
Remove-Item $shortcut -Force
Remove-Item $uninstallKey -Recurse -Force

# Move the folder out of the install path before the delayed delete. A reinstall
# can then start immediately without the cleanup removing the new files.
if (Test-Path $dest) {
  $trash = Join-Path (Split-Path -Parent $dest) ("Outcrop.uninstall-" + [guid]::NewGuid().ToString('N'))
  Move-Item -LiteralPath $dest -Destination $trash -ErrorAction Stop
  # The script lives inside the folder it removes, so let cmd.exe delete it
  # after this process exits.
  $cmd = "ping 127.0.0.1 -n 2 >nul & rmdir /s /q `"$trash`""
  Start-Process -FilePath $env:ComSpec -ArgumentList "/c $cmd" -WindowStyle Hidden
}

if (-not $Quiet) {
  Add-Type -AssemblyName System.Windows.Forms
  [void][System.Windows.Forms.MessageBox]::Show(
    'Outcrop has been removed.',
    'Outcrop',
    [System.Windows.Forms.MessageBoxButtons]::OK,
    [System.Windows.Forms.MessageBoxIcon]::Information
  )
}
