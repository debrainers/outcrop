param(
  [string]$Version = "0.1.0",
  [switch]$SkipSetup
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'target\release\outcrop.exe'
if (-not (Test-Path $exe)) {
  throw "outcrop.exe is missing. Run: cargo build --release"
}

$dist = Join-Path $root 'dist'
$stage = Join-Path $dist 'package'
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$files = @(
  @{ Name = 'outcrop.exe'; Source = $exe },
  @{ Name = 'README.md'; Source = (Join-Path $root 'README.md') },
  @{ Name = 'THIRD-PARTY-NOTICES.txt'; Source = (Join-Path $root 'THIRD-PARTY-NOTICES.txt') },
  @{ Name = 'install.cmd'; Source = (Join-Path $PSScriptRoot 'install.cmd') },
  @{ Name = 'install.ps1'; Source = (Join-Path $PSScriptRoot 'install.ps1') },
  @{ Name = 'uninstall.ps1'; Source = (Join-Path $PSScriptRoot 'uninstall.ps1') }
)
foreach ($file in $files) {
  if (-not (Test-Path $file.Source)) { throw "Missing $($file.Source)" }
  Copy-Item $file.Source (Join-Path $stage $file.Name) -Force
}

$zip = Join-Path $dist "Outcrop-$Version-win64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal
Write-Host "Wrote $zip"

$setupOut = $null
if (-not $SkipSetup) {
  $setupDir = Join-Path $env:TEMP 'opencode\outcrop-setup'
  if (Test-Path $setupDir) { Remove-Item $setupDir -Recurse -Force }
  New-Item -ItemType Directory -Force -Path $setupDir | Out-Null
  Copy-Item (Join-Path $stage '*') $setupDir -Force

  $setupExe = Join-Path $setupDir "Outcrop-Setup-$Version.exe"
  if (Test-Path $setupExe) { Remove-Item $setupExe -Force }
  $sed = Join-Path $setupDir 'outcrop.sed'
  $lines = @(
    '[Version]'
    'Class=IEXPRESS'
    'SEDVersion=3'
    '[Options]'
    'PackagePurpose=InstallApp'
    'ShowInstallProgramWindow=1'
    'HideExtractAnimation=0'
    'UseLongFileName=1'
    'InsideCompressed=0'
    'CAB_FixedSize=0'
    'CAB_ResvCodeSigning=0'
    'RebootMode=N'
    'InstallPrompt='
    'DisplayLicense='
    'FinishMessage='
    "TargetName=$setupExe"
    'FriendlyName=Outcrop Setup'
    'AppLaunched=cmd /c install.cmd'
    'PostInstallCmd=<None>'
    'AdminQuietInstCmd=cmd /c install.cmd /Q'
    'UserQuietInstCmd=cmd /c install.cmd /Q'
    'SourceFiles=SourceFiles'
    '[Strings]'
    'FILE0="outcrop.exe"'
    'FILE1="install.cmd"'
    'FILE2="install.ps1"'
    'FILE3="uninstall.ps1"'
    'FILE4="README.md"'
    'FILE5="THIRD-PARTY-NOTICES.txt"'
    '[SourceFiles]'
    "SourceFiles0=$setupDir\"
    '[SourceFiles0]'
    '%FILE0%='
    '%FILE1%='
    '%FILE2%='
    '%FILE3%='
    '%FILE4%='
    '%FILE5%='
  )
  [IO.File]::WriteAllLines($sed, $lines, [Text.Encoding]::ASCII)

  $proc = Start-Process -FilePath (Join-Path $env:WINDIR 'System32\iexpress.exe') `
    -ArgumentList '/N /Q outcrop.sed' -WorkingDirectory $setupDir -PassThru -WindowStyle Hidden
  $proc.WaitForExit()
  if ($proc.ExitCode -ne 0) { throw "IExpress failed with exit code $($proc.ExitCode)" }

  $deadline = (Get-Date).AddSeconds(120)
  while (-not (Test-Path $setupExe) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
  }
  if (-not (Test-Path $setupExe)) { throw "IExpress did not create $setupExe" }

  $setupOut = Join-Path $dist "Outcrop-Setup-$Version.exe"
  Copy-Item $setupExe $setupOut -Force
  Write-Host "Wrote $setupOut"
}

Write-Host ''
$hashTargets = @($exe, $zip)
if ($setupOut) { $hashTargets += $setupOut }
Get-FileHash $hashTargets -Algorithm SHA256 |
  ForEach-Object { "{0}  {1}" -f $_.Hash, $_.Path }
