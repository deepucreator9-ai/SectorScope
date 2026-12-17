$ErrorActionPreference = 'Stop'

$Repo       = 'deepucreator9-ai/SectorScope'
$InstallDir = Join-Path $env:LOCALAPPDATA 'SectorScope'
$ZipUrl     = "https://github.com/$Repo/releases/latest/download/SectorScope.zip"
$TempZip    = Join-Path $env:TEMP 'SectorScope.zip'

# Required if the reviewer runs the one-liner from older Windows PowerShell 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host "`n[*] Downloading SectorScope from GitHub ($Repo)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $ZipUrl -OutFile $TempZip -UseBasicParsing

if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

Write-Host "[*] Extracting to $InstallDir..." -ForegroundColor Cyan
Expand-Archive -Path $TempZip -DestinationPath $InstallDir -Force
Remove-Item $TempZip -Force -ErrorAction SilentlyContinue

# Create a sectorscope.cmd shim so it runs cleanly from any terminal
$ShimPath = Join-Path $InstallDir 'sectorscope.cmd'
$ShimContent = @"
@echo off
where pwsh >nul 2>nul
if errorlevel 1 (
    echo [!] PowerShell 7 ^(pwsh^) is required. Install it via: winget install Microsoft.PowerShell
    exit /b 1
)
pwsh -NoProfile -ExecutionPolicy Bypass -File "%~dp0SectorScope.ps1" %*
"@
Set-Content -Path $ShimPath -Value $ShimContent -Encoding ASCII

# Add install folder to User PATH if not already present
$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$PathParts = if ($UserPath) { $UserPath -split ';' } else { @() }
if ($PathParts -notcontains $InstallDir) {
    $NewPath = ($PathParts + $InstallDir | Where-Object { $_ }) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
    $env:Path = "$env:Path;$InstallDir"
}

Write-Host "[OK] SectorScope installed successfully!" -ForegroundColor Green

if (-not (Get-Command pwsh -ErrorAction SilentlyContinue)) {
    Write-Host "[!] PowerShell 7 (pwsh) was not detected. Install it with:" -ForegroundColor Yellow
    Write-Host "    winget install Microsoft.PowerShell" -ForegroundColor White
} else {
    Write-Host "`nRun the interactive demo right now:" -ForegroundColor Cyan
    Write-Host "    sectorscope -RebuildTestImage" -ForegroundColor White
}