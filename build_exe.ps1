<#
    Build a standalone netcut.exe with PyInstaller.

    Usage (from the project folder):
        powershell -ExecutionPolicy Bypass -File .\build_exe.ps1

    Output: dist\netcut.exe  (single file, no Python needed to run)
    Note: run on the same OS/arch you want the .exe for. Npcap must still be
    installed on the target machine for real capture.
#>
param([switch]$OneDir)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

# Pick python
$py = (Get-Command py -ErrorAction SilentlyContinue) ? "py" : "python"

Write-Host "Installing build dependencies..." -ForegroundColor Cyan
& $py -m pip install --upgrade "pyinstaller>=6.0" "pystray>=0.19" "Pillow>=9.0" scapy psutil

$mode = $OneDir.IsPresent ? "--onedir" : "--onefile"
Write-Host "Building netcut.exe ($mode)..." -ForegroundColor Cyan

& $py -m PyInstaller --noconfirm --clean --name netcut $mode --console --uac-admin `
    --collect-submodules scapy --collect-data scapy `
    --collect-submodules psutil `
    --add-data "netcut/static/index.html;netcut/static" `
    --hidden-import pystray --hidden-import pystray._win32 `
    --hidden-import PIL --hidden-import PIL.Image --hidden-import PIL.ImageDraw `
    netcut_app.py

if ($LASTEXITCODE -eq 0 -and (Test-Path "dist\netcut.exe")) {
    Write-Host "`nBuilt: $root\dist\netcut.exe" -ForegroundColor Green
} else {
    Write-Host "`nBuild finished; check the dist\ folder." -ForegroundColor Yellow
}
