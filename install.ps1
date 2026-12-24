<#
    netcut installer (Windows)

    - Self-elevates (one UAC prompt).
    - Installs the netcut package + its Python dependencies.
    - Installs Npcap (required for raw packet capture) if missing.
    - Verifies the result.

    Usage (from the project folder):
        powershell -ExecutionPolicy Bypass -File .\install.ps1
    Options:
        -NoNpcap            Skip the Npcap step.
        -NpcapVersion 1.82  Pin a specific Npcap version.
#>

[CmdletBinding()]
param(
    [switch]$NoNpcap,
    [string]$NpcapVersion = "1.82"
)

# --- self-elevate ---------------------------------------------------------- #
$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host "netcut installer needs administrator rights. Requesting elevation..." -ForegroundColor Yellow
    $argList = @("-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"",
                 "-NpcapVersion", $NpcapVersion)
    if ($NoNpcap) { $argList += "-NoNpcap" }
    try {
        Start-Process -FilePath "powershell.exe" -Verb RunAs -ArgumentList $argList
    } catch {
        Write-Host "Elevation was cancelled. Nothing was installed." -ForegroundColor Red
    }
    return
}

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Section($t) { Write-Host "`n=== $t ===" -ForegroundColor Cyan }

# --- locate python --------------------------------------------------------- #
Section "Python"
$py = $null
foreach ($cand in @("py", "python")) {
    $cmd = Get-Command $cand -ErrorAction SilentlyContinue
    if ($cmd) {
        try { & $cand --version *> $null; if ($LASTEXITCODE -eq 0) { $py = $cand; break } } catch {}
    }
}
if (-not $py) {
    Write-Host "Python was not found. Install Python 3.9+ from https://python.org and re-run." -ForegroundColor Red
    Read-Host "Press Enter to close"; return
}
Write-Host "Using: $py ($(& $py --version))"

# --- install the package --------------------------------------------------- #
Section "Installing netcut package"
& $py -m pip install --upgrade pip *> $null
& $py -m pip install .
if ($LASTEXITCODE -ne 0) {
    Write-Host "pip install failed." -ForegroundColor Red; Read-Host "Press Enter to close"; return
}
Write-Host "netcut package installed." -ForegroundColor Green

# --- Npcap ----------------------------------------------------------------- #
$wpcap = Join-Path $env:WINDIR "System32\wpcap.dll"
$haveNpcap = Test-Path $wpcap

if ($NoNpcap) {
    Section "Npcap (skipped)"
} elseif ($haveNpcap) {
    Section "Npcap"
    Write-Host "Npcap/WinPcap already present (wpcap.dll found)." -ForegroundColor Green
} else {
    Section "Installing Npcap $NpcapVersion"
    $url = "https://npcap.com/dist/npcap-$NpcapVersion.exe"
    $out = Join-Path $env:TEMP "npcap-$NpcapVersion.exe"
    Write-Host "Downloading $url"
    try {
        Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing
    } catch {
        Write-Host "Download failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "Install Npcap manually from https://npcap.com and re-run with -NoNpcap." -ForegroundColor Yellow
        Read-Host "Press Enter to close"; return
    }
    Write-Host "Launching the Npcap installer."
    Write-Host "  -> In the wizard, ACCEPT the license and TICK" -ForegroundColor Yellow
    Write-Host "     'Install Npcap in WinPcap API-compatible Mode'." -ForegroundColor Yellow
    Start-Process -FilePath $out -Wait
    if (Test-Path $wpcap) {
        Write-Host "Npcap installed." -ForegroundColor Green
    } else {
        Write-Host "Npcap does not appear to be installed yet." -ForegroundColor Red
    }
}

# --- verify ---------------------------------------------------------------- #
Section "Verifying"
& $py -c @"
import sys
try:
    import scapy.all as s, psutil  # noqa
    import netcut
    print('netcut', netcut.__version__, 'importable OK')
    from scapy.arch import get_if_list
    print('interfaces visible to scapy:', len(get_if_list()))
except Exception as e:
    print('verify error:', e); sys.exit(1)
"@

Write-Host "`nDone." -ForegroundColor Green
Write-Host "Run the dashboard (Administrator terminal):  py -m netcut web --iface `"Wi-Fi`""
Write-Host "Or try demo mode (no admin):                 py -m netcut web --demo"
Read-Host "`nPress Enter to close"
