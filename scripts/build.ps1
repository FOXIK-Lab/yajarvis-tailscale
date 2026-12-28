# Builds the plugin on Windows through WSL (Debian by default).
# Usage from PowerShell:  .\scripts\build.ps1
param(
    [string]$Distro = "Debian",
    [string]$TargetDir = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot

# wsl.exe prints harmless warnings (for example about unmounted Windows drives) to stderr.
# Windows PowerShell 5.1 turns native stderr into a terminating error under "Stop", so relax
# the preference for the wsl calls and check exit codes explicitly.
$ErrorActionPreference = "Continue"
$linuxHome = (wsl -d $Distro -- printenv HOME 2>$null | Select-Object -First 1)
if (-not $linuxHome) { $linuxHome = "/home/$env:USERNAME" }
$linuxHome = "$linuxHome".Trim()
if (-not $TargetDir) { $TargetDir = "$linuxHome/target-tailscale" }

$wslRoot = (wsl -d $Distro -- wslpath -a $root 2>$null | Select-Object -First 1)
if (-not $wslRoot) { Write-Host "Cannot resolve project path inside WSL ($Distro)"; exit 1 }
$wslRoot = "$wslRoot".Trim()

# Keep the build directory on the WSL ext4 disk: building on /mnt/c (9p) is much slower.
# Only single quotes inside: Windows PowerShell 5.1 drops embedded double quotes when it
# builds the command line for wsl.exe, while single quotes survive intact.
$command = "export HOME='$linuxHome' CARGO_HOME='$linuxHome/.cargo' RUSTUP_HOME='$linuxHome/.rustup' CARGO_TARGET_DIR='$TargetDir' PATH='$linuxHome/.cargo/bin:$linuxHome/.local/bin:/usr/local/bin:/usr/bin:/bin'; exec bash '$wslRoot/scripts/build.sh'"
& wsl -d $Distro -- bash -c $command
$code = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($code -ne 0) { exit $code }

Write-Host "Done: $root\dist"
