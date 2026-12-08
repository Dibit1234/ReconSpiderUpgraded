<#
.SYNOPSIS
    Install ReconSpiderUpgraded as a command you can run from any terminal.

.DESCRIPTION
    - Finds Python 3.9+ (py launcher, python, python3)
    - Creates a private virtual environment in %LOCALAPPDATA%\ReconSpiderUpgraded
      (nothing is installed into your system Python)
    - Installs all requirements and this project in editable mode, so a
      `git pull` in this folder updates the command with no reinstall
    - Puts `ReconSpiderUpgraded` (and the short alias `reconspider`) on your
      user PATH

    Run it again at any time to repair or upgrade. No admin rights needed.

.EXAMPLE
    .\setup.ps1              # install / update
    .\setup.ps1 -Uninstall   # remove the command and its environment
    .\setup.ps1 -NoImages    # skip Pillow (image EXIF fallback)
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$NoImages
)

$ErrorActionPreference = "Stop"
$Repo    = $PSScriptRoot
$Home_   = Join-Path $env:LOCALAPPDATA "ReconSpiderUpgraded"
$Venv    = Join-Path $Home_ "venv"
$Bin     = Join-Path $Home_ "bin"
$Cmds    = @("ReconSpiderUpgraded", "reconspider")

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok($msg)   { Write-Host "    $msg" -ForegroundColor Green }
function Write-Warn2($msg) { Write-Host "    $msg" -ForegroundColor Yellow }

# Read/write the user PATH through the registry so entries like
# %USERPROFILE%\bin stay unexpanded (REG_EXPAND_SZ) instead of being flattened.
function Get-UserPath {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment")
    try { [string]$key.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } finally { $key.Close() }
}
function Set-UserPath($value) {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
    try { $key.SetValue("Path", $value, [Microsoft.Win32.RegistryValueKind]::ExpandString) } finally { $key.Close() }
    # Tell Explorer/new terminals that the environment changed.
    [Environment]::SetEnvironmentVariable("RECONSPIDER_SETUP_TMP", "1", "User")
    [Environment]::SetEnvironmentVariable("RECONSPIDER_SETUP_TMP", $null, "User")
}

function Remove-FromUserPath($dir) {
    $parts = @((Get-UserPath) -split ";" | Where-Object { $_ -and ($_.TrimEnd("\") -ne $dir.TrimEnd("\")) })
    Set-UserPath ($parts -join ";")
}

# ------------------------------------------------------------------ uninstall
if ($Uninstall) {
    Write-Step "Removing ReconSpiderUpgraded"
    Remove-FromUserPath $Bin
    if (Test-Path $Home_) { Remove-Item -Recurse -Force $Home_ }
    Write-Ok "Removed $Home_ and its PATH entry. Your project folder and scan results were not touched."
    exit 0
}

# ------------------------------------------------------------------ python
Write-Step "Looking for Python 3.9 or newer"
$Python = $null
$candidates = @(@("py", "-3"), @("python"), @("python3"))
foreach ($c in $candidates) {
    $exe = $c[0]
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    $args_ = @($c | Select-Object -Skip 1) + @("-c", "import sys; print(sys.executable); print(int(sys.version_info >= (3, 9)))")
    try {
        $out = & $exe @args_ 2>$null
    } catch { continue }
    # The Microsoft Store "python" stub prints nothing and opens the Store.
    if ($LASTEXITCODE -eq 0 -and $out.Count -ge 2 -and $out[1].Trim() -eq "1") {
        $Python = $out[0].Trim()
        break
    }
}
if (-not $Python) {
    Write-Host ""
    Write-Host "Python 3.9+ was not found." -ForegroundColor Red
    Write-Host "Install it with:  winget install Python.Python.3.12"
    Write-Host "or from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then run this script again."
    exit 1
}
Write-Ok $Python

# ------------------------------------------------------------------ venv
Write-Step "Creating environment in $Venv"
New-Item -ItemType Directory -Force $Home_ | Out-Null
$VenvPy = Join-Path $Venv "Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    & $Python -m venv $Venv
    if ($LASTEXITCODE -ne 0) { throw "could not create the virtual environment" }
} else {
    Write-Ok "already there, updating it"
}

Write-Step "Installing requirements (this can take a minute the first time)"
& $VenvPy -m pip install --quiet --disable-pip-version-check --upgrade pip setuptools wheel
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }
$target = if ($NoImages) { $Repo } else { "$Repo[images]" }
$env:PYTHONWARNINGS = "ignore"  # hide setuptools' generic editable-install notice
& $VenvPy -m pip install --quiet --disable-pip-version-check --editable $target
Remove-Item Env:PYTHONWARNINGS
if ($LASTEXITCODE -ne 0) { throw "installing ReconSpiderUpgraded failed (see the pip output above)" }
Write-Ok "scrapy, pypdf, xlrd$(if (-not $NoImages) { ', pillow' }) and ReconSpiderUpgraded installed"

# ------------------------------------------------------------------ command
Write-Step "Adding the ReconSpiderUpgraded command to your PATH"
New-Item -ItemType Directory -Force $Bin | Out-Null
foreach ($name in $Cmds) {
    # pip's launcher .exe has the environment's python path built in, so a
    # copy works from any folder. Only these launchers go on PATH (not the
    # environment's python.exe), so your normal `python` is unaffected.
    $src = Join-Path $Venv "Scripts\$name.exe"
    if (-not (Test-Path $src)) { throw "launcher $src was not created" }
    Copy-Item -Force $src (Join-Path $Bin "$name.exe")
}

$userPath = Get-UserPath
if (-not (($userPath -split ";") | Where-Object { $_.TrimEnd("\") -eq $Bin.TrimEnd("\") })) {
    Set-UserPath ((@("$userPath".TrimEnd(";"), $Bin) | Where-Object { $_ }) -join ";")
    Write-Ok "added $Bin to your user PATH"
} else {
    Write-Ok "already on your PATH"
}
if (-not (($env:Path -split ";") -contains $Bin)) { $env:Path = "$env:Path;$Bin" }

# ------------------------------------------------------------------ check
Write-Step "Checking"
$ver = & (Join-Path $Bin "ReconSpiderUpgraded.exe") --version
if ($LASTEXITCODE -ne 0) { throw "the installed command did not run" }
Write-Ok $ver

if (Get-Command exiftool -ErrorAction SilentlyContinue) {
    Write-Ok "exiftool found (used by --files-images)"
} else {
    Write-Warn2 "Optional: install ExifTool for richer image metadata:  winget install OliverBetz.ExifTool"
}

Write-Host ""
Write-Host "Done. Open a NEW terminal and run:" -ForegroundColor Green
Write-Host "    ReconSpiderUpgraded              (shows example scans)"
Write-Host "    ReconSpiderUpgraded example.com"
Write-Host ""
Write-Host "To update later: git pull in this folder (no reinstall needed)."
Write-Host "To remove:       .\setup.ps1 -Uninstall"
