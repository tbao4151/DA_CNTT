<#
.SYNOPSIS
Launch the DA005 loopback FastAPI backend (127.0.0.1:8000) and Next.js frontend (127.0.0.1:3000).

.DESCRIPTION
Password-free operator helper. Requires explicit private paths and SHA-256 pins
outside the Git repository, verifies loopback ports are free, and starts both
local services without printing or storing credentials.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ProfilePath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern("^[a-f0-9]{64}$")]
    [string]$ProfileSha256,

    [Parameter(Mandatory = $true)]
    [string]$SessionsDir,

    [string]$ManifestPath = "",

    [string]$ManifestSha256 = "",

    [switch]$PublicCorpusManifest,

    [switch]$AllowExperimentalV2Model,

    [switch]$AllowExperimentalV11Model,

    [string]$V11LockSha256 = "",

    [string]$V11Arch = "",

    [switch]$ConfirmHostOnly,

    [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$FrontendDir = Join-Path $RepoRoot "frontend"

if (-not $ConfirmHostOnly) {
    throw "Operator must pass -ConfirmHostOnly after verifying VMware Host-only networking."
}
if ($AllowExperimentalV11Model -and ($AllowExperimentalV2Model -or -not $PublicCorpusManifest)) {
    throw "-AllowExperimentalV11Model requires -PublicCorpusManifest and cannot be combined with -AllowExperimentalV2Model."
}
if (($V11LockSha256 -or $V11Arch) -and -not $AllowExperimentalV11Model) {
    throw "-V11LockSha256 and -V11Arch require -AllowExperimentalV11Model."
}
if ($V11LockSha256 -and ($V11LockSha256 -notmatch "^[a-f0-9]{64}$")) {
    throw "-V11LockSha256 must be a 64-char lowercase SHA-256 hex digest."
}
if ($V11Arch -and ($V11Arch -notin @("direct", "two_stage"))) {
    throw "-V11Arch must be 'direct' or 'two_stage'."
}
if (-not (Test-Path -LiteralPath $PythonExe)) {
    throw "Missing virtualenv Python at $PythonExe"
}
if (-not (Test-Path -LiteralPath (Join-Path $FrontendDir ".next/BUILD_ID") -PathType Leaf)) {
    throw "Frontend production build missing in frontend/.next; run 'npm.cmd run build' first."
}
if (-not (Test-Path -LiteralPath $ProfilePath)) {
    throw "Private profile not found at $ProfilePath"
}
if ($ManifestPath -and -not $ManifestSha256) {
    throw "-ManifestSha256 is required when -ManifestPath is provided."
}
if ($PublicCorpusManifest -and -not $ManifestPath) {
    throw "-PublicCorpusManifest requires -ManifestPath and -ManifestSha256."
}

function Assert-LoopbackPortFree {
    param([int]$Port)
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
    try {
        $listener.Start()
    } catch {
        throw "Loopback port 127.0.0.1:$Port is already in use. Stop existing process before launching."
    } finally {
        $listener.Stop()
    }
}

Assert-LoopbackPortFree -Port 8000
Assert-LoopbackPortFree -Port 3000

$backendArgs = @(
    (Join-Path $RepoRoot "scripts\start_vmware_demo.py"),
    "--profile", $ProfilePath,
    "--profile-sha256", $ProfileSha256,
    "--sessions", $SessionsDir,
    "--confirm-hostonly"
)
if ($ManifestPath) {
    $backendArgs += @("--manifest", $ManifestPath, "--manifest-sha256", $ManifestSha256)
}
if ($PublicCorpusManifest) {
    $backendArgs += "--public-corpus-manifest"
}
if ($AllowExperimentalV2Model) {
    $backendArgs += "--allow-experimental-v2-model"
}
if ($AllowExperimentalV11Model) {
    $backendArgs += "--allow-experimental-v11-model"
}
if ($V11LockSha256) {
    $backendArgs += @("--v11-lock-sha256", $V11LockSha256)
}
if ($V11Arch) {
    $backendArgs += @("--v11-arch", $V11Arch)
}

Write-Host "Loopback ports 8000 and 3000 are free."
if ($CheckOnly) {
    & $PythonExe @backendArgs --check-only
    exit $LASTEXITCODE
}

Start-Process -WindowStyle Hidden -FilePath $PythonExe -ArgumentList ($backendArgs | ForEach-Object { '"' + $_ + '"' }) -WorkingDirectory $RepoRoot | Out-Null
Start-Process -WindowStyle Hidden -FilePath "npm.cmd" -ArgumentList @("run", "start", "--", "--hostname", "127.0.0.1", "--port", "3000") -WorkingDirectory $FrontendDir | Out-Null
Write-Host "Started DA005 backend (http://127.0.0.1:8000) and frontend (http://127.0.0.1:3000/vmware-session)."
