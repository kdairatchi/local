# start.ps1 — one-shot bootstrap: secret dir + API key + launch.
#
# Encapsulates kdairatchi's verified working session (Dec 2026):
#
#   1. Ensure C:\AI\llama\secrets exists with ACL locked to current user + SYSTEM.
#   2. Generate a 32-byte hex API key at C:\AI\llama\secrets\api-keys.txt if absent;
#      never regenerate silently (preserves anything already pointing at it).
#   3. Lock the key file to read-only for the current user + SYSTEM.
#   4. Verify the model path.
#   5. Invoke .\llama-server.ps1 with the verified-working flag set.
#
# Usage (interactive — one command from a fresh PowerShell):
#   .\start.ps1
#   .\start.ps1 -Model "<path>.gguf"
#   .\start.ps1 -Port 8011 -NewKey   # rotate the API key
#
# Idempotent: re-running without -NewKey reuses the existing key.

[CmdletBinding()]
param(
    [string]$Model        = "$env:USERPROFILE\.lmstudio\models\HauhauCS\Qwen3.5-9B-Uncensored-HauhauCS-Aggressive\Qwen3.5-9B-Uncensored-HauhauCS-Aggressive-Q8_0.gguf",
    [string]$SecretDir    = "C:\AI\llama\secrets",
    [string]$Runtime      = "C:\AI\llama\runtime",
    [int]$Port            = 8010,
    [int]$GpuLayers       = 99,
    [int]$CtxSize         = 4096,
    [string]$Alias        = "qwen35-9b",
    [switch]$NewKey,
    [switch]$Foreground,
    [switch]$LanBind
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$KeyFile = Join-Path $SecretDir "api-keys.txt"

function Ensure-SecretDir {
    param([string]$Dir)
    New-Item -ItemType Directory -Force $Dir | Out-Null
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    # Reset inheritance, grant current user + SYSTEM full control on folder.
    & icacls $Dir /inheritance:r /grant:r "$($identity):(OI)(CI)F" "SYSTEM:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls on $Dir failed ($LASTEXITCODE)" }
}

function New-ApiKey {
    param([string]$Path)
    $bytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($bytes)
        $hex = -join ($bytes | ForEach-Object { $_.ToString("x2") })
        [System.IO.File]::WriteAllText($Path, $hex, [System.Text.Encoding]::ASCII)
    } finally {
        $rng.Dispose()
    }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls $Path /inheritance:r /grant:r "$($identity):(R)" "SYSTEM:(R)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls on $Path failed ($LASTEXITCODE)" }
}

function Ensure-ApiKey {
    param([string]$Path, [switch]$Rotate)
    if ($Rotate -and (Test-Path $Path)) {
        Write-Host "[*] Rotating API key: $Path" -ForegroundColor Yellow
        Remove-Item -Path $Path -Force
    }
    if (-not (Test-Path $Path)) {
        Write-Host "[*] Generating API key at $Path"
        New-ApiKey -Path $Path
        Write-Host "[+] Key created (NOT printed). ACL: current user + SYSTEM read-only."
    } else {
        $len = (Get-Item $Path).Length
        Write-Host "[*] Reusing existing key at $Path ($len bytes on disk)"
    }
}

# --- Step 1-3: secret dir + key -----------------------------------------
Ensure-SecretDir -Dir $SecretDir
Ensure-ApiKey    -Path $KeyFile -Rotate:$NewKey

# --- Step 4: validate model + runtime -----------------------------------
if (-not (Test-Path $Model)) { throw "Model not found: $Model" }
$llamaBin = Join-Path $Runtime "llama-server.exe"
if (-not (Test-Path $llamaBin)) { throw "llama-server.exe not found at $llamaBin (set -Runtime)" }

# --- Step 5: launch via llama-server.ps1 --------------------------------
$launcher = Join-Path $here "llama-server.ps1"
if (-not (Test-Path $launcher)) { throw "llama-server.ps1 missing next to start.ps1: $launcher" }

$fwd = @{
    Model       = $Model
    LlamaServer = $llamaBin
    Port        = $Port
    GpuLayers   = $GpuLayers
    CtxSize     = $CtxSize
    ApiKeyFile  = $KeyFile
    Alias       = $Alias
}
if ($Foreground) { $fwd.Foreground = $true }
if ($LanBind)    { $fwd.LanBind    = $true }

& $launcher @fwd
