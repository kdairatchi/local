# llama-server.ps1 — Windows-native launcher for llama-server.exe,
# feeds sift's existing LlamaServerClient (argus/client.py).
#
# Usage:
#   .\llama-server.ps1 -Model C:\models\qwen2.5-coder-32b.Q4_K_M.gguf
#   .\llama-server.ps1 -Model ... -Port 8010 -GpuLayers 25 -CtxSize 4096
#   .\llama-server.ps1 -Model ... -ApiKey (cat .\api-key.txt)
#
# The script:
#   - Discovers llama-server.exe (LLAMA_SERVER env var -> PATH -> known
#     install paths)
#   - Validates the model + binary exist
#   - Checks the port is free
#   - Starts llama-server with Jinja chat templates + API-key auth
#   - Prints a one-line summary (never the API key)
#
# Does NOT: download models, pick ports arbitrarily, modify system config.

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$Model,

    [string]$LlamaServer = "",
    [int]$Port = 8010,
    [int]$GpuLayers = 25,
    [int]$CtxSize = 4096,
    [string]$Host = "0.0.0.0",
    [string]$ApiKey = "",
    [string]$SlotSavePath = "",
    [switch]$Foreground
)

$ErrorActionPreference = "Stop"

function Resolve-LlamaServer {
    param([string]$Explicit)
    if ($Explicit -and (Test-Path $Explicit)) { return (Resolve-Path $Explicit).Path }
    if ($env:LLAMA_SERVER -and (Test-Path $env:LLAMA_SERVER)) {
        return (Resolve-Path $env:LLAMA_SERVER).Path
    }
    $onPath = Get-Command llama-server.exe -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    $candidates = @(
        "$env:USERPROFILE\llama.cpp\build\bin\Release\llama-server.exe",
        "$env:USERPROFILE\llama.cpp\build\bin\llama-server.exe",
        "$env:ProgramFiles\llama.cpp\llama-server.exe",
        "C:\llama.cpp\llama-server.exe"
    )
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    throw "llama-server.exe not found. Set -LlamaServer <path>, \$env:LLAMA_SERVER, or add to PATH."
}

function Assert-File {
    param([string]$Path, [string]$Label)
    if (-not (Test-Path $Path)) {
        throw "$Label not found: $Path"
    }
}

function Assert-PortFree {
    param([int]$Port)
    $busy = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    if ($busy) {
        throw ("Port {0} already in use (owner PID: {1}). Stop the existing " +
                "server or pick a different -Port." -f $Port, $busy[0].OwningProcess)
    }
}

# --- Resolve + validate --------------------------------------------------

$llamaBin = Resolve-LlamaServer -Explicit $LlamaServer
Assert-File -Path $llamaBin -Label "llama-server.exe"
Assert-File -Path $Model    -Label "Model"
Assert-PortFree -Port $Port

$modelName = [System.IO.Path]::GetFileName($Model)
$keyShape  = if ($ApiKey) { "set ({0} chars)" -f $ApiKey.Length } else { "none" }

Write-Host "[*] llama-server    : $llamaBin"
Write-Host "[*] Model           : $modelName"
Write-Host "[*] Port            : $Port"
Write-Host "[*] GPU layers      : $GpuLayers"
Write-Host "[*] Context         : $CtxSize"
Write-Host "[*] API key         : $keyShape"
Write-Host "[*] Chat template   : jinja (built-in from GGUF)"
if ($SlotSavePath) { Write-Host "[*] Slot save path  : $SlotSavePath" }
Write-Host ""

# --- Compose argv --------------------------------------------------------
#
# Flags used (verified against llama-server --help, commit b3400+):
#   --model, --port, --host, --n-gpu-layers, --ctx-size
#   --jinja                  (use GGUF's chat_template)
#   --api-key <k>            (bearer-token auth)
#   --slot-save-path <dir>   (enables /slots save/restore)
#
# NOT used (older/experimental, skip until confirmed):
#   --parallel, --cont-batching (varies by build)
#   --mlock (needs admin, skip)

$argv = @(
    "--model", $Model,
    "--host", $Host,
    "--port", $Port,
    "--n-gpu-layers", $GpuLayers,
    "--ctx-size", $CtxSize,
    "--jinja"
)
if ($ApiKey) { $argv += @("--api-key", $ApiKey) }
if ($SlotSavePath) {
    if (-not (Test-Path $SlotSavePath)) { New-Item -ItemType Directory -Path $SlotSavePath | Out-Null }
    $argv += @("--slot-save-path", $SlotSavePath)
}

Write-Host "[*] Starting llama-server (Ctrl+C to stop)..."
if ($Foreground) {
    & $llamaBin @argv
} else {
    Start-Process -FilePath $llamaBin -ArgumentList $argv -NoNewWindow
    Write-Host ("[*] Launched in background. Health: curl http://{0}:{1}/health" -f $Host, $Port)
}
