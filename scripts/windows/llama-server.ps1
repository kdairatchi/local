# llama-server.ps1 — Windows-native launcher for llama-server.exe,
# tuned to kdairatchi's verified working command.
#
# The flag set below matches the Dec 2026 session that printed
# "listening on http://127.0.0.1:8010" with the HauhauCS Qwen3.5-9B
# model. Default host is 127.0.0.1 — WSL2 mirrored mode (the current
# default) reaches it, and we don't expose llama-server on LAN. Pass
# -LanBind for the rare case where another machine on the LAN needs
# to talk to this server.
#
# Usage:
#   .\llama-server.ps1 -Model "<path>.gguf"
#   .\llama-server.ps1 -Model "<path>.gguf" -ApiKeyFile C:\AI\llama\secrets\api-keys.txt
#   .\llama-server.ps1 -Model "<path>.gguf" -LanBind   # bind 0.0.0.0
#
# Does NOT: download models, pick ports arbitrarily, generate API keys
# (use start.ps1 for the bootstrap flow).

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$Model,

    [string]$LlamaServer  = "",
    [int]$Port            = 8010,
    [int]$GpuLayers       = 99,
    [int]$CtxSize         = 4096,
    [int]$Parallel        = 1,
    [string]$FlashAttn    = "auto",
    [string]$Alias        = "",
    [string]$ServerHost   = "127.0.0.1",
    [switch]$LanBind,
    [string]$ApiKeyFile   = "",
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
        "C:\AI\llama\runtime\llama-server.exe",        # kdairatchi's layout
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
    if (-not (Test-Path $Path)) { throw "$Label not found: $Path" }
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
if ($ApiKeyFile) { Assert-File -Path $ApiKeyFile -Label "API key file" }
Assert-PortFree -Port $Port

if ($LanBind) { $ServerHost = "0.0.0.0" }

$modelName = [System.IO.Path]::GetFileName($Model)
$keyShape  = if ($ApiKeyFile) { "file ($ApiKeyFile)" } else { "none" }

Write-Host "[*] llama-server    : $llamaBin"
Write-Host "[*] Model           : $modelName"
Write-Host "[*] Host : Port     : $ServerHost : $Port"
if ($ServerHost -eq "0.0.0.0") {
    Write-Host "[!] Bound to 0.0.0.0 — llama-server is reachable from the LAN." -ForegroundColor Yellow
    Write-Host "[!] Remove -LanBind if only WSL on this host needs to connect." -ForegroundColor Yellow
}
Write-Host "[*] GPU layers      : $GpuLayers"
Write-Host "[*] Context         : $CtxSize"
Write-Host "[*] Parallel slots  : $Parallel"
Write-Host "[*] Flash attention : $FlashAttn"
if ($Alias) { Write-Host "[*] Alias           : $Alias" }
Write-Host "[*] API key         : $keyShape"
Write-Host "[*] Chat template   : jinja (from GGUF)"
if ($SlotSavePath) { Write-Host "[*] Slot save path  : $SlotSavePath" }
Write-Host ""

# --- Compose argv --------------------------------------------------------
#
# Flags match the verified working run:
#   --model, --host, --port
#   --gpu-layers 99       (full GPU offload; the Qwen3.5-9B fits in 16GB)
#   --ctx-size 4096
#   --parallel 1          (single-slot — matches the proven setup)
#   --jinja               (embed GGUF chat_template)
#   --api-key-file <f>    (bearer auth, never printed)
#   --flash-attn auto     (new in recent builds; graceful on older)
#   --no-mmproj           (skip multimodal projector when absent)
#   --alias <name>        (what /v1/models returns)
#   --slot-save-path <d>  (enables /slots save/restore for KV persistence)

$argv = @(
    "--model", $Model,
    "--host", $ServerHost,
    "--port", $Port,
    "--gpu-layers", $GpuLayers,
    "--ctx-size", $CtxSize,
    "--parallel", $Parallel,
    "--jinja",
    "--flash-attn", $FlashAttn,
    "--no-mmproj"
)
if ($Alias)      { $argv += @("--alias", $Alias) }
if ($ApiKeyFile) { $argv += @("--api-key-file", $ApiKeyFile) }
if ($SlotSavePath) {
    if (-not (Test-Path $SlotSavePath)) { New-Item -ItemType Directory -Path $SlotSavePath | Out-Null }
    $argv += @("--slot-save-path", $SlotSavePath)
}

Write-Host "[*] Starting llama-server (Ctrl+C to stop)..."
if ($Foreground) {
    & $llamaBin @argv
} else {
    Start-Process -FilePath $llamaBin -ArgumentList $argv -NoNewWindow
    Write-Host ("[*] Launched. Probe: curl http://{0}:{1}/health" -f $ServerHost, $Port)
}
