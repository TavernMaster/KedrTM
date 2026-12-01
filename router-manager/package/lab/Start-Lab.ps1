[CmdletBinding()]
param([string]$Directory = '')
$ErrorActionPreference = 'Stop'
$packageRoot = Split-Path -Parent $PSScriptRoot
$managerRoot = Split-Path -Parent $packageRoot
if (-not $Directory) { $Directory = Join-Path $packageRoot '.cache/vm' }
$labDirectory = (Resolve-Path -LiteralPath $Directory).Path
if (-not (Test-Path -LiteralPath (Join-Path $labDirectory 'rootfs.img'))) { throw 'Prepare a new lab disk first' }
$artifacts = (Resolve-Path -LiteralPath (Join-Path $managerRoot 'build')).Path
# QEMU/TCG overhead is separate from the guest's unchanged 512 MiB target RAM.
& docker run -d --name kedrtm-arm64-qa --cpus 1 --memory 1536m --memory-swap 1536m --pids-limit 128 `
    -p 127.0.0.1:2280:10080 `
    --mount "type=bind,source=$labDirectory,target=/lab" `
    --mount "type=bind,source=$artifacts,target=/artifacts,readonly" `
    --mount "type=bind,source=$packageRoot,target=/recipe,readonly" `
    --entrypoint sh kedrtm-arm64-lab:11.0.3 /recipe/lab/run-lab.sh
if ($LASTEXITCODE -ne 0) { throw 'Lab start refused; inspect any existing lab container before replacing it' }
