param([string]$Router, [string]$Key,
    [string]$Binary, [switch]$CollectorOnly, [string]$Bridge, [string]$BuildDirectory)
$ErrorActionPreference='Stop'
if (!$Router) { throw 'Pass the SSH target as -Router, for example root@router.example' }
$panelRoot = Split-Path -Parent $PSScriptRoot
$sshOptions = @('-o','BatchMode=yes')
if ($Key) { $sshOptions += @('-i',$Key) }
function Remote([string]$Script) {
    $Script | & ssh @sshOptions -- $Router "tr -d '\r' | sh"
    if ($LASTEXITCODE -ne 0) { throw 'Router command failed' }
}
function Upload([string]$Source,[string]$Target) {
    & scp -O @sshOptions -- $Source "${Router}:$Target"
    if ($LASTEXITCODE -ne 0) { throw "Upload failed: $Source" }
}
$luciAssets = Join-Path $panelRoot 'luci/generated'
if ($BuildDirectory) {
    $BuildDirectory = (Resolve-Path -LiteralPath $BuildDirectory).Path
    if (-not $Binary) { $Binary = Join-Path $BuildDirectory 'kedrtm-rust' }
    if (-not $Bridge) { $Bridge = Join-Path $BuildDirectory 'kedrtm-panel' }
    $luciAssets = Join-Path $BuildDirectory 'luci'
}
if (-not $Binary -or -not $Bridge) {
    throw 'Pass the extracted router-panel-arm64 Actions artifact as -BuildDirectory, or provide -Binary and -Bridge'
}
$Binary = (Resolve-Path -LiteralPath $Binary).Path
$Bridge = (Resolve-Path -LiteralPath $Bridge).Path
$luciFiles = @('dashboard_v2.html','style_v2.css','app_v3.js')
if (-not $CollectorOnly) {
    foreach ($file in $luciFiles) {
        if (!(Test-Path -LiteralPath (Join-Path $luciAssets $file) -PathType Leaf)) {
            throw "Missing LuCI asset: $file"
        }
    }
    Remote @'
if [ -x /etc/init.d/kedrtm-journal ] || [ -f /etc/router-manager/unified ]; then
    echo 'The installed KedrTM package owns the journal menu' >&2
    exit 1
fi
'@
}
$binaryHash = (Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash.ToLowerInvariant()
$bridgeHash = (Get-FileHash -LiteralPath $Bridge -Algorithm SHA256).Hash.ToLowerInvariant()
$uploadName = '/tmp/router-panel-' + $binaryHash.Substring(0, 16) + '-' + $bridgeHash.Substring(0, 16) + '.arm64'
if ($CollectorOnly) {
    Upload $Binary $uploadName
    Upload $Bridge "$uploadName.bridge"
    Upload (Join-Path $panelRoot 'openwrt/router-panel-rust.init') "$uploadName.init"
    $migration = Get-Content -Raw -LiteralPath (Join-Path $panelRoot 'openwrt/install-collector.sh')
    Remote ("set -- '$uploadName' '$binaryHash' '$bridgeHash'`n" + $migration)
    return
}
Remote @'
set -e
mkdir -p /opt/router-panel/web
mkdir -p /www/luci-static/resources/routerpanel /www/luci-static/resources/view/routerpanel
'@
Upload $Binary $uploadName
Upload $Bridge "$uploadName.bridge"
Remote @"
set -e
printf '%s  %s\n' '$binaryHash' '$uploadName' '$bridgeHash' '$uploadName.bridge' | sha256sum -c -
cp '$uploadName' /opt/router-panel/.router-panel-new
cp '$uploadName.bridge' /opt/router-panel/.kedrtm-panel-new
chmod 755 /opt/router-panel/.router-panel-new /opt/router-panel/.kedrtm-panel-new
/opt/router-panel/.kedrtm-panel-new --help >/dev/null
/opt/router-panel/.router-panel-new --help | grep 'panel-run' >/dev/null
mv /opt/router-panel/.kedrtm-panel-new /opt/router-panel/kedrtm-panel
mv /opt/router-panel/.router-panel-new /opt/router-panel/router-panel
rm -f '$uploadName' '$uploadName.bridge'
"@
foreach ($file in @('index.html','style.css','app.js')) {
    Upload (Join-Path $panelRoot "web/$file") "/opt/router-panel/web/$file"
}
Upload (Join-Path $panelRoot 'openwrt/router-panel-rust.init') '/tmp/router-panel.init'
Upload (Join-Path $panelRoot 'luci/adapter/rpc-rust.sh') '/usr/libexec/rpcd/luci.router-panel'
Upload (Join-Path $panelRoot 'luci/adapter/menu.json') '/usr/share/luci/menu.d/luci-app-router-panel.json'
Upload (Join-Path $panelRoot 'luci/adapter/acl.json') '/usr/share/rpcd/acl.d/luci-app-router-panel.json'
Upload (Join-Path $panelRoot 'luci/adapter/view.js') '/www/luci-static/resources/view/routerpanel/dashboard.js'
foreach ($file in $luciFiles) {
    Upload (Join-Path $luciAssets $file) "/www/luci-static/resources/routerpanel/$file"
}
Remote @'
set -e
sh -n /tmp/router-panel.init
cp /tmp/router-panel.init /etc/init.d/router-panel
chmod 755 /etc/init.d/router-panel
chmod 755 /usr/libexec/rpcd/luci.router-panel
/etc/init.d/router-panel enable
/etc/init.d/router-panel restart
/etc/init.d/rpcd reload
rm -f /tmp/luci-indexcache.* /tmp/luci-modulecache/*
for entry in /opt/router-panel/ /etc/init.d/router-panel /usr/libexec/rpcd/luci.router-panel /usr/share/luci/menu.d/luci-app-router-panel.json /usr/share/rpcd/acl.d/luci-app-router-panel.json /www/luci-static/resources/view/routerpanel/ /www/luci-static/resources/routerpanel/; do
    grep -qxF "$entry" /etc/sysupgrade.conf || echo "$entry" >> /etc/sysupgrade.conf
done
echo 'Panel: LuCI > Services > KedrTM'
'@
