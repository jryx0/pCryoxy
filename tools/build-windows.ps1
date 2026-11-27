$ErrorActionPreference = "Stop"

$agentTools = Join-Path $HOME ".agent-tools"
if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $agentTools "runtimes\rust\cargo" }
if (-not $env:RUSTUP_HOME) { $env:RUSTUP_HOME = Join-Path $agentTools "runtimes\rust\rustup" }
if (-not $env:JAVA_HOME) { $env:JAVA_HOME = Join-Path $agentTools "runtimes\jdk-21" }
$env:RUSTUP_AUTO_INSTALL = "0"

foreach ($required in @($env:CARGO_HOME, $env:RUSTUP_HOME)) {
  if (-not (Test-Path $required)) {
    throw "Required Rust toolchain directory missing: $required"
  }
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$localBin = Join-Path $repo "node_modules\.bin"
$env:PATH = "$localBin;$env:CARGO_HOME\bin;$env:JAVA_HOME\bin;$env:PATH"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  $wbNodes = Join-Path $HOME ".workbuddy\binaries\node\versions"
  if (Test-Path $wbNodes) {
    $latestWb = Get-ChildItem -Path $wbNodes -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($latestWb -and (Test-Path (Join-Path $latestWb.FullName "node.exe"))) {
      $env:PATH = "$($latestWb.FullName);$env:PATH"
    }
  }
}

Push-Location $repo
try {
  $pnpmCmd = Join-Path $localBin "pnpm.cmd"
  if (Test-Path $pnpmCmd) {
    & $pnpmCmd install --frozen-lockfile --prefer-offline
  } else {
    corepack pnpm install --frozen-lockfile --prefer-offline
  }
  if ($LASTEXITCODE -ne 0) { throw "pnpm install failed: $LASTEXITCODE" }

  $pnpmCmd = Join-Path $localBin "pnpm.cmd"
  & $pnpmCmd build
  if ($LASTEXITCODE -ne 0) { throw "frontend build failed: $LASTEXITCODE" }

  & "$env:CARGO_HOME\bin\cargo.exe" build --workspace --release --features pcryoxy-app/custom-protocol --locked --offline
  if ($LASTEXITCODE -ne 0) { throw "Windows build failed: $LASTEXITCODE" }

  if (-not $env:PC07_XRAY_BIN) {
    throw "PC07_XRAY_BIN must name the verified fixed Xray Windows executable"
  }
  $xray = (Resolve-Path $env:PC07_XRAY_BIN).Path
  $lock = Get-Content (Join-Path $repo "contracts\core-lock.json") -Raw | ConvertFrom-Json
  $pin = $lock.assets | Where-Object {
    $_.platform -eq "windows" -and $_.architecture -eq "x86_64-msvc"
  } | Select-Object -First 1
  if (-not $pin -or -not $pin.executable) { throw "Windows executable pin missing" }
  $size = (Get-Item $xray).Length
  $hash = (Get-FileHash $xray -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($size -ne $pin.executable.size -or $hash -ne $pin.executable.sha256) {
    throw "Xray executable does not match contracts/core-lock.json"
  }
  $release = Join-Path $repo "target\release"
  Copy-Item $xray (Join-Path $release $pin.executable.path) -Force
  foreach ($asset in @("geoip.dat", "geosite.dat")) {
    $source = Join-Path (Split-Path $xray -Parent) $asset
    if (Test-Path $source) { Copy-Item $source (Join-Path $release $asset) -Force }
  }
  $distWin = Join-Path $repo "dist\windows-x64"
  New-Item -ItemType Directory -Force -Path $distWin | Out-Null
  Copy-Item (Join-Path $release "pcryoxy.exe") (Join-Path $distWin "pcryoxy.exe") -Force
  Copy-Item $xray (Join-Path $distWin $pin.executable.path) -Force
  foreach ($asset in @("geoip.dat", "geosite.dat")) {
    $source = Join-Path (Split-Path $xray -Parent) $asset
    if (Test-Path $source) { Copy-Item $source (Join-Path $distWin $asset) -Force }
  }
  Write-Host "Staged verified core beside pcryoxy.exe: xray.exe ($size bytes, $hash)"
  Write-Host "Clean Windows x64 portable package staged at: $distWin"
} finally {
  Pop-Location
}
