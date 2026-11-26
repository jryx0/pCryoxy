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

  & "$env:CARGO_HOME\bin\cargo.exe" build --workspace --release --locked --offline
  if ($LASTEXITCODE -ne 0) { throw "Windows build failed: $LASTEXITCODE" }
} finally {
  Pop-Location
}
