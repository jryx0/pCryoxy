param(
  [string]$GitRange = ""
)

$ErrorActionPreference = "Stop"

$agentTools = Join-Path $HOME ".agent-tools"
if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $agentTools "runtimes\rust\cargo" }
if (-not $env:RUSTUP_HOME) { $env:RUSTUP_HOME = Join-Path $agentTools "runtimes\rust\rustup" }
if (-not $env:JAVA_HOME) { $env:JAVA_HOME = Join-Path $agentTools "runtimes\jdk-21" }
$env:RUSTUP_AUTO_INSTALL = "0"

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$localBin = Join-Path $repo "node_modules\.bin"
$agentBin = Join-Path $agentTools "bin"
$env:PATH = "$localBin;$env:CARGO_HOME\bin;$env:JAVA_HOME\bin;$agentBin;$env:PATH"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  $nodeCandidates = @(
    "C:\Program Files\nodejs",
    (Join-Path $agentTools "runtimes\node")
  )
  $wbNodes = Join-Path $HOME ".workbuddy\binaries\node\versions"
  if (Test-Path $wbNodes) {
    $latestWb = Get-ChildItem -Path $wbNodes -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($latestWb) { $nodeCandidates += $latestWb.FullName }
  }
  foreach ($dir in $nodeCandidates) {
    if (Test-Path (Join-Path $dir "node.exe")) {
      $env:PATH = "$dir;$env:PATH"
      break
    }
  }
}

function Stop-MissingFrontend([string]$Missing) {
  [Console]::Error.WriteLine("缺少本工作树的前端依赖：$Missing。先取得授权再执行 corepack pnpm install --frozen-lockfile --offline。若缺少 Node.js，也须先取得工具准备授权。")
  exit 1
}

$pnpmCmd = Join-Path $localBin "pnpm.cmd"
foreach ($tool in @("pnpm", "tsc", "vite")) {
  $dependency = "node_modules\.bin\$tool.cmd"
  if (-not (Test-Path -LiteralPath (Join-Path $repo $dependency) -PathType Leaf)) {
    Stop-MissingFrontend $dependency
  }
}
foreach ($package in @("pnpm", "typescript", "vite", "vite-plugin-solid", "solid-js")) {
  $dependency = "node_modules\$package\package.json"
  if (-not (Test-Path -LiteralPath (Join-Path $repo $dependency) -PathType Leaf)) {
    Stop-MissingFrontend $dependency
  }
}
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Stop-MissingFrontend "node" }

foreach ($required in @($env:CARGO_HOME, $env:RUSTUP_HOME)) {
  if (-not (Test-Path $required)) {
    throw "Required Rust toolchain directory missing: $required"
  }
}

$cargo = Join-Path $env:CARGO_HOME "bin\cargo.exe"

function Resolve-Protoc {
  if ($env:PROTOC -and (Test-Path $env:PROTOC)) { return (Resolve-Path $env:PROTOC).Path }
  $cmd = Get-Command protoc -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $defaultPath = Join-Path $agentTools "venvs\copilot\protoc-29.5-win64\bin\protoc.exe"
  if (Test-Path $defaultPath) { return $defaultPath }
  $found = Get-ChildItem -Path $agentTools -Filter "protoc.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($found) { return $found.FullName }
  throw "protoc executable not found (set PROTOC or install to ~/.agent-tools)"
}

function Resolve-Gitleaks {
  if ($env:GITLEAKS -and (Test-Path $env:GITLEAKS)) { return (Resolve-Path $env:GITLEAKS).Path }
  $defaultPath = Join-Path $agentBin "gitleaks.exe"
  if (Test-Path $defaultPath) { return $defaultPath }
  $cmd = Get-Command gitleaks -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  throw "gitleaks executable not found (set GITLEAKS or install to ~/.agent-tools/bin)"
}

Push-Location $repo
try {
  Write-Host "[1/7] Checking Rust formatting..."
  & $cargo fmt --all -- --check
  if ($LASTEXITCODE -ne 0) { throw "cargo fmt check failed: $LASTEXITCODE" }

  Write-Host "[2/7] Verifying generated TypeScript DTO contract (zero drift)..."
  & $cargo run --locked --offline -p plugin-sdk --example generate_types --features typescript -- --check ui/src/api/generated.ts
  if ($LASTEXITCODE -ne 0) { throw "TypeScript DTO drift check failed: $LASTEXITCODE" }

  Write-Host "[3/7] Running frontend typecheck (including tests/contracts) and Vite build..."
  & $pnpmCmd run build
  if ($LASTEXITCODE -ne 0) { throw "Frontend typecheck/build failed: $LASTEXITCODE" }

  Write-Host "[4/7] Running Clippy across workspace (all targets & features, locked offline)..."
  & $cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
  if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed: $LASTEXITCODE" }

  Write-Host "[5/7] Verifying protocol-parser decoupling & running workspace tests..."
  $parserDeps = & $cargo tree -p protocol-parser -e normal --locked --offline
  if ($LASTEXITCODE -ne 0) { throw "cargo tree check failed: $LASTEXITCODE" }
  if (($parserDeps -join "`n") -match "\bsecure-store\b") {
    throw "Boundary violation: protocol-parser normal dependencies still include secure-store"
  }
  & $cargo test --workspace --locked --offline
  if ($LASTEXITCODE -ne 0) { throw "cargo test failed: $LASTEXITCODE" }

  Write-Host "[6/7] Verifying Protobuf descriptor and RPC lock..."
  $protoc = Resolve-Protoc
  & node tools/check-proto.mjs $protoc
  if ($LASTEXITCODE -ne 0) { throw "check-proto.mjs failed: $LASTEXITCODE" }

  Write-Host "[7/7] Running Gitleaks secret scan..."
  $gitleaks = Resolve-Gitleaks
  & $gitleaks git --pre-commit --no-banner .
  if ($LASTEXITCODE -ne 0) { throw "gitleaks working-tree diff scan failed: $LASTEXITCODE" }
  & $gitleaks git --staged --no-banner .
  if ($LASTEXITCODE -ne 0) { throw "gitleaks staged scan failed: $LASTEXITCODE" }
  if ($GitRange) {
    & $gitleaks git --log-opts="$GitRange" --no-banner .
  } else {
    & $gitleaks git --no-banner .
  }
  if ($LASTEXITCODE -ne 0) { throw "gitleaks commit history scan failed: $LASTEXITCODE" }

  Write-Host "ALL CHECKS PASSED (exit 0)."
} finally {
  Pop-Location
}
