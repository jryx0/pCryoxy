$ErrorActionPreference = "Stop"

$agentTools = Join-Path $HOME ".agent-tools"
$env:CARGO_HOME = Join-Path $agentTools "runtimes\rust\cargo"
$env:RUSTUP_HOME = Join-Path $agentTools "runtimes\rust\rustup"
$env:JAVA_HOME = Join-Path $agentTools "runtimes\jdk-21"
$env:PATH = "$env:CARGO_HOME\bin;$env:JAVA_HOME\bin;$env:PATH"

Push-Location (Join-Path $PSScriptRoot "..")
try {
  if (Test-Path ".\node_modules\.bin\pnpm.cmd") {
    & ".\node_modules\.bin\pnpm.cmd" install --frozen-lockfile
  } else {
    corepack pnpm install --frozen-lockfile
  }
  if ($LASTEXITCODE -ne 0) { throw "pnpm install failed: $LASTEXITCODE" }
  & ".\node_modules\.bin\pnpm.cmd" build
  if ($LASTEXITCODE -ne 0) { throw "frontend build failed: $LASTEXITCODE" }
  & "$env:CARGO_HOME\bin\cargo.exe" build --workspace --release --locked
  if ($LASTEXITCODE -ne 0) { throw "Windows build failed: $LASTEXITCODE" }
} finally {
  Pop-Location
}
