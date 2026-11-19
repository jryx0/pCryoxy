$ErrorActionPreference = "Stop"

$agentTools = Join-Path $HOME ".agent-tools"
$env:CARGO_HOME = Join-Path $agentTools "runtimes\rust\cargo"
$env:RUSTUP_HOME = Join-Path $agentTools "runtimes\rust\rustup"
$env:JAVA_HOME = Join-Path $agentTools "runtimes\jdk-21"
$env:ANDROID_HOME = Join-Path $agentTools "android-sdk"
$env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
$env:ANDROID_NDK_HOME = Join-Path $env:ANDROID_HOME "ndk\29.0.14206865"
$env:NDK_HOME = $env:ANDROID_NDK_HOME
$env:PATH = "$env:CARGO_HOME\bin;$env:JAVA_HOME\bin;$env:ANDROID_HOME\platform-tools;$env:PATH"

if ($env:HTTPS_PROXY) {
  $proxy = [Uri]$env:HTTPS_PROXY
  if ($proxy.Scheme -in @("http", "https")) {
    $env:GRADLE_OPTS = "-Dhttp.proxyHost=$($proxy.Host) -Dhttp.proxyPort=$($proxy.Port) -Dhttps.proxyHost=$($proxy.Host) -Dhttps.proxyPort=$($proxy.Port)"
  }
}

$repo = Join-Path $PSScriptRoot ".."
Push-Location $repo
try {
  if (Test-Path ".\node_modules\.bin\pnpm.cmd") {
    & ".\node_modules\.bin\pnpm.cmd" install --frozen-lockfile
  } else {
    corepack pnpm install --frozen-lockfile
  }
  if ($LASTEXITCODE -ne 0) { throw "pnpm install failed: $LASTEXITCODE" }

  Push-Location ".\crates\tauri-app"
  try {
    $targets = @(
      @{
        Tauri = "aarch64"
        Rust = "aarch64-linux-android"
        Abi = "arm64-v8a"
      },
      @{
        Tauri = "x86_64"
        Rust = "x86_64-linux-android"
        Abi = "x86_64"
      }
    )

    foreach ($target in $targets) {
      $output = & "..\..\node_modules\.bin\tauri.cmd" android build --apk --ci --target $target.Tauri --split-per-abi 2>&1
      $exitCode = $LASTEXITCODE
      $output

      $library = Join-Path $repo "target\$($target.Rust)\release\libpcryoxy_app.so"
      $symlinkBlocked = $exitCode -ne 0 -and
        (Test-Path $library) -and
        ($output -join "`n" -match "Creation symbolic link is not allowed")

      if ($exitCode -ne 0 -and -not $symlinkBlocked) {
        throw "Tauri Android build failed for $($target.Tauri): $exitCode"
      }

      $jniDir = Join-Path (Get-Location) "gen\android\app\src\main\jniLibs\$($target.Abi)"
      New-Item -ItemType Directory -Force -Path $jniDir | Out-Null
      Copy-Item $library (Join-Path $jniDir "libpcryoxy_app.so") -Force
    }
  } finally {
    Pop-Location
  }

  Push-Location ".\crates\tauri-app\gen\android"
  try {
    & ".\gradlew.bat" ":app:assembleArm64Release" ":app:assembleX86_64Release" `
      "-x" "rustBuildArm64Release" "-x" "rustBuildX86_64Release" --no-daemon
    if ($LASTEXITCODE -ne 0) { throw "Gradle Android build failed: $LASTEXITCODE" }
  } finally {
    Pop-Location
  }
} finally {
  Pop-Location
}
