$ErrorActionPreference = "Stop"

$agentTools = Join-Path $HOME ".agent-tools"
if (-not $env:CARGO_HOME) { $env:CARGO_HOME = Join-Path $agentTools "runtimes\rust\cargo" }
if (-not $env:RUSTUP_HOME) { $env:RUSTUP_HOME = Join-Path $agentTools "runtimes\rust\rustup" }
if (-not $env:JAVA_HOME) { $env:JAVA_HOME = Join-Path $agentTools "runtimes\jdk-21" }
if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = Join-Path $agentTools "android-sdk" }
if (-not $env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT = $env:ANDROID_HOME }
if (-not $env:ANDROID_NDK_HOME) { $env:ANDROID_NDK_HOME = Join-Path $env:ANDROID_HOME "ndk\29.0.14206865" }
if (-not $env:NDK_HOME) { $env:NDK_HOME = $env:ANDROID_NDK_HOME }
$env:RUSTUP_AUTO_INSTALL = "0"

foreach ($required in @($env:CARGO_HOME, $env:RUSTUP_HOME, $env:JAVA_HOME, $env:ANDROID_HOME, $env:ANDROID_NDK_HOME)) {
  if (-not (Test-Path $required)) {
    throw "Required Android/Rust toolchain directory missing: $required"
  }
}

if ($env:HTTPS_PROXY) {
  $proxy = [Uri]$env:HTTPS_PROXY
  if ($proxy.Scheme -in @("http", "https")) {
    $env:GRADLE_OPTS = "-Dhttp.proxyHost=$($proxy.Host) -Dhttp.proxyPort=$($proxy.Port) -Dhttps.proxyHost=$($proxy.Host) -Dhttps.proxyPort=$($proxy.Port)"
  }
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$localBin = Join-Path $repo "node_modules\.bin"
$env:PATH = "$localBin;$env:CARGO_HOME\bin;$env:JAVA_HOME\bin;$env:ANDROID_HOME\platform-tools;$env:PATH"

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
      $output = & (Join-Path $localBin "tauri.cmd") android build --apk --ci --target $target.Tauri --split-per-abi 2>&1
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

  $apkBase = Join-Path $repo "crates\tauri-app\gen\android\app\build\outputs\apk"
  foreach ($pair in @(
    @{ Sub = "arm64"; Dist = "arm64-v8a" },
    @{ Sub = "x86_64"; Dist = "x86_64" }
  )) {
    $srcDir = Join-Path $apkBase "$($pair.Sub)\release"
    if (Test-Path $srcDir) {
      $distApkDir = Join-Path $repo "dist\android\$($pair.Dist)"
      New-Item -ItemType Directory -Force -Path $distApkDir | Out-Null
      Get-ChildItem -Path $srcDir -Filter "*.apk" -File | ForEach-Object {
        Copy-Item $_.FullName (Join-Path $distApkDir $_.Name) -Force
      }
      Write-Host "Clean Android $($pair.Dist) APK staged at: $distApkDir"
    }
  }
} finally {
  Pop-Location
}
