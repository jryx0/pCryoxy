# pCryoxy PC-00 构建基线

## 固定输入

- 发行通道：Xray `stable`
- Rust：`1.100.0`（MSRV 与工具链）
- Go：`1.27.4`
- JDK：Temurin `21.0.13+9-LTS`
- Android Platform：`37.2`（compile/target API `37`）
- Android Build-Tools：`37.0.0`；Tauri/AGP 9.3.1 实际也会解析 `36.0.0`
- Android NDK：`29.0.14206865`
- Gradle：`9.6.1`
- Android Gradle Plugin / Kotlin：`9.3.1` / `2.2.10`
- Android 最低 API：`24`
- Android ABI：`arm64-v8a`、`x86_64`
- Windows：`x86_64-pc-windows-msvc`
- Xray：`v26.11.9` / `676eaf66f8f05d4d558ee7a74b4736623d3feeb9`

工具链从官方渠道安装到 `~/.agent-tools/`。仓库不提交工具二进制、凭据、签名证书或 Android 本地配置。

## Windows

```powershell
pwsh -File tools/build-windows.ps1
```

## Android

```powershell
pwsh -File tools/build-android.ps1
```

网络环境需要代理时，在同一 PowerShell 进程设置 `HTTPS_PROXY`/`HTTP_PROXY`；脚本仅把现有 HTTP(S) 代理映射给 Gradle，不写入仓库或系统配置。

Android 构建优先使用 Tauri CLI。若 Windows 未启用 Developer Mode，脚本只在已确认产生目标 `.so` 且错误明确为符号链接权限时，复制该产物到 gitignored 的 `jniLibs/` 并用仓库 Gradle Wrapper 完成 APK 打包；脚本不会修改系统 Developer Mode、权限或全局代理。

构建只证明工具链、空壳与打包可复现；不代表代理互通、真机权限、TUN、DNS、升级或系统代理验收通过。
