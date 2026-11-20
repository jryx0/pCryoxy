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

## Linux 无桌面基线

当前实测环境为 Ubuntu 24.04.4 LTS WSL2、x86_64、glibc 2.39；这不是最低支持版本的证明。目标为 `x86_64-unknown-linux-gnu`，最低发行版和 glibc 版本待实测确定。`supportStatus` 不得标为 `supported` 或 `ready`。

`contracts/core-lock.json` 锁定 Xray `v26.11.9` 的 `Xray-linux-64.zip` 官方来源、大小和 SHA-256。该资产于 2026-11-20 下载后本地复算一致；其 libc 兼容性尚未验证。桥当前只有协议定义，尚无可锁定的桥产物；桥实现和资产由 PC-04 提供，daemon 由 PC-18 提供。

`tools/build-linux` 使用 Rust 1.100.0 和已安装的 Linux target，以 `--locked --offline` release 构建现有 `core-ir`、`plugin-sdk` 库，并输出 `target/x86_64-unknown-linux-gnu/release/SHA256SUMS-pcryoxy-libraries`。脚本不安装工具或下载依赖；缺少工具或 target 返回 10，编译失败返回 20，产物校验失败返回 30。成功构建库不等于 daemon 或桥二进制、Linux 运行时及系统服务通过。

```sh
./tools/build-linux
```

当前 WSL 缺少 Linux Rust/Cargo 和 C 编译器，尚未实际运行 release 构建。已在 Windows 上使用 `cargo tree --locked --offline -p core-ir -p plugin-sdk --edges normal` 检查默认库依赖树，不含 Tauri、GTK 或 WebKitGTK；这是源码依赖审计，不是 Linux 产物的动态依赖检查。项目的 `pcryoxy` 可执行目标仍依赖 Tauri，不纳入此无桌面构建。

构建只证明工具链、空壳与打包可复现；不代表代理互通、真机权限、TUN、DNS、升级或系统代理验收通过。
