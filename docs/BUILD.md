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

## 统一门禁与本机夹具锁

从仓库根目录执行 `pwsh -NoProfile -File tools/check-all.ps1`（Windows）或 `sh tools/check-all`（跨平台入口）。两者在任何 Cargo 步骤之前检查当前工作树的本地前端依赖；缺失时非零退出，既不跳过构建，也不安装、下载或创建 `node_modules`。先取得授权，再在该工作树根目录执行 `corepack pnpm install --frozen-lockfile --offline`；验证下载数为 0 后，重跑统一门禁。

Windows `secure-store` 的 Credential Manager 测试在系统 API 返回的当前用户 LocalAppData 下共用 `pCryoxy-tests\pc03-native-fixture.lock`；工作树、进程、Cargo 输出目录和 `LOCALAPPDATA` 环境变量都不改变锁位置。各测试进程在首次访问本机夹具前取排他文件锁，持至进程退出，由操作系统释放。进程内仍可并行运行常规夹具；整前缀枚举和清理使用进程内写锁。跨进程测试的派生子进程由等待它的父进程持锁覆盖，不重复取锁；各参与进程依次创建及清理凭据，vault 提交仍并发。父测试发生 panic 并展开栈时，会先终止并等待尚未退出的并发子进程，再清理前缀。

锁路径及祖先拒绝重解析点，锁文件必须为普通单链接文件。不删除锁文件、不抢锁、无需管理员权限。此锁只协调测试夹具，不参与生产凭据读写；WSL/Linux 测试使用各自的文件夹具，不访问 Windows 凭据存储。切换前先等待旧版 Windows 测试退出，使用各工作树局部锁的旧版不参与新锁协调。

Windows 跨工作树锁探针（不访问凭据）：在两棵树各自编译后，直接运行各自的 `secure-store` 测试程序，参数为 `--exact tests::native_fixture_lock_probe --ignored --nocapture`。设置 `PC03_FIXTURE_LOCK_MODE=exclusive` 与 `PC03_FIXTURE_LOCK_SECONDS`（退出前持锁秒数），启动 A，看到 `acquire` 后启动 B；B 应停在 `wait`，直到 A 正常退出或被 `Stop-Process -Id <A 的 PID>` 结束才打印 `acquire`。`wait`、`acquire`、`exit` 是 Unix 纪元毫秒时间戳；`exit` 记录于进程退出前，文件锁不是在打印时释放。`local-shared` 模式验证两个线程可同时持有进程内读锁；`reject-path` 模式通过 `PC03_FIXTURE_LOCK_REJECT_ROOT` 指定私有测试目录，验证不安全路径被拒绝。

## Windows

### PC-12a locked Geo base (offline)

`contracts/geo-lock.json` pins the official Xray-rules-dat release
`20261129235146`: Lite GeoIP (`cn` aliases `in-cn`) and standard GeoSite.
The retired candidate `20261119000536` returned HTTP 404. The two original
gzip assets and their four upstream checksum files were independently checked;
the unpacked base is 9,884,603 bytes (previous bundled base: 10,711,545 bytes).
No binary assets are tracked in Git.

Prepare the approved cache `~/.agent-tools/cache/pCryoxy/geo-20261129235146/`
before building, or set `PCRYOXY_GEO_DIR` to a directory containing the verified
`geoip.dat` and `geosite.dat`. No build script downloads Geo or falls back to
unverified files next to the core. Missing files, wrong sizes/hashes, or an
inconsistent category inventory fail the build. All three scripts use the
same offline `core-updater` `geo_pack` verifier; without `PCRYOXY_GEO_DIR`, Linux
uses `${AGENT_TOOLS:-$HOME/.agent-tools}/cache/pCryoxy/geo-$tag`, reading the tag
from the lock. A missing/invalid base still fails with exit 30.
The independent data resources are copied beside the
Windows core and into `dist/linux-<target>/geo` and `dist/android/<abi>/geo`.

```powershell
cargo run -p core-updater --example geo_pack --locked --offline -- contracts/geo-lock.json $env:PCRYOXY_GEO_DIR
powershell -ExecutionPolicy Bypass -File tools/build-android.ps1 -LibrariesOnly
```

`-LibrariesOnly` builds both Android updater release libraries and checks/copies
the independent base pack, without Gradle, APK installation or VPN operations.
It does not prove APK resource integration or first-run VPN behavior (PC-11/12c).
Without this switch the existing APK pipeline still runs, with offline dependency
resolution. Windows/Linux scripts likewise require all existing build dependencies
already cached; a missing cache is an error, not permission to install tools.

The Geo engine requires an application-private data root (Windows ACL owned by
the caller), holds an OS writer lock, and stores only the two DATs in immutable
version directories. A runtime adapter must attest isolated full preflight,
publication receipts and rollback/recovery; the library does not pretend that
official Xray gRPC provides the restricted bridge's `ReloadGeo` contract.
Real Windows/Linux and Android adapters remain PC-12b/12c. DNS consumer Geo
references must be supplied alongside `ValidatedSnapshot`; unsupported attributes
or external DAT syntax fail explicitly. There is no scheduled Geo download.

Online `Source::Download { local_socks_port }` accepts only an explicit optional
loopback SOCKS5h port; ports 0 and 10808 are rejected. `None` is direct, without
implicit environment proxies; a proxy failure never falls back to direct.
Recovery revalidates the current snapshot and DNS references, then persists its
revision after runtime reconciliation. Verified retained immutable versions can
be reused for rollback/retry; applying the currently active version is rejected.

License scope is recorded separately: the official repository declares GPL-3.0;
GeoSite encoder/tools declare MIT, while underlying data comes from the source
inventories linked in the lock. Tool licenses do not relicense those datasets.
This remains the approved internal-use-only baseline. No external redistribution
approval is asserted; reopen L3 and preserve required notices before distribution.

Windows 主窗口的关闭按钮将窗口隐藏到系统托盘，不会停止代理。左击托盘图标恢复主界面；右键可切换代理或「彻底退出」。发行包验收请区分关闭和退出：前者应保持已有连接，后者应结束主进程、回收核心并恢复应用拥有的系统代理设置。

顶栏显示宿主已配置的本机连接端口与协议，不假定端口为 10808 或混合协议。Windows P0 宿主不支持 VPN 网卡模式，TUN 开关在该平台不可用；支持的平台通过现有运行时命令切换。

订阅管理区区分本地分组与远程订阅。远程订阅默认清除更新后已下线且未被策略组或自定义规则引用的节点，可关闭该选项保留旧节点；备注过滤不会删除仍存在于远端的节点。清理过程中若存在无法解析的行且无法安全判断旧节点是否下线，更新会失败而不会删除节点。删除唯一活动节点时会清空默认出口，默认代理流量回落到拒绝态。

节点分享链接可直接复制或批量导出，单节点也可显示二维码；不支持无损导出的配置会被跳过并提示数量。分享链接、二维码和剪贴板包含明文凭据，仅应分享给可信接收方。探针通过 SOCKS5h 将目标域名交由代理解析；REALITY 缺少指纹时默认使用 chrome，Vision 不叠加全局 Mux。

核心回退区域显示当前 Xray-core 版本。当前仅 Mock 提供可展示的历史版本列表；真实宿主未提供列表时显示空态，手动输入的 versionId 必须由用户确认属于 Xray-core。

桌面工作台的前端门禁为 `pnpm check`（从 `ui` 目录执行，复用根项目的 TypeScript 类型检查与 Vite 生产构建）。在 Mock 通道可验证六主题切换与刷新恢复、节点操作和日志过滤，无需启动本机代理。视觉检查同时覆盖窄窗下的表格横向滚动、键盘跳至主内容和筛选焦点，以及节点和策略组切换后的「活动出口」标识。真实宿主与生成契约仍由统一门禁检查。

```powershell
pwsh -File tools/build-windows.ps1
```

`dist/windows-x64/` 是自包含的绿色便携目录：

```text
dist/windows-x64/
├── pcryoxy.exe
├── cores/xray/v26.11.9/{xray.exe, geoip.dat, geosite.dat}
└── data/ # 首次运行创建
    ├── state.pointer.json, snapshots/ …
    ├── webview/ # WebView2 用户数据目录（在获取 data/ 写锁后初始化）
    └── logs/{runtime-1..3.log, access-1..3.jsonl, core-access.log}
```

宿主优先使用 `cores/xray/v26.11.9/xray.exe`，不存在时回退到 `pcryoxy.exe` 同级的 `xray.exe`（旧布局与测试夹具）；geo 资产从核心所在目录加载。数据目录优先为 exe 同级 `data/`；该位置不可写时回退到系统应用数据目录。首次运行时若 `data/` 不存在或为空（无业务状态文件）、而系统应用数据目录已有应用状态，迁移采用严格白名单，仅复制 `state.pointer.json`、`state.vault`、`config.db`（及 `-wal`/`-shm`）、`vault/`、`snapshots/` 与 `import-tickets/`，显式排除 `EBWebView/` 等浏览器缓存及历史日志；迁移过程先写入 `data/.migrating-<随机>` 暂存目录，校验通过后原子落位并最后提交 `state.pointer.json`，任一步骤失败均清理暂存目录、不留半截状态，旧目录保留不删除。主窗口在获取 `data/` 写锁后于 `setup` 中创建，并将 WebView2 用户数据目录固定到 `data/webview/`（不再写入 `%LOCALAPPDATA%`）。若数据目录获取或迁移失败，程序弹窗提示后以非零退出码退出，不保留无状态的空窗口。

运行时由宿主监听对外代理端口（主端口、启用的副端口和局域网端口），Xray 对应入站改绑到本机动态回环端口，宿主逐连接转发并记录全生命周期日志（发起进程、目标、命中出口、精确上下行字节、时长与状态）。内存保留最近 500 条供「连接明细」查询；`data/logs/access-1..3.jsonl` 经 1024 项有界队列异步写入，写盘失败只丢日志行而不阻塞转发。系统运行与访问日志各自使用 3 槽。单槽 10 MiB（10,485,760 字节）为软阈值，写完完整行严格超过后，下一条记录触发原子换槽。重启按槽头代次恢复，记录时间仍为 UTC，默认无启动过期清理。旧 `runtime.log` 独立迁移，访问日志先导入 `access.jsonl.1` 再导入 `access.jsonl`，全部目标核验后才清理源。日志不记录代理认证凭据。SOCKS5 UDP ASSOCIATE 成功后，宿主改用自有 UDP 套接字中转数据报，按（关联，目标）各记一条 `udp` 明细，字节数为去掉 SOCKS5 UDP 头后的载荷，空闲 60 秒或控制连接关闭即结束；控制连接本身不单独成条。命中出口取自 Xray 实际路由结果：Xray 把访问日志追加写入 `data/logs/core-access.log`，宿主按自身回环源端口关联到对应连接，再把出站标签翻译为节点/策略组名称（`直连`、`拒绝`）；连接结束后 1 秒内未收到对应行则如实记为 `unknown`，不做推断。`core-access.log` 仅作中转：读完且超过 64 KiB 即原位清空，启动和停止时也会清空；其中可能短暂出现 SOCKS 认证用户名，但不含密码。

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

2026-11-20 在上述 WSL 环境中，使用隔离安装的 Rust 1.100.0 与单次显式配置的 Zig 0.16.0 `cc` 包装器，实际执行 `./tools/build-linux` 成功，退出 0：

| 产物 | 大小（字节） | SHA-256 |
|---|---:|---|
| `target/x86_64-unknown-linux-gnu/release/libcore_ir.rlib` | 809112 | `8389d5fc5fc77435643eef2012eb216e3349a1cbee41491ec5be1d0141d4be52` |
| `target/x86_64-unknown-linux-gnu/release/libplugin_sdk.rlib` | 3443972 | `46bb3920f2263e62cdca35088c438b926401bb69d31b1f16dea9e3c44d7a9109` |

上述结果来自提交 `95e0efca6770f51b5f1d4e62599ccc042ac4e2f8`；本次使用的 Zig wrapper、工具链和缓存均不进入仓库或发布物。`Cargo.lock` 构建前后 SHA-256 均为 `3e698bce0b5a664426302483b12ffa09ec911bb52287d1b575dbb5ceba52c119`。两个输出都是 `ar` 格式的 Rust 库，而不是运行时 ELF。构建过程中另有 11 个仅用于构建的 ELF；逐个用 `readelf` 和 `ldd` 检查，动态依赖未发现 Tauri、GTK 或 WebKitGTK。该环境未安装系统 `cc`，因此本次通过临时 wrapper 提供 `cc`，而非变更全局或项目默认 linker；缺少 host `cc` 时构建入口返回 10。Linux 依赖树也未发现这些 GUI 依赖。项目的 `pcryoxy` 可执行目标依赖 Tauri，不纳入此无桌面构建。

构建只证明工具链、空壳与打包可复现；不代表代理互通、真机权限、TUN、DNS、升级或系统代理验收通过。

## PC-06 protocol-parser 跨平台离线构建

PC-06 的订阅网络下载由宿主负责；parser 只接收已下载并有大小上限的字节。因此 `protocol-parser` 不加入 `reqwest` TLS feature，也不选入 `rustls` provider、`aws-lc-sys`、`ring`、`quinn` 或 HTTP/3。若后续宿主重新引入 `aws-lc-sys`，必须另行依赖申请并为 Android 提供 NDK clang/CMake 环境、为 Linux 提供可编译 C 的编译器；Zig 方案必须把 Rust/cc-rs 的 `--target=x86_64-unknown-linux-gnu` 显式映射为 Zig 三元组 `x86_64-linux-gnu.<glibc>`，不能直接把 Rust target 传给 Zig。

P0 对常见 `wireguard://` 分享链接（含 `publickey`、`address`、`mtu`）显式拒绝；完整 WireGuard 分享链接支持留待 P1。

以下命令必须在锁文件不变时离线通过：

```powershell
cargo check -p protocol-parser --target x86_64-pc-windows-msvc --locked --offline
$env:CC_aarch64_linux_android = "$env:ANDROID_NDK_HOME\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android24-clang.cmd"
$env:AR_aarch64_linux_android = "$env:ANDROID_NDK_HOME\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-ar.exe"
cargo check -p protocol-parser --target aarch64-linux-android --locked --offline
```

Linux 使用隔离 Rust 1.100.0；若系统无 `cc`，只允许临时 `cc`/`ar` wrapper 指向已登记的 Zig 0.16.0：

```sh
cargo check -p protocol-parser --target x86_64-unknown-linux-gnu --locked --offline
```

`Cargo.lock` 当前仅新增 `protocol-parser` 工作区成员引用，外部包均来自既有锁或随既有 Tauri/secure-store 依赖已锁定；三平台检查不得通过联网隐式补齐缓存来代替 `--locked --offline` 结果。

## PC-18b 常驻 Daemon、瘦客户端与 Linux Runtime ABI v2 边界

### 1. 常驻 Daemon 启动与 `--core-dir`

- 无内核管理模式（`DaemonNoCore`，保持 `supportStatus: "planned"`）：
  ```powershell
  pcryoxy-daemon.exe --data-dir <isolated-data-dir>
  ```
- Windows 真实内核模式（`DaemonWithCore`，校验 `xray.exe` 签名/完整性及 Geo 标签并接管 `WindowsRegistryProxy`）：
  ```powershell
  pcryoxy-daemon.exe --data-dir <isolated-data-dir> --core-dir <dir-containing-xray-and-geo>
  ```
- 停机顺序固定为：先停止 IPC 与传输模块，通知后台探活/订阅周期循环退出并 `join`，再停止宿主与 `ConnectionRelay`，最后释放 `.writer.lock`。后台网络等待与确认弹窗等待期间均不持有网关/宿主锁。

### 2. 单写者锁仲裁与瘦客户端（关窗不断流）

- `pcryoxy` 桌面端启动时先校验目录重解析点与安全 ACL，再尝试获取 `<data_dir>\.writer.lock`：
  - 未被占用时进入 **Standalone** 模式（持有 `PortableLock`）；
  - 仅在真实锁占用（`WouldBlock`）时切换为 **Client** 模式，连接同数据根的已鉴权命名管道（校验服务端进程 PID/Session/User SID/Logon SID），不再重复写库或启动本地定时调度；权限错误、重解析点或 I/O 异常直接拒绝启动，不伪装为锁占用；
  - 平台锁边界（PC-18b 人类裁定方案 A 范围例外）：Windows 端通过目录与锁文件句柄省略 `FILE_SHARE_DELETE` 在持锁期阻止重命名/删除替换；Linux 端通过 `0700`/`0600` 归属权限与取锁期 `(st_dev, st_ino, nlink)` 校验防止跨用户干扰及链接替换，但 POSIX `unlink` 受父目录写权限控制，同 UID 外部进程在持锁期间主动删除 `.writer.lock` 路径不在本卡抵御范围内（实现自身永不删除锁文件或按 PID 抢占，后续需同步至 `docs/05`）；
  - 瘦客户端关闭窗口或彻底退出（`RunEvent::Exit`）仅断开本地事件流与客户端连接，不调用 `stop_public`，保持 daemon 代理连接不断流。
- **B1 / C18-2 延迟项**：瘦客户端模式下，文件导入/备份票据命令（`import_from_file`、`config_export_backup`、`config_import_backup`、`__pcryoxy_import_stage_file`、`__pcryoxy_backup_*`）与 IPC 凭据明文读取/替换命令统一返回 `unsupported_capability`（零孤儿票据、零假成功），留待后续独立授权路径。

### 3. 隔离人工测试目录要求

- 人工测试必须使用独立目录，且在首次启动 `pcryoxy.exe` 前预建空的 `<bundle>\data\` 目录，确保 `portable.rs` 不会触发 `%LOCALAPPDATA%` 旧配置迁移；验证完成后若需清理凭据，请使用 `cmdkey /list` 检查并仅删除本次测试目录对应的 `pCryoxy/v1/<hex-id>/master`。

### 4. Linux Runtime ABI v2（L1 边界）

- `daemon_server::linux_runtime` 实现了 `PC04ABI_v2_*` 四符号加载（匿名 `memfd_create` + `F_SEAL_WRITE|SHRINK|GROW|SEAL` 不可变密封 + 密封后全量 SHA-256 复算 + `/proc/self/fd/<n>` `dlopen`、不 `dlclose`）、`0700` 私有父目录/`0600` 控制 socket 与 32 字节一次性 ticket 生成；生产 `supportStatus` 仍保持 `planned`，真机特权与系统代理/TUN 验收由 `PC-19a` / `PC-10` 承接。
- 离线运行 Linux ABI v2 集成冒烟测试（`cargo test -p pcryoxy-daemon --test linux_abi_smoke -- --ignored`）须由调用方显式注入离线依赖环境变量，禁止硬编码本机路径或联网回退：
  ```sh
  PC18B_GO_BIN=<path-to-go> \
  PC18B_ZIG_BIN=<path-to-zig> \
  PC18B_XRAY_TARBALL=<path-to-offline-xray-676eaf66.tar.gz> \
  GOMODCACHE=<path-to-offline-gomodcache> \
  cargo test -p pcryoxy-daemon --test linux_abi_smoke -- --ignored --nocapture
  ```
