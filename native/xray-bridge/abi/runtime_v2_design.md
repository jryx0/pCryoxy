# PC-04 Runtime ABI v2 设计提案

状态：设计待 WorkBuddy 审核；本文件不是已冻结契约，当前不含运行时 ABI 实现。

## 1. 输入基线与只读核验

- PC-04 实施基线：`27d942badfa26afb2d0fb0b60009071881f035b9`
- PC-04 阶段 A 审核：`6e2e21566f48c0ddb60a377882eff39c8decd6f9`
- PC-18 运行时 ABI 阻塞裁定：`39461cae236a3779c6417794bf77c4cac7f3fc9f`
- 所有权裁定：`041c2dbe8f7bbdfbb2f333998a93bd4c3baa1f6e`

当前 `RegisterRuntime` 签名为：

```go
func RegisterRuntime(
    server grpc.ServiceRegistrar,
    config *core.Config,
    initial GeoRoot,
    authorize func(context.Context) bool,
) (*Runtime, func() error, error)
```

本分支内的调用方目前只有 bridge 集成测试；尚无真实 daemon 调用方。`grpc.ServiceRegistrar`、`context.Context`、Go callback、`core.Config`、`GeoRoot`、`Runtime` 和 Go `func() error` 都是 Go 类型，不能直接成为 Rust/C ABI 参数或返回值。ABI v1 的 `config_proto` 是 `proto.Marshal(*core.Config)` 得到的 protobuf bytes；ABI v2 沿用该输入表示，Go 侧先 `proto.Unmarshal` 到 Go-owned `core.Config`，再传入 `RegisterRuntime`。

`27d942b` 的 ABI v1 只导出版本查询与纯 `ValidateRestrictedProfile` 校验；没有 runtime handle、启动、状态、transport 或 close 能力。`RegisterRuntime` 先运行同一 `ValidateRestrictedProfile`，再做 Geo 文件预检、创建/启动 core、初始 Geo publish，最后注册 Control/Routing service。`Runtime.Close` 关闭 bridge 管理状态和保留的 RouteView；`RegisterRuntime` 返回的 Go stop 函数再关闭 Xray core。当前 `Runtime.QueryState` 是经认证的 gRPC API，包含 capabilities/outbound digest，不能直接当作 ABI 安全状态投影。

当前 Unix helper `ListenPrivateUnix` 要求当前服务 UID 拥有的 `0700` 目录，创建并核验 `0600` socket；`NewUnixPeerCredentials` 将 SO_PEERCRED 的 UID 放入 gRPC context，`UnixPeerUID` 供 Go authorization callback 使用。生产 ticket/UID policy 尚无真实 daemon 调用方，恒真 callback 只存在测试中。当前 `RegisterRuntime` 的若干失败路径会忽略 Geo/core close error，`RegisteredGeo.Close` 与 `Runtime.Close` 也不返回清理错误；实现前必须补齐 checked cleanup，不能把这些现状描述成已经证明无资源遗留。

## 2. 提案摘要与责任边界

**拟议方案：单次同步 runtime create/start。** Rust 调用方传入配置、Geo inventory、私有 socket 路径和授权策略；Go ABI 在同一调用中运行 prepare 与 `RegisterRuntime`，然后才创建 Unix socket、启动 gRPC Serve。只有全部步骤成功并进入 accept loop 后才返回可用 handle 与 `ready` 状态。这样不会把半启动 runtime 暴露给 Rust，也不需要跨 ABI 传递 listener、Go server 或 bind callback。

所有权明确如下：

| 资源/责任 | 所有者与行为 |
|---|---|
| 私有目录、socket 路径选择、服务身份、允许的管理 UID、ticket 生成与交付 | PC-18 Rust daemon；PC-18 创建服务 UID 所有、权限 `0700` 的父目录，并在 ABI create 失败或 close 后删除该目录。 |
| Unix socket 文件、listener FD、Go gRPC server、已注册服务 | PC-04 ABI；Go 在 `RegisterRuntime` 成功及初始 Geo publish 后调用现有 `ListenPrivateUnix(path)`，确认 socket 为 `0600`，并持有 listener 至 close。 |
| UID/ticket policy | PC-18 决定允许的客户端 UID、生成 256-bit per-runtime ticket，并向 ABI 传入 ticket 的 SHA-256 verifier；Go bridge 在每个 RPC 上用 Unix peer UID 与 authorization metadata 执行实际验证。 |
| Runtime、Xray core、Geo registry/leases、rollback points | PC-04 ABI handle 独占持有；ABI close 负责停止 gRPC、关闭 listener、释放 Runtime/Geo/rollback/core。 |
| 父目录清理 | PC-18 在 ABI create 失败后，或成功 close 后清理自己创建的空目录；Go 不递归删除或接管父目录。 |

该拆分复用现有 Go 私有 Unix socket 与 peer credential helper。PC-18 不把 Rust listener、Go interface 或 Go callback 传入 ABI；PC-04 不实现 Rust daemon、单写者、ticket 生成/分发或 daemon 重启策略。**本设计将实际 socket bind/accept 交给 Go ABI，PC-18拥有路径、目录和授权 policy；此所有权解释需 WorkBuddy 明确批准。**

## 3. ABI v2 C 契约草案

ABI v1 保持原样、继续只做纯 prepare。新运行时接口使用独立头文件 `pc04_runtime_v2.h`、固定宽度字段和新版本符号，不改变 PC-02 proto、DTO 或公共构建清单。

### 3.1 版本和符号

| 符号 | 草案签名语义 |
|---|---|
| `PC04ABI_v2_version` | 返回 `2`。 |
| `PC04ABI_v2_runtime_create_start` | 接收配置 bytes、Geo root/inventory、socket path、允许 UID、32-byte ticket SHA-256 verifier；成功时写出 opaque handle。同步运行到 `READY` 才返回。 |
| `PC04ABI_v2_runtime_status` | 以 handle 查询固定大小的安全状态投影。 |
| `PC04ABI_v2_runtime_close` | 停止并释放 handle 持有的全部 Go/Xray/transport 资源。 |

每个函数都先比较 `expected_abi_version`；不匹配时返回 `ABI_VERSION_MISMATCH`，不得先解引用其他参数。函数只接收 C caller-owned 的只读输入内存和 caller-owned 输出内存；Go 立即复制输入，不保存任何 C/Go 跨调用指针。长度使用 `uint32_t`，不使用依赖平台位数的 `size_t`。

输入上限沿用现有边界：`proto.Marshal(*core.Config)` 配置 bytes 16 MiB、Geo assets 2-4096 项、单路径及 ID 最多 4096 bytes、socket path 最多 4096 bytes。文本字段必须是合法 UTF-8、无 NUL；Geo inventory 继续由唯一 `ValidateRestrictedProfile` 校验。调用方必须提供有效、在调用期间可读/可写的内存；ABI 无法安全探测任意未映射/只读错误地址。

为避免 cgo `//export` 生成的可变指针声明与公开 const-correct C 头文件冲突，公开符号由小型 C shim 导出（公开输入参数为 `const`）；shim 调用另命名的内部 Go-export 函数。内部 Go-export 函数只读取并立即复制传入的 C 内存，不得修改或保存它。C shim 是 ABI glue，不包含 profile/资源逻辑。

### 3.2 Handle 与 status 布局

- handle 是值类型，不是指针：`{ uint64_t sequence; uint8_t authenticator[16]; }`。
- Go 为进程生成随机 HMAC key；单调 sequence 不重用，authenticator 为 HMAC-SHA256 截断 16 bytes。handle 不包含 Go pointer、对象地址或分配器内存。
- registry 保存活动 runtime；服务运行后异步失败时只保留无资源的失败状态，直到调用方查询/close。创建失败不颁发 handle。关闭后 sequence 可验证为已颁发但不再活动，因此重复 close 无需无界 tombstone 表；进程重启后旧 handle 因随机 key 改变而无效。
- `status` 输出固定大小 caller-owned struct：`struct_size`、phase enum、ready flag、safe error enum、epoch、revision、定长 `instance_id[129]`、`geo_version[129]`。ID 仅允许其受限 ASCII/UTF-8 值，不含完整路径。不会包含配置、credential/ref、ticket、Geo 路径/内容、outbound digest、Go pointer 或错误原文。
- `STARTING` 仅为内部状态；create/start 同步完成后，调用方首次可见状态为 `READY`。Serve 意外退出时转为 `FAILED`、`ready=false`，Go 先释放资源，再保留不含资源的安全失败状态供查询/close。

### 3.3 固定状态码

以下数值为待审核提案，必须在头文件中固定：

| 值 | 状态码 | 语义 |
|---:|---|---|
| 0 | `OK` | 操作成功。 |
| 1 | `ABI_VERSION_MISMATCH` | 版本不匹配，未读取其他参数。 |
| 2 | `INVALID_ARGUMENT` | NULL、越界长度、无效结构/UTF-8/路径或不合法输入。 |
| 3 | `PROFILE_REJECTED` | 受限 profile 被唯一校验函数拒绝。 |
| 4 | `GEO_PREFLIGHT_FAILED` | Geo inventory/文件预检失败。 |
| 5 | `CORE_CREATE_FAILED` | Xray core 创建失败。 |
| 6 | `CORE_START_FAILED` | Xray core 启动失败。 |
| 7 | `INITIAL_PUBLISH_FAILED` | 初始 Geo/RouteView publish 失败。 |
| 8 | `SERVICE_REGISTER_FAILED` | Go service registration 失败。 |
| 9 | `TRANSPORT_FAILED` | 私有 socket、peer credentials 或 gRPC Serve 启动失败。 |
| 10 | `INVALID_HANDLE` | 空 handle、伪造/未知 handle，或对已关闭 handle 查询 status。 |
| 11 | `ALREADY_CLOSED` | 合法已关闭 handle 的重复 close；终态 no-op，不视为资源错误。 |
| 12 | `BUSY` | 单 runtime slot 正在创建/关闭，或已有活动实例。 |
| 13 | `INTERNAL_ERROR` | panic 或未分类内部失败；不附带原始错误文本。 |

所有导出函数均在 Go 边界内 recover panic，不得让 panic 穿过 C ABI。版本匹配后，create 在验证输出指针有效后立即将 handle 清零；后续任何失败均保持零值。版本不匹配时不得解引用任何参数（包括输出指针），所以调用方必须先把输出 handle 初始化为零。不返回动态字符串或 Go 分配的内存。

## 4. 创建、transport、ready 与关闭时序

```text
ABI version / shape checks；复制 caller-owned 输入
  -> ValidateRestrictedProfile(config, initialGeo)
  -> 创建 Go 内部 grpc.Server 与 Go 内部 UID/ticket authorize closure
  -> RegisterRuntime(server, config, initialGeo, authorize)
       -> 再次调用同一 ValidateRestrictedProfile
       -> Geo asset preflight
       -> core.New
       -> x.Start
       -> initial Geo publish
       -> RegisterControlServer / Routing service registration
  -> ListenPrivateUnix(PC-18 提供的 socket path)
       -> 校验 service UID 与 0700 父目录
       -> 创建并核验 0600 Unix socket
  -> 启动 grpc.Server.Serve(listener) goroutine
  -> 确认 listener 已绑定，Serve goroutine 已进入调用且未立即退出
  -> 写入 handle/status ready 并返回 OK
```

因此 ABI 本身会先纯校验一次；`RegisterRuntime` 仍必须保留其二次校验，且不得复制第三套 profile 判断。Go 创建的 grpc.Server 与 Go authorize closure 只在 Go 内部存在。

- profile 拒绝：发生在 Geo 文件/lease、core、service 和 socket 创建前；返回 `PROFILE_REJECTED`，零 handle。
- Geo/core/start/publish/service 失败：释放已创建的 Geo/core/runtime/grpc 对象；尚未进入 transport 阶段，不创建 listener/socket；返回固定阶段码和零 handle。
- listener/Serve 失败：释放 listener、grpc server、Runtime、rollback points、Geo leases 与 Xray core；不置 ready，返回 `TRANSPORT_FAILED` 和零 handle。PC-18 删除自己创建的父目录。
- `ready=true` 只表示受限 profile/core/Geo/service 已准备好，socket 已绑定且 Serve 已启动；不表示已有客户端通过 UID/ticket 认证或生产 daemon 验收。
- 服务已 ready 后 Serve 异常退出：关闭 gRPC/listener 和 Runtime/core/Geo，phase 变为 `FAILED`，状态仅保留安全错误 enum；PC-18 观察状态并删除父目录。
- close：先原子切换 `CLOSING`，阻止新 ABI 操作；停止 gRPC 接收并取消 RPC；关闭 listener/unlink socket；调用 stop closure 释放 Runtime/Geo/rollback/core；置 `CLOSED`。PC-18 在 close 返回后删除父目录。
- 首次 close 返回 `OK`；并发或后续 close 等待首次清理完成，再返回 `ALREADY_CLOSED`。close 与 status 串行化；close 后 status 返回 `INVALID_HANDLE`。无效/空 handle 不关闭任何资源。
- Go create/start 是同步调用；同一进程只允许一个创建/运行中的 runtime，冲突调用返回 `BUSY`。Rust wrapper 仍负责单写者、启动/停止编排、重启恢复与目录清理。

### 4.1 UID 与 ticket

PC-18 生成随机 256-bit ticket，并负责安全分发；仅把 `SHA256(ticket)` 32-byte verifier 交给 Go ABI。Go 建立内部授权 closure，每个 RPC 必须同时满足：

1. `UnixPeerUID(ctx)` 存在且等于 PC-18 传入的明确允许 UID；
2. incoming `authorization` metadata 恰有一个值，且其 SHA-256 与 verifier 以 constant-time compare 相等。

Go 不生成、返回、记录或保留原始 ticket；错误码与 safe status 不含 ticket、UID以外的身份细节或 metadata。socket mode 仅作为文件系统访问边界，不替代 peer UID/ticket 检查。

### 4.2 Go 资源与 panic 清理

实现阶段需提供单一资源所有者，记录 grpc server、listener、Runtime、stop closure 与 Xray core 的获取顺序，并用一次性 close 路径逆序释放。`RegisterRuntime` 中任何 panic/失败也必须由其创建现场负责释放尚未返回的 Geo/core；ABI 最外层 recover 只作最后防线，不能代替内部 cleanup。当前 `RegisteredGeo.Close`、`Runtime.Close` 与 `RegisterRuntime` failure closure 需要可报告清理错误的内部路径；遇到某一资源清理失败时仍须继续尝试关闭其他资源，最终返回固定 `INTERNAL_ERROR`，不得静默吞错。若服务注册 panic，专用 grpc.Server 必须被丢弃/停止，不能复用或对外提供半注册服务。

Runtime 的 ABI 安全投影应由 PC-04 Go 方法直接从 instance 与当前 `RouteGeoState` 生成，不调用已认证的 gRPC `QueryState`，避免把 outbound digest/capabilities/错误原文带入 ABI。

## 5. ABI 生命周期测试计划

普通、race 与实际 C smoke 必须分别执行并记录退出码：

1. v2 version mismatch 在 NULL/不可解引用参数前返回。
2. 真实固定 Xray profile、Geo fixture 与 runtime 创建成功；C caller 可查询 `instance_id/READY/ready/epoch/revision/GeoVersion`。
3. 非法 profile 返回 `PROFILE_REJECTED`、handle 为零，且无 Geo lease、core、publish、service、socket/listener 残留；如 PC-18 预建父目录，由 Rust wrapper 删除并在集成测试中核对。
4. Geo 缺失/摘要失败返回固定 Geo 错误，无 core/service/lease/handle 残留。
5. core create/start、initial publish、service register 的可控失败注入逐项验证无资源泄漏与 ready。
6. transport 目录权限错误、socket 创建失败、Serve 启动失败返回 transport error，不留下 listener/socket/core/Geo；PC-18 清理其父目录。
7. create 失败时零 handle；零 handle、未知/篡改 handle 返回 `INVALID_HANDLE`。
8. status 输出扫描虚构敏感 sentinel：不含 config、secret/ref、ticket、绝对 Geo 路径、Geo 内容或原始错误。
9. 成功 close 后 core/service/listener/socket/Geo leases/rollback points 均关闭；父目录由 Rust wrapper 删除。
10. 同一 handle close 两次、并发 close、close/status 并发：只执行一次底层清理，状态转换符合契约。
11. 并发 create/start、已有 runtime 时 create、close 后新建及失败并发场景验证 `BUSY` 和无竞态。
12. 至少 8 个线程并发执行状态查询/并发调用；Go `-race` 无报告。
13. config/Geo/path 长度边界、NULL、空 slice、计数溢出和错误结构尺寸返回固定输入错误。
14. 任意非法地址不能由 Go 安全探测；以独立子进程/guard-page 测试记录调用方必须提供有效 C memory 的 precondition，不将进程级访问违规包装成成功回退。
15. C smoke 实际创建受控 Geo fixtures、调用 runtime create/start、查询状态、确认真实 0700/0600 Unix socket 已绑定且可连接，并 close 两次；这不是 Rust wrapper/生产 daemon 验收。
16. PC-18 获准接入后另做 Rust FFI smoke，实际从 Rust 调用同一 C ABI 完成 create/status/close；该测试不在 PC-04 文件范围内，未执行前不得声称 Rust smoke 通过。

测试需区分输入拒绝、Geo、core、publish、service、transport 阶段；用资源计数/显式关闭信号验证 lease/handle 回收，不以 `runtime.GC` 或对象不可达替代。若某内部阶段无法在不复制校验逻辑的前提下安全注入失败，应先说明限制并调整测试方案，不伪造该失败证据。

## 6. 文件范围

### 当前设计提交唯一新增文件

- `native/xray-bridge/abi/runtime_v2_design.md`

### 设计批准后预计由 PC-04 修改/新增

- 新增 `native/xray-bridge/abi/include/pc04_runtime_v2.h`
- 新增 `native/xray-bridge/abi/cmd/runtime_v2.go`（内部 Go-export 函数与 Go handle registry）
- 新增 `native/xray-bridge/abi/cmd/runtime_v2_shim.c`（公开 const-correct C ABI 符号）
- 修改 `native/xray-bridge/abi/README.md` 和 `tests/integration/bridge/replay-linux.sh`
- 视安全 status/cleanup 实际拆分，修改 `native/xray-bridge/runtime.go`、`geo_reload.go`，必要时新增 `runtime_abi_status.go`
- 新增 bridge ABI 普通/race 测试及 `tests/integration/bridge/pc04_runtime_abi_smoke.c`
- 新增独立 append-only handoff
- 不预期新增 Go module 依赖；若实现发现必须新增依赖或触及公共清单，先停工申请。

### 明确不修改

`PC-18` Rust daemon/worktree、根 `Cargo.toml`/`Cargo.lock`、`contracts/core-lock.json`、`tools/build-*`、CI/build matrix、公共发布清单、PC-02 proto/descriptor/生成物/DTO、`native/xray-bridge/go.mod`/`go.sum`。不引入 `SetAdmission`，不将 `RegisterRuntime` 直接暴露为 C 函数。

## 7. 待 WorkBuddy 明确批准的设计点

1. 是否批准“PC-18 拥有目录/路径与 UID/ticket policy；Go ABI 在 `RegisterRuntime` 成功后按该路径创建 0600 listener 并拥有 FD”的 transport ownership split。
2. 是否批准传 ticket SHA-256 verifier、由 Go 内部 callback 对每个 gRPC 请求做 UID + constant-time ticket 验证；Rust/C 不传 Go callback 或 Go interface。
3. 是否批准 create/start 同步返回 READY、失败时不颁发 handle；同进程限一个 runtime，close 对已关闭 handle 返回固定 `ALREADY_CLOSED`。
4. 是否接受无效 C 地址属于 caller contract violation、只能在隔离子进程验证，而不能承诺 ABI 返回普通错误码。
5. 是否批准 status 固定 struct 与 `Runtime` 内新增的最小安全投影方法，且不修改 PC-02 公共协议。

上述设计获审核通过前不新增运行时 C 符号、不修改 Go 实现、不开展 ABI 生命周期构建或测试，也不通知 PC-18 可开始真实 runtime 绑定。
