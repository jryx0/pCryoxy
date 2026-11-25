# PC-07 支持矩阵

固定核心：Xray 26.11.9，`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`，
二进制 SHA-256 `5517dabd65eb2ef3ae829584813b0bad26c88b3ec31a15efc12896d69b455e7d`。
所有核心实跑证据仅来自 Linux WSL；Windows、Android 的核心连接均未取证。
经桥 prepare 对节点协议一律拒绝（桥只接受 freedom/DNS/blackhole，见
`native/xray-bridge/restricted_profile.go:358-362`）；经桥连接无取证路径。
桥对系统出站及其 FinalMask 的验证与节点出站准入分别取证，不能推断节点可连接。

**依据**：G-01 方案甲（人类 11-25 11:33 裁定，见 `docs/01-需求总表.md` §2 裁定 G6）——
桥不承担节点出站生命周期，节点出站由宿主直连核心，不经桥。因此本矩阵「桥 prepare」
栏对节点协议记为**拒绝**是需求层的既定边界，不是缺口、不是待补项。

## 三维组合

各格表示**实际连接栏**，不是协议支持承诺。`U` 为未取证且缺该组合夹具；
`R` 为生成阶段拒绝，不表示缺夹具是唯一原因；`D` 为核心配置直接拒绝，
不表示已经做过本组合端到端测试。`P` 后缀指下表对应的核心直跑测试。
所有 `U` 的解析、生成和 `run -test` 逐组合均未取证，不能当作通过。
所有 `R` 的生成拒绝证据为 `native_protocols_reject_non_native_transport_options`、
`hysteria2_none_security_is_rejected`、`hysteria2_reality_security_is_rejected`、
`masque_requires_tls_and_rejects_finalmask`；并非经桥测试。
核心的 REALITY 限制见固定核心 `infra/conf/transport_internet.go:117-120`。
Hysteria2 与 MASQUE 强制传输为 `Native`（含 transport options），依据是核心
不消费 `TransportSettings` 中的 tcp 传输块（ws/xhttp/httpupgrade/grpc）：
`transport/internet/hysteria/dialer.go:327-376` 强制 `dest.Network=UDP`，
`transport/internet/masque/dialer.go:43` 同样强制 UDP。
`finalmask` 对象（FinalMask 与 quicParams）是两者的真实承载点，走 finalmask
而非 `TransportSettings`：见 hysteria `dialer.go:122-123`、masque
`dialer.go:52-73,84-92,163-166` 与 `hub.go:92,122,168`，P0 裁剪说明见下文。

| 协议 | 传输 | none | tls | reality |
|---|---|---|---|---|
| VLESS | raw | 核心直跑预验（V-R） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS | ws | 核心直跑预验（V-W） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VLESS | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VLESS | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS Vision | raw | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS Vision | ws | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VLESS Vision | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS Vision | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VLESS Vision | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS Encryption | raw | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS Encryption | ws | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VLESS Encryption | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VLESS Encryption | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VLESS Encryption | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VMess | raw | 核心直跑预验（M-R） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VMess | ws | 核心直跑预验（M-W） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VMess | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| VMess | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| VMess | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Trojan | raw | 核心直跑预验（T-R） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Trojan | ws | 核心直跑预验（T-W） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| Trojan | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Trojan | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| Trojan | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Shadowsocks | raw | 核心直跑预验（S-R） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Shadowsocks | ws | 核心直跑预验（S-W） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| Shadowsocks | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Shadowsocks | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| Shadowsocks | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Shadowsocks 2022 | raw | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Shadowsocks 2022 | ws | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| Shadowsocks 2022 | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Shadowsocks 2022 | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| Shadowsocks 2022 | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| Hysteria2 | raw | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| Hysteria2 | ws | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| Hysteria2 | xhttp | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| Hysteria2 | httpupgrade | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| Hysteria2 | grpc | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| Hysteria2 | native | 未通过／缺夹具（R） | 未通过／缺夹具（H） | 未通过／缺夹具（R） |
| WireGuard | raw | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| WireGuard | ws | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| WireGuard | xhttp | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| WireGuard | httpupgrade | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（D） |
| WireGuard | grpc | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| WireGuard | native | 未通过／缺夹具（U） | 未通过／缺夹具（U） | 未通过／缺夹具（U） |
| MASQUE | raw | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| MASQUE | ws | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| MASQUE | xhttp | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| MASQUE | httpupgrade | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| MASQUE | grpc | 未通过／缺夹具（R） | 未通过／缺夹具（R） | 未通过／缺夹具（R） |
| MASQUE | native | 未通过／缺夹具（R） | 未通过／缺夹具（U） | 未通过／缺夹具（R） |

### 栏位证据

| 格 | 解析 | 生成 | 核心 run -test | 桥 prepare | 实际连接 / 平台 |
|---|---|---|---|---|---|
| V-R / V-W | 未通过／缺夹具（本夹具手工 IR；未测对应链接） | 核心直跑预验 | 核心直跑预验 | 拒绝：unsupported outbound proxy type | 核心直跑预验：`vless_raw` / `vless_websocket`；Linux |
| M-R / M-W | 未通过／缺夹具（本夹具手工 IR；未测对应链接） | 核心直跑预验 | 核心直跑预验 | 拒绝：unsupported outbound proxy type | 核心直跑预验：`vmess_raw` / `vmess_websocket`；Linux |
| T-R / T-W | 未通过／缺夹具（本夹具手工 IR；未测对应链接） | 核心直跑预验 | 核心直跑预验 | 拒绝：unsupported outbound proxy type | 核心直跑预验：`trojan_raw` / `trojan_websocket`；Linux |
| S-R / S-W | 未通过／缺夹具（本夹具手工 IR；未测对应链接） | 核心直跑预验 | 核心直跑预验 | 拒绝：unsupported outbound proxy type | 核心直跑预验：`shadowsocks_raw` / `shadowsocks_websocket`，chacha20-poly1305；Linux |
| H | `hy2://` 有解析测试；该组合未逐项取证 | `hysteria2_tls_security_is_preserved` | 核心直跑预验（当前完整启动配置） | 拒绝：unsupported outbound proxy type | 未通过／缺夹具：原始生成配置使用内建 CA，不能信任临时证书；Linux |
| U | 未通过／缺夹具（该组合未逐项取证） | 未通过／缺夹具（该组合未逐项取证） | 未通过／缺夹具 | 节点出站：拒绝，unsupported outbound proxy type；其他组合：缺逐项 prepare 夹具 | 未通过／缺夹具；Linux、Windows、Android |
| R | 未通过／缺夹具（该组合未逐项取证） | 通过（拒绝，见上列测试） | 不适用：生成拒绝 | 不适用：生成阶段已拒绝，未到达桥 | 未通过／缺夹具（生成拒绝）；所有平台 |
| D | 未通过／缺夹具（该组合未逐项取证） | 未通过／缺夹具（该组合未逐项取证） | 未通过／缺夹具（核心明确拒绝） | 不适用：核心配置阶段拒绝 | 未通过／缺夹具；所有平台 |

`hysteria2_tls_with_fixture_trust_override` 是另行诊断：夹具在客户端生成配置
的 TLS 设置中加入 `useSystemCA=true` 并用临时公有证书配置该进程的
`SSL_CERT_FILE`，完成一个字节往返。这**不是原始生成配置**，不能填成 H 格通过。
证书私钥、协议凭据只存在内存和子进程 stdin，不持久化；临时公有证书在退出时删除。
其余八项不修改生成配置，服务端 freedom 仅放行回环 echo 端口；
`run -test` 与真实请求均在测试中分别执行。日志见
`~/.agent-tools/run/pc07/logs/local-interop-final.log`。
H 的完整启动配置 `~/.agent-tools/run/pc07/logs/hy-new-generated.json`
SHA-256 为 `bbf6f768f4cd15e1888d239837fac88e992bacc35cdf73433b8908f375a25db5`；
`xray run -c <该配置> -test` 退出 0，输出 `Configuration OK.`，日志为
`~/.agent-tools/run/pc07/logs/hy-new-core-test.log`。它只证明构造，不证明连接。
探测监听后释放端口再启动核心存在小概率端口竞争，失败会显式报错。

## 输入与限制

- `imports_supported_link_shapes_across_protocol_matrix` 覆盖 VLESS/ws/tls、
  VMess/ws/tls、Trojan/grpc/tls、Shadowsocks/raw 和 Hysteria2/native/tls
  的示例解析，不代表它们其他组合的连接结果。
- WireGuard、MASQUE：解析为**高级入口（待 PC-14/15）**；分享链接被
  `wireguard_and_masque_links_are_rejected_before_staging` 明确拒绝。
- FinalMask：**无输入入口**（高级入口待 PC-14/15），不得视为连接通过。
- MASQUE FinalMask：**P0 裁剪：内核支持，本版不开放**。核心
  `transport/internet/masque/dialer.go:52-73` 读取 quicParams、`:84-92`
  读取 `FinalMask.DialUDP`、`:163-166`（h2 分支）读取 `DialTCP`；
  `hub.go:92,122,168` 服务端同理，均为真实承载点。P0 不做 `usesHTTP2`
  （`:150-152`）分支判断，无法确定 tcp mask 是否可达，故整体裁剪。
  未开放：quicParams；UDP 的 UdpNoise、UdpMkcpAes128Gcm、UdpMkcpHeader、
  UdpMkcpOriginal、UdpSalamander、UdpSalamanderGecko、UdpSudoku；
  TCP 的 TcpFragment、TcpSudoku、TcpXmc。解禁条件：h2 分支判断落地，
  或人类单独批准 quicParams + udp mask 子集。
- Hysteria2 的 `final_mask = Some(vec![])` 生成 `finalmask` 中的空 `tcp`、`udp`
  数组，而非省略该键；核心 `transport/internet/memory_settings.go:57` 按长度判断，
  空数组不产生死字段。BBR 的 `quicParams` 仍在同一对象内。
- Hysteria2 的 parser 仍接受 `type=ws` 等通用传输输入，但生成侧拒绝；
  MASQUE 链接入口整体拒绝。MASQUE 手工 IR 的 path 保留：非空须以 `/` 开头、
  1–2048 ASCII 可见字节且不含 `#`；缺省省略，由核心决定默认值。
  节点详情未来显示「默认：/.well-known/masque/ip/*/*/」。
- `hy2` 的 `insecure=1`、VLESS/Trojan 的 `allowInsecure=1` 可在导入阶段
  接受，但生成阶段明确拒绝；`allow_insecure=false` 不输出 `allowInsecure`，
  不转换成证书固定。测试：`allow_insecure_is_rejected_without_rewriting`。
- MASQUE 非空 FinalMask 按 P0 裁剪并报 `masque-finalmask-unsupported`；none 和 reality 分别报
  `masque-none-security` 和 `masque-reality-unsupported`。None 由核心
  `proxy/masque/client.go:66-68` 明确拒绝；Reality 则先由
  `infra/conf/transport_internet.go:117-120` 限制传输而拒绝。
- WireGuard 尚未实现受控服务端密钥、地址和路由夹具；MASQUE 尚未实现受控
  CONNECT-IP 服务端和地址路由夹具。

## 其他能力

| 能力 | 解析 / 输入 | 生成 | 核心 run -test | 桥 prepare | 实际连接 / 平台 |
|---|---|---|---|---|---|
| sniffing route-only | 无输入入口（构建上下文） | 通过：`tun_inbound_is_platform_gated_and_requires_route_only_sniffing` | 未通过／缺夹具 | 通过：`TestValidateRestrictedProfileLoopbackSniffingRequirements` | 未通过／缺夹具；所有平台 |
| freedom 显式直连 | 无输入入口（路由 IR） | 通过：`system_outbounds_place_blackhole_before_freedom` | 未通过／缺夹具 | 通过：`TestValidateRestrictedProfileDefaultReject`、`TestDefaultRejectDoesNotDialUnmatchedDestination` | 未通过／缺夹具；所有平台 |
| 本地 DNS / DNS 出站 | 无输入入口（构建上下文） | 未通过／缺夹具（未逐项取证） | 未通过／缺夹具 | DNS 出站通过：`TestValidateRestrictedProfileAllowsLoopbackInboundsAndRouteOutbounds`；localhost DNS 未逐项取证 | 未通过／缺夹具；所有平台 |
| MASQUE FinalMask（含 quicParams） | P0 裁剪 | P0 裁剪 | P0 裁剪 | P0 裁剪 | P0 裁剪 |
| TCP fragment | 无输入入口 | 未通过／缺夹具（未逐项取证） | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileFragmentRanges` | 未通过／缺夹具；所有平台 |
| TCP sudoku | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| TCP xmc | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestPrepareProfileOutboundsDerivesXMCKeysWithoutMutatingInput`、`TestStartupAndTransactionOutboundPreparationAreEquivalent` | 未通过／缺夹具；所有平台 |
| UDP mkcp aes128gcm | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| UDP mkcp header | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| UDP mkcp original | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| UDP noise | 无输入入口 | 未通过／缺夹具（未逐项取证） | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| UDP salamander | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| UDP salamander Gecko | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| UDP sudoku | 无输入入口 | 未通过／缺夹具 | 未通过／缺夹具 | 通过（freedom 出站）：`TestValidateRestrictedProfileAllowsExplicitFinalMaskTypes` | 未通过／缺夹具；所有平台 |
| Windows TUN | 无输入入口 | 通过（拒绝）：`tun_inbound_is_platform_gated_and_requires_route_only_sniffing` | 不适用 | 拒绝：`TestRegisterRuntimeRejectsTUNInboundWithoutMutation` | 未通过／缺夹具；P0 Windows 使用系统代理 |

`待接口` 指未批准或未实施的 IR 契约；此版本相关 IR 已批准且已实施，不能将缺夹具写成待接口。

## 本轮验证

- Windows 原生 Git Bash，`cargo fmt --all --check`、`cargo clippy --workspace
  --all-targets --locked --offline -- -D warnings`、`cargo test --workspace --locked
  --offline` 均退出 0。测试为 107 passed、0 failed、13 ignored；本轮新增
  `hysteria2_final_mask_is_preserved`。其中 9 项为
  `local_interop`，需要显式指定固定核心并执行 ignored。另 4 项属于 secure-store：
  `concurrent_process_child` 由 `actual_cross_process_provisioning_and_commits_survive_test_cleanup`
  调用，`restart_child` 由 `actual_windows_large_secret_restart_hmac_and_staging`
  调用，`w5_write_own` 和 `w5_read_foreign` 仅用于 W5 跨账户测试。
- Linux WSL，`cargo fmt --all --check` 和 `cargo clippy --workspace --exclude
  pcryoxy-app --all-targets --locked --offline -- -D warnings` 均退出 0。
  `cargo test --workspace --exclude pcryoxy-app --locked --offline` 退出 101：
  在 Windows 挂载中 secure-store 3 个权限测试失败，其他已运行测试 90 passed、
  12 ignored；失败后未运行的目标不计入。将工作目录切到用户私有 ext4 目录，
  执行同一已构建的 secure-store 测试二进制，得到 4 passed、0 failed、3 ignored；不能
  把补充测试替代为原工作区命令通过。
- Windows 全工作区和 Linux 允许的工作区测试均包含 PC-06 parser 23 个测试；
  Linux 排除 `pcryoxy-app` 的原因是它引入 GTK/WebKit 系统依赖，按 `01c29be`
  不安装系统包。Windows 修正验证日志位于
  `~/.agent-tools/run/pc07/logs/correction-win-{fmt,clippy-verified,test}.log`；
  先前验证日志位于 `~/.agent-tools/run/pc07/logs/native-*`。
- 合并 PC-04c 后，Windows 原生全工作区 `cargo fmt --all --check`、
  `cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`
  均退出 0；测试 107 passed、0 failed、13 ignored，范围与忽略原因同上。
  日志为 `~/.agent-tools/run/pc07/logs/closeout-merged-win-{fmt,clippy,test}.log`。
- 桥侧使用固定核心重放 0001–0014（0011 用 `--unidiff-zero`），
  对隔离副本运行 Linux Go 受限 profile、出站、默认拒绝和未纳管 mask
  专项测试，均退出 0；Windows 原生 Go 的 TUN 拒绝测试退出 0。
  VLESS 拒绝另由隔离副本中的临时探针在 Linux 和 Windows 验证；其余节点
  协议的拒绝依据同一桥白名单源码，不代表逐协议运行过探针。
  日志为 `~/.agent-tools/run/pc07/logs/closeout-pc04c-linux-{profile,outbounds,default-reject,mask-reject}.log`
  与 `closeout-pc04c-windows-{tun,vless}.log`。这些验证不等于节点互通。
