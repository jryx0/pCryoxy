# pCryoxy 过程审核与整改子卡

2026-12-14，G 已签署正式设计和文件边界。设计与独立终审由 Mac VS Code `#g-review`（GPT-6.3-astra xhigh）负责。实施、终审和集成分别留痕，签署只覆盖指定提交。新提交须重审，集成前核对最新主干并验证组合结果。认领及挂起状态查共享仓 `memory/projects/pCryoxy.md`、`memory/suspended.md`。

| 终审对象 | 签署与后续状态 |
|---|---|
| `2b6b635` | PC-00c-audit 退修。原作者 `#audit`，所有者授权 `#audit-repair` 续修同一分支，仍为 doing，待 G 重审。 |
| `558b37a` | PC-09-fix1 由 `#audit` 返修。完整自动轮与 Degraded 资格仍待验证，禁止与审计返修叠加。 |
| `60d5e50` | PC-15a-perf1 仅健康索引通过，独立集成已核实 Gitee main 在 12 月 14 日快进至该提交。小批开销交 PC-15b-events。 |

依据为共享仓 `handoff/notes/` 中 2026-12-14 的 `pCryoxy-G正式设计裁定`、`G正式任务矩阵`、`G三候选终审` 和 `G下一批派工单`（均以 `-hzh-mac-b.md` 结尾），以及 `handoff/2026-12-14-pCryoxy-PC15a-perf1健康索引集成完成-hzh-mac-b.md`。参阅[需求取证索引](01-需求总表.md)与[主卡](02-任务卡总表.md)。

## 写入边界

表内 H、D、T、S、X 分别指 `crates/` 下 runtime-host、daemon-server、tauri-app、engine-scheduler、plugin-xray 的 `src` 目录，U 指 `ui/src`。花括号列出并集，通配符只限本卡功能。仅可改卡面文件，入口只做本卡接线。测试限所列路径或内联。已结卡封存，缺文件或需扩展公共接口、依赖、锁时先取得批准。

- 生成链* 只含批准后自动生成的 `ui/src/api/generated.ts` 和 `crates/plugin-xray/proto.lock`。PC-02-fix1 只导出现有分类，锁仅刷新 `typescript.files` 三个摘要。
- 契约增量† 涉及 `crates/plugin-sdk/src/public_dto.rs`、`crates/plugin-sdk/examples/generate_types.rs` 与生成链。PC-15b-events 先交语义、可见性、兼容、降级、双端测试和精确差异，独立会签前禁止修改。
- 主责列标识实施分工，未认领项仅列建议或职责。相交文件由一人串行写入。先做 PC-14a-ready，再按直接前置安排调度接线、缩短持锁、Linux 装配、事件、日志和更新，最后评估拆分。读基线可前置，排队顺序不增加依赖。

## 整改子卡

整改汇总由 `node tools/check-cards.mjs` 校验。共 17 张 done 1 / doing 2 / todo 14 / blocked 0

与 41 张主卡合计 58 个节点。直接依赖用于合入和验收。PC-00b-mac1 仅支持开发机。P1 优化与拆分按实测收益决定。

| 编号 | 级别 | 依赖 | 状态 | 主责 | 可改范围与验收 |
|---|---|---|---|---|---|
| PC-00c-audit | P0 | PC-00c | doing | Mac Codex #audit-repair | `docs/{01-需求总表,02-任务卡总表,audit}.md、tools/check-cards.mjs`。核对需求、主卡与整改依赖，附内存变异负测，交独立终审。 |
| PC-00b-mac1 | P0 | PC-00b, PC-03 | todo | Mac Codex 独立会话 | `crates/secure-store/src/lib.rs`。仅处理非支持目标的 backend 分支，核实受支持三端行为不变。 |
| PC-15b-perf1 | P0 | PC-14a | todo | WorkBuddy Flash | `tests/perf/baseline/**`。留 A/B 样本和 C 复现入口，比较成功率、尾延迟和资源开销。 |
| PC-02-fix1 | P0 | PC-02 | todo | Antigravity | `crates/plugin-sdk/examples/generate_types.rs、ui/src/api/contract.ts、tests/contracts/command-flags.test.mjs、tools/update-ts-lock.mjs（仅 typescript.files）、生成链*`。对照 55 条命令，修六处日志属性缺口，验证两个集合、生成零漂移和拒绝路径。 |
| PC-18b-fix1 | P0 | PC-18b | todo | Windows 原作者 | `T/portable.rs`。只保全旧版。另获授权后验固定版本目录、旧路径拒绝及便携包。 |
| PC-09-fix1 | P0 | PC-09 | doing | Mac Codex #audit | `S/{health,scheduler}.rs`。验最近五次成功中位数、完整自动轮、降级资格与隔离恢复。 |
| PC-09-fix2 | P0 | PC-09-fix1 | todo | 调度接线 | `S/{health,scheduler,probe,lib}.rs、H/host.rs、D/{gateway,service}.rs、X/lib.rs`。验证生产路径的槽位租约、代次、统计及直接提交，不重复探测。 |
| PC-18b-lock | P0 | PC-09-fix2 | todo | 宿主并发 | `T/lib.rs、D/{gateway,service}.rs、H/host.rs`。慢探测期间测查询、切换、停止、持锁和取消时延。 |
| PC-14a-ready | P0 | PC-14a | todo | WorkBuddy GLM-5.3 | `H/{host,relay,system_proxy,recovery}.rs`。监听成套就绪后才接管，验证端口冲突、外部改值与失败回滚。 |
| PC-08a-linux1 | P0 | PC-08a | todo | WorkBuddy GLM-5.2 | `X/{supervisor,lib}.rs、contracts/core-lock.json（先批）、crates/plugin-xray/tests/linux_core.rs`。先核实物，锁先批，验证目标可执行文件、私有转换及真实控制。 |
| PC-19a-R2 | P0 | PC-18b, PC-08a-linux1, PC-14a-ready | todo | Linux 服务装配 | `H/{host,recovery,relay}.rs、D/{linux_runtime,service}.rs、crates/daemon-server/tests/{linux_abi_smoke,linux_ready}.rs、H/lib.rs`。新树验证常规业务、受限模式、冷启、恢复与停机。旧树禁动。 |
| PC-14a-perf1 | P0 | PC-14a-ready, PC-15b-perf1 | todo | 中继归因 | `H/relay.rs`。有界异步归因，测首字节与误配、未知率。 |
| PC-15a-perf1 | P0 | PC-15a | done | Mac Codex #audit | `U/state/{health-index,store}.ts、tests/contracts/health-index.test.mjs`。已合入，验证首项一致与线性读取。 |
| PC-15b-events | P0 | PC-15a-perf1, PC-02-fix1, PC-09-fix2, PC-15b-perf1 | todo | 增量事件 | `U/api/{events,client}.ts、U/state/store.ts、H/{events,host}.rs、U/state/health-index.ts、tests/contracts/events.test.mjs、契约增量†`。验证组刷新、分页、断序重同步和小批开销，协议变化另批。 |
| PC-21a-perf1 | P1 | PC-21a, PC-15b-perf1 | todo | 日志性能 | `H/log_store.rs`。实测瓶颈后再优化。正确性测试前移至 PC-21b。 |
| PC-00c-refactor1 | P1 | PC-19a-R2, PC-18b-lock, PC-14a-perf1, PC-21b, PC-12b, PC-13b, PC-15b-events | todo | 宿主拆分 | `H/{host,relay}.rs、H/{host,relay}/*.rs`。按职责提取私有模块，逐步对照失败路径与资源释放。 |
| PC-00c-refactor2 | P1 | PC-00c-refactor1 | todo | 配置拆分 | `X/{config,protocols}.rs`。对比合法与拒绝语料，保留输入、权限、凭据和错误边界。 |

## 验收重点

- **Linux**　宿主直接监管官方核心执行节点业务。受限桥只承担无业务节点的路由、DNS、系统出站或 ABI v2 验证。按模式检验核心控制面、全部内入口、外部监听和必需管理面，齐备才发布 READY。旧链可验且候选清理完毕才允许重试，损坏时按确认态重建，失败则拒绝。停机共用 8 秒截止。桌面与无桌面须各验真实节点，TUN 另行授权。
- **调度**　自动轮冻结代次与应探集合，跨批收齐唯一终态，手动、取消、失代和重复不推进轮次。当前可用时，同一挑战者须连续两次完整自动轮严格超过容差。仅轮询排除 Degraded。当前失效立即安全重选。验 17/33 节点跨批、手动插入、换代、取消和等界。REQ-07 取最近 30 次已完成探测，成功占比为可用率，成功 RTT 相邻绝对差均值为抖动，样本不足显示未知。
- **日志**　REQ-33 逐项核实重试链、DNS、连接、握手、首字节、总耗时、流量和最终出口。缺测标未知，持续缺来源保留未完成。运行与访问各三槽，完整行写后严格超过 10 MiB 才在下一条换槽。测等界、短写、满盘、崩溃恢复与冲刷。保持本地脱敏，来源 IP 默认不导出。
- **性能**　A 为同版官方核心，B 为 `48ed4d0`，C 为单项优化，主干变化另列相邻父对照。固定环境、负载、版本和配置，交替测量，失败计入分母。“两倍”仅指同成功率和资源预算下的受控成功新连接 CPS。PC-15b 实测后由所有者冻结预算。

## 检查与交付

从项目根运行 `node tools/check-cards.mjs`。脚本读取三份生效表，按完整卡号检查 36 个需求编号（25 并入 03）、主卡与整改卡身份、直接依赖、环和摘要。历史记录不参与统计。运行 `node tools/check-cards.mjs --self-test` 可在内存逐案验证错误输入被拒，原文件保持不变。

每次送审附角色、环境、父提交、候选 SHA、差异、实测命令和退出码、失败及未测项。按目标执行 `pwsh -NoProfile -File tools/check-all.ps1 -GitRange <base>..<head>` 或 `sh tools/check-all`，另验专项、生成与锁、区间 gitleaks。Mac 基线的 secure-store E0004 由 PC-00b-mac1 跟进。独立终审通过并核实远端集成后才结卡。硬件签收归对应载体与 PC-16b。

## 历史与旧轮处置

2026-12-13《gpt-6.3-完整检查报告.md》（SHA-256 `dedaf0056b67ab8a28c61c2eb22b54d53c9268ac75b5f468dd27fbfef47fc7c6`）取自 `8656fbb`，三候选从 `48ed4d0` 分别切出。原候选分工见 `2b6b635:docs/audit.md`，现行分工见上表。

旧轮 PC-19a（含 R2）及 PC-18b-fix1 已释放，`a33be1b`、`5bd33e7`、`2efc399` 保留现场，禁止自动重放。原会签、点验、委派和虚机许可不恢复。PC-10、PC-20 前置申请已退回。PC-18b-fix1 专指便携路径，持锁整改使用 PC-18b-lock，Windows 就绪整改使用 PC-14a-ready。
