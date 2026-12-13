# pCryoxy 过程审核与整改子卡

审核依据为 2026-12-13《gpt-6.3-完整检查报告.md》（SHA-256 `dedaf0056b67ab8a28c61c2eb22b54d53c9268ac75b5f468dd27fbfef47fc7c6`）。保留原件。报告 §2 的 8656fbb 是旧快照，本轮从 Gitee main 48ed4d0 分别切分支。需求按 docs/01，主卡依赖按 docs/02。子卡不增加主卡分母。

**设计与终审由 Mac VS Code GPT-6.3-astra 负责。** 先签设计和文件清单，再按单卡送审。下表为候选分工，doing 仅代表已登记候选工作。未签设计、未核实共享认领或未取得目标端回执时禁止集成。记录设计决定、实施者、基座与提交、测试命令及失败项、独立终审意见和集成 SHA。变更提交需重审。设计方不代写实施代码，不以同名会话自签。

## 旧轮处置

PC-19a（含 R2）及 PC-18b-fix1 全部释放。a33be1b、5bd33e7、2efc399 只作取证，禁整枝合入。先核对最后一个提交是否仍在原设备，检查 portable.rs 查找 cores/xray 下固定版本的路径。PC-10、20 前置申请重新排队。旧会签、点验、委派均失效。停写回执须列设备、分支、末位、未提交范围和现场变化，禁止清理他人现场。

## 新轮子卡

依赖列为直接前置，可在原主卡交付前独立验收。R2 对应 PC-19a 的必要前置。报告中的 PC-14a-fix1、PC-18b-fix1 已占用，改用 ready、lock。WB 表示 WorkBuddy。

| 编号 | 级别 | 依赖 | 状态 | 主责 | 可改范围与验收 |
|---|---|---|---|---|---|
| PC-00c-audit | P0 | PC-00c | doing | Codex | docs/01、02、audit 及 check-cards。主卡计数、无环、引用和需求版本 |
| PC-15b-perf1 | P0 | PC-14a | todo | WB Flash | tests/perf 基线。固定核心、配置、负载、机器，交替测原生核心、48ed4d0、候选，留原始样本、失败率、P50/95/99、CPU、内存、吞吐，按报告 §7 分项比较 |
| PC-19a-R2 | P0 | PC-18b | todo | WB GLM-5.3 | Linux runtime-host 与 daemon-server 服务装配。真实双入口、桥就绪才 READY，重复采样不重启，冷启动与已有服务分别验证重试、重建、停机、清理失败及 8 秒截止 |
| PC-14a-ready | P0 | PC-14a | todo | WB GLM-5.3 | Windows host、relay 与系统代理。监听冲突不得接管，用户中途改值不得覆盖，验证失败恢复 |
| PC-09-fix1 | P0 | PC-09 | doing | Codex | engine-scheduler 的 health、scheduler。5 次成功样本试验，尖峰、平局、严格阈值、新鲜双轮、隔离与全失效 |
| PC-09-fix2 | P0 | PC-09-fix1 | todo | WB GLM-5.3 | scheduler、host、gateway 和 plugin-xray 探测。手动自动交错、16+节点、取消、换代、迟到样本不串槽，结果直接提交且不重建 |
| PC-18b-lock | P0 | PC-09-fix2 | todo | WB GLM-5.3 | tauri-app 与 daemon-server 调度。超时探测中查询、切换、停止，记录锁等待和尾延迟，失效结果丢弃 |
| PC-02-fix1 | P0 | PC-02 | todo | Antigravity | plugin-sdk 分类源、生成器及 UI 消费端。报告 §4.8 六处差异逐项核对，所有命令集合相等，生成零漂移 |
| PC-14a-perf1 | P0 | PC-14a-ready, PC-15b-perf1 | todo | WB GLM-5.3 | Windows relay 进程归因。限队列、测命中率与未知率、首字节和每秒新连接，日志不串流 |
| PC-15a-perf1 | P0 | PC-15a | doing | Codex | UI state 健康索引及测试。重排、缺失、重复、大批次。增量事件另经 PC-02 会签，验断序重同步、IPC 字节及渲染 |
| PC-21a-perf1 | P1 | PC-21a, PC-15b-perf1 | todo | WB GLM-5.2 | 日志存储与测试。三槽严格超限轮换，部分写、磁盘满、崩溃重开、停机冲刷与脱敏 |
| PC-00c-refactor1 | P1 | PC-19a-R2, PC-18b-lock, PC-14a-perf1 | todo | WB GLM-5.3 | runtime-host/host.rs、relay.rs 按状态、监听、恢复拆分，分步回归，无公开接口变化 |
| PC-00c-refactor2 | P1 | PC-00c-refactor1 | todo | WB GLM-5.2 | plugin-xray 配置转换。对比合法与拒绝语料，保留输入、权限、凭据和错误边界 |

## 执行与验收

1. 先录性能基线。调度器、UI、契约可隔离验证。共享 host/relay 由同一写者按 R2 → ready → fix2 → lock → 归因 → 拆分串行；每次重取已审基线。独立分支不叠加，禁止两个 WB 会话同时写相同文件。
2. WB DeepSeek v4.1 Flash 1017 批量整理测试夹具和复现记录，GLM-5.2 做差分回归，GLM-5.3 负责跨模块状态机。先用不限量模型。Step5 的 2500 积分全额预留，仅对可复现且有分歧的问题给最小样例，先核价并逐次记余额。Google AI Pro 按一批一交接，云端 Gemini 对照 §3 做 REQ 缺口和反例草稿，Antigravity 在已验收 Windows 端独占接力并跑平台门禁。云端须另获显式委派和白名单，不能自行认领。按实际回归质量调整分工。
3. REQ-01～14 交 PC-16b 固定核心互通矩阵，覆盖切换、全拒绝与显式直连。REQ-15～19 交 PC-12b/13b/12c 取证 Geo、升级及回滚。REQ-20～24 交 PC-15b/16a 核包体、预算、凭据导出及客户端禁用项。REQ-25 并入 03。
4. REQ-26～32 交 PC-10/19a/19b/20 验 SCM、systemd、桌面与无界面、权限及双通道鉴权。REQ-33～36 交 PC-21b/15b 验查询、清理和导出。PC-05/11/12c 补 Android 真机 VPN、protect、APK 回退。五张原 P1 保持原依赖。
5. PC-16a 按人类冻结的预算跑 CI，PC-16b 收三端硬件证据。适用的 P0 子卡未签不得签收对应平台。附环境、复现、预期/实际、改动、回归、未测项、统一门禁和区间 gitleaks。预算由所有者冻结，无 A/B/C 数据不得宣称两倍。终审不含部署授权。
