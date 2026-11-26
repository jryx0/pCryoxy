<!-- global-rules-hook v3.0 -->
> **全局协同规范（最高优先级）**：本文件服从 `~/.agent-shared/global/rules.md` (v3.0)。
> - 单项目纯本地代码/测试（不写 `~/.agent-shared` / `~/.agent-tools`、不装依赖、不改卡、不部署、不推远端）可走 **T1.5**：先查 `~/.agent-shared/memory/suspended.md` 与 `memory/projects/pCryoxy.md` 确认未挂起且未被他人认领，遵守 `R1-R5`。
> - 涉及写共享仓/工具区、装依赖、认领/改卡、部署或 `git sync` 必须升 **T2**：读 `global/rules.md` 与所需 `global/spec/*.md`，执行 `bash ~/.agent-shared/env/startup-check.sh --project pCryoxy` 并在首个输出给出紧凑自检简报。
> - **不可豁免红线 `R1-R5`**：密钥不入 Git；禁全局/用户级装依赖；不与人类并行改配置、同步区删除交人类 UI；不改 `global/` 规范正文；不碰他人未提交改动。
<!-- /global-rules-hook -->

# 开工前必读顺序

0. **全局规范**：`~/.agent-shared/global/rules.md` (v3.0)——按顶部 `global-rules-hook` 判定档位（`T1.5` / `T2`），`T2` 时执行 `S8` 启动自检（`bash ~/.agent-shared/env/startup-check.sh --project pCryoxy`）；上下文已注入全局指令时按 `S0.1c` 无需重复加载。
1. **需求与架构权威正文**：`~/.agent-shared/handoff/` 下最新生效的《需求确认基线 v1.3》、工程蓝图（v0.3 + v0.4 增量）、API Spec（v1.2 + v1.3 增量）与任务卡重排交接；不得原位篡改共享仓历史权威正文。
2. **项目内当前索引与构建规范**：`docs/02-任务卡总表.md`（v2.0 M0～M5 拓扑与两级验收门禁）、`docs/01-需求总表.md`（含 G1～G6 裁定）、`docs/BUILD.md`。
3. **防撞与认领权威源**：`~/.agent-shared/memory/suspended.md`（全局挂起防撞表）与 `~/.agent-shared/memory/projects/pCryoxy.md` 中的最新认领状态与依赖审核记录。

## 项目边界与工程纪律

- **项目独立性**：本仓独立于其他项目，不复制、不引用其代码、配置、凭据或构建产物。
- **分支与主干集成纪律**：
  - **卡号即分支**：使用 `agent/<agent>/<card-id>` 分支开发；**禁止新建无编号临时专项**，确需拆分子任务统一按 `PC-XX-<子标识>` 在项目记忆登记后认领。
  - **短链快合**：单卡复审通过且本地统一门禁 `tools/check-all`（`.ps1` / 跨平台脚本）退出码为 `0` 后立即合入 `main`，**禁止堆积超过 2 层的串行孤岛分支**。
- **文件所有权与契约生成纪律**：
  - 每张实施卡只修改卡面允许的文件；新增第三方依赖、修改公共 `Cargo.toml/Cargo.lock`、`public_dto.rs`、`core_control.proto` 前须先取得对应契约/基线所有者或人类批准。
  - **严禁手改生成物**：修改公开 DTO、错误码或 Proto 后，必须通过源定义重新生成（如 `ui/src/api/generated.ts`、`proto.lock`）并通过零漂移检查。
- **安全、脱敏与编码底线**：
  - 密钥、真实节点、订阅 URL、个人配置、签名证书、构建产物与本地工具链均不得入 Git；提交前必须通过 `gitleaks` 区间扫描。
  - 内部领域类型（如 `core-ir::Node` / `SecretRef`）禁止泛用 `Debug` / `Serialize` 外泄；敏感输入与明文缓冲须使用 `zeroize` 作用域擦除；错误对外统一映射为固定 `ErrorCode`。
  - 源码、脚本与文档统一采用 **UTF-8（无 BOM）+ LF** 行尾。
- **操作与网络边界**：
  - 未经人类明确当次授权，不部署、不签发正式证书、不上传应用、不修改系统全局配置；构建与工具调用必须设置 `RUSTUP_AUTO_INSTALL=0` 防止静默下载工具链副本。
  - 网络访问优先读取 `HTTPS_PROXY` / `HTTP_PROXY` 环境变量；未显式配置且直连失败时，本机可回退尝试 `http://127.0.0.1:10808`（仅作下载/访问通道，不替代依赖审批）。
