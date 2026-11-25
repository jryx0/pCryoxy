<!-- global-rules-hook v3.0 -->
> **全局协同规范（最高优先级）**：本文件服从 `~/.agent-shared/global/rules.md` (v3.0)。
> - 单项目纯本地代码/测试（不写 `~/.agent-shared` / `~/.agent-tools`、不装依赖、不改卡、不部署、不推远端）可走 **T1.5**：先查 `~/.agent-shared/memory/suspended.md` 与 `memory/projects/pCryoxy.md` 确认未挂起且未被他人认领，遵守 `R1-R5`。
> - 涉及写共享仓/工具区、装依赖、认领/改卡、部署或 `git sync` 必须升 **T2**：读 `global/rules.md` 与所需 `global/spec/*.md`，执行 `bash ~/.agent-shared/env/startup-check.sh --project pCryoxy` 并在首个输出给出紧凑自检简报。
> - **不可豁免红线 `R1-R5`**：密钥不入 Git；禁全局/用户级装依赖；不与人类并行改配置、同步区删除交人类 UI；不改 `global/` 规范正文；不碰他人未提交改动。
<!-- /global-rules-hook -->

# 开工前必读顺序

0. **全局规范**：`~/.agent-shared/global/rules.md` (v3.0)——按顶部 `global-rules-hook` 判定档位（`T1.5` / `T2`），`T2` 时执行 `S8` 启动自检（`bash ~/.agent-shared/env/startup-check.sh --project pCryoxy`）；上下文已注入全局指令时按 `S0.1c` 无需重复加载。
1. 共享权威输入：`~/.agent-shared/handoff/2026-11-19-pCryoxy任务认领入口-zhn-tbxg2iah-win.md`。
2. 需求、蓝图、API Spec、实施任务卡 v1.0；不得修改四份共享权威文档。
3. `~/.agent-shared/memory/suspended.md`（全局挂起防撞表）与 `~/.agent-shared/memory/projects/pCryoxy.md` 中的认领状态与依赖审核。

## 项目边界

- 本仓独立于其他项目，不复制、不引用其代码、配置、凭据或构建产物。
- 每张实施卡只能修改卡面允许的文件；共享接口变更必须先取得契约所有者审核。
- 密钥、真实节点、个人配置、签名证书与本地工具链均不得入 Git。
- PC-00 只建立可复现基线；后续业务实现依赖对应任务卡审核通过。
- 不部署、不签发证书、不上传应用、不修改系统全局配置。
- 直接访问网址或下载失败时，尝试使用本机代理 http://127.0.0.1:10808。
