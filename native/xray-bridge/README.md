# `native/xray-bridge` 构建与测试说明

> **重要提示**：请勿在本目录直接裸跑 `go build ./...` 或 `go test ./...`。

## 为什么裸运行 `go build` 会报 `missing go.sum entry`？

1. 本桥接模块依赖对固定上游 `XTLS/Xray-core v26.11.9`（`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`）按序重放 `../../upstream-patches/0001..0014` 补丁后生成的扩展视图 API（如 `RouteView`、`WithRouteSnapshot`、`PublishScopedGeo`、`RetainedRoutes`）。未打补丁的上游模块不包含这些符号。
2. 构建时通过 session-local `go mod edit -replace=github.com/xtls/xray-core=<补丁后源码目录>` 绑定本地受控源码。按 Go Module 机制，`replace` 到本地路径的模块在 `go.sum` 中不保留远端校验和条目（保留与 `replace` 互斥），因此原样 `go.sum` 配合 `-mod=readonly` 与本地 `replace` 即为预期的可复现构建形态。

## 标准复现与测试入口

1. **Linux 完整重放（含上游补丁单测、`-race`、C ABI v1/v2 冒烟及双缓存可复现归档核验）**：
   - 唯一权威脚本：`../../tests/integration/bridge/replay-linux.sh`
   - 补丁重放特例：`0011-explicit-geo-snapshot-release.patch` 必须使用 `git apply --unidiff-zero`，其余补丁使用标准 `git apply`。
2. **Windows 本地快速验证**：
   - 在临时隔离目录解压固定提交源码并按 `replay-linux.sh` 相同顺序重放 `0001..0014` 补丁；
   - 将本目录复制到临时工作目录后执行 `go mod edit -replace=github.com/xtls/xray-core=<临时补丁源码目录>`，再以 `GOPROXY=off GOSUMDB=off go test -mod=readonly ./...` 执行（切勿修改仓库内受跟踪的 `go.mod` / `go.sum`）。
