import { For, Show, createMemo } from "solid-js";
import type { ConnectionMode } from "../api/generated";
import { store } from "../state/store";
import { MODE_LABEL, PHASE_LABEL, SYNC_LABEL, formatBytes, formatRate } from "../utils/format";

const MODES: ReadonlyArray<ConnectionMode> = ["local_proxy", "system_proxy", "vpn"];

export function HeaderBar() {
  const runtime = createMemo(() => store.snapshot()?.runtime ?? null);
  const stamp = createMemo(() => store.snapshot()?.stamp ?? null);
  const phase = createMemo(() => runtime()?.phase ?? "stopped");
  const mode = createMemo(() => runtime()?.connectionMode ?? "system_proxy");
  const isTransitioning = createMemo(() => phase() === "starting" || phase() === "replaying");
  const isRunning = createMemo(() => phase() === "ready" || isTransitioning());

  const phaseDotClass = () => {
    switch (phase()) {
      case "ready":
        return "dot dot-ok";
      case "starting":
      case "replaying":
        return "dot dot-info";
      case "failed":
        return "dot dot-danger";
      default:
        return "dot";
    }
  };

  const modeHint = (m: ConnectionMode) => {
    const r = runtime();
    if (m === "vpn" && r?.platform === "windows") {
      return "Windows 平台 P0 暂不支持虚拟网卡模式（点击可验证能力拒绝提示）";
    }
    return `切换接管模式为${MODE_LABEL[m]}`;
  };

  const handleTogglePower = () => {
    const action = isRunning() ? "stop" : "start";
    void store.setRuntime(action, mode());
  };

  const handleSelectMode = (nextMode: ConnectionMode) => {
    if (nextMode === mode() && phase() === "ready") return;
    const action = phase() === "stopped" || phase() === "failed" ? "start" : "start";
    void store.setRuntime(action, nextMode);
  };

  return (
    <header>
      <div class="header-bar">
        <div class="header-left">
          <button
            type="button"
            class={`btn ${phase() === "ready" ? "btn-danger" : phase() === "failed" ? "btn-danger" : "btn-primary"}`}
            disabled={isTransitioning()}
            onClick={handleTogglePower}
          >
            <Show when={isTransitioning()} fallback={<span class={phaseDotClass()} />}>
              <span class="spinner" />
            </Show>
            <span>
              {phase() === "ready"
                ? "停止连接"
                : phase() === "starting"
                  ? "正在启动…"
                  : phase() === "replaying"
                    ? "状态重放中…"
                    : phase() === "failed"
                      ? "启动失败 · 重试"
                      : "启动连接"}
            </span>
          </button>

          <span class="badge">
            <span class={phaseDotClass()} />
            <span>{PHASE_LABEL[phase()]}</span>
          </span>

          <div class="segmented" role="group" aria-label="接管模式">
            <For each={MODES}>
              {(m) => {
                const unavailable = () => m === "vpn" && runtime()?.platform === "windows";
                return (
                  <button
                    type="button"
                    class={`seg-btn ${mode() === m ? "active" : ""}`}
                    title={modeHint(m)}
                    disabled={isTransitioning()}
                    onClick={() => handleSelectMode(m)}
                  >
                    {MODE_LABEL[m]}
                    <Show when={unavailable()}>
                      <span class="muted" style={{ "margin-left": "4px", "font-size": "10px" }}>
                        (不可用)
                      </span>
                    </Show>
                  </button>
                );
              }}
            </For>
          </div>
        </div>

        <div class="header-right">
          <div class="traffic-card" aria-label="实时流量统计">
            <div class="traffic-col">
              <span class="traffic-rate num">↑ {formatRate(store.uplinkRateBps())}</span>
              <span class="traffic-total num">累计 {formatBytes(store.uplinkTotal())}</span>
            </div>
            <div class="traffic-col">
              <span class="traffic-rate num">↓ {formatRate(store.downlinkRateBps())}</span>
              <span class="traffic-total num">累计 {formatBytes(store.downlinkTotal())}</span>
            </div>
          </div>

          <span class="badge num" title="当前配置修订号 (configRevision)">
            rev {stamp()?.configRevision ?? "0"}
          </span>
          <span class="badge num" title="运行实例代际 (epoch)">
            epoch {stamp()?.epoch ?? "—"}
          </span>
        </div>
      </div>

      <Show
        when={
          runtime()?.syncState !== "in_sync" ||
          store.driverBanner() !== null ||
          store.conflicts.length > 0
        }
      >
        <div class="banner-stack">
          <Show when={runtime() && runtime()!.syncState !== "in_sync"}>
            <div
              class={`alert ${runtime()!.syncState === "disk_memory_diverged" ? "alert-danger" : "alert-warn"}`}
              role="alert"
            >
              <div>
                <strong>{SYNC_LABEL[runtime()!.syncState]}</strong>
                <Show when={runtime()!.syncState === "disk_memory_diverged"}>
                  <span>：磁盘配置与运行内存不一致，写操作已冻结以防止配置漂移。</span>
                </Show>
              </div>
              <Show when={store.driverKind() === "mock"}>
                <button
                  type="button"
                  class="btn btn-sm"
                  onClick={() => void store.switchScenario("running")}
                >
                  恢复正常态示例
                </button>
              </Show>
            </div>
          </Show>

          <Show when={store.driverBanner()}>
            {(banner) => (
              <div class="alert alert-warn" role="alert">
                <span>
                  当前 <strong>{banner().driver.toUpperCase()}</strong> 后端通道未就绪（{banner().detail}）。
                </span>
                <div class="toolbar-group">
                  <button
                    type="button"
                    class="btn btn-sm btn-primary"
                    onClick={() => void store.switchDriver("mock")}
                  >
                    一键切回沙盒模式
                  </button>
                  <button type="button" class="btn btn-sm btn-ghost" onClick={store.clearDriverBanner}>
                    忽略
                  </button>
                </div>
              </div>
            )}
          </Show>

          <Show when={store.conflicts.length > 0}>
            <div class="alert alert-warn" role="status">
              <span>
                有 <strong>{store.conflicts.length}</strong> 项节点指纹冲突等待裁决。
              </span>
              <button
                type="button"
                class="btn btn-sm btn-primary"
                onClick={() => store.setConflictModalOpen(true)}
              >
                处理指纹冲突
              </button>
            </div>
          </Show>
        </div>
      </Show>
    </header>
  );
}
