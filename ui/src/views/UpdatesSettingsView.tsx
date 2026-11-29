import { For, Show, createMemo, createSignal } from "solid-js";
import type { DriverKind } from "../api/contract";
import { errorText } from "../api/errors";
import { SCENARIOS } from "../api/mock/scenarios";
import { store } from "../state/store";
import { PLATFORM_LABEL, SUPPORT_LABEL, SYNC_LABEL, formatBytes } from "../utils/format";
import { Icon } from "../components/Icon";

export function UpdatesSettingsView() {
  const [checking, setChecking] = createSignal<"core" | "geo" | null>(null);
  const [manualVersionId, setManualVersionId] = createSignal("");
  const [httpBaseInput, setHttpBaseInput] = createSignal(store.httpBase());

  const runtime = createMemo(() => store.snapshot()?.runtime ?? null);
  const stamp = createMemo(() => store.snapshot()?.stamp ?? null);
  // Only the mock exposes history; its core-* entries are Xray versions.
  const xrayHistory = createMemo(() => store.driverKind() === "mock"
    ? store.rollbackVersions().filter((version) => version.startsWith("core-"))
    : []);

  const runCheck = async (component: "core" | "geo") => {
    setChecking(component);
    await store.checkUpdates(component);
    setChecking(null);
  };

  const applyDriver = (kind: DriverKind) => {
    void store.switchDriver(kind, kind === "http" ? httpBaseInput() : undefined);
  };

  return (
    <section class="view-stack" aria-label="更新与系统设置">
      {/* System & independent versions */}
      <div class="panel view-stack">
        <div class="panel-header" style={{ "margin-bottom": 0 }}>
          <div>
            <h2 class="panel-title"><Icon name="settings"/>运行环境与独立组件版本</h2>
            <span class="muted" style={{ "font-size": "12px" }}>
              Core 核心、受限桥接与 Geo 规则库版本独立追踪与更新
            </span>
          </div>
          <Show when={runtime()}>
            {(rt) => (
              <span class={`badge ${rt().supportStatus === "supported" ? "badge-ok" : "badge-warn"}`}>
                {SUPPORT_LABEL[rt().supportStatus]}
              </span>
            )}
          </Show>
        </div>

        <Show when={runtime()}>
          {(rt) => (
            <div class="kv-grid">
              <div class="kv-cell">
                <div class="kv-key">平台 / 架构 / libc</div>
                <div class="kv-val mono">
                  {PLATFORM_LABEL[rt().platform]} / {rt().arch} / {rt().libc ?? "—"}
                </div>
              </div>
              <div class="kv-cell">
                <div class="kv-key">Core 核心版本</div>
                <div class="kv-val mono">{rt().coreVersion ?? "未安装"}</div>
              </div>
              <div class="kv-cell">
                <div class="kv-key">受限桥接版本 (bridge)</div>
                <div class="kv-val mono">{rt().bridgeVersion ?? "—"}</div>
              </div>
              <div class="kv-cell">
                <div class="kv-key">Geo 数据包版本（独立）</div>
                <div class="kv-val mono">{rt().geoVersion ?? "未安装"}</div>
              </div>
              <div class="kv-cell">
                <div class="kv-key">配置同步状态 (syncState)</div>
                <div class="kv-val">{SYNC_LABEL[rt().syncState]}</div>
              </div>
              <div class="kv-cell">
                <div class="kv-key">修订号 / 实例代际</div>
                <div class="kv-val num">
                  rev {stamp()?.configRevision ?? "0"} · epoch {stamp()?.epoch ?? "—"}
                </div>
              </div>
            </div>
          )}
        </Show>
      </div>

      {/* Updates Check & Offers */}
      <div class="panel view-stack">
        <div class="panel-header" style={{ "margin-bottom": 0 }}>
          <h2 class="panel-title"><Icon name="refresh" />Core 与 Geo 在线更新</h2>
          <div class="toolbar-group">
            <button
              type="button"
              class="btn btn-sm"
              disabled={checking() !== null}
              onClick={() => void runCheck("core")}
            >
              {checking() === "core" ? "检查中…" : "检查核心更新"}
            </button>
            <button
              type="button"
              class="btn btn-sm"
              disabled={checking() !== null}
              onClick={() => void runCheck("geo")}
            >
              {checking() === "geo" ? "检查中…" : "检查 Geo 数据更新"}
            </button>
          </div>
        </div>

        <Show
          when={store.offers.length > 0}
          fallback={
            <div class="empty-state">
              <span class="empty-mark"><Icon name="refresh" /></span>
              <strong>尚未拉取更新列表</strong>
              <span>点击上方按钮检查 Core 或 Geo 独立更新包。</span>
            </div>
          }
        >
          <div class="card-grid">
            <For each={store.offers}>
              {(offer) => (
                <div class="panel" style={{ background: "var(--bg-elevated)" }}>
                  <div class="toolbar" style={{ "margin-bottom": "8px" }}>
                    <span class="badge badge-accent">
                      {offer.component === "core" ? "CORE 核心" : "GEO 数据"}
                    </span>
                    <span class={`badge ${offer.compatible ? "badge-ok" : "badge-danger"}`}>
                      {offer.compatible ? "兼容当前平台" : "不兼容"}
                    </span>
                  </div>
                  <div style={{ "font-weight": 700, "font-size": "14px" }} class="mono">
                    v{offer.version}
                  </div>
                  <div class="muted mono" style={{ "font-size": "11px", margin: "4px 0 8px" }}>
                    {offer.platform} · {offer.abi} · 大小 {formatBytes(offer.downloadBytes)}
                    <Show when={offer.bridgeVersion}> · bridge {offer.bridgeVersion}</Show>
                  </div>
                  <Show when={offer.reasonCode}>
                    {(code) => (
                      <div class="alert alert-danger" style={{ "margin-bottom": "8px" }}>
                        <span>{errorText({ code: code(), field: null })}</span>
                      </div>
                    )}
                  </Show>
                  <button
                    type="button"
                    class="btn btn-sm btn-primary"
                    disabled={!offer.compatible}
                    onClick={() => void store.applyUpdate(offer)}
                  >
                    安装更新（需二次确认）
                  </button>
                </div>
              )}
            </For>
          </div>
        </Show>
      </div>

      {/* Core Rollback */}
      <div class="panel view-stack">
        <div class="panel-header" style={{ "margin-bottom": 0 }}>
          <div>
            <h2 class="panel-title">核心版本回退 (Core Rollback)</h2>
            <span class="muted" style={{ "font-size": "12px" }}>
              当前核心：Xray-core · {runtime()?.coreVersion ?? "未安装"}。回退需二次确认。
            </span>
          </div>
        </div>

        <Show when={xrayHistory().length > 0} fallback={<div class="empty-state">
          <strong>暂无可展示的 Xray-core 历史版本</strong>
          <span class="muted">{store.driverKind() === "mock" ? "当前沙盒没有可回退的 Xray-core 版本。" : "当前宿主未提供核心历史版本列表；请确认版本 ID 属于 Xray-core。"}</span>
        </div>}>
          <div class="toolbar-group">
            <For each={xrayHistory()}>
              {(ver) => (
                <button
                  type="button"
                  class="btn btn-sm btn-danger"
                  onClick={() => void store.rollbackCore(ver)}
                >
                  回退至 {ver}
                </button>
              )}
            </For>
          </div>
        </Show>

        <div class="toolbar-group">
          <input
            class="input input-sm mono"
            style={{ width: "240px" }}
            placeholder="指定 Xray-core 历史 versionId"
            aria-label="Xray-core 历史 versionId"
            value={manualVersionId()}
            onInput={(e) => setManualVersionId(e.currentTarget.value)}
          />
          <button
            type="button"
            class="btn btn-sm"
            disabled={!manualVersionId().trim()}
            onClick={() => void store.rollbackCore(manualVersionId().trim())}
          >
            回退 Xray-core
          </button>
        </div>
      </div>

      {/* Transport & Demo Scenario Controls */}
      <div class="panel view-stack">
        <div class="panel-header" style={{ "margin-bottom": 0 }}>
          <h2 class="panel-title">传输驱动与交互验收场景</h2>
        </div>

        <div class="toolbar">
          <div class="segmented">
            <button
              type="button"
              class={`seg-btn ${store.driverKind() === "mock" ? "active" : ""}`}
              onClick={() => applyDriver("mock")}
            >
              交互沙盒 Mock
            </button>
            <button
              type="button"
              class={`seg-btn ${store.driverKind() === "tauri" ? "active" : ""}`}
              onClick={() => applyDriver("tauri")}
            >
              Tauri IPC
            </button>
            <button
              type="button"
              class={`seg-btn ${store.driverKind() === "http" ? "active" : ""}`}
              onClick={() => applyDriver("http")}
            >
              HTTP / WebSocket
            </button>
          </div>

          <Show when={store.driverKind() === "http"}>
            <div class="toolbar-group" style={{ flex: 1 }}>
              <input
                class="input input-sm mono"
                value={httpBaseInput()}
                onInput={(e) => setHttpBaseInput(e.currentTarget.value)}
              />
              <button type="button" class="btn btn-sm" onClick={() => applyDriver("http")}>
                应用地址并重连
              </button>
            </div>
          </Show>
        </div>

        <div class="card-grid">
          <For each={SCENARIOS}>
            {(s) => {
              const active = () => store.driverKind() === "mock" && store.scenario() === s.id;
              return (
                <button
                  type="button"
                  class={`group-card ${active() ? "selected" : ""}`}
                  onClick={() => void store.switchScenario(s.id)}
                >
                  <div class="toolbar" style={{ width: "100%" }}>
                    <strong>{s.label}</strong>
                    <Show when={active()}>
                      <span class="badge badge-accent">激活</span>
                    </Show>
                  </div>
                  <span class="muted" style={{ "font-size": "12px" }}>
                    {s.hint}
                  </span>
                </button>
              );
            }}
          </For>
        </div>
      </div>
    </section>
  );
}
