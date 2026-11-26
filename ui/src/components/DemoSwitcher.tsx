import { For, Show, createSignal } from "solid-js";
import type { DriverKind } from "../api/contract";
import { SCENARIOS } from "../api/mock/scenarios";
import { store } from "../state/store";

export function DemoSwitcher() {
  const [baseUrl, setBaseUrl] = createSignal(store.httpBase());

  const chooseDriver = (kind: DriverKind) => {
    void store.switchDriver(kind, kind === "http" ? baseUrl() : undefined);
  };

  return (
    <Show when={store.demoOpen()}>
      <div
        class="overlay-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="demo-switcher-title"
        onClick={(e) => {
          if (e.target === e.currentTarget) store.setDemoOpen(false);
        }}
      >
        <div class="modal-card modal-card-wide">
          <div class="modal-header">
            <h2 id="demo-switcher-title" class="modal-title">
              交互验收场景与传输通道切换器
            </h2>
            <button type="button" class="btn btn-sm btn-ghost" onClick={() => store.setDemoOpen(false)}>
              关闭
            </button>
          </div>

          <div class="modal-body">
            <div class="field-group">
              <span class="field-label">传输驱动通道（页面层零感知切换）</span>
              <div class="toolbar">
                <div class="segmented">
                  <button
                    type="button"
                    class={`seg-btn ${store.driverKind() === "mock" ? "active" : ""}`}
                    onClick={() => chooseDriver("mock")}
                  >
                    交互沙盒 Mock
                  </button>
                  <button
                    type="button"
                    class={`seg-btn ${store.driverKind() === "tauri" ? "active" : ""}`}
                    onClick={() => chooseDriver("tauri")}
                  >
                    Tauri IPC
                  </button>
                  <button
                    type="button"
                    class={`seg-btn ${store.driverKind() === "http" ? "active" : ""}`}
                    onClick={() => chooseDriver("http")}
                  >
                    HTTP / WebSocket
                  </button>
                </div>
                <Show when={store.driverKind() === "http"}>
                  <div class="toolbar-group" style={{ flex: 1 }}>
                    <input
                      class="input input-sm mono"
                      value={baseUrl()}
                      onInput={(e) => setBaseUrl(e.currentTarget.value)}
                      placeholder="http://127.0.0.1:8080"
                    />
                    <button type="button" class="btn btn-sm" onClick={() => chooseDriver("http")}>
                      重连
                    </button>
                  </div>
                </Show>
              </div>
            </div>

            <div class="field-group">
              <span class="field-label">一键切换验收场景（自动切回交互沙盒 Mock）</span>
              <div class="card-grid">
                <For each={SCENARIOS}>
                  {(s) => {
                    const active = () => store.driverKind() === "mock" && store.scenario() === s.id;
                    return (
                      <button
                        type="button"
                        class={`group-card ${active() ? "selected" : ""}`}
                        onClick={() => {
                          void store.switchScenario(s.id);
                          store.setDemoOpen(false);
                        }}
                      >
                        <div class="toolbar" style={{ width: "100%" }}>
                          <strong>{s.label}</strong>
                          <Show when={active()}>
                            <span class="badge badge-accent">当前</span>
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
          </div>

          <div class="modal-footer">
            <button type="button" class="btn" onClick={() => store.setDemoOpen(false)}>
              完成
            </button>
          </div>
        </div>
      </div>
    </Show>
  );
}
