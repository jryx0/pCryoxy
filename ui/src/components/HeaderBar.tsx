import { For, Show, createMemo, createSignal } from "solid-js";
import { themes, type ThemeId } from "../state/themes";
import { errorText } from "../api/errors";
import { apiClient, store } from "../state/store";
import { PHASE_LABEL } from "../utils/format";
import { CoreSettingsModal, type SettingsSection } from "./CoreSettingsModal";

export function HeaderBar() {
  const [settings, setSettings] = createSignal<SettingsSection | null>(null);
  const phase = createMemo(() => store.snapshot()?.runtime.phase ?? "stopped");
  let menu: HTMLDetailsElement | undefined;
  const currentTheme = () => themes.find((item) => item.id === store.theme())!;
  const palette = (id: ThemeId) => <span aria-hidden="true" class="palette" data-palette={id}><i/><i/><i/></span>;
  const changeRoute = async (id: string) => {
    const rulesets = store.routingRulesets();
    if (!rulesets || rulesets.activeRulesetId === id) return;
    const result = await apiClient.call("routing_rulesets_set", { ...rulesets, activeRulesetId: id });
    if (!result.ok) store.pushToast("error", errorText(result.error));
  };
  const command = async (name: "runtime_restart_core" | "node_traffic_reset" | "app_open_data_dir") => {
    const result = await apiClient.call(name, {});
    if (!result.ok) store.pushToast("error", errorText(result.error));
    else store.pushToast("success", name === "node_traffic_reset" ? "统计数据已清除。" : "操作已提交。");
  };
  return <header>
    <div class="header-bar">
      <div class="header-left">
        <strong>代理工作台</strong>
        <span class={`badge ${phase() === "ready" ? "badge-ok" : ""}`}>核心 · {PHASE_LABEL[phase()]}</span>
        <details class="settings-menu" ref={menu}>
          <summary class="btn btn-ghost">设置 ▾</summary>
          <div class="settings-menu-list" onClick={(event) => {
            if (event.target instanceof HTMLButtonElement && menu) menu.open = false;
          }}>
            <button type="button" onClick={() => setSettings("core")}>参数设置</button>
            <button type="button" onClick={() => { store.setActiveTab("routing"); }}>路由设置</button>
            <button type="button" onClick={() => setSettings("dns")}>DNS 设置</button>
            <button type="button" onClick={() => setSettings("tun")}>Tun 模式设置</button>
            <button type="button" onClick={() => void command("app_open_data_dir")}>打开存储所在位置</button>
            <button type="button" onClick={() => void command("node_traffic_reset")}>清除所有服务统计数据</button>
            <button type="button" onClick={() => setSettings("backup")}>备份和还原</button>
            <button type="button" onClick={() => window.close()}>退出或收起</button>
            <button type="button" onClick={() => void command("runtime_restart_core")}>重启服务</button>
            <button type="button" onClick={() => store.setNavMode(store.navMode() === "expanded" ? "icons" : store.navMode() === "icons" ? "hidden" : "expanded")}>切换导航宽度</button>
            <button type="button" onClick={() => store.setNavDock(store.navDock() === "left" ? "right" : "left")}>切换导航停靠位置</button>
          </div>
        </details>
      </div>
      <div class="header-right">
        <div class="segmented route-modes" role="group" aria-label="分流模式">
          <For each={store.routingRulesets()?.items} fallback={<span class="muted">规则集不可用</span>}>{(item) =>
            <button class="seg-btn" classList={{active: item.id === store.routingRulesets()?.activeRulesetId}}
              aria-pressed={item.id === store.routingRulesets()?.activeRulesetId} onClick={() => void changeRoute(item.id)}>{item.name}</button>}</For>
        </div>
        <details class="settings-menu theme-menu" onFocusOut={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) e.currentTarget.open = false;
        }} onKeyDown={(e) => { if (e.key === "Escape") { e.currentTarget.open = false; e.currentTarget.querySelector("summary")?.focus(); } }}>
          <summary class="btn">{palette(store.theme())} {currentTheme().name} ▾</summary>
          <div class="settings-menu-list theme-list"><strong>界面配色方案 (6 Themes)</strong>
            <For each={themes}>{(item) => <button aria-pressed={store.theme() === item.id} onClick={(e) => {
              store.setTheme(item.id); const details = e.currentTarget.closest("details"); if (details) { details.open = false; details.querySelector("summary")?.focus(); }
            }}>{palette(item.id)} <b>{item.name}</b> {item.en} <span class="badge">{item.tag}</span><small>{item.description}</small></button>}</For>
          </div>
        </details>
        <button class="btn btn-primary" disabled={!store.snapshot() || phase() === "starting" || phase() === "replaying"}
          onClick={() => void store.setRuntime(phase() === "ready" ? "stop" : "start", store.snapshot()?.runtime.connectionMode ?? "local_proxy")}>{phase() === "ready" ? "停止代理" : "启动代理"}</button>
      </div>
    </div>
    <Show when={store.driverBanner()}>{(banner) => <div class="alert alert-warn" role="alert">
      <span>{banner().driver.toUpperCase()} 通道不可用：{banner().detail}</span>
      <button type="button" class="btn btn-xs" onClick={() => void store.switchDriver("mock")}>切换沙盒</button>
    </div>}</Show>
    <Show when={store.snapshot()?.runtime.syncState === "disk_memory_diverged"}><div class="alert alert-danger" role="alert">磁盘配置与运行内存不一致，写操作已冻结。</div></Show>
    <Show when={settings()} keyed>{(section) => <CoreSettingsModal section={section} onClose={() => setSettings(null)} />}</Show>
  </header>;
}
