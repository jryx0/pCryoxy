import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { Icon } from "./Icon";
import { themes, type ThemeId } from "../state/themes";
import { errorText } from "../api/errors";
import { apiClient, store } from "../state/store";
import { PHASE_LABEL } from "../utils/format";
import { CoreSettingsModal, type SettingsSection } from "./CoreSettingsModal";

export function HeaderBar() {
  const [settings, setSettings] = createSignal<SettingsSection | null>(null);
  const phase = createMemo(() => store.snapshot()?.runtime.phase ?? "stopped");
  let menu: HTMLDetailsElement | undefined;
  let themeMenu: HTMLDetailsElement | undefined;
  onMount(() => {
    const closeOutside = (event: PointerEvent) => {
      for (const panel of [menu, themeMenu]) {
        if (panel?.open && !event.composedPath().includes(panel)) panel.open = false;
      }
    };
    document.addEventListener("pointerdown", closeOutside, true);
    onCleanup(() => document.removeEventListener("pointerdown", closeOutside, true));
  });
  const runtime = () => store.snapshot()?.runtime;
  const tunActive = () => phase() === "ready" && runtime()?.connectionMode === "vpn";
  const tunUnavailable = () => !runtime() || runtime()?.platform === "windows" || phase() === "starting" || phase() === "replaying";
  const listener = createMemo(() => {
    if (!runtime()) return "状态未知";
    if (phase() !== "ready") return "未监听";
    const core = store.coreSettings();
    if (!core) return "端口未知";
    return `127.0.0.1:${core.primaryPort} SOCKS` + (core.secondaryEnabled ? ` · 127.0.0.1:${core.secondaryPort} ${core.secondaryProtocol.toUpperCase()}` : "");
  });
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
          <summary class="btn btn-ghost"><Icon name="settings"/>设置 ▾</summary>
          <div class="settings-menu-list" onClick={(event) => {
            if (event.target instanceof Element && event.target.closest("button") && menu) menu.open = false;
          }}>
            <button type="button" onClick={() => setSettings("core")}>参数设置</button>
            <button type="button" onClick={() => { store.setActiveTab("routing"); }}>路由设置</button>
            <button type="button" onClick={() => setSettings("dns")}>DNS 设置</button>
            <button type="button" onClick={() => setSettings("tun")}>Tun 模式设置</button>
            <button type="button" onClick={() => void command("app_open_data_dir")}>打开存储所在位置</button>
            <button type="button" onClick={() => void command("node_traffic_reset")}>清除所有服务统计数据</button>
            <button type="button" onClick={() => setSettings("backup")}>备份和还原</button>
            <button type="button" onClick={() => window.close()}>退出或收起</button>
            <button type="button" onClick={() => void command("runtime_restart_core")}><Icon name="refresh"/>重启服务</button>
            <button type="button" onClick={() => store.setNavMode(store.navMode() === "expanded" ? "icons" : store.navMode() === "icons" ? "hidden" : "expanded")}>切换导航宽度</button>
            <button type="button" onClick={() => store.setNavDock(store.navDock() === "left" ? "right" : "left")}>切换导航停靠位置</button>
          </div>
        </details>
      </div>
      <div class="header-right">
        <span class="listen-pill"><Icon name="port"/>本地: {listener()}</span>
        <button type="button" class="btn tun-pill" role="switch" aria-checked={tunActive()} disabled={tunUnavailable()}
          title={runtime()?.platform === "windows" ? "当前 Windows 宿主暂不支持 TUN 网卡模式" : "切换 VPN 网卡模式"}
          onClick={() => void store.setRuntime(tunActive() ? "stop" : "start", "vpn")}>
          <span aria-hidden="true" class="tun-indicator" />TUN 模式{runtime()?.platform === "windows" ? " · 暂不可用" : ""}
        </button>
        <div class="segmented route-modes" role="group" aria-label="分流模式">
          <For each={store.routingRulesets()?.items} fallback={<span class="muted">规则集不可用</span>}>{(item) =>
            <button class="seg-btn" classList={{active: item.id === store.routingRulesets()?.activeRulesetId}}
              aria-pressed={item.id === store.routingRulesets()?.activeRulesetId} onClick={() => void changeRoute(item.id)}>{item.name}</button>}</For>
        </div>
        <details class="settings-menu theme-menu" ref={themeMenu} onFocusOut={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) e.currentTarget.open = false;
        }} onKeyDown={(e) => { if (e.key === "Escape") { e.currentTarget.open = false; e.currentTarget.querySelector("summary")?.focus(); } }}>
          <summary class="btn"><Icon name="theme"/>{palette(store.theme())} {currentTheme().name} ▾</summary>
          <div class="settings-menu-list theme-list"><strong>界面配色方案 (6 Themes)</strong>
            <For each={themes}>{(item) => <button aria-pressed={store.theme() === item.id} onClick={(e) => {
              store.setTheme(item.id); const details = e.currentTarget.closest("details"); if (details) { details.open = false; details.querySelector("summary")?.focus(); }
            }}>{palette(item.id)} <b>{item.name}</b> {item.en} <span class="badge">{item.tag}</span><small>{item.description}</small></button>}</For>
          </div>
        </details>
        <button class="btn btn-primary" disabled={!store.snapshot() || phase() === "starting" || phase() === "replaying"}
          onClick={() => void store.setRuntime(phase() === "ready" ? "stop" : "start", store.snapshot()?.runtime.connectionMode ?? "local_proxy")}><Icon name="power"/>{phase() === "ready" ? "停止代理" : "启动代理"}</button>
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
