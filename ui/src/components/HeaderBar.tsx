import { Show, createMemo, createSignal } from "solid-js";
import { errorText } from "../api/errors";
import { apiClient, store } from "../state/store";
import { PHASE_LABEL } from "../utils/format";
import { CoreSettingsModal, type SettingsSection } from "./CoreSettingsModal";

export function HeaderBar() {
  const [settings, setSettings] = createSignal<SettingsSection | null>(null);
  const phase = createMemo(() => store.snapshot()?.runtime.phase ?? "stopped");
  let menu: HTMLDetailsElement | undefined;
  const command = async (name: "runtime_restart_core" | "node_traffic_reset" | "app_open_data_dir") => {
    const result = await apiClient.call(name, {});
    if (!result.ok) store.pushToast("error", errorText(result.error));
    else store.pushToast("success", name === "node_traffic_reset" ? "统计数据已清除。" : "操作已提交。");
  };
  return <header>
    <div class="header-bar">
      <div class="header-left">
        <button type="button" class="btn btn-ghost" onClick={() => store.setActiveTab("nodes")}>配置项</button>
        <button type="button" class="btn btn-ghost" onClick={() => store.setActiveTab("subscriptions")}>订阅分组</button>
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
          </div>
        </details>
        <button type="button" class="btn btn-ghost" onClick={() => void command("runtime_restart_core")}>重启服务</button>
        <button type="button" class="btn btn-ghost" onClick={() => void store.setRuntime(phase() === "ready" ? "stop" : "start", store.snapshot()?.runtime.connectionMode ?? "local_proxy")}>{phase() === "ready" ? "停止" : "启动"}</button>
      </div>
      <div class="header-right">
        <span class="badge">{PHASE_LABEL[phase()]}</span>
        <button type="button" class="btn btn-ghost" onClick={store.toggleTheme}>主题</button>
        <button type="button" class="btn btn-ghost" title="切换展开、图标或隐藏导航栏"
          onClick={() => store.setNavMode(store.navMode() === "expanded" ? "icons" : store.navMode() === "icons" ? "hidden" : "expanded")}>导航</button>
        <button type="button" class="btn btn-ghost" title="切换导航栏停靠位置"
          onClick={() => store.setNavDock(store.navDock() === "left" ? "right" : "left")}>{store.navDock() === "left" ? "停靠右侧" : "停靠左侧"}</button>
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
