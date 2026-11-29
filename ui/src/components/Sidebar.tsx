import { For, Show, createMemo } from "solid-js";
import { store, type NavTab } from "../state/store";
import { Icon } from "./Icon";

interface NavItem {
  id: NavTab;
  label: string;
}

export const NAV_ITEMS: ReadonlyArray<NavItem> = [
  { id: "nodes", label: "节点管理" },
  { id: "subscriptions", label: "订阅管理" },
  { id: "groups", label: "策略组与探测" },
  { id: "routing", label: "分流规则" },
  { id: "settings", label: "系统设置" },
];

export function Sidebar() {
  const isolatedGroupCount = createMemo(
    () => store.groups.filter((g) => g.nodeIds.length > 0 && g.selectedNodeId === null).length,
  );
  const availableUpdates = createMemo(
    () => store.offers.filter((o) => o.compatible).length,
  );

  const driverLabel = () => {
    switch (store.driverKind()) {
      case "mock":
        return "交互沙盒 Mock";
      case "tauri":
        return "Tauri IPC";
      case "http":
        return "HTTP / WS";
    }
  };

  return (
    <aside class="sidebar" aria-label="主导航" hidden={store.navMode() === "hidden"}>
      <div class="sidebar-brand">
        <div class="brand-title">
          <span class="brand-mark">pC</span>
          <span class="sidebar-hide-narrow">pCryoxy</span>
        </div>
        <button type="button" class="btn btn-xs" aria-expanded={store.navMode() === "expanded"}
          aria-label={store.navMode() === "expanded" ? "收起导航" : "展开导航"}
          onClick={() => store.setNavMode(store.navMode() === "expanded" ? "icons" : "expanded")}>
          <Icon name={(store.navMode() === "expanded") === (store.navDock() === "left") ? "chevronLeft" : "chevronRight"} />
        </button>
      </div>

      <nav class="nav-list">
        <For each={NAV_ITEMS}>
          {(item) => {
            const isActive = () => store.activeTab() === item.id;
            return (
              <button
                type="button"
                class={`nav-item ${isActive() ? "active" : ""}`}
                title={item.label}
                aria-label={item.label}
                aria-current={isActive() ? "page" : undefined}
                onClick={() => store.setActiveTab(item.id)}
              >
                <span class="nav-item-label">
                  <Icon name={item.id}/>
                  <span class="sidebar-hide-narrow">{item.label}</span>
                </span>
                <span class="sidebar-hide-narrow">
                  <Show when={item.id === "nodes" && store.conflicts.length > 0}>
                    <span class="badge badge-warn">{store.conflicts.length} 冲突</span>
                  </Show>
                  <Show when={item.id === "nodes" && store.conflicts.length === 0}>
                    <span class="badge num">{store.nodes.length}</span>
                  </Show>
                  <Show when={item.id === "subscriptions"}>
                    <span class="badge num">{store.subscriptions.length}</span>
                  </Show>
                  <Show when={item.id === "groups" && isolatedGroupCount() > 0}>
                    <span class="badge badge-danger">{isolatedGroupCount()} 告警</span>
                  </Show>
                  <Show when={item.id === "groups" && !isolatedGroupCount()}><span class="badge num">{store.groups.length}</span></Show>
                  <Show when={item.id === "routing"}>
                    <span class="badge num">{store.rules.length}</span>
                  </Show>
                  <Show when={item.id === "settings"}>
                    <span class="badge badge-info">{availableUpdates()} 更新</span>
                  </Show>
                </span>
              </button>
            );
          }}
        </For>
      </nav>

      <div class="sidebar-footer">
        <button
          type="button"
          class="btn btn-sm"
          onClick={() => store.setDemoOpen(true)}
          title="切换交互验收场景与传输通道"
        >
          <span class="sidebar-hide-narrow">验收场景切换</span>
          <span class="badge badge-accent sidebar-hide-narrow">{store.driverKind().toUpperCase()}</span>
        </button>

        <div class="toolbar sidebar-hide-narrow" style={{ gap: "6px" }}>
          <span class="muted" style={{ "font-size": "11px" }}>
            {driverLabel()}
          </span>
          <span class="muted">Xray · {store.snapshot()?.runtime.coreVersion ?? "未就绪"}</span>
        </div>
      </div>
    </aside>
  );
}
