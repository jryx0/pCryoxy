import { Match, Switch } from "solid-js";
import { ConflictModal } from "./components/ConflictModal";
import { ConfirmModal } from "./components/ConfirmModal";
import { DemoSwitcher } from "./components/DemoSwitcher";
import { HeaderBar } from "./components/HeaderBar";
import { OperationBar } from "./components/OperationBar";
import { Sidebar } from "./components/Sidebar";
import { RuntimeLogPanel } from "./components/RuntimeLogPanel";
import { store } from "./state/store";
import { GroupsView } from "./views/GroupsView";
import { NodesView } from "./views/NodesView";
import { RoutingView } from "./views/RoutingView";
import { SubscriptionsView } from "./views/SubscriptionsView";
import { UpdatesSettingsView } from "./views/UpdatesSettingsView";

export function App() {
  return (
    <div class="app-shell">
      <HeaderBar />
      <div class={`workbench dock-${store.navDock()} nav-${store.navMode()}`}>
        <Sidebar />
        <div class="main-column">
        <main class="workspace">
          <Switch fallback={<NodesView />}>
            <Match when={store.activeTab() === "nodes"}>
              <NodesView />
            </Match>
            <Match when={store.activeTab() === "subscriptions"}>
              <SubscriptionsView />
            </Match>
            <Match when={store.activeTab() === "groups"}>
              <GroupsView />
            </Match>
            <Match when={store.activeTab() === "routing"}>
              <RoutingView />
            </Match>
            <Match when={store.activeTab() === "settings"}>
              <UpdatesSettingsView />
            </Match>
          </Switch>
        </main>
        <RuntimeLogPanel />
        </div>
      </div>
      <OperationBar />
      <ConflictModal />
      <DemoSwitcher />
      {/* ConfirmModal must render last: it can be opened from inside other overlays
          (e.g. ConflictModal "replace_confirmed") and shares their z-index. */}
      <ConfirmModal />
    </div>
  );
}
