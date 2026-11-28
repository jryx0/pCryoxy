import { For, Show, createMemo, createSignal } from "solid-js";
import { errorText } from "../api/errors";
import { apiClient } from "../state/store";
import type { OperationState } from "../api/generated";
import { store } from "../state/store";
import { OP_KIND_LABEL, OP_STATE_LABEL, PROTOCOL_LABEL, formatLatency, formatRate } from "../utils/format";

function opBadgeClass(state: OperationState): string {
  switch (state) {
    case "applied":
      return "badge badge-ok";
    case "running":
    case "queued":
      return "badge badge-info";
    case "awaiting_user":
    case "unknown":
    case "rolled_back":
      return "badge badge-warn";
    case "failed":
      return "badge badge-danger";
    default:
      return "badge";
  }
}

export function OperationBar() {
  const [expanded, setExpanded] = createSignal(false);

  const activeCount = createMemo(
    () => store.operations.filter((o) => o.state === "queued" || o.state === "running" || o.state === "awaiting_user").length,
  );
  const localPorts = createMemo(() => {
    const settings = store.coreSettings();
    if (!settings || store.snapshot()?.runtime.phase !== "ready") return [];
    return [settings.primaryPort, ...(settings.secondaryEnabled ? [settings.secondaryPort] : [])];
  });
  const lanPorts = createMemo(() => {
    const settings = store.coreSettings();
    if (!settings || store.snapshot()?.runtime.phase !== "ready") return [];
    return [
      ...(settings.allowLan ? [{ port: settings.primaryPort, auth: "无认证（主端口）" }] : []),
      ...(settings.lanPortEnabled ? [{ port: settings.lanPort, auth: settings.lanAuthEnabled ? "已启用认证" : "无认证" }] : []),
    ];
  });
  const activeNode = createMemo(() => {
    const target = store.activeTarget();
    if (!target) return undefined;
    const nodeId = target.kind === "node" ? target.nodeId : store.groups.find((group) => group.id === target.groupId)?.selectedNodeId;
    return store.nodes.find((node) => node.id === nodeId);
  });
  const activeName = createMemo(() => {
    const target = store.activeTarget();
    if (!target) return "未选择";
    if (target.kind === "node") {
      const node = activeNode();
      return node ? `[${PROTOCOL_LABEL[node.protocol]}] ${node.label}` : target.nodeId;
    }
    return `[PolicyGroup] ${store.groups.find((group) => group.id === target.groupId)?.label ?? target.groupId}`;
  });
  const locateActive = () => {
    const target = store.activeTarget();
    if (!target) return;
    store.setActiveTab("nodes");
    const id = target.kind === "node" ? target.nodeId : target.groupId;
    queueMicrotask(() => {
      const row = [...document.querySelectorAll<HTMLTableRowElement>("tr[data-target-kind]")].find((item) => item.dataset.targetKind === target.kind && item.dataset.targetId === id);
      if (!row) { store.pushToast("info", "活动出口未显示，请清除节点筛选条件。"); return; }
      row.scrollIntoView({ block: "nearest", inline: "nearest" });
      row.focus();
    });
  };
  const changeRuleset = async (id: string) => {
    const rulesets = store.routingRulesets();
    if (!rulesets) return;
    const result = await apiClient.call("routing_rulesets_set", { ...rulesets, activeRulesetId: id });
    if (!result.ok) store.pushToast("error", errorText(result.error));
  };

  return (
    <>
      <footer class="op-bar" aria-label="后台操作状态栏">
        <div class="status-controls">
          <span title={localPorts().map((port) => `127.0.0.1:${port}`).join("\n") || "当前无本地监听"}>本地: {localPorts().join(" / ") || "关闭"}</span>
          <span title={[...lanPorts().map(({ port, auth }) => `0.0.0.0:${port}（${auth}）`), "本机局域网 IPv4 列表：等待契约提供"].join("\n")}>局域网: {lanPorts().length ? `开启 ${lanPorts().map(({ port }) => port).join(" / ")}` : "关闭"}</span>
          <label><input type="checkbox" checked={store.snapshot()?.runtime.connectionMode === "vpn" && store.snapshot()?.runtime.phase === "ready"} onChange={(e) => {
            const requested = e.currentTarget.checked;
            e.currentTarget.checked = !requested;
            if (requested && store.snapshot()?.runtime.platform === "windows") {
              store.pushToast("info", "Windows 暂不支持 Tun 模式。");
            } else {
              void store.setRuntime(requested ? "start" : "stop", "vpn");
            }
          }} /> 启用 Tun</label>
          <select class="select select-sm" aria-label="系统代理模式" value={store.snapshot()?.runtime.phase === "ready" ? store.snapshot()?.runtime.connectionMode : "stop"} onChange={(e) => {
            const value = e.currentTarget.value;
            const runtime = store.snapshot()?.runtime;
            e.currentTarget.value = runtime?.phase === "ready" ? runtime.connectionMode : "stop";
            if (value === "stop") void store.setRuntime("stop", store.snapshot()?.runtime.connectionMode ?? "local_proxy");
            else if (value === "local_proxy" || value === "system_proxy") void store.setRuntime("start", value);
          }}>
            <option value="local_proxy">不改变系统代理</option>
            <option value="system_proxy">自动配置系统代理</option>
            <option value="stop">清除系统代理</option>
            <option value="vpn" disabled>Tun 模式运行中</option>
          </select>
          <select class="select select-sm" aria-label="活动路由规则集" value={store.routingRulesets()?.activeRulesetId ?? ""} onChange={(e) => {
            const value = e.currentTarget.value;
            e.currentTarget.value = store.routingRulesets()?.activeRulesetId ?? "";
            void changeRuleset(value);
          }}>
            <Show when={!store.routingRulesets()}><option value="">规则集不可用</option></Show>
            <For each={store.routingRulesets()?.items ?? []}>{(item) => <option value={item.id}>{item.name}</option>}</For>
          </select>
          <button type="button" class="btn btn-xs btn-ghost" title="当前活动主代理" disabled={!store.activeTarget()} onClick={locateActive}>[活动] {activeName()}</button>
          <span>延迟 {formatLatency(activeNode()?.latencyMs ?? null)}</span>
          <span class="num">↑ {formatRate(store.uplinkRateBps())} ↓ {formatRate(store.downlinkRateBps())}</span>
        </div>
        <button type="button" class="btn btn-xs btn-ghost" onClick={() => setExpanded((v) => !v)}>
          操作 ({activeCount()})
        </button>
        <Show when={expanded()}>
          <div class="op-popover" role="region" aria-label="操作历史">
            <div class="toolbar">
              <strong>近期异步操作</strong>
              <button type="button" class="btn btn-xs btn-ghost" onClick={() => setExpanded(false)}>
                关闭
              </button>
            </div>
            <Show when={store.operations.length === 0}>
              <p class="muted" style={{ margin: "6px 0" }}>
                暂无操作记录。
              </p>
            </Show>
            <For each={[...store.operations].reverse()}>
              {(op) => (
                <div class="member-row">
                  <div class="toolbar-group">
                    <span class={opBadgeClass(op.state)}>{OP_STATE_LABEL[op.state]}</span>
                    <span>{OP_KIND_LABEL[op.kind]}</span>
                    <span class="muted mono" style={{ "font-size": "11px" }}>
                      {op.id}
                    </span>
                    <Show when={op.error}>
                      {(err) => <span style={{ color: "var(--danger)" }}>{errorText(err())}</span>}
                    </Show>
                  </div>
                  <div class="toolbar-group">
                    <span class="muted num" style={{ "font-size": "11px" }}>
                      rev {op.stamp.configRevision}
                    </span>
                    <Show when={op.state === "queued" || op.state === "running"}>
                      <button
                        type="button"
                        class="btn btn-xs"
                        onClick={() => void store.cancelOperation(op.id)}
                      >
                        取消
                      </button>
                    </Show>
                  </div>
                </div>
              )}
            </For>
          </div>
        </Show>
      </footer>

      <div class="toast-stack" aria-live="polite">
        <For each={store.toasts()}>
          {(t) => (
            <div class={`toast-item toast-${t.kind}`}>
              <span>{t.text}</span>
              <button
                type="button"
                class="btn btn-xs btn-ghost"
                onClick={() => store.dismissToast(t.id)}
              >
                ×
              </button>
            </div>
          )}
        </For>
      </div>
    </>
  );
}
