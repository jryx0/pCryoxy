import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import { errorText } from "../api/errors";
import type { Result } from "../api/contract";
import type { Health, NodeSecurity, NodeTransport, NodeViewDto, Protocol } from "../api/generated";
import { apiClient, store } from "../state/store";
import { HEALTH_LABEL, PROTOCOL_LABEL, formatLatency, splitEndpoint } from "../utils/format";
import { CredentialsModal } from "../components/CredentialsModal";
import { ImportDrawer } from "../components/ImportDrawer";
import { NodeDetailModal } from "../components/NodeDetailModal";
import { formatBytes } from "../utils/format";

function healthDotClass(health: Health): string {
  switch (health) {
    case "active":
      return "dot dot-ok";
    case "degraded":
    case "recovering":
      return "dot dot-warn";
    case "isolated":
      return "dot dot-danger";
    default:
      return "dot";
  }
}

export function NodesView() {
  const [query, setQuery] = createSignal("");
  const [queryInput, setQueryInput] = createSignal("");
  const [protoFilter, setProtoFilter] = createSignal<Protocol | "all">("all");
  const [healthFilter, setHealthFilter] = createSignal<Health | "all">("all");
  const [missingCredentialsOnly, setMissingCredentialsOnly] = createSignal(false);
  const [selected, setSelected] = createSignal<Set<string>>(new Set());
  const [importOpen, setImportOpen] = createSignal(false);
  const [credTarget, setCredTarget] = createSignal<NodeViewDto | null>(null);
  const [actionError, setActionError] = createSignal<string | null>(null);
  const [detailId, setDetailId] = createSignal<string | null>(null);
  const [subscription, setSubscription] = createSignal("all");
  const [assignment, setAssignment] = createSignal("");
  const [assigning, setAssigning] = createSignal(false);
  const [context, setContext] = createSignal<{ target: { kind: "node"; nodeId: string } | { kind: "group"; groupId: string }; x: number; y: number } | null>(null);
  const [linkFields, setLinkFields] = createSignal<Record<string, { transport: NodeTransport; security: NodeSecurity }>>({});
  const [linkError, setLinkError] = createSignal<string | null>(null);
  const isActive = (id: string) => {
    const target = store.activeTarget();
    return target?.kind === "node" && target.nodeId === id;
  };

  const filtered = createMemo(() => {
    const q = query().trim().toLowerCase();
    const p = protoFilter();
    const h = healthFilter();
    return store.nodes.filter((n) => {
      if (p !== "all" && n.protocol !== p) return false;
      if (h !== "all" && n.health !== h) return false;
      if (missingCredentialsOnly() && n.hasCredentials) return false;
      if (subscription() === "other" && n.subscriptionId) return false;
      if (subscription() !== "all" && subscription() !== "other" && n.subscriptionId !== subscription()) return false;
      if (q) {
        const hay = `${n.label} ${n.protocol} ${n.endpointDisplay}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  const detailRequestKey = createMemo(() => {
    const stamp = store.snapshot()?.stamp;
    return stamp ? JSON.stringify([stamp.instanceId, stamp.epoch, stamp.configRevision, filtered().map((node) => node.id)]) : "";
  });
  createEffect(() => {
    const key = detailRequestKey();
    let cancelled = false;
    onCleanup(() => { cancelled = true; });
    setLinkFields({});
    setLinkError(null);
    if (!key) return;
    const [instanceId, epoch, revision, ids]: [string | null, string | null, string, string[]] = JSON.parse(key);
    void (async () => {
      for (const id of ids) {
        if (cancelled) return;
        const result = await apiClient.call("node_detail_get", { id });
        if (cancelled) return;
        if (result.stamp.instanceId !== instanceId || result.stamp.epoch !== epoch || result.stamp.configRevision !== revision) {
          setLinkError("配置已变化，请刷新节点列表。");
          return;
        }
        if (!result.ok) {
          setLinkError(`节点传输信息加载失败：${errorText(result.error)}`);
          continue;
        }
        setLinkFields((fields) => ({ ...fields, [id]: { transport: result.value.transport, security: result.value.security } }));
      }
    })();
  });

  const selectedIds = createMemo(() => {
    const visible = new Set(store.nodes.map((n) => n.id));
    return [...selected()].filter((id) => visible.has(id));
  });
  const refreshableSubscriptions = createMemo(() => store.subscriptions.filter((sub) =>
    sub.enabled && sub.url && (subscription() === "all" || subscription() === sub.id),
  ));

  const allFilteredSelected = createMemo(() => {
    const list = filtered();
    return list.length > 0 && list.every((n) => selected().has(n.id));
  });

  const toggleOne = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAllVisible = () => {
    const list = filtered();
    setSelected((prev) => {
      const next = new Set(prev);
      if (allFilteredSelected()) {
        for (const n of list) next.delete(n.id);
      } else {
        for (const n of list) next.add(n.id);
      }
      return next;
    });
  };

  const handleBatchDelete = async (ids: string[]) => {
    setActionError(null);
    const res = await store.removeNodes(ids);
    if (!res.ok && !res.cancelled && res.error) {
      setActionError(errorText(res.error));
      return;
    }
    if (res.ok) {
      setSelected((prev) => {
        const next = new Set(prev);
        for (const id of ids) next.delete(id);
        return next;
      });
    }
  };

  const assignSelected = async () => {
    const id = assignment();
    const selectedNodes = selectedIds();
    if (!id || selectedNodes.length === 0 || assigning()) return;
    setAssigning(true);
    setActionError(null);
    const nodeIds = new Set(selectedNodes);
    const visited = new Set<string>();
    let cursor: string | null = null;
    let revision: string | null = null;
    try {
      do {
        const result: Result<"nodes_list"> = await apiClient.call("nodes_list", { cursor, limit: 100 });
        if (!result.ok) { setActionError(errorText(result.error)); return; }
        if (revision !== null && revision !== result.stamp.configRevision) {
          setActionError("配置在读取分组成员期间发生变化，请重试。");
          return;
        }
        revision = result.stamp.configRevision;
        for (const node of result.value.items) if (node.subscriptionId === id) nodeIds.add(node.id);
        cursor = result.value.nextCursor;
        if (cursor && visited.has(cursor)) { setActionError("节点列表分页异常，请重试。"); return; }
        if (cursor && visited.size >= 999) { setActionError("节点列表过大，无法安全更新分组。"); return; }
        if (cursor) visited.add(cursor);
      } while (cursor);
      if (apiClient.currentStamp.configRevision !== revision) { setActionError("配置已更改，请重试。"); return; }
      const result = await apiClient.call("subscription_nodes_set", { id, nodeIds: [...nodeIds] });
      if (!result.ok) { setActionError(errorText(result.error)); return; }
      store.pushToast("success", "节点分组修改已提交。");
      setSelected(new Set<string>());
    } finally {
      setAssigning(false);
    }
  };

  return (
    <section class="view-stack" aria-label="节点管理">
      <div class="toolbar">
        <div class="toolbar-group">
          <button type="button" class={`btn btn-sm ${subscription() === "all" ? "btn-primary" : ""}`} onClick={() => setSubscription("all")}>所有</button>
          <button type="button" class={`btn btn-sm ${subscription() === "other" ? "btn-primary" : ""}`} onClick={() => setSubscription("other")}>其他</button>
          <For each={store.subscriptions}>{(sub) => <button type="button" class={`btn btn-sm ${subscription() === sub.id ? "btn-primary" : ""}`} onClick={() => setSubscription(sub.id)}>{sub.label}</button>}</For>
          <button type="button" class="btn btn-sm" onClick={() => store.setActiveTab("subscriptions")}>分组设置</button>
          <input
            class="input input-sm"
            style={{ width: "210px" }}
            placeholder="搜索节点别名 / 协议 / 脱敏端点"
            value={queryInput()}
            onInput={(e) => setQueryInput(e.currentTarget.value)}
            onKeyDown={(e) => { if (e.key === "Enter") setQuery(queryInput()); }}
          />
          <select
            class="select select-sm"
            style={{ width: "130px" }}
            value={protoFilter()}
            onChange={(e) => setProtoFilter(e.currentTarget.value as Protocol | "all")}
          >
            <option value="all">全部协议</option>
            <For each={Object.keys(PROTOCOL_LABEL) as Protocol[]}>
              {(p) => <option value={p}>{PROTOCOL_LABEL[p]}</option>}
            </For>
          </select>
          <select
            class="select select-sm"
            style={{ width: "120px" }}
            value={healthFilter()}
            onChange={(e) => setHealthFilter(e.currentTarget.value as Health | "all")}
          >
            <option value="all">全部状态</option>
            <For each={Object.keys(HEALTH_LABEL) as Health[]}>
              {(h) => <option value={h}>{HEALTH_LABEL[h]}</option>}
            </For>
          </select>
        </div>

        <div class="toolbar-group">
          <Show when={store.conflicts.length > 0}>
            <button
              type="button"
              class="btn btn-sm"
              style={{ "border-color": "var(--warn)", color: "var(--warn)" }}
              onClick={() => store.setConflictModalOpen(true)}
            >
              冲突处理 ({store.conflicts.length})
            </button>
          </Show>
          <button
            type="button"
            class="btn btn-sm"
            disabled={store.nodes.length === 0}
            onClick={() => void store.startProbe(selectedIds())}
          >
            {selectedIds().length > 0 ? `测延迟 (${selectedIds().length})` : "全量测延迟"}
          </button>
          <button type="button" class="btn btn-sm" disabled={refreshableSubscriptions().length === 0} onClick={() => void (async () => {
            for (const sub of refreshableSubscriptions()) {
              const result = await store.refreshSubscription(sub.id);
              if (!result.ok) break;
            }
          })()}>更新订阅</button>
          <button type="button" class="btn btn-sm" onClick={() => {
            setSelected(new Set<string>());
            setQuery(""); setQueryInput(""); setProtoFilter("all"); setHealthFilter("all"); setSubscription("all");
            setMissingCredentialsOnly(true);
          }}>清理无效节点</button>
          <Show when={selectedIds().length > 0}>
            <select class="select select-sm" aria-label="目标订阅分组" value={assignment()} onChange={(e) => setAssignment(e.currentTarget.value)}>
              <option value="">选择目标分组</option>
              <For each={store.subscriptions}>{(sub) => <option value={sub.id}>{sub.label}</option>}</For>
            </select>
            <button type="button" class="btn btn-sm" disabled={!assignment() || assigning()} title="选中的节点将从原分组转移" onClick={() => void assignSelected()}>移入分组</button>
            <button
              type="button"
              class="btn btn-sm btn-danger"
              onClick={() => void handleBatchDelete(selectedIds())}
            >
              批量删除 ({selectedIds().length})
            </button>
          </Show>
          <button type="button" class="btn btn-sm btn-primary" onClick={() => setImportOpen(true)}>
            导入节点
          </button>
        </div>
      </div>

      <Show when={missingCredentialsOnly()}>
        <div class="alert">
          <span>发现 {filtered().length} 个缺少凭据的候选节点；它们可能可通过补充凭据恢复，不会自动删除。请审核、勾选后使用批量删除。</span>
          <button type="button" class="btn btn-xs" onClick={() => { setMissingCredentialsOnly(false); setSelected(new Set<string>()); }}>退出审核</button>
        </div>
      </Show>

      <Show when={actionError()}>
        {(msg) => (
          <div class="alert alert-danger">
            <span>{msg()}</span>
            <button type="button" class="btn btn-xs btn-ghost" onClick={() => setActionError(null)}>
              关闭
            </button>
          </div>
        )}
      </Show>
      <Show when={linkError()}>{(message) => <div class="alert alert-warn" role="alert">{message()}</div>}</Show>

      <Show
        when={store.nodes.length > 0 || store.groups.length > 0}
        fallback={
          <div class="empty-state">
            <strong>暂无节点</strong>
            <span class="muted">可粘贴分享链接、从本地文件导入，或通过订阅自动拉取节点。</span>
            <button type="button" class="btn btn-primary" onClick={() => setImportOpen(true)}>
              立即导入节点
            </button>
          </div>
        }
      >
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th style={{ width: "36px" }}>
                  <input
                    type="checkbox"
                    aria-label="全选当前筛选节点"
                    checked={allFilteredSelected()}
                    onChange={toggleAllVisible}
                  />
                </th>
                <th>协议</th>
                <th>节点别名</th>
                <th>脱敏地址</th>
                <th>端口</th>
                <th>传输协议</th>
                <th>TLS/安全</th>
                <th>订阅分组</th>
                <th>健康态</th>
                <th>延迟</th>
                <th>速度 (MB/s)</th>
                <th>累计流量 (↑/↓)</th>
                <th style={{ "text-align": "right" }}>操作</th>
              </tr>
            </thead>
            <tbody>
              <Show when={subscription() === "all" && !missingCredentialsOnly()}>
                <For each={store.groups}>
                  {(group) => {
                    const active = () => {
                      const target = store.activeTarget();
                      return target?.kind === "group" && target.groupId === group.id;
                    };
                    const activate = () => void store.activateTarget({ kind: "group", groupId: group.id });
                    return <tr tabIndex={0} data-target-kind="group" data-target-id={group.id} title={`策略组 ID: ${group.id}；双击或回车设为活动主代理`}
                      onDblClick={(e) => { if (!(e.target instanceof Element) || !e.target.closest("button, input")) activate(); }}
                      onContextMenu={(e) => { e.preventDefault(); setContext({ target: { kind: "group", groupId: group.id }, x: e.clientX, y: e.clientY }); }}
                      onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) activate(); }}>
                      <td></td><td>PolicyGroup</td><td>{group.label} <Show when={active()}><span class="badge badge-danger">[活动]</span></Show></td>
                      <td>—</td><td>—</td><td>—</td><td>—</td><td>—</td><td>{group.strategy}</td><td>跳过测试</td><td>跳过测试</td><td>—</td>
                      <td style={{ "text-align": "right" }}><button type="button" class="btn btn-xs" onClick={activate}>设为活动</button></td>
                    </tr>;
                  }}
                </For>
              </Show>
              <For each={filtered()}>
                {(node) => (
                  <tr tabIndex={0} data-target-kind="node" data-target-id={node.id} title={`节点 ID: ${node.id}；双击编辑，回车设为活动主代理`}
                    onDblClick={(e) => { if (!(e.target instanceof Element) || !e.target.closest("button, input")) setDetailId(node.id); }}
                    onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) void store.activateTarget({ kind: "node", nodeId: node.id }); }}
                    onContextMenu={(e) => { e.preventDefault(); setContext({ target: { kind: "node", nodeId: node.id }, x: e.clientX, y: e.clientY }); }}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`选择 ${node.label}`}
                        checked={selected().has(node.id)}
                        onChange={() => toggleOne(node.id)}
                      />
                    </td>
                    <td>
                      <span class={`proto-badge proto-${node.protocol}`}>
                        {PROTOCOL_LABEL[node.protocol]}
                      </span>
                    </td>
                    <td>{node.label} <Show when={isActive(node.id)}><span class="badge badge-danger">[活动]</span></Show></td>
                    <td class="mono">{splitEndpoint(node.endpointDisplay).address}</td>
                    <td class="num">{splitEndpoint(node.endpointDisplay).port}</td>
                    <td>{linkFields()[node.id]?.transport ?? "—"}</td>
                    <td>{linkFields()[node.id]?.security ?? "—"}</td>
                    <td>{store.subscriptions.find((sub) => sub.id === node.subscriptionId)?.label ?? "其他"}</td>
                    <td>
                      <span class="toolbar-group" style={{ gap: "6px" }}>
                        <span class={healthDotClass(node.health)} />
                        <span>{HEALTH_LABEL[node.health]}</span>
                      </span>
                    </td>
                    <td class="num">{formatLatency(node.latencyMs)}</td>
                    <td class="num">—</td>
                    <td class="num"><Show when={store.trafficByNode.find((entry) => entry.nodeId === node.id)} fallback="—">
                      {(traffic) => <>{formatBytes(traffic().uplinkBytes)} / {formatBytes(traffic().downlinkBytes)}</>}
                    </Show></td>
                    <td style={{ "text-align": "right" }}>
                      <div class="toolbar-group" style={{ "justify-content": "flex-end" }}>
                        <button
                          type="button"
                          class="btn btn-xs"
                          onClick={() => void store.startProbe([node.id])}
                        >
                          测延迟
                        </button>
                        <button type="button" class="btn btn-xs" onClick={() => void store.activateTarget({ kind: "node", nodeId: node.id })}>设为活动</button>
                        <button
                          type="button"
                          class="btn btn-xs"
                          onClick={() => setCredTarget(node)}
                        >
                          换凭据
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs btn-danger"
                          onClick={() => void handleBatchDelete([node.id])}
                        >
                          删除
                        </button>
                      </div>
                    </td>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      </Show>

      <Show when={context()}>{(menu) => <div class="panel" style={{ position: "fixed", left: `${Math.min(menu().x, Math.max(0, window.innerWidth - 190))}px`, top: `${Math.min(menu().y, Math.max(0, window.innerHeight - 80))}px`, "z-index": 40 }}>
        <button type="button" class="btn" onClick={() => { void store.activateTarget(menu().target); setContext(null); }}>设为活动主代理</button>
        <button type="button" class="btn" onClick={() => setContext(null)}>关闭</button>
      </div>}</Show>
      <Show when={detailId()} keyed>{(id) => <NodeDetailModal id={id} onClose={() => setDetailId(null)} />}</Show>
      <ImportDrawer open={importOpen()} onClose={() => setImportOpen(false)} />
      <CredentialsModal node={credTarget()} onClose={() => setCredTarget(null)} />
    </section>
  );
}
