import { For, Show, createEffect, createMemo, createSignal, onCleanup } from "solid-js";
import { errorText } from "../api/errors";
import { moveNodes } from "../utils/nodeGroups";
import { shareLink } from "../utils/shareLink";
import { qrMatrix } from "../utils/qrcode";
import { SubscriptionsView } from "./SubscriptionsView";
import type { Health, NodeSecurity, NodeTransport, NodeViewDto, Protocol, Stamp } from "../api/generated";
import { apiClient, store } from "../state/store";
import { HEALTH_LABEL, PROTOCOL_LABEL, formatLatency, formatRate } from "../utils/format";
import { CredentialsModal } from "../components/CredentialsModal";
import { Icon } from "../components/Icon";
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
  const [protoFilter, setProtoFilter] = createSignal<Protocol | "all">("all");
  const [healthFilter, setHealthFilter] = createSignal<Health | "all">("all");
  const [missingCredentialsOnly, setMissingCredentialsOnly] = createSignal(false);
  const [selected, setSelected] = createSignal<Set<string>>(new Set());
  const [importOpen, setImportOpen] = createSignal(false);
  const [groupOpen, setGroupOpen] = createSignal(false);
  const [credTarget, setCredTarget] = createSignal<NodeViewDto | null>(null);
  const [actionError, setActionError] = createSignal<string | null>(null);
  const [detailId, setDetailId] = createSignal<string | null>(null);
  const [subscription, setSubscription] = createSignal("all");
  const [sortLatency, setSortLatency] = createSignal<"none" | "asc" | "desc">("none");
  const [qr, setQr] = createSignal<{ label: string; link: string; matrix: boolean[][]; stamp: Stamp; driver: object; scenario: string } | null>(null);
  const [exporting, setExporting] = createSignal(false);
  const [assigning, setAssigning] = createSignal(false);
  const [context, setContext] = createSignal<{ target: { kind: "node"; nodeId: string } | { kind: "group"; groupId: string }; x: number; y: number } | null>(null);
  const [linkFields, setLinkFields] = createSignal<Record<string, { transport: NodeTransport; security: NodeSecurity }>>({});
  const [linkError, setLinkError] = createSignal<string | null>(null);
  const isActive = (id: string) => {
    const target = store.activeTarget();
    return target?.kind === "node" && target.nodeId === id;
  };

  const matches = createMemo(() => {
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
  const filtered = createMemo(() => {
    const order = sortLatency();
    return order === "none" ? matches() : [...matches()].sort((a,b) => a.latencyMs === null ? Number(b.latencyMs !== null)
      : b.latencyMs === null ? -1 : (a.latencyMs - b.latencyMs) * (order === "asc" ? 1 : -1));
  });
  const showGroups = () => subscription() === "all" && !missingCredentialsOnly() && !query().trim()
    && protoFilter() === "all" && healthFilter() === "all";

  const detailRequestKey = createMemo(() => {
    const stamp = store.snapshot()?.stamp;
    return stamp ? JSON.stringify([stamp.instanceId, stamp.epoch, stamp.configRevision, matches().map((node) => node.id)]) : "";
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
      if (res.error.code === "referenced") {
        const selected = new Set(ids);
        const sources = store.groups
          .filter((group) => group.nodeIds.some((id) => selected.has(id)))
          .map((group) => `策略组「${group.label}」`);
        const rulesets = store.routingRulesets();
        if (rulesets) {
          for (const set of rulesets.items) {
            for (const rule of set.rules) {
              if (rule.action.kind === "node" && selected.has(rule.action.nodeId)) {
                sources.push(`规则集「${set.name}」中的规则 ${rule.id}`);
              }
            }
          }
        } else {
          for (const rule of store.rules) {
            if (rule.action.kind === "node" && selected.has(rule.action.nodeId)) {
              sources.push(`分流规则 ${rule.id}`);
            }
          }
        }
        setActionError(sources.length
          ? `节点仍被以下位置引用：${sources.join("、")}。请先解除引用。`
          : errorText(res.error));
      } else {
        setActionError(errorText(res.error));
      }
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

  const assignSelected = async (id: string) => {
    const selectedNodes = selectedIds();
    if (!id || selectedNodes.length === 0 || assigning()) return;
    setAssigning(true);
    setActionError(null);
    try {
      const error = await moveNodes(id, selectedNodes);
      if (error) { setActionError(error); return; }
      store.pushToast("success", "节点分组修改已提交。");
      setSelected(new Set<string>());
    } finally {
      setAssigning(false);
    }
  };

  const sameStamp = (a: Stamp | null | undefined, b: Stamp | null | undefined) =>
    !!a && !!b && a.configRevision === b.configRevision && a.instanceId === b.instanceId && a.epoch === b.epoch;

  const exportNodes = async (ids: string[], showQr = false) => {
    if (exporting() || !ids.length) return;
    const stamp = store.snapshot()?.stamp;
    if (!stamp) { store.pushToast("error", "运行状态不可用，请刷新后重试。"); return; }
    const driver = apiClient.driverIdentity;
    const scenario = store.scenario();
    const unchanged = () => apiClient.driverIdentity === driver && store.scenario() === scenario &&
      sameStamp(stamp, apiClient.currentStamp) && sameStamp(stamp, store.snapshot()?.stamp);
    setExporting(true);
    try {
      const links: { label: string; link: string }[] = [];
      const failures: string[] = [];
      for (const id of ids) {
        const detail = await apiClient.call("node_detail_get", { id });
        if (!sameStamp(stamp, detail.stamp) || !unchanged()) {
          store.pushToast("error", "节点配置已变化，请刷新后重试。"); return;
        }
        if (!detail.ok) { failures.push(errorText(detail.error)); continue; }
        const secret = await apiClient.call("node_credentials_reveal", { id });
        if (!sameStamp(stamp, secret.stamp) || !unchanged()) {
          store.pushToast("error", "节点配置已变化，请刷新后重试。"); return;
        }
        if (!secret.ok) { failures.push(errorText(secret.error)); continue; }
        const link = shareLink(detail.value, secret.value.value);
        if (link) links.push({ label: detail.value.label, link });
        else failures.push("配置不能无损导出");
      }
      if (!links.length) {
        store.pushToast("error", `未导出任何节点，跳过 ${failures.length} 项：${[...new Set(failures)].join("、")}。`);
        return;
      }
      if (showQr) {
        try {
          setQr({ ...links[0], matrix: qrMatrix(links[0].link), stamp, driver, scenario });
        } catch (error) {
          if (error instanceof RangeError) store.pushToast("error", error.message);
          else throw error;
        }
        return;
      }
      try {
        await navigator.clipboard.writeText(links.map((item) => item.link).join("\n"));
        store.pushToast(failures.length ? "warn" : "success",
          `已复制 ${links.length} 项，跳过 ${failures.length} 项。链接含明文凭据，请谨慎分享。${failures.length ? ` 原因：${[...new Set(failures)].join("、")}。` : ""}`);
      } catch {
        store.pushToast("error", "剪贴板写入失败。");
      }
    } finally {
      setExporting(false);
    }
  };

  return (
    <section class="view-stack" aria-label="节点管理">
      <div class="toolbar">
        <div class="toolbar-group group-tabs">
          <button type="button" class={`btn btn-sm ${subscription() === "all" ? "btn-primary" : ""}`} onClick={() => setSubscription("all")}>全部</button>
          <For each={store.subscriptions}>{(sub) => <button type="button" class={`btn btn-sm ${subscription() === sub.id ? "btn-primary" : ""}`} onClick={() => setSubscription(sub.id)}>{sub.label}</button>}</For>
          <button type="button" class={`btn btn-sm ${subscription() === "other" ? "btn-primary" : ""}`} onClick={() => setSubscription("other")}>其他</button>
          <button type="button" class="btn btn-sm" onClick={() => setGroupOpen(true)}><Icon name="folder"/>分组</button>
        </div><div class="toolbar-group node-filters">
          <div class="node-search">
            <Icon name="search" />
            <input
              class="input input-sm"
              type="search"
              name="node-search"
              autocomplete="off"
              placeholder="搜索别名、协议或端点…"
              aria-label="搜索节点"
              value={query()}
              onInput={(e) => setQuery(e.currentTarget.value)}
            />
          </div>
          <select
            class="select select-sm"
            aria-label="按协议筛选"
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
            aria-label="按健康状态筛选"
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

      </div>
      <div class="node-toolbar">
        <div class="toolbar-group">
          <button type="button" class="btn btn-sm btn-primary" onClick={() => setImportOpen(true)}><Icon name="import"/>导入节点</button>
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
            onClick={() => void store.startProbe([])}
          >
            <Icon name="probe"/>全部测延迟
          </button>
          <button type="button" class="btn btn-sm" disabled={refreshableSubscriptions().length === 0} onClick={() => void (async () => {
            for (const sub of refreshableSubscriptions()) {
              const result = await store.refreshSubscription(sub.id);
              if (!result.ok) break;
            }
          })()}><Icon name="refresh"/>更新订阅</button>
          <button type="button" class="btn btn-sm" onClick={() => {
            setSelected(new Set<string>());
            setQuery(""); setProtoFilter("all"); setHealthFilter("all"); setSubscription("all");
            setMissingCredentialsOnly(true);
          }}><Icon name="clean"/>清理无效</button>
        </div><div class="batch-area">
          <Show when={selectedIds().length > 0} fallback={<span class="muted">勾选节点进行批量操作</span>}>
            <span class="badge badge-accent">已选 {selectedIds().length} 项</span>
            <button type="button" class="btn btn-sm" onClick={() => void store.startProbe(selectedIds())}><Icon name="probe"/>批量测延迟</button>
            <span class="batch-move"><Icon name="folder"/><select class="select select-sm" aria-label="移入分组" disabled={assigning() || !store.subscriptions.length} onChange={(e) => { const id = e.currentTarget.value; e.currentTarget.value = ""; void assignSelected(id); }}>
              <option value="">移入分组</option>
              <For each={store.subscriptions}>{(sub) => <option value={sub.id}>{sub.label}</option>}</For>
            </select></span>
            <button type="button" class="btn btn-sm" disabled={exporting()} title="链接含明文凭据" onClick={() => void exportNodes(selectedIds())}><Icon name="copy"/>导出链接</button>
            <Show when={selectedIds().length === 1}><button type="button" class="btn btn-sm" disabled={exporting()} onClick={() => void exportNodes(selectedIds(), true)}><Icon name="qr"/>二维码</button></Show>
            <button
              type="button"
              class="btn btn-sm btn-danger"
              onClick={() => void handleBatchDelete(selectedIds())}
            >
              <Icon name="delete"/>批量删除
            </button>
            <button class="btn btn-sm btn-ghost" onClick={() => setSelected(new Set())}>取消</button>
          </Show>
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
          <div class="alert alert-danger" role="alert">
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
            <span class="empty-mark"><Icon name="nodes" /></span>
            <strong>暂无节点</strong>
            <span>可粘贴分享链接、从本地文件导入，或通过订阅自动拉取节点。</span>
            <button type="button" class="btn btn-primary" onClick={() => setImportOpen(true)}>
              <Icon name="import" />导入节点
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
                <th>节点与端点</th>
                <th>传输 / 安全</th>
                <th>所属分组</th>
                <th>健康态</th>
                <th aria-sort={sortLatency() === "none" ? "none" : sortLatency() === "asc" ? "ascending" : "descending"}><button class="btn btn-xs btn-ghost" onClick={() => setSortLatency(sortLatency() === "asc" ? "desc" : "asc")}>延迟 ⇅</button></th>
                <th>速度 / 累计流量</th>
                <th style={{ "text-align": "right" }}>操作</th>
              </tr>
            </thead>
            <tbody>
              <Show when={showGroups()}>
                <For each={store.groups}>
                  {(group) => {
                    const active = () => {
                      const target = store.activeTarget();
                      return target?.kind === "group" && target.groupId === group.id;
                    };
                    const activate = () => void store.activateTarget({ kind: "group", groupId: group.id });
                    return <tr tabIndex={0} classList={{ "table-row-active": active() }} data-target-kind="group" data-target-id={group.id} title={`策略组 ID: ${group.id}；双击或回车设为活动主代理`}
                      onDblClick={(e) => { if (!(e.target instanceof Element) || !e.target.closest("button, input")) activate(); }}
                      onContextMenu={(e) => { e.preventDefault(); setContext({ target: { kind: "group", groupId: group.id }, x: e.clientX, y: e.clientY }); }}
                      onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) activate(); }}>
                      <td></td><td><b>{group.label}</b><Show when={active()}><span class="outlet-mark"><Icon name="target" />活动出口</span></Show><small class="cell-meta">策略组</small></td>
                      <td>—</td><td>—</td><td>{group.strategy}</td><td>跳过测试</td><td>—</td>
                      <td style={{ "text-align": "right" }}><button type="button" class="btn btn-xs" disabled={active()} onClick={activate}>{active() ? "使用中" : "设为活动"}</button></td>
                    </tr>;
                  }}
                </For>
              </Show>
              <For each={filtered()}>
                {(node) => (
                  <tr tabIndex={0} classList={{ "table-row-active": isActive(node.id) }} data-target-kind="node" data-target-id={node.id} title={`节点 ID: ${node.id}；双击编辑，回车设为活动主代理`}
                    onClick={(e) => { if (e.target instanceof Element && !e.target.closest("button,input,a,label,select,textarea,[data-actions]")) toggleOne(node.id); }}
                    onDblClick={(e) => { if (e.target instanceof Element && !e.target.closest("button,input,a,label,select,textarea,[data-actions]")) setDetailId(node.id); }}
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
                      </span> <b>{node.label}</b><Show when={isActive(node.id)}><span class="outlet-mark"><Icon name="target" />活动出口</span></Show><small class="cell-meta mono">{node.endpointDisplay}</small>
                    </td>
                    <td>{linkFields()[node.id]?.transport ?? "—"} / {linkFields()[node.id]?.security ?? "—"}</td>
                    <td>{store.subscriptions.find((sub) => sub.id === node.subscriptionId)?.label ?? "其他"}</td>
                    <td>
                      <span class="toolbar-group" style={{ gap: "6px" }}>
                        <span class={healthDotClass(node.health)} />
                        <span>{HEALTH_LABEL[node.health]}</span>
                      </span>
                    </td>
                    <td class="num">{formatLatency(node.latencyMs)}</td>
                    <td class="num"><Show when={store.trafficByNode.find((entry) => entry.nodeId === node.id)} fallback="—">
                      {(traffic) => <>↑ {formatRate(traffic().uplinkBps)} ↓ {formatRate(traffic().downlinkBps)}<small class="cell-meta">{formatBytes(traffic().uplinkBytes)} / {formatBytes(traffic().downlinkBytes)}</small></>}
                    </Show></td>
                    <td data-actions="" style={{ "text-align": "right" }}>
                      <div class="toolbar-group" style={{ "justify-content": "flex-end" }}>
                        <button type="button" class="btn btn-xs" disabled={isActive(node.id)} onClick={() => void store.activateTarget({ kind: "node", nodeId: node.id })}>{isActive(node.id) ? "使用中" : "设为活动"}</button>
                        <button
                          type="button"
                          class="btn btn-xs"
                          onClick={() => void store.startProbe([node.id])}
                        >
                          测延迟
                        </button>
                        <button type="button" class="btn btn-xs" aria-label={`${node.label} 更多操作`} onClick={(e) => { const box = e.currentTarget.getBoundingClientRect(); setContext({target: { kind: "node", nodeId: node.id }, x: box.right - 150, y: box.bottom}); }}><Icon name="more" /></button>
                      </div>
                    </td>
                  </tr>
                )}
              </For>
              <Show when={filtered().length === 0 && (!showGroups() || !store.groups.length)}>
                <tr><td class="table-message" colSpan={8}>
                  <div class="empty-state" role="status">
                    <span class="empty-mark"><Icon name="search" /></span>
                    <strong>没有匹配的节点</strong>
                    <span>调整搜索条件或切换分组后重试。</span>
                  </div>
                </td></tr>
              </Show>
            </tbody>
          </table>
        </div>
      </Show>

      <Show when={context()}>{(menu) => <div class="menu-scrim" onPointerDown={(e) => { if(e.target === e.currentTarget) setContext(null); }} onKeyDown={(e) => { if(e.key === "Escape") setContext(null); }}><div class="row-menu panel" style={{ position: "fixed", left: `${Math.max(0,Math.min(menu().x, window.innerWidth - 150))}px`, top: `${Math.max(0,Math.min(menu().y, window.innerHeight - 205))}px` }}>
        <Show when={store.nodes.find(n => { const target = menu().target; return target.kind === "node" && target.nodeId === n.id; })} fallback={
        <button type="button" class="btn" onClick={() => { void store.activateTarget(menu().target); setContext(null); }}>设为活动主代理</button>
        }>{(node) => <>
          <button class="btn" autofocus onClick={() => { setCredTarget(node()); setContext(null); }}><Icon name="key"/>换凭据</button>
          <button class="btn" disabled={exporting()} title="链接含明文凭据" onClick={() => { void exportNodes([node().id]); setContext(null); }}><Icon name="copy"/>复制链接</button>
          <button class="btn" disabled={exporting()} onClick={() => { void exportNodes([node().id], true); setContext(null); }}><Icon name="qr"/>二维码</button><hr/>
          <button class="btn btn-danger" onClick={() => { void handleBatchDelete([node().id]); setContext(null); }}><Icon name="delete"/>删除</button>
        </>}</Show>
        <button type="button" class="btn" onClick={() => setContext(null)}>关闭</button>
      </div></div>}</Show>
      <Show when={qr()} keyed>{(value) => <div class="overlay-backdrop"><section class="modal-card" role="dialog" aria-modal="true" aria-label="节点二维码" onKeyDown={(e) => { if (e.key === "Escape") setQr(null); }}>
        <div class="modal-body"><strong>{value.label}</strong><span>二维码及链接含明文凭据，仅分享给可信接收方。</span>
          <svg class="qr-code" viewBox={`0 0 ${value.matrix.length + 8} ${value.matrix.length + 8}`} role="img" aria-label={`${value.label} 的分享链接二维码`} shape-rendering="crispEdges">
            <rect width="100%" height="100%" fill="#fff" />
            <path fill="#000" d={value.matrix.map((row, y) => row.map((dark, x) => dark ? `M${x + 4} ${y + 4}h1v1h-1z` : "").join("")).join("")} />
          </svg>
        </div>
        <div class="modal-footer"><button class="btn" autofocus onClick={() => setQr(null)}>关闭</button>
          <button class="btn btn-primary" onClick={async () => {
            if (value.driver !== apiClient.driverIdentity || value.scenario !== store.scenario() || !sameStamp(value.stamp, apiClient.currentStamp) || !sameStamp(value.stamp, store.snapshot()?.stamp)) { setQr(null); store.pushToast("error", "节点配置已变化，请重新生成二维码。"); return; }
            try { await navigator.clipboard.writeText(value.link); store.pushToast("success", "链接已复制，含明文凭据，请谨慎分享。"); }
            catch { store.pushToast("error", "剪贴板写入失败。"); }
          }}>复制链接</button></div></section></div>}</Show>
      <Show when={detailId()} keyed>{(id) => <NodeDetailModal id={id} onClose={() => setDetailId(null)} />}</Show>
      <Show when={groupOpen()}><SubscriptionsView onCreatedOrClosed={() => setGroupOpen(false)} /></Show>
      <ImportDrawer open={importOpen()} onClose={() => setImportOpen(false)} />
      <CredentialsModal node={credTarget()} onClose={() => setCredTarget(null)} />
    </section>
  );
}
