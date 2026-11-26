import { For, Show, createMemo, createSignal } from "solid-js";
import { errorText } from "../api/errors";
import type { Health, NodeViewDto, Protocol } from "../api/generated";
import { store } from "../state/store";
import { HEALTH_LABEL, PROTOCOL_LABEL, formatLatency } from "../utils/format";
import { CredentialsModal } from "../components/CredentialsModal";
import { ImportDrawer } from "../components/ImportDrawer";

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
  const [selected, setSelected] = createSignal<Set<string>>(new Set());
  const [importOpen, setImportOpen] = createSignal(false);
  const [credTarget, setCredTarget] = createSignal<NodeViewDto | null>(null);
  const [actionError, setActionError] = createSignal<string | null>(null);

  const filtered = createMemo(() => {
    const q = query().trim().toLowerCase();
    const p = protoFilter();
    const h = healthFilter();
    return store.nodes.filter((n) => {
      if (p !== "all" && n.protocol !== p) return false;
      if (h !== "all" && n.health !== h) return false;
      if (q) {
        const hay = `${n.label} ${n.protocol} ${n.endpointDisplay}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  const selectedIds = createMemo(() => {
    const visible = new Set(store.nodes.map((n) => n.id));
    return [...selected()].filter((id) => visible.has(id));
  });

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

  return (
    <section class="view-stack" aria-label="节点管理">
      <div class="toolbar">
        <div class="toolbar-group">
          <input
            class="input input-sm"
            style={{ width: "210px" }}
            placeholder="搜索节点别名 / 协议 / 脱敏端点"
            value={query()}
            onInput={(e) => setQuery(e.currentTarget.value)}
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
            {selectedIds().length > 0 ? `测速选中 (${selectedIds().length})` : "全量测速"}
          </button>
          <Show when={selectedIds().length > 0}>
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

      <Show
        when={store.nodes.length > 0}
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
                <th>节点别名</th>
                <th>协议</th>
                <th>脱敏端点</th>
                <th>凭据状态</th>
                <th>健康态</th>
                <th>延迟</th>
                <th style={{ "text-align": "right" }}>操作</th>
              </tr>
            </thead>
            <tbody>
              <For each={filtered()}>
                {(node) => (
                  <tr>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`选择 ${node.label}`}
                        checked={selected().has(node.id)}
                        onChange={() => toggleOne(node.id)}
                      />
                    </td>
                    <td>
                      <div style={{ "font-weight": 600 }}>{node.label}</div>
                      <div class="muted mono" style={{ "font-size": "11px" }}>
                        {node.id}
                      </div>
                    </td>
                    <td>
                      <span class={`proto-badge proto-${node.protocol}`}>
                        {PROTOCOL_LABEL[node.protocol]}
                      </span>
                    </td>
                    <td class="mono">{node.endpointDisplay}</td>
                    <td>
                      <span class={`badge ${node.hasCredentials ? "badge-ok" : "badge-warn"}`}>
                        {node.hasCredentials ? "安全区已存" : "缺失凭据"}
                      </span>
                    </td>
                    <td>
                      <span class="toolbar-group" style={{ gap: "6px" }}>
                        <span class={healthDotClass(node.health)} />
                        <span>{HEALTH_LABEL[node.health]}</span>
                      </span>
                    </td>
                    <td class="num">{formatLatency(node.latencyMs)}</td>
                    <td style={{ "text-align": "right" }}>
                      <div class="toolbar-group" style={{ "justify-content": "flex-end" }}>
                        <button
                          type="button"
                          class="btn btn-xs"
                          onClick={() => void store.startProbe([node.id])}
                        >
                          测速
                        </button>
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

      <ImportDrawer open={importOpen()} onClose={() => setImportOpen(false)} />
      <CredentialsModal node={credTarget()} onClose={() => setCredTarget(null)} />
    </section>
  );
}
