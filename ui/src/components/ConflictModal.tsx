import { For, Show, createSignal } from "solid-js";
import type { Resolution } from "../api/generated";
import { store } from "../state/store";

export function ConflictModal() {
  const [busyId, setBusyId] = createSignal<string | null>(null);

  const nodeSummary = (nodeId: string) => {
    const n = store.nodes.find((item) => item.id === nodeId);
    return n ? `${n.label} (${n.endpointDisplay})` : nodeId;
  };

  const handleResolve = async (conflictId: string, resolution: Resolution) => {
    setBusyId(conflictId);
    await store.resolveConflict(conflictId, resolution);
    setBusyId(null);
    if (store.conflicts.length === 0) {
      store.setConflictModalOpen(false);
    }
  };

  return (
    <Show when={store.conflictModalOpen()}>
      <div
        class="overlay-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="conflict-modal-title"
        onClick={(e) => {
          if (e.target === e.currentTarget) store.setConflictModalOpen(false);
        }}
      >
        <div class="modal-card modal-card-wide">
          <div class="modal-header">
            <h2 id="conflict-modal-title" class="modal-title">
              节点指纹冲突裁决（{store.conflicts.length} 项）
            </h2>
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              onClick={() => store.setConflictModalOpen(false)}
            >
              稍后处理
            </button>
          </div>

          <div class="modal-body">
            <Show
              when={store.conflicts.length > 0}
              fallback={
                <div class="empty-state">
                  <strong>当前没有待处理的指纹冲突</strong>
                  <span class="muted">所有导入节点已完成合并或取消。</span>
                </div>
              }
            >
              <For each={store.conflicts}>
                {(c) => {
                  const busy = () => busyId() === c.id;
                  return (
                    <div class="panel" style={{ background: "var(--bg-elevated)" }}>
                      <div class="toolbar" style={{ "margin-bottom": "8px" }}>
                        <div>
                          <div style={{ "font-weight": 600 }}>现有节点：{nodeSummary(c.existingNodeId)}</div>
                          <div class="muted mono" style={{ "font-size": "11px" }}>
                            冲突编号：{c.id} · existingNodeId: {c.existingNodeId}
                          </div>
                        </div>
                        <span class="badge badge-warn">指纹重复</span>
                      </div>

                      <div class="field-group" style={{ "margin-bottom": "10px" }}>
                        <span class="field-label">存在差异的字段</span>
                        <div class="chip-list">
                          <For each={c.differingFields}>
                            {(f) => <span class="chip mono">{f}</span>}
                          </For>
                        </div>
                      </div>

                      <div class="toolbar-group">
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={busy()}
                          onClick={() => void handleResolve(c.id, "keep_existing")}
                        >
                          保留现有节点
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm btn-danger"
                          disabled={busy()}
                          onClick={() => void handleResolve(c.id, "replace_confirmed")}
                        >
                          经二次确认替换
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm btn-ghost"
                          disabled={busy()}
                          onClick={() => void handleResolve(c.id, "cancel")}
                        >
                          取消本次导入项
                        </button>
                      </div>
                    </div>
                  );
                }}
              </For>
            </Show>
          </div>

          <div class="modal-footer">
            <button
              type="button"
              class="btn"
              onClick={() => store.setConflictModalOpen(false)}
            >
              关闭
            </button>
          </div>
        </div>
      </div>
    </Show>
  );
}
