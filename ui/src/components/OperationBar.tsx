import { For, Show, createMemo, createSignal } from "solid-js";
import { errorText } from "../api/errors";
import type { OperationState } from "../api/generated";
import { store } from "../state/store";
import { OP_KIND_LABEL, OP_STATE_LABEL } from "../utils/format";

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

  const latestOp = createMemo(() => {
    const list = store.operations;
    return list.length > 0 ? list[list.length - 1]! : null;
  });

  const activeCount = createMemo(
    () => store.operations.filter((o) => o.state === "queued" || o.state === "running" || o.state === "awaiting_user").length,
  );

  return (
    <>
      <footer class="op-bar" aria-label="后台操作状态栏">
        <div class="toolbar-group" style={{ "min-width": 0 }}>
          <Show
            when={latestOp()}
            fallback={<span class="muted">就绪 · 暂无异步操作</span>}
          >
            {(op) => (
              <>
                <Show when={op().state === "queued" || op().state === "running"}>
                  <span class="spinner" />
                </Show>
                <span class={opBadgeClass(op().state)}>{OP_STATE_LABEL[op().state]}</span>
                <span>{OP_KIND_LABEL[op().kind]}</span>
                <span class="muted mono" style={{ "font-size": "11px" }}>
                  #{op().id}
                </span>
                <Show when={op().progress !== null && (op().state === "queued" || op().state === "running")}>
                  <span class="num muted">{op().progress}%</span>
                </Show>
                <Show when={op().error}>
                  {(err) => <span style={{ color: "var(--danger)" }}>{errorText(err())}</span>}
                </Show>
                <Show when={op().state === "queued" || op().state === "running"}>
                  <button
                    type="button"
                    class="btn btn-xs"
                    onClick={() => void store.cancelOperation(op().id)}
                  >
                    取消
                  </button>
                </Show>
              </>
            )}
          </Show>
        </div>

        <div class="toolbar-group">
          <span class="muted num">节点 {store.nodes.length}</span>
          <span class="muted num">策略组 {store.groups.length}</span>
          <span class="muted num">规则 {store.rules.length}</span>
          <button
            type="button"
            class="btn btn-xs btn-ghost"
            onClick={() => setExpanded((v) => !v)}
          >
            操作队列 ({store.operations.length})
            <Show when={activeCount() > 0}>
              <span class="badge badge-info" style={{ "margin-left": "4px" }}>{activeCount()}</span>
            </Show>
          </button>
        </div>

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
