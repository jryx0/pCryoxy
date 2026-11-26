import { For, Show, createEffect, createSignal, onCleanup } from "solid-js";
import { store } from "../state/store";

const ACTION_LABEL: Record<string, string> = {
  remove_nodes: "删除节点",
  remove_group: "删除策略组",
  replace_conflict: "覆盖冲突节点",
  apply_update: "安装更新包",
  rollback_core: "回退核心版本",
};

export function ConfirmModal() {
  const [submitting, setSubmitting] = createSignal(false);

  const handleKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Escape" && store.pendingConfirm() && !submitting()) {
      e.preventDefault();
      store.resolveConfirmationModal(false);
    }
  };

  createEffect(() => {
    if (store.pendingConfirm()) {
      setSubmitting(false);
      window.addEventListener("keydown", handleKeyDown);
    } else {
      window.removeEventListener("keydown", handleKeyDown);
    }
  });

  onCleanup(() => {
    window.removeEventListener("keydown", handleKeyDown);
  });

  const confirm = () => {
    if (submitting()) return;
    setSubmitting(true);
    store.resolveConfirmationModal(true);
  };

  const cancel = () => {
    if (submitting()) return;
    store.resolveConfirmationModal(false);
  };

  return (
    <Show when={store.pendingConfirm()}>
      {(pending) => {
        const ctx = () => pending().ctx;
        return (
          <div class="overlay-backdrop" role="dialog" aria-modal="true" aria-labelledby="confirm-title">
            <div class="modal-card">
              <div class="modal-header">
                <h2 id="confirm-title" class="modal-title">
                  {ctx().title}
                </h2>
                <span class="badge badge-danger">{ACTION_LABEL[ctx().request.action] ?? ctx().request.action}</span>
              </div>

              <div class="modal-body">
                <p style={{ margin: 0 }}>{ctx().summary}</p>

                <div class="kv-grid">
                  <div class="kv-cell">
                    <div class="kv-key">影响对象数量（去重）</div>
                    <div class="kv-val num">{ctx().count} 项</div>
                  </div>
                  <div class="kv-cell">
                    <div class="kv-key">绑定配置版本 (configRevision)</div>
                    <div class="kv-val num">rev {ctx().revision}</div>
                  </div>
                </div>

                <div class="field-group">
                  <span class="field-label">目标摘要</span>
                  <div class="chip-list">
                    <For each={ctx().targets}>
                      {(t) => <span class="chip mono">{t}</span>}
                    </For>
                  </div>
                </div>

                <div class="alert alert-info">
                  <span>
                    二次确认将签发绑定当前动作与版本（rev {ctx().revision}）的单次有效确认凭据（confirmationId）。
                  </span>
                </div>
              </div>

              <div class="modal-footer">
                <button type="button" class="btn" disabled={submitting()} onClick={cancel}>
                  取消 (Esc)
                </button>
                <button type="button" class="btn btn-danger" disabled={submitting()} onClick={confirm}>
                  <Show when={submitting()}>
                    <span class="spinner" />
                  </Show>
                  <span>确认执行</span>
                </button>
              </div>
            </div>
          </div>
        );
      }}
    </Show>
  );
}
