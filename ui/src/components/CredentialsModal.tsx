import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import { errorText } from "../api/errors";
import type { NodeViewDto } from "../api/generated";
import { store } from "../state/store";

interface CredentialsModalProps {
  node: NodeViewDto | null;
  onClose: () => void;
}

export function CredentialsModal(props: CredentialsModalProps) {
  // Ephemeral single-direction secret state: cleared on close, submit, and cleanup.
  const [value, setValue] = createSignal("");
  const [showPlain, setShowPlain] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [submitting, setSubmitting] = createSignal(false);

  const wipe = () => {
    setValue("");
    setShowPlain(false);
    setErrorMsg(null);
  };

  createEffect(() => {
    if (!props.node) wipe();
  });

  onCleanup(() => {
    wipe();
  });

  const close = () => {
    wipe();
    props.onClose();
  };

  const handleSubmit = async (e: Event) => {
    e.preventDefault();
    const target = props.node;
    if (!target) return;
    const trimmed = value().trim();
    if (!trimmed) {
      setErrorMsg("请输入新的节点凭据。");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    const res = await store.replaceNodeCredentials(target.id, trimmed);
    setSubmitting(false);
    if (!res.ok && res.error) {
      setErrorMsg(errorText(res.error));
      return;
    }
    wipe();
    props.onClose();
  };

  return (
    <Show when={props.node}>
      {(node) => (
        <div
          class="overlay-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="cred-modal-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !submitting()) close();
          }}
        >
          <div class="modal-card">
            <div class="modal-header">
              <h2 id="cred-modal-title" class="modal-title">
                替换节点凭据
              </h2>
              <button type="button" class="btn btn-sm btn-ghost" onClick={close}>
                关闭
              </button>
            </div>

            <form class="modal-body" onSubmit={(e) => void handleSubmit(e)}>
              <div class="kv-grid">
                <div class="kv-cell">
                  <div class="kv-key">目标节点</div>
                  <div class="kv-val">{node().label}</div>
                </div>
                <div class="kv-cell">
                  <div class="kv-key">脱敏端点</div>
                  <div class="kv-val mono">{node().endpointDisplay}</div>
                </div>
              </div>

              <div class="alert alert-info">
                <span>出于安全隔离，不回显旧凭据。新凭据提交后立即由安全存储接管并清空界面输入。</span>
              </div>

              <div class="field-group">
                <div class="toolbar">
                  <label class="field-label" for="new-credential-input">
                    新凭据（UUID / 密码 / 私钥）
                  </label>
                  <button
                    type="button"
                    class="btn btn-xs btn-ghost"
                    onClick={() => setShowPlain((v) => !v)}
                  >
                    {showPlain() ? "隐藏" : "临时显示"}
                  </button>
                </div>
                <input
                  id="new-credential-input"
                  type={showPlain() ? "text" : "password"}
                  class={`input mono ${errorMsg() ? "field-invalid" : ""}`}
                  autocomplete="new-password"
                  placeholder="输入新的节点凭据"
                  value={value()}
                  onInput={(e) => setValue(e.currentTarget.value)}
                />
              </div>

              <Show when={errorMsg()}>
                {(msg) => <div class="alert alert-danger">{msg()}</div>}
              </Show>

              <div class="modal-footer" style={{ margin: "4px -18px -16px" }}>
                <button type="button" class="btn" disabled={submitting()} onClick={close}>
                  取消
                </button>
                <button type="submit" class="btn btn-primary" disabled={submitting()}>
                  {submitting() ? "提交中…" : "确认替换凭据"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </Show>
  );
}
