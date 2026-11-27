import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import { uuidV4 } from "../api/contract";
import { errorText } from "../api/errors";
import { stageImportFile } from "../api/tauri";
import { CONFLICT_SAMPLE, SAMPLE_LINKS } from "../api/mock/scenarios";
import { store } from "../state/store";

interface ImportDrawerProps {
  open: boolean;
  onClose: () => void;
}

export function ImportDrawer(props: ImportDrawerProps) {
  const [tab, setTab] = createSignal<"links" | "file">("links");
  // Strictly component-local ephemeral input; never persisted or logged.
  const [text, setText] = createSignal("");
  const [selectedFileName, setSelectedFileName] = createSignal("");
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [submitting, setSubmitting] = createSignal(false);
  let fileInputRef: HTMLInputElement | undefined;

  const wipeSensitive = () => {
    setText("");
    setSelectedFileName("");
    setErrorMsg(null);
    if (fileInputRef) fileInputRef.value = "";
  };

  createEffect(() => {
    if (!props.open) {
      wipeSensitive();
    }
  });

  onCleanup(() => {
    wipeSensitive();
  });

  const close = () => {
    wipeSensitive();
    props.onClose();
  };

  const handleSubmitLinks = async (e: Event) => {
    e.preventDefault();
    const raw = text().trim();
    if (!raw) {
      setErrorMsg("请先粘贴至少一条节点分享链接。");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    const res = await store.submitImport({ kind: "share_links", text: raw });
    setSubmitting(false);
    if (!res.ok && res.error) {
      setErrorMsg(errorText(res.error));
      return;
    }
    wipeSensitive();
    props.onClose();
  };

  const handleSubmitFile = async (e: Event) => {
    e.preventDefault();
    const file = fileInputRef?.files?.[0];
    if (!file) {
      setErrorMsg("请先选择一个本地配置文件。");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    const ticket = store.driverKind() === "tauri"
      ? await stageImportFile(file).catch(() => "")
      : `file-ticket-${uuidV4()}`;
    if (!ticket) {
      setSubmitting(false);
      setErrorMsg("无法创建一次性导入票据，请重试。");
      return;
    }
    const res = await store.submitImportFromFile(ticket);
    setSubmitting(false);
    if (!res.ok && res.error) {
      setErrorMsg(errorText(res.error));
      return;
    }
    wipeSensitive();
    props.onClose();
  };

  return (
    <Show when={props.open}>
      <div
        class="drawer-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="import-drawer-title"
        onClick={(e) => {
          if (e.target === e.currentTarget) close();
        }}
      >
        <div class="drawer-panel">
          <div class="modal-header">
            <h2 id="import-drawer-title" class="modal-title">
              导入节点配置
            </h2>
            <button type="button" class="btn btn-sm btn-ghost" onClick={close}>
              关闭
            </button>
          </div>

          <div class="modal-body" style={{ flex: 1 }}>
            <div class="alert alert-info">
              <span>单向安全输入：分享链接与凭据提交或关闭后立即清空，不落盘、不写入日志。</span>
            </div>

            <div class="segmented" style={{ "align-self": "flex-start" }}>
              <button
                type="button"
                class={`seg-btn ${tab() === "links" ? "active" : ""}`}
                onClick={() => {
                  setErrorMsg(null);
                  setTab("links");
                }}
              >
                粘贴分享链接
              </button>
              <button
                type="button"
                class={`seg-btn ${tab() === "file" ? "active" : ""}`}
                onClick={() => {
                  setErrorMsg(null);
                  setTab("file");
                }}
              >
                本地文件导入
              </button>
            </div>

            <Show when={tab() === "links"}>
              <form id="import-links-form" class="view-stack" onSubmit={(e) => void handleSubmitLinks(e)}>
                <div class="field-group">
                  <div class="toolbar">
                    <label class="field-label" for="share-links-input">
                      分享链接（每行一条）
                    </label>
                    <Show when={store.driverKind() === "mock"}>
                      <div class="toolbar-group">
                        <button
                          type="button"
                          class="btn btn-xs"
                          onClick={() => setText(SAMPLE_LINKS)}
                        >
                          填入正常示例
                        </button>
                        <button
                          type="button"
                          class="btn btn-xs"
                          onClick={() => setText(CONFLICT_SAMPLE)}
                        >
                          填入冲突样本
                        </button>
                      </div>
                    </Show>
                  </div>
                  <textarea
                    id="share-links-input"
                    class={`textarea mono ${errorMsg() ? "field-invalid" : ""}`}
                    rows={7}
                    autocomplete="off"
                    spellcheck={false}
                    placeholder="支持 vless://、vmess://、trojan://、ss://、hysteria2://、wg://、masque://"
                    value={text()}
                    onInput={(e) => setText(e.currentTarget.value)}
                  />
                </div>

                <Show when={errorMsg()}>
                  {(msg) => <div class="alert alert-danger">{msg()}</div>}
                </Show>
              </form>
            </Show>

            <Show when={tab() === "file"}>
              <form id="import-file-form" class="view-stack" onSubmit={(e) => void handleSubmitFile(e)}>
                <div class="field-group">
                  <label class="field-label" for="import-file-picker">
                    选择本地节点 / 订阅文件
                  </label>
                  <input
                    id="import-file-picker"
                    ref={fileInputRef}
                    type="file"
                    class="input"
                    onChange={(e) => {
                      const f = e.currentTarget.files?.[0];
                      setSelectedFileName(f ? f.name : "");
                    }}
                  />
                  <Show when={selectedFileName()}>
                    <span class="muted" style={{ "font-size": "12px" }}>
                      已选择：{selectedFileName()}（仅向核心提交一次性导入票据，不在界面缓存明文内容）
                    </span>
                  </Show>
                </div>

                <Show when={errorMsg()}>
                  {(msg) => <div class="alert alert-danger">{msg()}</div>}
                </Show>
              </form>
            </Show>
          </div>

          <div class="modal-footer">
            <button type="button" class="btn" onClick={close} disabled={submitting()}>
              取消
            </button>
            <Show when={tab() === "links"}>
              <button
                type="submit"
                form="import-links-form"
                class="btn btn-primary"
                disabled={submitting()}
              >
                {submitting() ? "正在提交…" : "提交导入"}
              </button>
            </Show>
            <Show when={tab() === "file"}>
              <button
                type="submit"
                form="import-file-form"
                class="btn btn-primary"
                disabled={submitting()}
              >
                {submitting() ? "正在提交…" : "通过文件导入"}
              </button>
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
