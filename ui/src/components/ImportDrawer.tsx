import { For, Show, createEffect, createSignal, onCleanup } from "solid-js";
import { uuidV4 } from "../api/contract";
import { errorText } from "../api/errors";
import { stageImportFile } from "../api/tauri";
import { CONFLICT_SAMPLE, SAMPLE_LINKS } from "../api/mock/scenarios";
import { apiClient, store } from "../state/store";
import { moveNodes } from "../utils/nodeGroups";
import { OP_STATE_LABEL } from "../utils/format";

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
  const [group, setGroup] = createSignal("");
  const [alias, setAlias] = createSignal("");
  const [review, setReview] = createSignal<{ existing: Set<string>; operationId: string } | null>(null);
  const [chosen, setChosen] = createSignal<string[]>([]);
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
      setGroup(""); setAlias(""); setReview(null); setChosen([]);
    }
  });

  onCleanup(() => {
    wipeSensitive();
  });

  const close = () => {
    if (submitting()) return;
    wipeSensitive();
    props.onClose();
  };

  const afterImport = (existing: Set<string>, operationId?: string) => {
    wipeSensitive();
    if ((group() || alias().trim()) && operationId) setReview({ existing, operationId });
    else props.onClose();
  };
  const applyMetadata = async () => {
    const ids = chosen();
    if (!ids.length || submitting()) return;
    setSubmitting(true); setErrorMsg(null);
    try {
      if (alias().trim()) for (const [i,id] of ids.entries()) {
        const detail = await apiClient.call("node_detail_get", { id });
        if (!detail.ok) { setErrorMsg(errorText(detail.error)); return; }
        const label = ids.length === 1 ? alias().trim() : `${alias().trim()} ${i + 1}`;
        const result = await apiClient.call("node_update", { id, label, address: detail.value.address, port: detail.value.port,
          credentials: null, protocolOptions: null, transportOptions: null, securityOptions: null });
        if (!result.ok) { setErrorMsg(`别名未全部应用：${errorText(result.error)}`); return; }
      }
      if (group()) {
        const error = await moveNodes(group(), ids);
        if (error) { setErrorMsg(`分组未更新：${error}`); return; }
      }
      store.pushToast("success", "导入节点属性已提交。"); props.onClose();
    } finally { setSubmitting(false); }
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
    const existing = new Set(store.nodes.map((node) => node.id));
    const res = await store.submitImport({ kind: "share_links", text: raw });
    setSubmitting(false);
    if (!res.ok && res.error) {
      setErrorMsg(errorText(res.error));
      return;
    }
    afterImport(existing, res.operationId);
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
    const existing = new Set(store.nodes.map((node) => node.id));
    const res = await store.submitImportFromFile(ticket);
    setSubmitting(false);
    if (!res.ok && res.error) {
      setErrorMsg(errorText(res.error));
      return;
    }
    afterImport(existing, res.operationId);
  };

  return (
    <Show when={props.open}>
      <div
        class="overlay-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="import-drawer-title"
        onClick={(e) => {
          if (e.target === e.currentTarget) close();
        }}
      >
        <div class="modal-card">
          <div class="modal-header">
            <h2 id="import-drawer-title" class="modal-title">
              导入节点
            </h2>
            <button type="button" class="btn btn-sm btn-ghost" onClick={close}>
              关闭
            </button>
          </div>

          <div class="modal-body" style={{ flex: 1 }}>
            <div class="alert alert-info">
              <span>单向安全输入：分享链接与凭据提交或关闭后立即清空，不落盘、不写入日志。</span>
            </div>

            <Show when={review()} fallback={<>
              <label class="field-group">目标分组<select class="select" value={group()} onChange={(e) => setGroup(e.currentTarget.value)}>
                <option value="">其他（不移动）</option><For each={store.subscriptions}>{(sub) => <option value={sub.id}>{sub.label}</option>}</For>
              </select></label>
              <label class="field-group">节点别名<input class="input" placeholder="留空保留原名，多节点自动编号" value={alias()} onInput={(e) => setAlias(e.currentTarget.value)} /></label>
            </>}>{(pending) => <div class="view-stack">
              <strong>确认要应用属性的新节点</strong>
              <Show when={store.operations.find(op => op.id === pending().operationId)}>{(op) =>
                <span class="secondary">导入状态：{OP_STATE_LABEL[op().state]}</span>}</Show>
              <span class="secondary">导入与属性修改分两步执行。请核对下列新增节点；未勾选的节点不会修改。</span>
              <For each={store.nodes.filter((n) => !pending().existing.has(n.id))} fallback={<span class="muted">尚无新增节点；可关闭并在操作历史或冲突处理中查看结果。</span>}>{(node) =>
                <label><input type="checkbox" checked={chosen().includes(node.id)} onChange={(e) => setChosen(e.currentTarget.checked ? [...chosen(), node.id] : chosen().filter(id => id !== node.id))} /> {node.label} · {node.endpointDisplay}</label>}</For>
              <Show when={errorMsg()}>{(msg) => <span class="field-error-msg" role="alert">{msg()}</span>}</Show>
            </div>}</Show>
            <Show when={!review()}>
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
            </Show>
          </div>

          <div class="modal-footer">
            <button type="button" class="btn" onClick={close} disabled={submitting()}>
              取消
            </button>
            <Show when={review()}><button class="btn btn-primary" disabled={submitting() || !chosen().length} onClick={() => void applyMetadata()}>应用属性</button></Show>
            <Show when={!review() && tab() === "links"}>
              <button
                type="submit"
                form="import-links-form"
                class="btn btn-primary"
                disabled={submitting()}
              >
                {submitting() ? "正在提交…" : "提交导入"}
              </button>
            </Show>
            <Show when={!review() && tab() === "file"}>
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
