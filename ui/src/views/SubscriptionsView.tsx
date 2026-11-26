import { For, Show, createEffect, createSignal, onCleanup } from "solid-js";
import { errorText } from "../api/errors";
import type { SubscriptionDto } from "../api/generated";
import { store } from "../state/store";
import { formatInterval, formatTimestamp } from "../utils/format";

function SubscriptionRow(props: {
  sub: SubscriptionDto;
  onReplaceUrl: (sub: SubscriptionDto) => void;
}) {
  const [enabled, setEnabled] = createSignal(props.sub.enabled);
  const [intervalSec, setIntervalSec] = createSignal(props.sub.intervalSeconds);
  const [saving, setSaving] = createSignal(false);
  const [fieldErr, setFieldErr] = createSignal<string | null>(null);

  createEffect(() => {
    setEnabled(props.sub.enabled);
    setIntervalSec(props.sub.intervalSeconds);
  });

  const dirty = () =>
    enabled() !== props.sub.enabled || intervalSec() !== props.sub.intervalSeconds;

  const save = async () => {
    setSaving(true);
    setFieldErr(null);
    const res = await store.saveSubscriptionSettings(props.sub.id, enabled(), intervalSec());
    setSaving(false);
    if (!res.ok && res.error) {
      setFieldErr(errorText(res.error));
    }
  };

  return (
    <div class="panel">
      <div class="toolbar" style={{ "margin-bottom": "10px" }}>
        <div>
          <div style={{ "font-weight": 700, "font-size": "14px" }}>{props.sub.label}</div>
          <div class="muted mono" style={{ "font-size": "11px" }}>
            ID: {props.sub.id} · 节点数：{props.sub.nodeCount} · 上次刷新：{formatTimestamp(props.sub.lastRefreshAt)}
          </div>
        </div>
        <div class="toolbar-group">
          <span class={`badge ${enabled() ? "badge-ok" : ""}`}>
            {enabled() ? "自动更新已开启" : "已暂停"}
          </span>
          <button
            type="button"
            class="btn btn-sm"
            onClick={() => void store.refreshSubscription(props.sub.id)}
          >
            立即刷新
          </button>
          <button
            type="button"
            class="btn btn-sm"
            onClick={() => props.onReplaceUrl(props.sub)}
          >
            替换订阅地址
          </button>
        </div>
      </div>

      <div class="toolbar">
        <div class="toolbar-group">
          <label class="switch">
            <input
              type="checkbox"
              checked={enabled()}
              onChange={(e) => setEnabled(e.currentTarget.checked)}
            />
            <span>启用定时拉取</span>
          </label>

          <label class="toolbar-group" style={{ gap: "6px" }}>
            <span class="secondary">定时间隔（秒）：</span>
            <input
              type="number"
              min={300}
              max={604800}
              step={60}
              class={`input input-sm num ${fieldErr() ? "field-invalid" : ""}`}
              style={{ width: "110px" }}
              value={intervalSec()}
              onInput={(e) => setIntervalSec(Number(e.currentTarget.value) || 0)}
            />
            <span class="muted" style={{ "font-size": "12px" }}>
              （约 {formatInterval(Math.max(300, intervalSec()))}）
            </span>
          </label>
        </div>

        <Show when={dirty()}>
          <button
            type="button"
            class="btn btn-sm btn-primary"
            disabled={saving()}
            onClick={() => void save()}
          >
            {saving() ? "保存中…" : "保存订阅设置"}
          </button>
        </Show>
      </div>

      <Show when={fieldErr()}>
        {(msg) => <div class="field-error-msg">{msg()}</div>}
      </Show>
    </div>
  );
}

export function SubscriptionsView() {
  const [modalMode, setModalMode] = createSignal<"create" | "replace" | null>(null);
  const [replaceTarget, setReplaceTarget] = createSignal<SubscriptionDto | null>(null);
  // Ephemeral one-way secret URL signal: cleared immediately on submit/close/cleanup.
  const [urlInput, setUrlInput] = createSignal("");
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [submitting, setSubmitting] = createSignal(false);

  const wipeUrl = () => {
    setUrlInput("");
    setErrorMsg(null);
  };

  onCleanup(() => {
    wipeUrl();
  });

  const closeModal = () => {
    wipeUrl();
    setModalMode(null);
    setReplaceTarget(null);
  };

  const openCreate = () => {
    wipeUrl();
    setReplaceTarget(null);
    setModalMode("create");
  };

  const openReplace = (sub: SubscriptionDto) => {
    wipeUrl();
    setReplaceTarget(sub);
    setModalMode("replace");
  };

  const handleSubmitUrl = async (e: Event) => {
    e.preventDefault();
    const raw = urlInput().trim();
    if (!raw) {
      setErrorMsg("请输入合法的 HTTP/HTTPS 订阅地址。");
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    const mode = modalMode();
    const res =
      mode === "replace" && replaceTarget()
        ? await store.submitImport({
            kind: "subscription_url_replace",
            subscriptionId: replaceTarget()!.id,
            url: raw,
          })
        : await store.submitImport({ kind: "subscription_create", url: raw });
    setSubmitting(false);
    if (!res.ok && res.error) {
      setErrorMsg(errorText(res.error));
      return;
    }
    closeModal();
  };

  return (
    <section class="view-stack" aria-label="订阅管理">
      <div class="toolbar">
        <div>
          <span class="secondary">
            订阅地址受安全隔离保护，界面仅展示订阅别名、启用状态、定时周期与节点数，不回显原始 URL。
          </span>
        </div>
        <button type="button" class="btn btn-sm btn-primary" onClick={openCreate}>
          新建订阅
        </button>
      </div>

      <Show
        when={store.subscriptions.length > 0}
        fallback={
          <div class="empty-state">
            <strong>暂无订阅</strong>
            <span class="muted">新建订阅后将自动由安全通道拉取并脱敏登记节点。</span>
            <button type="button" class="btn btn-primary" onClick={openCreate}>
              新建订阅
            </button>
          </div>
        }
      >
        <div class="view-stack">
          <For each={store.subscriptions}>
            {(sub) => <SubscriptionRow sub={sub} onReplaceUrl={openReplace} />}
          </For>
        </div>
      </Show>

      <Show when={modalMode() !== null}>
        <div
          class="overlay-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="sub-modal-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !submitting()) closeModal();
          }}
        >
          <div class="modal-card">
            <div class="modal-header">
              <h2 id="sub-modal-title" class="modal-title">
                {modalMode() === "replace"
                  ? `替换订阅地址：${replaceTarget()?.label ?? ""}`
                  : "新建订阅"}
              </h2>
              <button type="button" class="btn btn-sm btn-ghost" onClick={closeModal}>
                关闭
              </button>
            </div>

            <form class="modal-body" onSubmit={(e) => void handleSubmitUrl(e)}>
              <div class="alert alert-info">
                <span>
                  {modalMode() === "replace"
                    ? "出于安全隔离，不回显旧订阅地址。新地址提交后立即由安全存储接管并清空输入框。"
                    : "单向安全输入：订阅 URL 仅通过强类型命令提交至安全存储，提交或关闭后立即清空。"}
                </span>
              </div>

              <div class="field-group">
                <div class="toolbar">
                  <label class="field-label" for="sub-url-input">
                    订阅地址 (URL)
                  </label>
                  <Show when={store.driverKind() === "mock"}>
                    <button
                      type="button"
                      class="btn btn-xs"
                      onClick={() => setUrlInput("https://sub.example.invalid/feed?token=sample")}
                    >
                      填入示例地址
                    </button>
                  </Show>
                </div>
                <input
                  id="sub-url-input"
                  type="password"
                  class={`input mono ${errorMsg() ? "field-invalid" : ""}`}
                  autocomplete="off"
                  placeholder="https://..."
                  value={urlInput()}
                  onInput={(e) => setUrlInput(e.currentTarget.value)}
                />
              </div>

              <Show when={errorMsg()}>
                {(msg) => <div class="alert alert-danger">{msg()}</div>}
              </Show>

              <div class="modal-footer" style={{ margin: "4px -18px -16px" }}>
                <button type="button" class="btn" disabled={submitting()} onClick={closeModal}>
                  取消
                </button>
                <button type="submit" class="btn btn-primary" disabled={submitting()}>
                  {submitting() ? "提交中…" : "确认提交"}
                </button>
              </div>
            </form>
          </div>
        </div>
      </Show>
    </section>
  );
}
