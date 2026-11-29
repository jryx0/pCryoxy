import { For, Show, createSignal, onCleanup } from "solid-js";
import { errorText } from "../api/errors";
import type { SubscriptionDraftDto, SubscriptionDto, SubscriptionFetchMode, SubscriptionFilterMode } from "../api/generated";
import { apiClient, store } from "../state/store";
import { formatTimestamp } from "../utils/format";
import { Icon } from "../components/Icon";

function draftFrom(sub: SubscriptionDto | null): SubscriptionDraftDto {
  return {
    id: sub?.id ?? null,
    label: sub?.label ?? "",
    url: sub?.url ?? "",
    enabled: sub?.enabled ?? true,
    intervalSeconds: sub?.intervalSeconds ?? 0,
    fetchMode: sub?.fetchMode ?? "auto",
    remarkFilter: sub?.remarkFilter ?? "",
    filterMode: sub?.filterMode ?? "exclude",
    sortOrder: sub?.sortOrder ?? 0,
    memo: sub?.memo ?? "",
    userAgent: sub?.userAgent ?? "",
    customHeaders: sub?.customHeaders.map((header) => ({ ...header })) ?? [],
    clearRemovedNodes: sub?.clearRemovedNodes ?? true,
  };
}

export function SubscriptionsView(props: { onCreatedOrClosed?: () => void }) {
  const [draft, setDraft] = createSignal<SubscriptionDraftDto | null>(props.onCreatedOrClosed ? draftFrom(null) : null);
  const [headers, setHeaders] = createSignal("");
  const [error, setError] = createSignal<string | null>(null);
  const [saving, setSaving] = createSignal(false);
  const [remote, setRemote] = createSignal(false);

  const close = () => {
    setDraft(null);
    setHeaders("");
    setError(null);
  };
  onCleanup(close);
  const dismiss = () => { close(); props.onCreatedOrClosed?.(); };

  const open = (sub: SubscriptionDto | null) => {
    setDraft(draftFrom(sub));
    setRemote(!!sub?.url);
    setHeaders(sub?.customHeaders.map((header) => `${header.name}: ${header.value}`).join("\n") ?? "");
    setError(null);
  };
  const update = (patch: Partial<SubscriptionDraftDto>) => {
    setDraft((current) => current ? { ...current, ...patch } : null);
  };

  const save = async (event: Event) => {
    event.preventDefault();
    const current = draft();
    if (!current || saving()) return;
    if (remote() && !current.url.trim()) {
      setError("远程订阅需要填写 URL。");
      return;
    }
    const lines = remote() ? headers().split(/\r?\n/).filter((line) => line.trim().length > 0) : [];
    const customHeaders: NonNullable<SubscriptionDraftDto["customHeaders"]> = [];
    for (const line of lines) {
      const separator = line.indexOf(":");
      if (separator <= 0) {
        setError("自定义请求头每行须为「名称: 值」。");
        return;
      }
      customHeaders.push({ name: line.slice(0, separator).trim(), value: line.slice(separator + 1).trim() });
    }
    setSaving(true);
    setError(null);
    const result = await apiClient.call("subscription_upsert", { ...current, url: remote() ? current.url : "", customHeaders });
    setSaving(false);
    if (!result.ok) {
      setError(errorText(result.error));
      return;
    }
    store.pushToast("success", "分组设置已提交；可按需刷新订阅。");
    dismiss();
  };

  return (
    <section class="view-stack" aria-label="订阅管理">
      <Show when={!props.onCreatedOrClosed}>
      <div class="toolbar">
        <span class="secondary">URL 留空可创建本地分组；保存分组不会立即拉取。</span>
        <button type="button" class="btn btn-primary" onClick={() => open(null)}><Icon name="add" />新增分组</button>
      </div>
      <Show when={store.subscriptions.length > 0} fallback={
        <div class="empty-state">
          <span class="empty-mark"><Icon name="subscriptions" /></span>
          <strong>暂无分组</strong>
          <span>点击上方「新增分组」，创建本地分组或添加远程订阅。</span>
        </div>
      }>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>分组</th><th>类型</th><th>订阅地址</th><th>节点</th><th>上次更新</th><th>操作</th></tr></thead>
          <tbody>
            <For each={store.subscriptions}>
              {(sub) => <tr>
                <td>{sub.label}</td>
                <td><Icon name={sub.url ? "subscriptions" : "folder"}/>{sub.url ? "远程订阅" : "本地分组"}</td>
                <td>{sub.url || "本地分组"}</td>
                <td class="num">{sub.nodeCount}</td>
                <td>{formatTimestamp(sub.lastRefreshAt)}</td>
                <td><div class="toolbar-group">
                  <button type="button" class="btn btn-xs" onClick={() => open(sub)}><Icon name="edit"/>编辑</button>
                  <button type="button" class="btn btn-xs" disabled={!sub.url} onClick={() => void store.refreshSubscription(sub.id)}><Icon name="refresh"/>更新</button>
                </div></td>
              </tr>}
            </For>
          </tbody>
        </table>
      </div>
      </Show>
      </Show>
      <Show when={draft()}>
        {(value) => <div class="overlay-backdrop" role="dialog" aria-modal="true" aria-labelledby="subscription-title">
          <form class="modal-card" onSubmit={(event) => void save(event)}>
            <div class="modal-header">
              <h2 class="modal-title" id="subscription-title">{value().id ? "编辑分组" : "新增分组"}</h2>
              <button type="button" class="btn btn-ghost" onClick={dismiss}>关闭</button>
            </div>
            <div class="modal-body">
              <fieldset>
                <legend>类型</legend>
                <label><input type="radio" name="subscription-type" checked={!remote()} onChange={() => setRemote(false)} /> 本地分组</label>
                <label><input type="radio" name="subscription-type" checked={remote()} onChange={() => setRemote(true)} /> 远程订阅</label>
              </fieldset>
              <label class="field-group">名称<input class="input" required value={value().label} onInput={(e) => update({ label: e.currentTarget.value })} /></label>
              <Show when={remote()}>
              <label class="field-group">订阅 URL<input class="input" type="text" autocomplete="off" required={remote()} value={value().url} onInput={(e) => update({ url: e.currentTarget.value })} /></label>
              <label><input type="checkbox" checked={value().enabled} onChange={(e) => update({ enabled: e.currentTarget.checked })} /> 启用更新</label>
              <label class="field-group">更新间隔（秒，0 为手动）<input class="input" type="number" min="0" max="4294967295" value={value().intervalSeconds} onInput={(e) => update({ intervalSeconds: Number(e.currentTarget.value) })} /></label>
              <label class="field-group">拉取方式<select class="select" value={value().fetchMode} onChange={(e) => update({ fetchMode: e.currentTarget.value as SubscriptionFetchMode })}>
                <option value="auto">自动</option><option value="direct">直连</option><option value="proxy">通过代理</option>
              </select></label>
              <label class="field-group">备注过滤（支持字面值及 | 备选）<input class="input" value={value().remarkFilter ?? ""} onInput={(e) => update({ remarkFilter: e.currentTarget.value })} /></label>
              <label class="field-group">过滤模式<select class="select" value={value().filterMode} onChange={(e) => update({ filterMode: e.currentTarget.value as SubscriptionFilterMode })}>
                <option value="exclude">排除</option><option value="include">包含</option>
              </select></label>
              <label class="field-group">User-Agent<input class="input" value={value().userAgent ?? ""} onInput={(e) => update({ userAgent: e.currentTarget.value })} /></label>
              <label class="field-group">自定义请求头（每行一对）<textarea class="textarea" autocomplete="off" value={headers()} onInput={(e) => setHeaders(e.currentTarget.value)} /></label>
              <label><input type="checkbox" checked={value().clearRemovedNodes} onChange={(e) => update({ clearRemovedNodes: e.currentTarget.checked })} /> 更新时清除远端已下线节点</label>
              </Show>
              <label class="field-group">排序<input class="input" type="number" value={value().sortOrder ?? 0} onInput={(e) => update({ sortOrder: Number(e.currentTarget.value) })} /></label>
              <label class="field-group">备注<textarea class="textarea" value={value().memo ?? ""} onInput={(e) => update({ memo: e.currentTarget.value })} /></label>
              <Show when={error()}>{(message) => <div class="alert alert-danger" role="alert">{message()}</div>}</Show>
            </div>
            <div class="modal-footer">
              <button type="button" class="btn" onClick={dismiss} disabled={saving()}>取消</button>
              <button type="submit" class="btn btn-primary" disabled={saving()}>保存</button>
            </div>
          </form>
        </div>}
      </Show>
    </section>
  );
}
