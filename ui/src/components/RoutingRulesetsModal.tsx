import { Index, Show, createSignal } from "solid-js";
import { uuidV4 } from "../api/contract";
import { errorText } from "../api/errors";
import type { RoutingRulesetsDto } from "../api/generated";
import { apiClient, store } from "../state/store";

export function RoutingRulesetsModal(props: { initial: RoutingRulesetsDto; revision: string; onClose: () => void }) {
  const [draft, setDraft] = createSignal<RoutingRulesetsDto>(structuredClone(props.initial));
  const [error, setError] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);

  const update = (fn: (value: RoutingRulesetsDto) => void) => {
    const next = structuredClone(draft());
    fn(next);
    setDraft(next);
  };
  const copy = (index: number) => update((next) => {
    const source = next.items[index];
    if (source) next.items.splice(index + 1, 0, { ...structuredClone(source), id: uuidV4(), name: `${source.name} - 副本` });
  });
  const move = (index: number, offset: number) => update((next) => {
    const target = index + offset;
    if (target < 0 || target >= next.items.length) return;
    const [item] = next.items.splice(index, 1);
    next.items.splice(target, 0, item!);
  });
  const save = async (event: Event) => {
    event.preventDefault();
    if (busy()) return;
    if (apiClient.currentStamp.configRevision !== props.revision) {
      setError("配置已更改，请关闭并重新打开规则集管理后再编辑。");
      return;
    }
    setBusy(true);
    setError(null);
    const result = await apiClient.call("routing_rulesets_set", draft());
    setBusy(false);
    if (!result.ok) { setError(errorText(result.error)); return; }
    store.pushToast("success", "规则集修改已提交。");
    props.onClose();
  };

  return <div class="overlay-backdrop" role="dialog" aria-modal="true" aria-labelledby="rulesets-title">
    <form class="modal-card modal-card-wide" onSubmit={(event) => void save(event)}>
      <div class="modal-header"><h2 class="modal-title" id="rulesets-title">管理路由规则集</h2><button type="button" class="btn" onClick={props.onClose} disabled={busy()}>关闭</button></div>
      <div class="modal-body">
        <p class="secondary">选择活动规则集并保存后生效；可复制内置预置，再编辑当前规则。</p>
        <Index each={draft().items}>{(item, index) => <div class="toolbar-group">
          <label><input type="radio" name="active-ruleset" checked={draft().activeRulesetId === item().id} onChange={() => update((next) => { next.activeRulesetId = item().id; })} /> 活动</label>
          <input class="input" aria-label={`规则集名称 ${index + 1}`} required maxlength="128" value={item().name} onInput={(event) => update((next) => { next.items[index]!.name = event.currentTarget.value; })} />
          <button type="button" class="btn btn-xs" onClick={() => copy(index)} disabled={draft().items.length >= 64}>复制</button>
          <button type="button" class="btn btn-xs" onClick={() => move(index, -1)} disabled={index === 0}>上移</button>
          <button type="button" class="btn btn-xs" onClick={() => move(index, 1)} disabled={index === draft().items.length - 1}>下移</button>
          <button type="button" class="btn btn-xs btn-danger" disabled={draft().items.length === 1 || item().id === draft().activeRulesetId} onClick={() => update((next) => { next.items.splice(index, 1); })}>删除</button>
        </div>}</Index>
        <button type="button" class="btn" disabled={draft().items.length >= 64} onClick={() => update((next) => { next.items.push({ id: uuidV4(), name: "新规则集", rules: [] }); })}>新增空规则集</button>
        <Show when={error()}>{(message) => <div class="alert alert-danger" role="alert">{message()}</div>}</Show>
      </div>
      <div class="modal-footer"><button type="button" class="btn" onClick={props.onClose} disabled={busy()}>取消</button><button type="submit" class="btn btn-primary" disabled={busy()}>保存并应用</button></div>
    </form>
  </div>;
}
