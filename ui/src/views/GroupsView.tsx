import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import { errorText } from "../api/errors";
import type { HealthSettingsDto, Strategy } from "../api/generated";
import { store } from "../state/store";
import { STRATEGY_LABEL, formatLatency } from "../utils/format";
import { Icon } from "../components/Icon";

export function GroupsView() {
  const [selectedId, setSelectedId] = createSignal<string | null>(null);
  const [isCreating, setIsCreating] = createSignal(false);

  // Group editor draft
  const [label, setLabel] = createSignal("");
  const [strategy, setStrategy] = createSignal<Strategy>("failover");
  const [toleranceMs, setToleranceMs] = createSignal(50);
  const [memberIds, setMemberIds] = createSignal<string[]>([]);
  const [groupErr, setGroupErr] = createSignal<{ msg: string; field: string | null } | null>(null);
  const [savingGroup, setSavingGroup] = createSignal(false);

  // Global HealthSettings draft
  const [healthDraft, setHealthDraft] = createSignal<HealthSettingsDto>({
    intervalMs: 30000,
    timeoutMs: 5000,
    concurrency: 16,
    failuresToIsolate: 3,
    successesToRecover: 2,
  });
  const [healthDirty, setHealthDirty] = createSignal(false);
  const [healthErr, setHealthErr] = createSignal<string | null>(null);
  const [savingHealth, setSavingHealth] = createSignal(false);

  const activeGroup = createMemo(() => {
    if (isCreating()) return null;
    const id = selectedId();
    return store.groups.find((g) => g.id === id) ?? store.groups[0] ?? null;
  });

  createEffect(() => {
    const snap = store.snapshot();
    if (snap && !healthDirty()) {
      setHealthDraft({ ...snap.healthSettings });
    }
  });

  createEffect(() => {
    if (isCreating()) return;
    const g = activeGroup();
    if (g) {
      setSelectedId(g.id);
      setLabel(g.label);
      setStrategy(g.strategy);
      setToleranceMs(g.toleranceMs);
      setMemberIds([...g.nodeIds]);
      setGroupErr(null);
    }
  });

  const startCreate = () => {
    setIsCreating(true);
    setSelectedId(null);
    setLabel("新策略组");
    setStrategy("failover");
    setToleranceMs(50);
    setMemberIds([]);
    setGroupErr(null);
  };

  const selectGroup = (id: string) => {
    setIsCreating(false);
    setSelectedId(id);
    setGroupErr(null);
  };

  const nodeMap = createMemo(() => new Map(store.nodes.map((n) => [n.id, n])));

  const toggleMember = (nodeId: string) => {
    setMemberIds((prev) =>
      prev.includes(nodeId) ? prev.filter((id) => id !== nodeId) : [...prev, nodeId],
    );
  };

  const moveMember = (index: number, delta: -1 | 1) => {
    setMemberIds((prev) => {
      const target = index + delta;
      if (target < 0 || target >= prev.length) return prev;
      const copy = [...prev];
      const [item] = copy.splice(index, 1);
      copy.splice(target, 0, item!);
      return copy;
    });
  };

  const handleSaveGroup = async (e: Event) => {
    e.preventDefault();
    setSavingGroup(true);
    setGroupErr(null);
    const res = await store.upsertGroup({
      id: isCreating() ? null : (activeGroup()?.id ?? null),
      label: label(),
      strategy: strategy(),
      nodeIds: memberIds(),
      toleranceMs: toleranceMs(),
    });
    setSavingGroup(false);
    if (!res.ok && res.error) {
      setGroupErr({ msg: errorText(res.error), field: res.error.field });
      return;
    }
    setIsCreating(false);
  };

  const handleDeleteGroup = async () => {
    const g = activeGroup();
    if (!g) return;
    setGroupErr(null);
    const res = await store.removeGroup(g.id);
    if (!res.ok && !res.cancelled && res.error) {
      setGroupErr({ msg: errorText(res.error), field: res.error.field });
    }
  };

  const handleSaveHealth = async (e: Event) => {
    e.preventDefault();
    setSavingHealth(true);
    setHealthErr(null);
    const res = await store.saveHealthSettings(healthDraft());
    setSavingHealth(false);
    if (!res.ok && res.error) {
      setHealthErr(errorText(res.error));
      return;
    }
    setHealthDirty(false);
  };

  const updateHealthField = <K extends keyof HealthSettingsDto>(key: K, val: number) => {
    setHealthDirty(true);
    setHealthDraft((prev) => ({ ...prev, [key]: val }));
  };

  return (
    <section class="view-stack" aria-label="策略组与健康探测">
      <div class="split-grid">
        {/* Left: Group list */}
        <div class="panel view-stack">
          <div class="panel-header" style={{ "margin-bottom": 0 }}>
            <h2 class="panel-title"><Icon name="groups"/>策略组列表 ({store.groups.length})</h2>
            <button type="button" class="btn btn-sm btn-primary" onClick={startCreate}>
              <Icon name="add"/>新建策略组
            </button>
          </div>

          <Show
            when={store.groups.length > 0}
            fallback={
              <div class="empty-state">
                <span class="empty-mark"><Icon name="groups" /></span>
                <strong>暂无策略组</strong>
                <span>可创建故障转移、最低延迟或轮询均衡策略组。</span>
              </div>
            }
          >
            <div class="view-stack" style={{ gap: "8px" }}>
              <For each={store.groups}>
                {(g) => {
                  const winner = () => (g.selectedNodeId ? nodeMap().get(g.selectedNodeId) : undefined);
                  const allIsolated = () => g.nodeIds.length > 0 && g.selectedNodeId === null;
                  const isSel = () => !isCreating() && activeGroup()?.id === g.id;
                  return (
                    <button
                      type="button"
                      class={`group-card ${isSel() ? "selected" : ""}`}
                      onClick={() => selectGroup(g.id)}
                    >
                      <div class="toolbar" style={{ width: "100%" }}>
                        <strong>{g.label}</strong>
                        <span class="badge badge-accent">{STRATEGY_LABEL[g.strategy]}</span>
                      </div>
                      <div class="toolbar" style={{ width: "100%", "font-size": "12px" }}>
                        <span class="muted num">{g.nodeIds.length} 个成员</span>
                        <Show
                          when={!allIsolated()}
                          fallback={<span class="badge badge-danger">全员隔离 · 默认拒绝</span>}
                        >
                          <span class="badge badge-ok">
                            当前：{winner()?.label ?? "未选定"}
                            <Show when={winner()?.latencyMs !== null && winner()?.latencyMs !== undefined}>
                              <span class="num">({formatLatency(winner()!.latencyMs)})</span>
                            </Show>
                          </span>
                        </Show>
                      </div>
                    </button>
                  );
                }}
              </For>
            </div>
          </Show>
        </div>

        {/* Right: Group editor */}
        <div class="panel">
          <Show
            when={isCreating() || activeGroup() !== null}
            fallback={
              <div class="empty-state">
                <strong>请选择或新建策略组</strong>
                <span class="muted">P0 边界：策略组成员仅允许直接选择节点（不支持嵌套其他策略组）。</span>
              </div>
            }
          >
            <form class="view-stack" onSubmit={(e) => void handleSaveGroup(e)}>
              <div class="panel-header" style={{ "margin-bottom": 0 }}>
                <h2 class="panel-title">
                  {isCreating() ? "新建策略组" : `编辑策略组：${activeGroup()?.label ?? ""}`}
                </h2>
                <div class="toolbar-group">
                  <Show when={!isCreating() && activeGroup()}>
                    {(g) => (
                      <>
                        <button
                          type="button"
                          class="btn btn-sm"
                          disabled={g().nodeIds.length === 0}
                          onClick={() => void store.startProbe(g().nodeIds)}
                        >
                          探测本组成员
                        </button>
                        <button
                          type="button"
                          class="btn btn-sm btn-danger"
                          onClick={() => void handleDeleteGroup()}
                        >
                          删除策略组
                        </button>
                      </>
                    )}
                  </Show>
                </div>
              </div>

              <Show
                when={
                  !isCreating() &&
                  activeGroup() &&
                  activeGroup()!.nodeIds.length > 0 &&
                  activeGroup()!.selectedNodeId === null
                }
              >
                <div class="alert alert-danger" role="alert">
                  <span>
                    告警：该策略组下全部成员节点均处于不可用/隔离状态，当前已按 fail-closed 策略默认拒绝流量（不漏向直连）。
                  </span>
                </div>
              </Show>

              <div class="form-grid-2">
                <div class="field-group">
                  <label class="field-label" for="group-label-input">
                    策略组名称
                  </label>
                  <input
                    id="group-label-input"
                    class={`input ${groupErr()?.field === "label" ? "field-invalid" : ""}`}
                    value={label()}
                    onInput={(e) => setLabel(e.currentTarget.value)}
                  />
                </div>

                <div class="field-group">
                  <label class="field-label" for="group-strategy-select">
                    调度策略
                  </label>
                  <select
                    id="group-strategy-select"
                    class="select"
                    value={strategy()}
                    onChange={(e) => setStrategy(e.currentTarget.value as Strategy)}
                  >
                    <option value="failover">故障转移 (failover)</option>
                    <option value="lowest_latency">最低延迟 (lowest_latency)</option>
                    <option value="round_robin">轮询均衡 (round_robin)</option>
                  </select>
                </div>
              </div>

              <Show when={strategy() === "failover"}>
                <div class="alert alert-info">
                  <span>故障转移模式：下方已选成员的上下排列顺序即为优先故障转移顺序。</span>
                </div>
              </Show>

              <Show when={strategy() === "lowest_latency"}>
                <div class="form-grid-2">
                  <div class="field-group">
                    <label class="field-label" for="group-tolerance-input">
                      防抖容差 toleranceMs（默认 50 ms）
                    </label>
                    <input
                      id="group-tolerance-input"
                      type="number"
                      min={0}
                      max={5000}
                      class="input num"
                      value={toleranceMs()}
                      onInput={(e) => setToleranceMs(Number(e.currentTarget.value) || 0)}
                    />
                  </div>
                  <div class="alert alert-info" style={{ "align-self": "end" }}>
                    <span>仅当新节点延迟优于当前节点超过容差阈值时才切换。</span>
                  </div>
                </div>
              </Show>

              <Show when={strategy() === "round_robin"}>
                <div class="alert alert-info">
                  <span>
                    轮询均衡说明：调度池仅纳入 <code>active</code> 状态节点；当可用池为空时默认拒绝（fail-closed），绝不静默漏向直连。
                  </span>
                </div>
              </Show>

              <div class="form-grid-2">
                <div class="field-group">
                  <span class="field-label">
                    已选成员与优先级顺序（{memberIds().length}）
                  </span>
                  <div
                    class={`member-picker ${groupErr()?.field === "members" ? "field-invalid" : ""}`}
                  >
                    <Show
                      when={memberIds().length > 0}
                      fallback={<span class="muted" style={{ padding: "8px" }}>请从右侧勾选至少一个节点</span>}
                    >
                      <For each={memberIds()}>
                        {(id, idx) => {
                          const n = () => nodeMap().get(id);
                          return (
                            <div class="member-row">
                              <div style={{ "min-width": 0 }}>
                                <span class="num muted" style={{ "margin-right": "6px" }}>
                                  #{idx() + 1}
                                </span>
                                <strong>{n()?.label ?? id}</strong>
                                <span class="muted num" style={{ "margin-left": "6px", "font-size": "11px" }}>
                                  {formatLatency(n()?.latencyMs ?? null)}
                                </span>
                              </div>
                              <div class="toolbar-group" style={{ gap: "4px" }}>
                                <button
                                  type="button"
                                  class="btn btn-xs"
                                  disabled={idx() === 0}
                                  onClick={() => moveMember(idx(), -1)}
                                  title="上移优先级"
                                >
                                  ↑
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-xs"
                                  disabled={idx() === memberIds().length - 1}
                                  onClick={() => moveMember(idx(), 1)}
                                  title="下移优先级"
                                >
                                  ↓
                                </button>
                                <button
                                  type="button"
                                  class="btn btn-xs btn-ghost"
                                  onClick={() => toggleMember(id)}
                                >
                                  移除
                                </button>
                              </div>
                            </div>
                          );
                        }}
                      </For>
                    </Show>
                  </div>
                </div>

                <div class="field-group">
                  <span class="field-label">可选节点池（G4：仅限节点，不可嵌套策略组）</span>
                  <div class="member-picker">
                    <Show
                      when={store.nodes.length > 0}
                      fallback={<span class="muted" style={{ padding: "8px" }}>暂无可选节点，请先导入节点。</span>}
                    >
                      <For each={store.nodes}>
                        {(n) => (
                          <label class="member-option">
                            <span class="toolbar-group" style={{ gap: "6px" }}>
                              <input
                                type="checkbox"
                                checked={memberIds().includes(n.id)}
                                onChange={() => toggleMember(n.id)}
                              />
                              <span>{n.label}</span>
                            </span>
                            <span class="muted num" style={{ "font-size": "11px" }}>
                              {formatLatency(n.latencyMs)}
                            </span>
                          </label>
                        )}
                      </For>
                    </Show>
                  </div>
                </div>
              </div>

              <Show when={groupErr()}>
                {(err) => <div class="alert alert-danger">{err().msg}</div>}
              </Show>

              <div class="toolbar">
                <span class="muted" style={{ "font-size": "12px" }}>
                  修改成员或策略后点击保存以提交至配置版本队列。
                </span>
                <div class="toolbar-group">
                  <Show when={isCreating()}>
                    <button
                      type="button"
                      class="btn btn-sm"
                      onClick={() => setIsCreating(false)}
                    >
                      取消新建
                    </button>
                  </Show>
                  <button type="submit" class="btn btn-sm btn-primary" disabled={savingGroup()}>
                    {savingGroup() ? "提交中…" : "保存策略组"}
                  </button>
                </div>
              </div>
            </form>
          </Show>
        </div>
      </div>

      {/* Global Health Settings */}
      <form class="panel view-stack" onSubmit={(e) => void handleSaveHealth(e)}>
        <div class="panel-header" style={{ "margin-bottom": 0 }}>
          <div>
            <h2 class="panel-title"><Icon name="probe" />全局 HTTP 204 健康探测参数</h2>
            <span class="muted" style={{ "font-size": "12px" }}>
              P0 默认基线：30000ms 周期 / 5000ms 超时 / 16 并发 / 3 次失败隔离 / 2 次成功恢复
            </span>
          </div>
          <div class="toolbar-group">
            <button
              type="button"
              class="btn btn-sm"
              disabled={store.nodes.length === 0}
              onClick={() => void store.startProbe([])}
            >
              立即全量 HTTP 204 探测
            </button>
            <button
              type="submit"
              class="btn btn-sm btn-primary"
              disabled={!healthDirty() || savingHealth()}
            >
              {savingHealth() ? "保存中…" : "保存探测设置"}
            </button>
          </div>
        </div>

        <div class="form-grid-3">
          <div class="field-group">
            <label class="field-label" for="hs-interval">
              探测周期 intervalMs
            </label>
            <input
              id="hs-interval"
              type="number"
              min={5000}
              class="input input-sm num"
              value={healthDraft().intervalMs}
              onInput={(e) => updateHealthField("intervalMs", Number(e.currentTarget.value) || 0)}
            />
          </div>
          <div class="field-group">
            <label class="field-label" for="hs-timeout">
              单次超时 timeoutMs
            </label>
            <input
              id="hs-timeout"
              type="number"
              min={500}
              class="input input-sm num"
              value={healthDraft().timeoutMs}
              onInput={(e) => updateHealthField("timeoutMs", Number(e.currentTarget.value) || 0)}
            />
          </div>
          <div class="field-group">
            <label class="field-label" for="hs-concurrency">
              最大并发 concurrency
            </label>
            <input
              id="hs-concurrency"
              type="number"
              min={1}
              max={64}
              class="input input-sm num"
              value={healthDraft().concurrency}
              onInput={(e) => updateHealthField("concurrency", Number(e.currentTarget.value) || 0)}
            />
          </div>
          <div class="field-group">
            <label class="field-label" for="hs-fail">
              连续失败隔离 failuresToIsolate
            </label>
            <input
              id="hs-fail"
              type="number"
              min={1}
              class="input input-sm num"
              value={healthDraft().failuresToIsolate}
              onInput={(e) => updateHealthField("failuresToIsolate", Number(e.currentTarget.value) || 0)}
            />
          </div>
          <div class="field-group">
            <label class="field-label" for="hs-recover">
              连续成功恢复 successesToRecover
            </label>
            <input
              id="hs-recover"
              type="number"
              min={1}
              class="input input-sm num"
              value={healthDraft().successesToRecover}
              onInput={(e) => updateHealthField("successesToRecover", Number(e.currentTarget.value) || 0)}
            />
          </div>
        </div>

        <Show when={healthErr()}>
          {(msg) => <div class="alert alert-danger">{msg()}</div>}
        </Show>
      </form>
    </section>
  );
}
