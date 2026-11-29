import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import { errorText } from "../api/errors";
import type { ActionDto, DomainDto, IpDto, Network, PortRangeDto, RoutingRulesetsDto, RuleDto, Sniff } from "../api/generated";
import { RoutingRulesetsModal } from "../components/RoutingRulesetsModal";
import { apiClient, store } from "../state/store";
import { Icon } from "../components/Icon";

const NETWORKS: ReadonlyArray<Network> = ["tcp", "udp"];
const SNIFFS: ReadonlyArray<Sniff> = ["http", "tls", "quic", "bittorrent"];

function cloneRules(list: readonly RuleDto[]): RuleDto[] {
  return JSON.parse(JSON.stringify(list)) as RuleDto[];
}

function emptyRule(existing: readonly RuleDto[]): RuleDto {
  let id: string;
  do {
    const parts = crypto.getRandomValues(new Uint32Array(2));
    id = ((BigInt(parts[0]!) << 32n) | BigInt(parts[1]!) | 1n).toString();
  } while (existing.some((rule) => rule.id === id));
  return {
    id,
    enabled: true,
    domains: [],
    ips: [],
    ports: [],
    networks: [],
    sniff: [],
    action: { kind: "direct" },
  };
}

function formatDomain(d: DomainDto): string {
  switch (d.kind) {
    case "exact":
      return `domain:${d.value}`;
    case "suffix":
      return `suffix:${d.value}`;
    case "keyword":
      return `keyword:${d.value}`;
    case "geosite":
      return `geosite:${d.tag}`;
  }
}

function formatIp(ip: IpDto): string {
  return ip.kind === "cidr" ? `cidr:${ip.value}` : `geoip:${ip.tag}`;
}

export function RoutingView() {
  const [draft, setDraft] = createSignal<RuleDto[]>([]);
  const [dirty, setDirty] = createSignal(false);
  const [applyingOpId, setApplyingOpId] = createSignal<string | null>(null);
  const [submitErr, setSubmitErr] = createSignal<string | null>(null);
  const [dragIndex, setDragIndex] = createSignal<number | null>(null);
  const [dropIndex, setDropIndex] = createSignal<number | null>(null);
  const [rulesetsDraft, setRulesetsDraft] = createSignal<{ initial: RoutingRulesetsDto; revision: string } | null>(null);

  // Rule drawer editor state
  const [editingIndex, setEditingIndex] = createSignal<number | null>(null);
  const [editingIsNew, setEditingIsNew] = createSignal(false);
  const [editDraft, setEditDraft] = createSignal<RuleDto | null>(null);
  const [newDomainKind, setNewDomainKind] = createSignal<DomainDto["kind"]>("suffix");
  const [newDomainVal, setNewDomainVal] = createSignal("");
  const [newIpKind, setNewIpKind] = createSignal<IpDto["kind"]>("cidr");
  const [newIpVal, setNewIpVal] = createSignal("");
  const [newPortFirst, setNewPortFirst] = createSignal(443);
  const [newPortLast, setNewPortLast] = createSignal(443);

  createEffect(() => {
    const committed = store.rules;
    if (!dirty()) {
      setDraft(cloneRules(committed));
    }
  });

  const applyingOp = createMemo(() => {
    const id = applyingOpId();
    if (!id) return null;
    return store.operations.find((o) => o.id === id) ?? null;
  });

  const nodeLabel = (id: string) => store.nodes.find((n) => n.id === id)?.label ?? id;
  const groupLabel = (id: string) => store.groups.find((g) => g.id === id)?.label ?? id;

  const actionLabel = (a: ActionDto): string => {
    switch (a.kind) {
      case "direct":
        return "直连 (direct)";
      case "reject":
        return "拒绝 (reject)";
      case "proxy":
        return "默认代理 (proxy)";
      case "node":
        return `节点: ${nodeLabel(a.nodeId)}`;
      case "group":
        return `策略组: ${groupLabel(a.groupId)}`;
    }
  };

  const actionBadgeClass = (a: ActionDto): string => {
    switch (a.kind) {
      case "direct":
        return "badge badge-ok";
      case "reject":
        return "badge badge-danger";
      default:
        return "badge badge-accent";
    }
  };

  const mutateDraft = (fn: (next: RuleDto[]) => void) => {
    const next = cloneRules(draft());
    fn(next);
    setDraft(next);
    setDirty(true);
    setSubmitErr(null);
  };

  const moveRule = (from: number, to: number) => {
    if (from === to || to < 0 || to >= draft().length) return;
    mutateDraft((next) => {
      const [item] = next.splice(from, 1);
      next.splice(to, 0, item!);
    });
  };

  const discardDraft = () => {
    setDraft(cloneRules(store.rules));
    setDirty(false);
    setSubmitErr(null);
  };

  const applyDraft = async () => {
    setSubmitErr(null);
    const res = await store.replaceRules(draft());
    if (!res.ok && res.error) {
      setSubmitErr(errorText(res.error));
      return;
    }
    if (res.operationId) {
      setApplyingOpId(res.operationId);
    }
    setDirty(false);
  };

  const openNewRule = () => {
    setEditingIsNew(true);
    setEditingIndex(null);
    setEditDraft(emptyRule(draft()));
  };

  const openEditRule = (idx: number) => {
    const r = draft()[idx];
    if (!r) return;
    setEditingIsNew(false);
    setEditingIndex(idx);
    setEditDraft(JSON.parse(JSON.stringify(r)) as RuleDto);
  };

  const closeEditor = () => {
    setEditDraft(null);
    setEditingIndex(null);
    setEditingIsNew(false);
    setNewDomainVal("");
    setNewIpVal("");
  };

  const saveRuleEdit = () => {
    const r = editDraft();
    if (!r) return;
    if (editingIsNew()) {
      mutateDraft((next) => {
        const last = next[next.length - 1];
        const lastIsCatchAll =
          last &&
          last.domains.length === 0 &&
          last.ips.length === 0 &&
          last.ports.length === 0 &&
          last.networks.length === 0 &&
          last.sniff.length === 0;
        if (lastIsCatchAll) {
          next.splice(next.length - 1, 0, r);
        } else {
          next.push(r);
        }
      });
    } else if (editingIndex() !== null) {
      const idx = editingIndex()!;
      mutateDraft((next) => {
        next[idx] = r;
      });
    }
    closeEditor();
  };

  const addDomainToEdit = () => {
    const val = newDomainVal().trim();
    if (!val || !editDraft()) return;
    const kind = newDomainKind();
    const item: DomainDto = kind === "geosite" ? { kind: "geosite", tag: val } : { kind, value: val };
    setEditDraft((prev) => (prev ? { ...prev, domains: [...prev.domains, item] } : prev));
    setNewDomainVal("");
  };

  const addIpToEdit = () => {
    const val = newIpVal().trim();
    if (!val || !editDraft()) return;
    const kind = newIpKind();
    const item: IpDto = kind === "geoip" ? { kind: "geoip", tag: val } : { kind: "cidr", value: val };
    setEditDraft((prev) => (prev ? { ...prev, ips: [...prev.ips, item] } : prev));
    setNewIpVal("");
  };

  const addPortToEdit = () => {
    if (!editDraft()) return;
    const p: PortRangeDto = { first: newPortFirst(), last: newPortLast() };
    setEditDraft((prev) => (prev ? { ...prev, ports: [...prev.ports, p] } : prev));
  };

  const toggleNetwork = (net: Network) => {
    setEditDraft((prev) => {
      if (!prev) return prev;
      const has = prev.networks.includes(net);
      return { ...prev, networks: has ? prev.networks.filter((n) => n !== net) : [...prev.networks, net] };
    });
  };

  const toggleSniff = (s: Sniff) => {
    setEditDraft((prev) => {
      if (!prev) return prev;
      const has = prev.sniff.includes(s);
      return { ...prev, sniff: has ? prev.sniff.filter((x) => x !== s) : [...prev.sniff, s] };
    });
  };

  return (
    <section class="view-stack" aria-label="分流规则">
      <div class="toolbar">
        <div>
          <button type="button" class="btn btn-sm" disabled={dirty() || !store.routingRulesets()} onClick={() => {
            const initial = store.routingRulesets();
            if (initial) setRulesetsDraft({ initial: structuredClone(initial), revision: apiClient.currentStamp.configRevision });
          }}><Icon name="routing"/>管理规则集</button>
          <span class="secondary"> 当前：{store.routingRulesets()?.items.find((item) => item.id === store.routingRulesets()?.activeRulesetId)?.name ?? "不可用"}　</span>
          <span class="secondary">
            列表顺序即规则匹配优先级（支持拖拽或按钮调整顺序）。空条件兜底规则仅允许放在末尾。
          </span>
        </div>
        <button type="button" class="btn btn-sm btn-primary" onClick={openNewRule}>
          <Icon name="add"/>新建规则
        </button>
      </div>
      <Show when={rulesetsDraft()} keyed>
        {(draft) => <RoutingRulesetsModal initial={draft.initial} revision={draft.revision} onClose={() => setRulesetsDraft(null)} />}
      </Show>

      {/* Distinct Draft / In-Flight / Applied status banners */}
      <Show when={dirty()}>
        <div class="alert alert-warn" role="status">
          <span>
            <strong>有未保存的规则变更（草稿态）</strong>：当前调整尚未提交到核心。
          </span>
          <div class="toolbar-group">
            <button type="button" class="btn btn-sm" onClick={discardDraft}>
              放弃变更
            </button>
            <button type="button" class="btn btn-sm btn-primary" onClick={() => void applyDraft()}>
              保存并应用
            </button>
          </div>
        </div>
      </Show>

      <Show when={!dirty() && applyingOp()}>
        {(op) => (
          <Show
            when={op().state === "queued" || op().state === "running"}
            fallback={
              <Show when={op().state === "applied"}>
                <div class="alert alert-ok" role="status">
                  <span>
                    <strong>核心已生效</strong>（操作 #{op().id} · rev {op().stamp.configRevision}）
                  </span>
                  <button
                    type="button"
                    class="btn btn-xs btn-ghost"
                    onClick={() => setApplyingOpId(null)}
                  >
                    收起
                  </button>
                </div>
              </Show>
            }
          >
            <div class="alert alert-info" role="status">
              <span class="toolbar-group">
                <span class="spinner" />
                <span>
                  <strong>操作执行中（{op().state}）</strong>：正在向核心下发并验证规则，尚未最终生效…
                </span>
              </span>
              <span class="num">{op().progress ?? 0}%</span>
            </div>
          </Show>
        )}
      </Show>

      <Show when={submitErr()}>
        {(msg) => (
          <div class="alert alert-danger" role="alert">
            <span>{msg()}</span>
            <button type="button" class="btn btn-xs btn-ghost" onClick={() => setSubmitErr(null)}>
              关闭
            </button>
          </div>
        )}
      </Show>

      <Show
        when={draft().length > 0}
        fallback={
          <div class="empty-state">
            <span class="empty-mark"><Icon name="routing" /></span>
            <strong>暂无分流规则</strong>
            <span>可添加域名、IP/GeoIP、端口、网络与嗅探匹配规则。</span>
            <button type="button" class="btn btn-primary" onClick={openNewRule}>
              新建首条规则
            </button>
          </div>
        }
      >
        <div class="view-stack" style={{ gap: "8px" }}>
          <For each={draft()}>
            {(rule, idx) => {
              const isCatchAll = () =>
                rule.domains.length === 0 &&
                rule.ips.length === 0 &&
                rule.ports.length === 0 &&
                rule.networks.length === 0 &&
                rule.sniff.length === 0;
              return (
                <div
                  class={`rule-row ${!rule.enabled ? "disabled" : ""} ${dragIndex() === idx() ? "dragging" : ""} ${dropIndex() === idx() ? "drop-target" : ""}`}
                  draggable={true}
                  onDragStart={() => setDragIndex(idx())}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDropIndex(idx());
                  }}
                  onDragLeave={() => {
                    if (dropIndex() === idx()) setDropIndex(null);
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    const from = dragIndex();
                    setDragIndex(null);
                    setDropIndex(null);
                    if (from !== null) moveRule(from, idx());
                  }}
                  onDragEnd={() => {
                    setDragIndex(null);
                    setDropIndex(null);
                  }}
                >
                  <span class="drag-handle" title="拖拽调整匹配顺序">
                    ⋮⋮
                  </span>

                  <span class="num muted">#{idx() + 1}</span>

                  <input
                    type="checkbox"
                    aria-label={`启用规则 ${rule.id}`}
                    checked={rule.enabled}
                    onChange={(e) => {
                      const checked = e.currentTarget.checked;
                      mutateDraft((next) => {
                        next[idx()]!.enabled = checked;
                      });
                    }}
                  />

                  <div class="chip-list">
                    <Show when={isCatchAll()}>
                      <span class="chip">全部剩余流量（末尾兜底）</span>
                    </Show>
                    <For each={rule.domains}>
                      {(d) => <span class="chip mono">{formatDomain(d)}</span>}
                    </For>
                    <For each={rule.ips}>
                      {(ip) => <span class="chip mono">{formatIp(ip)}</span>}
                    </For>
                    <For each={rule.ports}>
                      {(p) => (
                        <span class="chip mono">
                          port:{p.first === p.last ? p.first : `${p.first}-${p.last}`}
                        </span>
                      )}
                    </For>
                    <For each={rule.networks}>
                      {(n) => <span class="chip mono">net:{n}</span>}
                    </For>
                    <For each={rule.sniff}>
                      {(s) => <span class="chip mono">sniff:{s}</span>}
                    </For>
                  </div>

                  <div class="toolbar-group">
                    <span class={actionBadgeClass(rule.action)}>{actionLabel(rule.action)}</span>
                    <button
                      type="button"
                      class="btn btn-xs"
                      disabled={idx() === 0}
                      onClick={() => moveRule(idx(), idx() - 1)}
                      title="上移"
                    >
                      ↑
                    </button>
                    <button
                      type="button"
                      class="btn btn-xs"
                      disabled={idx() === draft().length - 1}
                      onClick={() => moveRule(idx(), idx() + 1)}
                      title="下移"
                    >
                      ↓
                    </button>
                    <button type="button" class="btn btn-xs" onClick={() => openEditRule(idx())}>
                      编辑
                    </button>
                    <button
                      type="button"
                      class="btn btn-xs btn-danger"
                      onClick={() =>
                        mutateDraft((next) => {
                          next.splice(idx(), 1);
                        })
                      }
                    >
                      删除
                    </button>
                  </div>
                </div>
              );
            }}
          </For>
        </div>
      </Show>

      {/* Rule Edit Drawer */}
      <Show when={editDraft()}>
        {(r) => (
          <div
            class="drawer-backdrop"
            role="dialog"
            aria-modal="true"
            aria-labelledby="rule-drawer-title"
            onClick={(e) => {
              if (e.target === e.currentTarget) closeEditor();
            }}
          >
            <div class="drawer-panel">
              <div class="modal-header">
                <h2 id="rule-drawer-title" class="modal-title">
                  {editingIsNew() ? "新建分流规则" : "编辑分流规则"}
                </h2>
                <button type="button" class="btn btn-sm btn-ghost" onClick={closeEditor}>
                  关闭
                </button>
              </div>

              <div class="modal-body" style={{ flex: 1 }}>
                <label class="switch">
                  <input
                    type="checkbox"
                    checked={r().enabled}
                    onChange={(e) => {
                      const v = e.currentTarget.checked;
                      setEditDraft((prev) => (prev ? { ...prev, enabled: v } : prev));
                    }}
                  />
                  <span>启用此规则</span>
                </label>

                {/* Domains */}
                <div class="field-group">
                  <span class="field-label">域名条件</span>
                  <div class="toolbar-group">
                    <select
                      class="select select-sm"
                      style={{ width: "110px" }}
                      value={newDomainKind()}
                      onChange={(e) => setNewDomainKind(e.currentTarget.value as DomainDto["kind"])}
                    >
                      <option value="exact">精确 exact</option>
                      <option value="suffix">后缀 suffix</option>
                      <option value="keyword">关键词</option>
                      <option value="geosite">geosite</option>
                    </select>
                    <input
                      class="input input-sm mono"
                      style={{ flex: 1 }}
                      placeholder={newDomainKind() === "geosite" ? "如 cn / google" : "如 example.com"}
                      value={newDomainVal()}
                      onInput={(e) => setNewDomainVal(e.currentTarget.value)}
                    />
                    <button type="button" class="btn btn-sm" onClick={addDomainToEdit}>
                      添加
                    </button>
                  </div>
                  <div class="chip-list">
                    <For each={r().domains}>
                      {(d, idx) => (
                        <span class="chip mono">
                          {formatDomain(d)}
                          <button
                            type="button"
                            class="btn btn-xs btn-ghost"
                            onClick={() =>
                              setEditDraft((prev) =>
                                prev ? { ...prev, domains: prev.domains.filter((_, i) => i !== idx()) } : prev,
                              )
                            }
                          >
                            ×
                          </button>
                        </span>
                      )}
                    </For>
                  </div>
                </div>

                {/* IPs */}
                <div class="field-group">
                  <span class="field-label">IP / GeoIP 条件</span>
                  <div class="toolbar-group">
                    <select
                      class="select select-sm"
                      style={{ width: "110px" }}
                      value={newIpKind()}
                      onChange={(e) => setNewIpKind(e.currentTarget.value as IpDto["kind"])}
                    >
                      <option value="cidr">CIDR</option>
                      <option value="geoip">geoip</option>
                    </select>
                    <input
                      class="input input-sm mono"
                      style={{ flex: 1 }}
                      placeholder={newIpKind() === "geoip" ? "如 cn / private" : "如 10.0.0.0/8"}
                      value={newIpVal()}
                      onInput={(e) => setNewIpVal(e.currentTarget.value)}
                    />
                    <button type="button" class="btn btn-sm" onClick={addIpToEdit}>
                      添加
                    </button>
                  </div>
                  <div class="chip-list">
                    <For each={r().ips}>
                      {(ip, idx) => (
                        <span class="chip mono">
                          {formatIp(ip)}
                          <button
                            type="button"
                            class="btn btn-xs btn-ghost"
                            onClick={() =>
                              setEditDraft((prev) =>
                                prev ? { ...prev, ips: prev.ips.filter((_, i) => i !== idx()) } : prev,
                              )
                            }
                          >
                            ×
                          </button>
                        </span>
                      )}
                    </For>
                  </div>
                </div>

                {/* Ports */}
                <div class="field-group">
                  <span class="field-label">目标端口范围</span>
                  <div class="toolbar-group">
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      class="input input-sm num"
                      style={{ width: "90px" }}
                      value={newPortFirst()}
                      onInput={(e) => setNewPortFirst(Number(e.currentTarget.value) || 1)}
                    />
                    <span>—</span>
                    <input
                      type="number"
                      min={1}
                      max={65535}
                      class="input input-sm num"
                      style={{ width: "90px" }}
                      value={newPortLast()}
                      onInput={(e) => setNewPortLast(Number(e.currentTarget.value) || 1)}
                    />
                    <button type="button" class="btn btn-sm" onClick={addPortToEdit}>
                      添加端口段
                    </button>
                  </div>
                  <div class="chip-list">
                    <For each={r().ports}>
                      {(p, idx) => (
                        <span class="chip mono">
                          {p.first}..{p.last}
                          <button
                            type="button"
                            class="btn btn-xs btn-ghost"
                            onClick={() =>
                              setEditDraft((prev) =>
                                prev ? { ...prev, ports: prev.ports.filter((_, i) => i !== idx()) } : prev,
                              )
                            }
                          >
                            ×
                          </button>
                        </span>
                      )}
                    </For>
                  </div>
                </div>

                {/* Networks & Sniff */}
                <div class="form-grid-2">
                  <div class="field-group">
                    <span class="field-label">传输网络</span>
                    <div class="toolbar-group">
                      <For each={NETWORKS}>
                        {(net) => (
                          <label class="switch">
                            <input
                              type="checkbox"
                              checked={r().networks.includes(net)}
                              onChange={() => toggleNetwork(net)}
                            />
                            <span class="mono">{net.toUpperCase()}</span>
                          </label>
                        )}
                      </For>
                    </div>
                  </div>
                  <div class="field-group">
                    <span class="field-label">协议嗅探</span>
                    <div class="toolbar-group">
                      <For each={SNIFFS}>
                        {(s) => (
                          <label class="switch">
                            <input
                              type="checkbox"
                              checked={r().sniff.includes(s)}
                              onChange={() => toggleSniff(s)}
                            />
                            <span class="mono">{s}</span>
                          </label>
                        )}
                      </For>
                    </div>
                  </div>
                </div>

                {/* Action */}
                <div class="field-group">
                  <span class="field-label">命中动作</span>
                  <select
                    class="select"
                    value={r().action.kind}
                    onChange={(e) => {
                      const kind = e.currentTarget.value as ActionDto["kind"];
                      setEditDraft((prev) => {
                        if (!prev) return prev;
                        if (kind === "direct") return { ...prev, action: { kind: "direct" } };
                        if (kind === "reject") return { ...prev, action: { kind: "reject" } };
                        if (kind === "proxy") return { ...prev, action: { kind: "proxy" } };
                        if (kind === "node") {
                          return {
                            ...prev,
                            action: { kind: "node", nodeId: store.nodes[0]?.id ?? "" },
                          };
                        }
                        return {
                          ...prev,
                          action: { kind: "group", groupId: store.groups[0]?.id ?? "" },
                        };
                      });
                    }}
                  >
                    <option value="direct">直连 (direct)</option>
                    <option value="reject">拒绝阻断 (reject)</option>
                    <option value="proxy">默认代理 (proxy)</option>
                    <option value="group">转发至策略组 (group)</option>
                    <option value="node">转发至单节点 (node)</option>
                  </select>

                  <Show when={r().action.kind === "group"}>
                    <select
                      class="select"
                      value={(() => {
                        const a = r().action;
                        return a.kind === "group" ? a.groupId : "";
                      })()}
                      onChange={(e) => {
                        const groupId = e.currentTarget.value;
                        setEditDraft((prev) =>
                          prev ? { ...prev, action: { kind: "group", groupId } } : prev,
                        );
                      }}
                    >
                      <For each={store.groups}>
                        {(g) => <option value={g.id}>{g.label}</option>}
                      </For>
                    </select>
                  </Show>

                  <Show when={r().action.kind === "node"}>
                    <select
                      class="select"
                      value={(() => {
                        const a = r().action;
                        return a.kind === "node" ? a.nodeId : "";
                      })()}
                      onChange={(e) => {
                        const nodeId = e.currentTarget.value;
                        setEditDraft((prev) =>
                          prev ? { ...prev, action: { kind: "node", nodeId } } : prev,
                        );
                      }}
                    >
                      <For each={store.nodes}>
                        {(n) => <option value={n.id}>{n.label} ({n.endpointDisplay})</option>}
                      </For>
                    </select>
                  </Show>
                </div>
              </div>

              <div class="modal-footer">
                <button type="button" class="btn" onClick={closeEditor}>
                  取消
                </button>
                <button type="button" class="btn btn-primary" onClick={saveRuleEdit}>
                  写入草稿
                </button>
              </div>
            </div>
          </div>
        )}
      </Show>
    </section>
  );
}
