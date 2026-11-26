// Centralized SolidJS reactive store backed by ApiClient.
// High-frequency events (traffic, node_health_batch) are batched via Solid `batch()`.
// SecretInput strings NEVER enter this store.
import { batch, createSignal } from "solid-js";
import { createStore, reconcile } from "solid-js/store";
import { ApiClient, type ConfirmationPromptContext } from "../api/client";
import type { DriverKind, Result } from "../api/contract";
import { errorText } from "../api/errors";
import type {
  ApiError,
  AppEvent,
  AppSnapshotDto,
  ConflictDto,
  ConnectionMode,
  EventSubscriptionDto,
  GroupDraftDto,
  GroupDto,
  HealthSettingsDto,
  NodeViewDto,
  OperationDto,
  Resolution,
  RuleDto,
  RuntimeAction,
  SecretInput,
  SubscriptionDto,
  UpdateComponent,
  UpdateOfferDto,
} from "../api/generated";
import type { ScenarioId } from "../api/mock/scenarios";

export type NavTab = "nodes" | "subscriptions" | "groups" | "routing" | "settings";
export type ThemeMode = "dark" | "light";

export interface ToastItem {
  id: number;
  kind: "info" | "success" | "warn" | "error";
  text: string;
}

export interface ActionResult {
  ok: boolean;
  cancelled?: boolean;
  operationId?: string;
  error?: ApiError;
}

interface PendingConfirm {
  ctx: ConfirmationPromptContext;
  resolve: (accepted: boolean) => void;
}

const THEME_STORAGE_KEY = "pcryoxy.theme";

function loadInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore storage unavailability under restricted webviews.
  }
  return "dark";
}

function applyThemeAttr(theme: ThemeMode): void {
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-theme", theme);
  }
}

const initialTheme = loadInitialTheme();
applyThemeAttr(initialTheme);

const [activeTab, setActiveTab] = createSignal<NavTab>("nodes");
const [theme, setThemeSignal] = createSignal<ThemeMode>(initialTheme);
const [driverKind, setDriverKind] = createSignal<DriverKind>("mock");
const [httpBase, setHttpBase] = createSignal<string>("http://127.0.0.1:8080");
const [driverBanner, setDriverBanner] = createSignal<{ driver: DriverKind; detail: string } | null>(null);
const [scenario, setScenario] = createSignal<ScenarioId>("running");
const [demoOpen, setDemoOpen] = createSignal(false);
const [conflictModalOpen, setConflictModalOpen] = createSignal(false);

const [snapshot, setSnapshot] = createSignal<AppSnapshotDto | null>(null);
const [nodes, setNodes] = createStore<NodeViewDto[]>([]);
const [subscriptions, setSubscriptions] = createStore<SubscriptionDto[]>([]);
const [groups, setGroups] = createStore<GroupDto[]>([]);
const [rules, setRules] = createStore<RuleDto[]>([]);
const [operations, setOperations] = createStore<OperationDto[]>([]);
const [conflicts, setConflicts] = createStore<ConflictDto[]>([]);
const [offers, setOffers] = createStore<UpdateOfferDto[]>([]);
const [rollbackVersions, setRollbackVersions] = createSignal<string[]>([]);

const [uplinkRateBps, setUplinkRateBps] = createSignal(0);
const [downlinkRateBps, setDownlinkRateBps] = createSignal(0);
const [uplinkTotal, setUplinkTotal] = createSignal("0");
const [downlinkTotal, setDownlinkTotal] = createSignal("0");

const [pendingConfirm, setPendingConfirm] = createSignal<PendingConfirm | null>(null);
const [toasts, setToasts] = createSignal<ToastItem[]>([]);

let lastTrafficSample: { up: bigint; down: bigint; at: number } | null = null;
let toastSeq = 1;
let refreshInFlight = false;

export function pushToast(kind: ToastItem["kind"], text: string): void {
  const id = toastSeq++;
  setToasts((prev) => [...prev.slice(-3), { id, kind, text }]);
  setTimeout(() => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, 4200);
}

export function dismissToast(id: number): void {
  setToasts((prev) => prev.filter((t) => t.id !== id));
}

export function setTheme(next: ThemeMode): void {
  setThemeSignal(next);
  applyThemeAttr(next);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, next);
  } catch {
    // Non-fatal if storage is blocked.
  }
}

export function toggleTheme(): void {
  setTheme(theme() === "dark" ? "light" : "dark");
}

function upsertOperation(op: OperationDto): void {
  const idx = operations.findIndex((o) => o.id === op.id);
  if (idx >= 0) {
    setOperations(idx, op);
  } else {
    setOperations((prev) => [...prev.slice(-19), op]);
  }
}

async function fetchAllNodes(): Promise<NodeViewDto[]> {
  const all: NodeViewDto[] = [];
  let cursor: string | null = null;
  for (let page = 0; page < 50; page++) {
    const res: Result<"nodes_list"> = await apiClient.call("nodes_list", { cursor, limit: 100 });
    if (!res.ok) break;
    all.push(...res.value.items);
    cursor = res.value.nextCursor;
    if (!cursor) break;
  }
  return all;
}

async function refreshLists(): Promise<void> {
  if (refreshInFlight) return;
  refreshInFlight = true;
  try {
    const [snapRes, allNodes, subsRes, groupsRes, rulesRes, conflictsRes] = await Promise.all([
      apiClient.call("app_snapshot", {}),
      fetchAllNodes(),
      apiClient.call("subscriptions_list", {}),
      apiClient.call("groups_list", {}),
      apiClient.call("rules_get", {}),
      apiClient.call("conflicts_list", { operationId: "" }),
    ]);

    const mock = apiClient.getMockDriver();
    batch(() => {
      if (snapRes.ok) {
        setSnapshot(snapRes.value);
        setOperations(reconcile(snapRes.value.operations));
      }
      setNodes(reconcile(allNodes));
      if (subsRes.ok) setSubscriptions(reconcile(subsRes.value.items));
      if (groupsRes.ok) setGroups(reconcile(groupsRes.value.items));
      if (rulesRes.ok) setRules(reconcile(rulesRes.value.rules));
      if (conflictsRes.ok) setConflicts(reconcile(conflictsRes.value.items));
      if (mock) {
        setScenario(mock.getScenario());
        setRollbackVersions(mock.getRollbackVersions());
        const seeded = mock.getSeededOffers();
        if (seeded.length > 0) setOffers(reconcile(seeded));
      } else {
        setRollbackVersions([]);
      }
    });
  } finally {
    refreshInFlight = false;
  }
}

function applySnapshotAndRefresh(sub: EventSubscriptionDto): void {
  lastTrafficSample = null;
  batch(() => {
    setSnapshot(sub.snapshot);
    setGroups(reconcile(sub.snapshot.groups));
    setOperations(reconcile(sub.snapshot.operations));
    setUplinkRateBps(0);
    setDownlinkRateBps(0);
  });
  void refreshLists();
}

function handleEvent(event: AppEvent): void {
  const payload = event.payload;
  switch (payload.type) {
    case "runtime_changed":
      setSnapshot((prev) => (prev ? { ...prev, stamp: event.stamp, runtime: payload.runtime } : prev));
      break;

    case "node_health_batch":
      batch(() => {
        for (const item of payload.items) {
          const idx = nodes.findIndex((n) => n.id === item.nodeId);
          if (idx >= 0) {
            setNodes(idx, "health", item.health);
            setNodes(idx, "latencyMs", item.latencyMs);
          }
        }
      });
      break;

    case "traffic": {
      const up = BigInt(payload.uplinkBytes);
      const down = BigInt(payload.downlinkBytes);
      const now = Date.parse(payload.sampleAt) || Date.now();
      let upRate = 0;
      let downRate = 0;
      if (lastTrafficSample) {
        const dtSec = Math.max(0.25, (now - lastTrafficSample.at) / 1000);
        if (up >= lastTrafficSample.up) upRate = Number(up - lastTrafficSample.up) / dtSec;
        if (down >= lastTrafficSample.down) downRate = Number(down - lastTrafficSample.down) / dtSec;
      }
      lastTrafficSample = { up, down, at: now };
      batch(() => {
        setUplinkTotal(payload.uplinkBytes);
        setDownlinkTotal(payload.downlinkBytes);
        setUplinkRateBps(upRate);
        setDownlinkRateBps(downRate);
      });
      break;
    }

    case "operation_changed": {
      const op = payload.operation;
      upsertOperation(op);
      if (op.state === "awaiting_user" && op.kind === "import") {
        void refreshConflicts(op.id);
        setConflictModalOpen(true);
        pushToast("warn", "导入检测到节点指纹冲突，请在弹窗中选择保留或替换。");
      } else if (op.state === "failed" && op.error) {
        pushToast("error", errorText(op.error));
      } else if (op.state === "rolled_back") {
        pushToast("info", "核心版本已回退并重启生效。");
      }
      break;
    }

    case "configuration_changed":
      setSnapshot((prev) => (prev ? { ...prev, stamp: payload.stamp } : prev));
      void refreshLists();
      break;

    case "resync_required":
      // Handled inside ApiClient.triggerResync; no duplicate action needed here.
      break;
  }
}

export const apiClient = new ApiClient(
  {
    onEvent: handleEvent,
    onResync: applySnapshotAndRefresh,
    onDriverUnavailable: (driver, detail) => {
      setDriverBanner({ driver, detail });
      pushToast("warn", `${driver.toUpperCase()} 通道暂不可用，可一键切回交互沙盒模式。`);
    },
  },
  "mock",
);

apiClient.setConfirmationHandler(
  (ctx) =>
    new Promise<boolean>((resolve) => {
      setPendingConfirm({ ctx, resolve });
    }),
);

export function resolveConfirmationModal(accepted: boolean): void {
  const pending = pendingConfirm();
  if (!pending) return;
  setPendingConfirm(null);
  pending.resolve(accepted);
}

export async function initApp(): Promise<void> {
  const res = await apiClient.openEvents();
  if (res.ok) {
    applySnapshotAndRefresh(res.value);
  }
}

export async function switchDriver(kind: DriverKind, base?: string): Promise<void> {
  if (base !== undefined) setHttpBase(base);
  setDriverBanner(null);
  setDriverKind(kind);
  setOffers(reconcile([]));
  const res = await apiClient.switchDriver(kind, httpBase());
  if (res.ok) {
    applySnapshotAndRefresh(res.value);
    pushToast("success", `已切换传输通道：${kind === "mock" ? "交互沙盒 Mock" : kind === "tauri" ? "Tauri IPC" : "HTTP / WebSocket"}`);
  }
}

export async function switchScenario(id: ScenarioId): Promise<void> {
  setDriverBanner(null);
  setDriverKind("mock");
  setOffers(reconcile([]));
  await apiClient.switchMockScenario(id);
  setScenario(id);
  pushToast("info", "已切换交互验收场景。");
}

export async function refreshConflicts(operationId = ""): Promise<void> {
  const res = await apiClient.call("conflicts_list", { operationId });
  if (res.ok) {
    setConflicts(reconcile(res.value.items));
  }
}

export async function setRuntime(action: RuntimeAction, mode: ConnectionMode): Promise<ActionResult> {
  const res = await apiClient.call("runtime_set", { action, mode });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  return { ok: true, operationId: res.value.operationId };
}

export async function submitImport(input: SecretInput): Promise<ActionResult> {
  const res = await apiClient.call("import_submit", { input });
  if (!res.ok) {
    return { ok: false, error: res.error };
  }
  pushToast("info", "导入任务已提交，正在处理。");
  return { ok: true, operationId: res.value.operationId };
}

export async function submitImportFromFile(importTicket: string): Promise<ActionResult> {
  const res = await apiClient.call("import_from_file", { importTicket });
  if (!res.ok) {
    return { ok: false, error: res.error };
  }
  pushToast("info", "文件导入任务已提交。");
  return { ok: true, operationId: res.value.operationId };
}

export async function resolveConflict(conflictId: string, resolution: Resolution): Promise<ActionResult> {
  let confirmationId: string | null = null;
  if (resolution === "replace_confirmed") {
    const conflict = conflicts.find((c) => c.id === conflictId);
    const existing = nodes.find((n) => n.id === conflict?.existingNodeId);
    const targetLabel = existing ? `${existing.label} (${existing.endpointDisplay})` : (conflict?.existingNodeId ?? conflictId);
    const outcome = await apiClient.requestConfirmation(
      { action: "replace_conflict", conflictId },
      {
        title: "确认覆盖现有节点",
        summary: "将用新导入节点凭据与配置覆盖现有节点记录。",
        targets: [targetLabel],
        count: 1,
      },
    );
    if (!outcome.ok) {
      if (outcome.cancelled) return { ok: false, cancelled: true };
      pushToast("error", errorText(outcome.error));
      return { ok: false, error: outcome.error };
    }
    confirmationId = outcome.confirmationId;
  }

  const res = await apiClient.call("conflict_resolve", { conflictId, resolution, confirmationId });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  await refreshConflicts();
  return { ok: true, operationId: res.value.operationId };
}

export async function replaceNodeCredentials(nodeId: string, value: string): Promise<ActionResult> {
  const res = await apiClient.call("node_credentials_replace", { nodeId, value });
  if (!res.ok) return { ok: false, error: res.error };
  pushToast("success", "新凭据已提交替换。");
  return { ok: true, operationId: res.value.operationId };
}

export async function removeNodes(nodeIds: string[]): Promise<ActionResult> {
  const uniqueIds = [...new Set(nodeIds)];
  const labels = uniqueIds.map((id) => {
    const n = nodes.find((item) => item.id === id);
    return n ? `${n.label} (${n.endpointDisplay})` : id;
  });
  const outcome = await apiClient.requestConfirmation(
    { action: "remove_nodes", nodeIds: uniqueIds },
    {
      title: "确认删除节点",
      summary: "此操作将永久移除选中节点及其安全凭据。",
      targets: labels,
      count: uniqueIds.length,
    },
  );
  if (!outcome.ok) {
    if (outcome.cancelled) return { ok: false, cancelled: true };
    pushToast("error", errorText(outcome.error));
    return { ok: false, error: outcome.error };
  }

  const res = await apiClient.call("nodes_remove", {
    nodeIds: uniqueIds,
    confirmationId: outcome.confirmationId,
  });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  pushToast("info", `已提交删除 ${uniqueIds.length} 个节点。`);
  return { ok: true, operationId: res.value.operationId };
}

export async function saveSubscriptionSettings(
  id: string,
  enabled: boolean,
  intervalSeconds: number,
): Promise<ActionResult> {
  const res = await apiClient.call("subscription_settings_set", { id, enabled, intervalSeconds });
  if (!res.ok) return { ok: false, error: res.error };
  pushToast("success", "订阅设置已保存。");
  return { ok: true, operationId: res.value.operationId };
}

export async function refreshSubscription(id: string): Promise<ActionResult> {
  const res = await apiClient.call("subscription_refresh", { id });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  pushToast("info", "已触发订阅刷新。");
  return { ok: true, operationId: res.value.operationId };
}

export async function upsertGroup(draft: GroupDraftDto): Promise<ActionResult> {
  const res = await apiClient.call("group_upsert", draft);
  if (!res.ok) return { ok: false, error: res.error };
  pushToast("success", draft.id ? "策略组更新已提交。" : "策略组创建已提交。");
  return { ok: true, operationId: res.value.operationId };
}

export async function removeGroup(groupId: string): Promise<ActionResult> {
  const g = groups.find((item) => item.id === groupId);
  const outcome = await apiClient.requestConfirmation(
    { action: "remove_group", groupId },
    {
      title: "确认删除策略组",
      summary: "将删除该策略组编排配置；若仍被分流规则引用则会被拒绝。",
      targets: [g ? `${g.label} (${g.nodeIds.length} 个成员)` : groupId],
      count: 1,
    },
  );
  if (!outcome.ok) {
    if (outcome.cancelled) return { ok: false, cancelled: true };
    pushToast("error", errorText(outcome.error));
    return { ok: false, error: outcome.error };
  }
  const res = await apiClient.call("group_remove", { id: groupId, confirmationId: outcome.confirmationId });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  pushToast("info", "已提交删除策略组。");
  return { ok: true, operationId: res.value.operationId };
}

export async function saveHealthSettings(settings: HealthSettingsDto): Promise<ActionResult> {
  const res = await apiClient.call("health_settings_set", settings);
  if (!res.ok) return { ok: false, error: res.error };
  pushToast("success", "健康探测参数已提交保存。");
  return { ok: true, operationId: res.value.operationId };
}

export async function startProbe(nodeIds: string[]): Promise<ActionResult> {
  const res = await apiClient.call("probe_start", { nodeIds });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  pushToast("info", nodeIds.length > 0 ? `已启动 ${nodeIds.length} 个节点探测。` : "已启动全量节点 HTTP 204 探测。");
  return { ok: true, operationId: res.value.operationId };
}

export async function replaceRules(nextRules: RuleDto[]): Promise<ActionResult> {
  const res = await apiClient.call("rules_replace", { rules: nextRules });
  if (!res.ok) return { ok: false, error: res.error };
  return { ok: true, operationId: res.value.operationId };
}

export async function checkUpdates(component: UpdateComponent): Promise<ActionResult> {
  const res = await apiClient.call("updates_check", { component });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  setOffers((prev) => {
    const others = prev.filter((o) => o.component !== component);
    return [...others, ...res.value.offers];
  });
  pushToast("info", `已检查 ${component === "core" ? "核心" : "Geo 数据"} 更新（${res.value.offers.length} 项）。`);
  return { ok: true };
}

export async function applyUpdate(offer: UpdateOfferDto): Promise<ActionResult> {
  const outcome = await apiClient.requestConfirmation(
    { action: "apply_update", offerId: offer.id },
    {
      title: `确认安装 ${offer.component === "core" ? "核心" : "Geo"} 更新`,
      summary:
        offer.component === "core"
          ? "安装核心更新将校验完整性并在必要时受控重启核心。"
          : "安装 Geo 数据更新并刷新分流规则数据标签。",
      targets: [`${offer.component.toUpperCase()} v${offer.version} (${offer.abi})`],
      count: 1,
    },
  );
  if (!outcome.ok) {
    if (outcome.cancelled) return { ok: false, cancelled: true };
    pushToast("error", errorText(outcome.error));
    return { ok: false, error: outcome.error };
  }
  const res = await apiClient.call("update_apply", {
    offerId: offer.id,
    confirmationId: outcome.confirmationId,
  });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  pushToast("info", `更新任务已开始（v${offer.version}）。`);
  return { ok: true, operationId: res.value.operationId };
}

export async function rollbackCore(versionId: string): Promise<ActionResult> {
  const outcome = await apiClient.requestConfirmation(
    { action: "rollback_core", versionId },
    {
      title: "确认回退核心版本",
      summary: "将把运行核心切换回指定的历史版本。",
      targets: [versionId],
      count: 1,
    },
  );
  if (!outcome.ok) {
    if (outcome.cancelled) return { ok: false, cancelled: true };
    pushToast("error", errorText(outcome.error));
    return { ok: false, error: outcome.error };
  }
  const res = await apiClient.call("core_rollback", {
    versionId,
    confirmationId: outcome.confirmationId,
  });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return { ok: false, error: res.error };
  }
  pushToast("info", `已发起核心回退：${versionId}`);
  return { ok: true, operationId: res.value.operationId };
}

export async function cancelOperation(operationId: string): Promise<void> {
  const res = await apiClient.call("operation_cancel", { operationId });
  if (!res.ok) {
    pushToast("error", errorText(res.error));
    return;
  }
  upsertOperation(res.value);
  pushToast("info", "已请求取消操作。");
}

export const store = {
  activeTab,
  setActiveTab,
  theme,
  setTheme,
  toggleTheme,
  driverKind,
  httpBase,
  driverBanner,
  clearDriverBanner: () => setDriverBanner(null),
  scenario,
  demoOpen,
  setDemoOpen,
  conflictModalOpen,
  setConflictModalOpen,
  snapshot,
  nodes,
  subscriptions,
  groups,
  rules,
  operations,
  conflicts,
  offers,
  rollbackVersions,
  uplinkRateBps,
  downlinkRateBps,
  uplinkTotal,
  downlinkTotal,
  pendingConfirm,
  toasts,
  dismissToast,
  pushToast,
  initApp,
  switchDriver,
  switchScenario,
  refreshConflicts,
  setRuntime,
  submitImport,
  submitImportFromFile,
  resolveConflict,
  replaceNodeCredentials,
  removeNodes,
  saveSubscriptionSettings,
  refreshSubscription,
  upsertGroup,
  removeGroup,
  saveHealthSettings,
  startProbe,
  replaceRules,
  checkUpdates,
  applyUpdate,
  rollbackCore,
  cancelOperation,
  resolveConfirmationModal,
};
