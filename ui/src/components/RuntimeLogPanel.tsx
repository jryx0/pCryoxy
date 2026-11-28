import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import type { RuntimeLogEntry } from "../api/generated";
import { store } from "../state/store";

function formatLog(entry: RuntimeLogEntry): string {
  const record = entry.record;
  switch (record.kind) {
    case "core_started": return `${entry.timestamp} 核心启动，监听 127.0.0.1:${record.socksPort}`;
    case "core_stopped": return `${entry.timestamp} 核心停止`;
    case "core_start_failed": return `${entry.timestamp} 核心启动失败`;
    case "log_storage_failed": return `${entry.timestamp} 日志存储失败`;
    case "health": return `${entry.timestamp} 节点 ${record.nodeId} ${record.state} RTT ${record.latencyMs ?? "—"} ms，失败 ${record.consecutiveFailures}，恢复 ${record.recoverySuccesses}`;
    case "group_switch": return `${entry.timestamp} 策略组 ${record.groupId} 活跃出口 ${record.previousNodeId ?? "—"} → ${record.nodeId ?? "—"} (${record.reason})`;
    case "subscription_summary": return `${entry.timestamp} 订阅导入 ${record.importedCount} 条，跳过 ${record.skippedCount} 条`;
    case "subscription_failed": return `${entry.timestamp} 订阅更新失败：${record.reason}`;
  }
}

export function RuntimeLogPanel() {
  const [height, setHeight] = createSignal(160);
  const [expanded, setExpanded] = createSignal(true);
  const [query, setQuery] = createSignal("");
  const [autoRefresh, setAutoRefresh] = createSignal(true);
  const [autoScroll, setAutoScroll] = createSignal(true);
  const [visible, setVisible] = createSignal<RuntimeLogEntry[]>([]);
  let body: HTMLDivElement | undefined;
  let stopDragging: (() => void) | undefined;
  onCleanup(() => stopDragging?.());

  const pattern = createMemo(() => {
    try { return { regex: new RegExp(query(), "i"), error: false }; }
    catch { return { regex: null, error: true }; }
  });
  const lines = createMemo(() => visible().map(formatLog).filter((line) => pattern().regex?.test(line)));
  createEffect(() => {
    if (autoRefresh()) setVisible([...store.runtimeLogs()]);
  });
  createEffect(() => {
    lines();
    if (autoScroll()) queueMicrotask(() => { if (body) body.scrollTop = body.scrollHeight; });
  });
  onMount(() => void store.refreshRuntimeLogs());

  const drag = (event: PointerEvent) => {
    stopDragging?.();
    const startY = event.clientY;
    const startHeight = height();
    const move = (next: PointerEvent) => setHeight(Math.max(80, Math.min(window.innerHeight - 160, startHeight + startY - next.clientY)));
    const stop = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", stop); stopDragging = undefined; };
    stopDragging = stop;
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", stop, { once: true });
  };

  return <section class="log-panel" aria-label="实时运行日志" style={{ height: expanded() ? `${height()}px` : "30px" }}>
    <Show when={expanded()}><div class="log-resize" role="separator" aria-label="拖动调整日志高度" onPointerDown={drag} /></Show>
    <div class="log-toolbar">
      <button type="button" class="btn btn-xs" onClick={() => setExpanded(!expanded())}>{expanded() ? "收起日志" : "展开日志"}</button>
      <input class={`input input-sm ${pattern().error ? "field-invalid" : ""}`} style={{ width: "180px" }} placeholder="正则过滤" value={query()} onInput={(e) => setQuery(e.currentTarget.value)} />
      <button type="button" class="btn btn-xs" onClick={() => void navigator.clipboard.writeText(lines().join("\n")).catch(() => store.pushToast("error", "复制日志失败。"))}>复制</button>
      <button type="button" class="btn btn-xs" onClick={() => { store.clearRuntimeLogs(); setVisible([]); }}>清空</button>
      <label><input type="checkbox" checked={autoRefresh()} onChange={(e) => setAutoRefresh(e.currentTarget.checked)} /> 自动刷新</label>
      <label><input type="checkbox" checked={autoScroll()} onChange={(e) => setAutoScroll(e.currentTarget.checked)} /> 自动滚动</label>
      <Show when={pattern().error}><span role="alert" class="field-error-msg">正则表达式无效</span></Show>
    </div>
    <Show when={expanded()}><div class="log-body mono" ref={body}><For each={lines()}>{(line) => <div>{line}</div>}</For></div></Show>
  </section>;
}
