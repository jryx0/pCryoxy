import { For, Show, createEffect, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import type { RuntimeLogEntry } from "../api/generated";
import { store } from "../state/store";
import { OperationBar } from "./OperationBar";
import { Icon } from "./Icon";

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
  const [expanded, setExpanded] = createSignal(false);
  const [level, setLevel] = createSignal<"ALL" | "INFO" | "WARN" | "ERR">("ALL");
  const [query, setQuery] = createSignal("");
  const [autoRefresh, setAutoRefresh] = createSignal(true);
  const [autoScroll, setAutoScroll] = createSignal(true);
  const [visible, setVisible] = createSignal<{ timestamp: string; level: string; text: string }[]>([]);
  let body: HTMLDivElement | undefined;
  let stopDragging: (() => void) | undefined;
  onCleanup(() => stopDragging?.());

  const pattern = createMemo(() => {
    try { return { regex: new RegExp(query(), "i"), error: false }; }
    catch { return { regex: null, error: true }; }
  });
  const lines = createMemo(() => visible().filter((line) => (level() === "ALL" || line.level === level()) && pattern().regex?.test(line.text)).map((line) => `[${line.level}] ${line.text}`));
  createEffect(() => {
    if (autoRefresh()) {
      const entries = store.runtimeLogs().map((entry) => {
        const r = entry.record;
        const severity = r.kind.endsWith("_failed") || (r.kind === "health" && r.state === "unhealthy") ? "ERR"
          : r.kind === "health" && (r.state === "degraded" || r.state === "recovering") ? "WARN" : "INFO";
        return { timestamp: entry.timestamp, level: severity, text: formatLog(entry) };
      });
      setVisible(entries.concat(store.themeLogs().map((entry) => ({ timestamp: entry.timestamp, level: "INFO", text: `${entry.timestamp} ${entry.message}` }))).sort((a,b) => Date.parse(a.timestamp) - Date.parse(b.timestamp)));
    }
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

  return <section class="log-panel" aria-label="实时运行日志" style={{ height: expanded() ? `${height()}px` : "var(--opbar-height)" }}>
    <Show when={expanded()}><div class="log-resize" role="separator" aria-label="拖动调整日志高度" onPointerDown={drag} /></Show>
    <div class="log-toolbar">
      <button type="button" class="btn btn-xs" aria-expanded={expanded()} onClick={() => setExpanded(!expanded())}><Icon name="terminal"/>{expanded() ? "▼ 收起日志" : "▲ 展开日志"}</button>
      <Show when={expanded()} fallback={<span class="log-preview mono">{visible().at(-1)?.text ?? "暂无运行日志"}</span>}>
        <input aria-label="关键字正则过滤" class={`input input-sm ${pattern().error ? "field-invalid" : ""}`} style={{ width: "160px" }} placeholder="关键字正则过滤" value={query()} onInput={(e) => setQuery(e.currentTarget.value)} />
        <div class="segmented"><For each={["ALL","INFO","WARN","ERR"] as const}>{(value) => <button class="seg-btn" classList={{active: level() === value}} aria-pressed={level() === value} onClick={() => setLevel(value)}>{value}</button>}</For></div>
      </Show>
      <button type="button" class="btn btn-xs" onClick={async () => {
        try { await navigator.clipboard.writeText(lines().join("\n")); store.pushToast("success", "日志已复制。"); }
        catch { store.pushToast("error", "复制日志失败。"); }
      }}><Icon name="copy"/>复制</button>
      <button type="button" class="btn btn-xs" onClick={() => { store.clearRuntimeLogs(); setVisible([]); }}><Icon name="delete"/>清空</button>
      <Show when={expanded()}><label><input type="checkbox" checked={autoRefresh()} onChange={(e) => setAutoRefresh(e.currentTarget.checked)} /> 自动刷新</label></Show>
      <label><input type="checkbox" checked={autoScroll()} onChange={(e) => setAutoScroll(e.currentTarget.checked)} /> 自动滚动</label>
      <Show when={pattern().error}><span role="alert" class="field-error-msg">正则表达式无效</span></Show>
    </div>
    <OperationBar />
    <Show when={expanded()}><div class="log-body mono" ref={body}><For each={lines()}>{(line) => <div>{line}</div>}</For></div></Show>
  </section>;
}
