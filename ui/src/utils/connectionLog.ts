import type { ConnectionLogEntry, ConnectionStatus } from "../api/generated";

export const CONNECTION_STATUS_TEXT: Record<ConnectionStatus, string> = {
  active: "连接中",
  closed: "已结束",
  error: "异常",
};

export function formatDurationMs(entry: Pick<ConnectionLogEntry, "durationMs" | "status" | "startedAt">, now = Date.now()): string {
  let ms = Number(entry.durationMs);
  if (entry.status === "active") {
    const started = Date.parse(entry.startedAt);
    if (Number.isFinite(started)) ms = Math.max(ms, now - started);
  }
  if (!Number.isFinite(ms) || ms < 0) return "—";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 2 : 1)} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ${String(Math.floor(seconds % 60)).padStart(2, "0")}s`;
  return `${Math.floor(minutes / 60)}h ${String(minutes % 60).padStart(2, "0")}m`;
}

function isLoopbackIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  return (
    normalized === "::1"
    || normalized.startsWith("127.")
    || normalized.startsWith("::ffff:127.")
  );
}

export function formatProcess(
  entry: Pick<ConnectionLogEntry, "processName" | "pid" | "clientIp">,
): string {
  const name = entry.processName.trim();
  if (name && name.toLowerCase() !== "unknown") {
    return entry.pid === null ? name : `${name} (${entry.pid})`;
  }
  const ip = entry.clientIp?.trim();
  if (ip && !isLoopbackIp(ip)) {
    return ip;
  }
  return "-";
}

/** Case-insensitive keyword match over process/source IP, target and outbound; every whitespace-separated term must match. */
export function filterConnectionLogs(entries: readonly ConnectionLogEntry[], query: string): ConnectionLogEntry[] {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return [...entries];
  return entries.filter((entry) => {
    const haystack = `${formatProcess(entry)}\n${entry.clientIp ?? ""}\n${entry.target}\n${entry.outbound}`.toLowerCase();
    return terms.every((term) => haystack.includes(term));
  });
}
