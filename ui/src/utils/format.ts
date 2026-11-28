import type {
  ConnectionMode,
  Health,
  OperationKind,
  OperationState,
  Platform,
  Protocol,
  RuntimePhase,
  Strategy,
  SupportStatus,
  SyncState,
} from "../api/generated";
import { decimal } from "../api/contract";

export function maskHost(host: string): string {
  if (/^\d{1,3}\.\d{1,3}\.\*\.\*$/.test(host) || /^.{0,2}\*{3}\.[^.]+$/.test(host)) return host;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const parts = host.split(".");
    return `${parts[0]}.${parts[1]}.*.*`;
  }
  if (host.includes(":")) return `${host.split(":")[0] || ""}:…`;
  const parts = host.split(".");
  if (parts.length < 2) return `${host.slice(0, 2)}***`;
  return `${parts[0]!.slice(0, 2)}***.${parts[parts.length - 1]}`;
}

export function splitEndpoint(endpoint: string): { address: string; port: string } {
  const match = /^(.*):([0-9]+)$/.exec(endpoint);
  const address = match ? match[1]! : endpoint;
  const unwrapped = address.startsWith("[") && address.endsWith("]") ? address.slice(1, -1) : address;
  const masked = maskHost(unwrapped);
  return { address: masked.includes(":") ? `[${masked}]` : masked, port: match?.[2] ?? "—" };
}

export function maskEndpoint(endpoint: string): string {
  const { address, port } = splitEndpoint(endpoint);
  return port === "—" ? address : `${address}:${port}`;
}

export function formatLatency(ms: number | null): string {
  if (ms === null || ms === undefined) return "—";
  return `${ms} ms`;
}

export function formatBytes(decimalStr: string | null | undefined): string {
  const n = decimal(decimalStr);
  if (n === null) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = Number(n);
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(value >= 100 ? 1 : 2)} ${units[idx]}`;
}

export function formatRate(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return "0 B/s";
  const units = ["B/s", "KB/s", "MB/s", "GB/s"];
  let value = bytesPerSec;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return idx === 0 ? `${Math.round(value)} B/s` : `${value.toFixed(value >= 100 ? 1 : 2)} ${units[idx]}`;
}

export function formatInterval(seconds: number): string {
  if (seconds < 3600) return `${Math.round(seconds / 60)} 分钟`;
  if (seconds < 86400) return `${(seconds / 3600).toFixed(seconds % 3600 === 0 ? 0 : 1)} 小时`;
  return `${(seconds / 86400).toFixed(seconds % 86400 === 0 ? 0 : 1)} 天`;
}

export function formatTimestamp(iso: string | null): string {
  if (!iso) return "从未刷新";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

export const PROTOCOL_LABEL: Record<Protocol, string> = {
  vless: "VLESS",
  vmess: "VMess",
  trojan: "Trojan",
  shadowsocks: "Shadowsocks",
  hysteria2: "Hysteria2",
  wireguard: "WireGuard",
  masque: "MASQUE",
};

export const HEALTH_LABEL: Record<Health, string> = {
  unknown: "未探测",
  active: "可用",
  degraded: "抖动",
  isolated: "已隔离",
  recovering: "恢复中",
};

export const STRATEGY_LABEL: Record<Strategy, string> = {
  failover: "故障转移",
  lowest_latency: "最低延迟",
  round_robin: "轮询均衡",
};

export const PHASE_LABEL: Record<RuntimePhase, string> = {
  stopped: "已停止",
  starting: "启动中",
  ready: "运行中",
  replaying: "状态重放中",
  failed: "运行异常",
};

export const MODE_LABEL: Record<ConnectionMode, string> = {
  local_proxy: "本地代理",
  system_proxy: "系统代理",
  vpn: "虚拟网卡",
};

export const SYNC_LABEL: Record<SyncState, string> = {
  in_sync: "配置已同步",
  pending: "待同步",
  failed: "同步失败",
  disk_memory_diverged: "磁盘与内存不一致",
};

export const OP_KIND_LABEL: Record<OperationKind, string> = {
  import: "导入配置",
  subscription_refresh: "刷新订阅",
  config_apply: "应用配置",
  runtime: "连接控制",
  probe: "健康探测",
  geo_update: "Geo 数据更新",
  core_update: "核心变更",
  secret_replace: "凭据轮换",
};

export const OP_STATE_LABEL: Record<OperationState, string> = {
  queued: "排队中",
  running: "执行中",
  awaiting_user: "等待确认",
  applied: "已生效",
  failed: "失败",
  rolled_back: "已回滚",
  cancelled: "已取消",
  unknown: "待核对",
};

export const PLATFORM_LABEL: Record<Platform, string> = {
  windows: "Windows",
  linux: "Linux",
  android: "Android",
};

export const SUPPORT_LABEL: Record<SupportStatus, string> = {
  supported: "完全支持",
  planned: "计划支持",
  blocked: "当前受阻",
  incompatible_version: "版本不兼容",
};
