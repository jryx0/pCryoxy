// Interactive sandbox fixtures. All hosts use reserved `.invalid` / documentation ranges.
import type {
  GroupDto,
  Health,
  HealthSettingsDto,
  NodeViewDto,
  Protocol,
  RuleDto,
  RuntimeDto,
  SubscriptionDto,
  UpdateOfferDto,
} from "../generated";

export type ScenarioId = "empty" | "running" | "conflict" | "isolated" | "updates" | "diverged";

export const SCENARIOS: ReadonlyArray<{ id: ScenarioId; label: string; hint: string }> = [
  { id: "empty", label: "初始空状态", hint: "无节点/订阅/策略组，连接未启动" },
  { id: "running", label: "多节点正常运行态", hint: "9 个节点、3 个策略组、6 条规则，已连接" },
  { id: "conflict", label: "存在指纹冲突待处理", hint: "一次导入正在等待冲突裁决" },
  { id: "isolated", label: "策略组全节点隔离告警", hint: "「台湾专线」成员全部被隔离" },
  { id: "updates", label: "有可用 Core & Geo 更新", hint: "检查更新可见核心与 Geo 候选包" },
  { id: "diverged", label: "DiskMemoryDiverged 异常告警", hint: "磁盘与内存配置不一致，写操作冻结" },
];

/** Mock-private backend record: the fingerprint never leaves the sandbox. */
export interface MockNode {
  view: NodeViewDto;
  fingerprint: string;
  subscriptionId: string | null;
}

export interface MockWorld {
  scenario: ScenarioId;
  revision: bigint;
  epoch: bigint;
  instanceId: string;
  runtime: Omit<RuntimeDto, "stamp">;
  health: HealthSettingsDto;
  nodes: MockNode[];
  subs: SubscriptionDto[];
  groups: GroupDto[];
  rules: RuleDto[];
  offers: UpdateOfferDto[];
  coreHistory: string[];
  writesFrozen: boolean;
  /** Nodes that the health simulator keeps isolated (timeouts). */
  stuckIsolated: Set<string>;
  seedConflict: boolean;
}

export const DEFAULT_HEALTH: HealthSettingsDto = {
  intervalMs: 30000,
  timeoutMs: 5000,
  concurrency: 16,
  failuresToIsolate: 3,
  successesToRecover: 2,
};

export const KNOWN_GEO_TAGS = [
  "cn",
  "private",
  "google",
  "geolocation-!cn",
  "category-ads-all",
  "netflix",
  "telegram",
  "apple",
];

/** Import this sample to reproduce the fingerprint conflict loop (matches node n-8). */
export const CONFLICT_SAMPLE = "vless://sample-user@conflict.sample.invalid:443?security=tls#冲突样本-新凭据";

export const SAMPLE_LINKS = [
  "vless://sample-user@kr1.example.invalid:443?security=reality#韩国-首尔",
  "trojan://sample-pass@uk1.example.invalid:443#英国-伦敦",
  "hysteria2://sample-pass@fr1.example.invalid:8443#法国-巴黎",
].join("\n");

export function maskHost(host: string): string {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    const p = host.split(".");
    return `${p[0]}.${p[1]}.*.*`;
  }
  if (host.includes(":")) return `${host.split(":")[0] || ""}:…`;
  const parts = host.split(".");
  if (parts.length < 2) return `${host.slice(0, 2)}***`;
  return `${parts[0]!.slice(0, 2)}***.${parts[parts.length - 1]}`;
}

export function endpointDisplay(host: string, port: number): string {
  const masked = maskHost(host);
  return masked.includes(":") ? `[${masked}]:${port}` : `${masked}:${port}`;
}

type Fixture = [id: string, label: string, protocol: Protocol, host: string, port: number, health: Health, latency: number | null];

const BASE_NODES: Fixture[] = [
  ["n-1", "香港-01", "vless", "hk1.example.invalid", 443, "active", 38],
  ["n-2", "香港-02", "trojan", "hk2.example.invalid", 443, "active", 52],
  ["n-3", "日本-东京", "vmess", "jp1.example.invalid", 8443, "active", 71],
  ["n-4", "新加坡", "shadowsocks", "203.0.113.24", 8388, "degraded", 186],
  ["n-5", "美国-洛杉矶", "hysteria2", "us1.example.invalid", 4433, "active", 154],
  ["n-6", "德国-WG", "wireguard", "198.51.100.7", 51820, "recovering", 230],
  ["n-7", "实验-MASQUE", "masque", "mq.example.invalid", 443, "unknown", null],
  ["n-8", "冲突样本-东京", "vless", "conflict.sample.invalid", 443, "active", 88],
  ["n-9", "台湾-01", "vless", "tw1.example.invalid", 443, "active", 64],
];

export function makeNode(f: Fixture, subscriptionId: string | null = null): MockNode {
  const [id, label, protocol, host, port, health, latencyMs] = f;
  return {
    view: { id, label, protocol, endpointDisplay: endpointDisplay(host, port), hasCredentials: true, health, latencyMs },
    fingerprint: `${protocol}|${host.toLowerCase()}|${port}`,
    subscriptionId,
  };
}

const BASE_GROUPS: GroupDto[] = [
  { id: "g-auto", label: "自动选择", strategy: "lowest_latency", nodeIds: ["n-1", "n-2", "n-3", "n-5"], toleranceMs: 50, selectedNodeId: null },
  { id: "g-failover", label: "故障转移", strategy: "failover", nodeIds: ["n-1", "n-3", "n-4"], toleranceMs: 50, selectedNodeId: null },
  { id: "g-rr", label: "负载均衡", strategy: "round_robin", nodeIds: ["n-2", "n-5", "n-8"], toleranceMs: 50, selectedNodeId: null },
];

const BASE_RULES: RuleDto[] = [
  { id: "r-ads", enabled: true, domains: [{ kind: "geosite", tag: "category-ads-all" }], ips: [], ports: [], networks: [], sniff: [], action: { kind: "reject" } },
  {
    id: "r-lan",
    enabled: true,
    domains: [{ kind: "suffix", value: "corp.example" }],
    ips: [{ kind: "cidr", value: "10.0.0.0/8" }, { kind: "geoip", tag: "private" }],
    ports: [],
    networks: [],
    sniff: [],
    action: { kind: "direct" },
  },
  { id: "r-google", enabled: true, domains: [{ kind: "geosite", tag: "google" }], ips: [], ports: [], networks: [], sniff: ["tls", "quic"], action: { kind: "group", groupId: "g-auto" } },
  { id: "r-bt", enabled: true, domains: [], ips: [], ports: [{ first: 6881, last: 6889 }], networks: ["tcp", "udp"], sniff: ["bittorrent"], action: { kind: "direct" } },
  { id: "r-cn", enabled: true, domains: [{ kind: "geosite", tag: "cn" }], ips: [{ kind: "geoip", tag: "cn" }], ports: [], networks: [], sniff: [], action: { kind: "direct" } },
  { id: "r-final", enabled: true, domains: [], ips: [], ports: [], networks: [], sniff: [], action: { kind: "group", groupId: "g-failover" } },
];

const BASE_SUBS: SubscriptionDto[] = [
  { id: "s-1", label: "机场 A（主力）", url: "https://fixture.invalid/sub-a", enabled: true, intervalSeconds: 3600, fetchMode: "direct", remarkFilter: "", filterMode: "exclude", sortOrder: 0, memo: "", userAgent: null, customHeaders: [], lastRefreshAt: "2026-11-26T01:12:00Z", nodeCount: 5 },
  { id: "s-2", label: "备用订阅", url: "", enabled: false, intervalSeconds: 86400, fetchMode: "direct", remarkFilter: "", filterMode: "exclude", sortOrder: 0, memo: "", userAgent: null, customHeaders: [], lastRefreshAt: null, nodeCount: 0 },
];

const OFFERS: UpdateOfferDto[] = [
  { id: "offer-core-26.12.1", component: "core", version: "26.12.1", bridgeVersion: "1.1.0", platform: "windows", abi: "x86_64-pc-windows-msvc", downloadBytes: "31457280", compatible: true, reasonCode: null },
  { id: "offer-core-27.0.0", component: "core", version: "27.0.0-rc.1", bridgeVersion: "2.0.0", platform: "windows", abi: "x86_64-pc-windows-msvc", downloadBytes: "33554432", compatible: false, reasonCode: "incompatible_version" },
  { id: "offer-geo-202611260412", component: "geo", version: "202611260412", bridgeVersion: null, platform: "windows", abi: "any", downloadBytes: "11534336", compatible: true, reasonCode: null },
];

function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

export function buildWorld(scenario: ScenarioId, instanceId: string, epoch: bigint): MockWorld {
  const populated = scenario !== "empty";
  const world: MockWorld = {
    scenario,
    revision: populated ? 42n : 1n,
    epoch,
    instanceId,
    runtime: {
      platform: "windows",
      arch: "x86_64",
      libc: null,
      supportStatus: "supported",
      phase: populated ? "ready" : "stopped",
      connectionMode: "system_proxy",
      coreVersion: "26.11.9",
      bridgeVersion: "1.0.0",
      geoVersion: "202611200310",
      syncState: scenario === "diverged" ? "disk_memory_diverged" : "in_sync",
    },
    health: { ...DEFAULT_HEALTH },
    nodes: populated ? BASE_NODES.map((f, i) => makeNode(f, i < 5 ? "s-1" : null)) : [],
    subs: populated ? clone(BASE_SUBS) : [],
    groups: populated ? clone(BASE_GROUPS) : [],
    rules: populated ? clone(BASE_RULES) : [],
    offers: scenario === "updates" ? clone(OFFERS) : [],
    coreHistory: populated ? ["core-26.10.3"] : [],
    writesFrozen: scenario === "diverged",
    stuckIsolated: new Set<string>(),
    seedConflict: scenario === "conflict",
  };
  if (scenario === "isolated") {
    world.nodes.push(makeNode(["n-10", "台湾-02", "trojan", "tw2.example.invalid", 443, "isolated", null]));
    for (const n of world.nodes) {
      if (n.view.id === "n-9" || n.view.id === "n-10") {
        n.view.health = "isolated";
        n.view.latencyMs = null;
        world.stuckIsolated.add(n.view.id);
      }
    }
    world.groups.push({ id: "g-tw", label: "台湾专线", strategy: "failover", nodeIds: ["n-9", "n-10"], toleranceMs: 50, selectedNodeId: null });
    world.rules.splice(world.rules.length - 1, 0, {
      id: "r-tw",
      enabled: true,
      domains: [{ kind: "keyword", value: "bahamut" }],
      ips: [],
      ports: [],
      networks: [],
      sniff: [],
      action: { kind: "group", groupId: "g-tw" },
    });
  }
  return world;
}
