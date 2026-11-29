import type {
  ActiveProxyTarget, CoreSettingsDto, GroupDto, HealthSettingsDto, NodeCredentialsDto,
  NodeDetailDto, RoutingRulesetsDto, RuleDto, SubscriptionDto, TunSettingsDto,
} from "../generated";
import type { MockNode } from "./scenarios";

export interface MockBackupSnapshot {
  format: "pcryoxy-mock-v1";
  nodes: MockNode[];
  details: NodeDetailDto[];
  credentials: { id: string; value: NodeCredentialsDto }[];
  lanCredentials: NodeCredentialsDto | null;
  subscriptions: SubscriptionDto[];
  groups: GroupDto[];
  rules: RuleDto[];
  routing: RoutingRulesetsDto;
  activeTarget: ActiveProxyTarget | null;
  core: CoreSettingsDto;
  tun: TunSettingsDto;
  health: HealthSettingsDto;
  nextNodeNum: number;
  nextGroupNum: number;
  nextSubNum: number;
}

type Check = (value: unknown) => boolean;
const text: Check = (value) => typeof value === "string";
const bool: Check = (value) => typeof value === "boolean";
const number: Check = (value) => typeof value === "number" && Number.isFinite(value);
const integer: Check = (value) => number(value) && Number.isSafeInteger(value);
const positive: Check = (value) => integer(value) && (value as number) > 0;
const nullable = (check: Check): Check => (value) => value === null || check(value);
const optional = (check: Check): Check => (value) => value === undefined || check(value);
const list = (check: Check): Check => (value) => Array.isArray(value) && value.every(check);
const oneOf = (...values: string[]): Check => (value) => typeof value === "string" && values.includes(value);
const object = (fields: Record<string, Check>): Check => (value) => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return Object.keys(record).every((key) => Object.hasOwn(fields, key) || (key === "kind" && text(record[key]))) &&
    Object.entries(fields).every(([key, check]) => check(record[key]));
};
const variant = (variants: Record<string, Check>): Check => (value) => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const kind = (value as Record<string, unknown>).kind;
  return typeof kind === "string" && Object.hasOwn(variants, kind) && variants[kind]!(value);
};
const bytes = (length: number): Check => (value) => Array.isArray(value) && value.length === length &&
  value.every((byte) => Number.isInteger(byte) && byte >= 0 && byte <= 255);
const strings = list(text);
const nullText = nullable(text);
const protocol = oneOf("vless", "vmess", "trojan", "shadowsocks", "hysteria2", "wireguard", "masque");
const transport = oneOf("raw", "xhttp", "websocket", "httpupgrade", "grpc", "quic", "native");
const security = oneOf("none", "tls", "reality");
const peer = object({ publicKey: bytes(32), address: text, port: integer, allowedIps: strings, hasPresharedKey: bool, keepAliveSeconds: integer });
const nodeProtocol = variant({
  vless: object({ flow: oneOf("none", "xtls-rprx-vision"), encryption: text }),
  vmess: object({ alterId: integer, cipher: oneOf("auto", "aes-128-gcm", "chacha20-poly1305", "none") }),
  trojan: object({}),
  shadowsocks: object({ cipher: oneOf("aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305") }),
  hysteria2: object({ congestionControl: oneOf("cubic", "bbr", "brutal"), hopIntervalSeconds: nullable(integer) }),
  wireguard: object({
    config: nullable(object({ addresses: strings, peers: list(peer), mtu: nullable(integer), reserved: nullable(bytes(3)) })),
    legacyPeerIps: nullable(strings), legacyReserved: nullable(bytes(3)),
  }),
  masque: object({ congestionControl: oneOf("cubic", "bbr", "brutal"), remoteDns: strings, hasBasicAuthentication: bool }),
});
const nodeTransport = variant({
  raw: object({}), xhttp: object({ mode: oneOf("auto", "packet_up", "stream_up", "stream_one"), keepAlivePeriodMs: nullable(integer) }),
  websocket: object({ maxEarlyData: integer, earlyDataHeader: nullText }), httpupgrade: object({}),
  grpc: object({ multiMode: bool }), quic: object({}), native: object({}),
});
const nodeSecurity = variant({
  none: object({}), tls: object({ alpn: strings, fingerprint: nullText, allowInsecure: bool }),
  reality: object({ publicKey: text, shortId: text, spiderX: nullText, fingerprint: nullText, mldsa65Verify: nullText }),
});
const range = object({ from: integer, to: integer });
const mask = variant({
  none: object({}),
  tcp_fragment: object({
    packets: variant({ all: object({}), tls_hello: object({}), range: object({ from: text, to: text }) }),
    length: range, delay: range, maxSplit: range,
  }),
  udp_mkcp_header: object({ id: integer, domain: nullText }),
  udp_mkcp_original: object({}), unsupported: object({ maskType: text }),
});
const detail = object({
  id: text, label: text, address: text, port: positive, protocol, protocolOptions: nodeProtocol,
  transport, security, sni: nullText, pathOrServiceName: nullText, transportOptions: nodeTransport,
  securityOptions: nodeSecurity, finalMask: nullable(list(mask)), subscriptionId: nullText, hasCredentials: bool,
});
const node = object({
  view: object({
    id: text, label: text, protocol, endpointDisplay: text, hasCredentials: bool,
    health: oneOf("unknown", "active", "degraded", "isolated", "recovering"),
    latencyMs: nullable(number), subscriptionId: optional(text),
  }),
  fingerprint: text, subscriptionId: nullText,
});
const credential = object({
  id: text, value: object({
    value: text, username: optional(text),
    wireguardPresharedKeys: optional(list(object({ publicKey: bytes(32), value: text }))),
  }),
});
const lanCredential = object({ value: text, username: text });
const subscription = object({
  id: text, label: text, url: text, enabled: bool, intervalSeconds: integer,
  fetchMode: oneOf("direct", "proxy", "auto"), remarkFilter: text, filterMode: oneOf("exclude", "include"),
  sortOrder: integer, memo: text, userAgent: nullText,
  customHeaders: list(object({ name: text, value: text })), clearRemovedNodes: optional(bool), lastRefreshAt: nullText, nodeCount: integer,
});
const group = object({
  id: text, label: text, strategy: oneOf("lowest_latency", "failover", "round_robin"),
  nodeIds: strings, toleranceMs: integer, selectedNodeId: nullText,
});
const action = variant({
  direct: object({}), reject: object({}), proxy: object({}),
  node: object({ nodeId: text }), group: object({ groupId: text }),
});
const rule = object({
  id: text, enabled: bool,
  domains: list(variant({ exact: object({ value: text }), suffix: object({ value: text }), keyword: object({ value: text }), geosite: object({ tag: text }) })),
  ips: list(variant({ cidr: object({ value: text }), geoip: object({ tag: text }) })),
  ports: list(object({ first: integer, last: integer })),
  networks: list(oneOf("tcp", "udp")), sniff: list(oneOf("http", "tls", "quic", "bittorrent")), action,
});
const rules = list(rule);
const routing = object({ activeRulesetId: text, items: list(object({ id: text, name: text, rules })) });
const core = object({
  primaryPort: positive, secondaryEnabled: bool, secondaryPort: positive, secondaryProtocol: oneOf("socks", "http"),
  enableUdp: bool, sniffingEnabled: bool, sniffDestOverride: list(oneOf("http", "tls", "quic")),
  sniffRouteOnly: bool, allowLan: bool, lanPortEnabled: bool, lanPort: positive, lanAuthEnabled: bool,
  hasLanAuthPassword: bool, defaultFingerprint: nullText, defaultUserAgent: nullText, muxEnabled: bool,
  muxConcurrency: integer, muxXudpConcurrency: integer, domainStrategy: oneOf("AsIs", "IPIfNonMatch", "IPOnDemand"),
  dns: object({
    directServers: list(object({ address: text, domains: strings })), remoteServers: strings,
    queryStrategy: oneOf("UseIP", "UseIPv4", "UseIPv6"), disableCache: bool,
  }),
  logLevel: oneOf("none", "error", "warning", "info", "debug"), logToFile: bool,
});
const tun = object({
  autoRoute: bool, strictRoute: bool, stack: oneOf("system", "gvisor", "mixed"), mtu: integer,
  enableIpv6: bool, routeExcludeCidrs: strings, ipv4Cidr: nullText, ipv6Cidr: nullText,
});
const health = object({
  intervalMs: integer, timeoutMs: integer, concurrency: integer, failuresToIsolate: integer, successesToRecover: integer,
});
const shape = object({
  format: oneOf("pcryoxy-mock-v1"), nodes: list(node), details: list(detail), credentials: list(credential),
  lanCredentials: nullable(lanCredential),
  subscriptions: list(subscription), groups: list(group), rules, routing,
  activeTarget: nullable(variant({ node: object({ nodeId: text }), group: object({ groupId: text }) })),
  core, tun, health, nextNodeNum: positive, nextGroupNum: positive, nextSubNum: positive,
});

export function isMockBackupSnapshot(value: unknown): value is MockBackupSnapshot {
  if (!shape(value)) return false;
  const snapshot = value as MockBackupSnapshot;
  const nodeIds = new Set(snapshot.nodes.map((item) => item.view.id));
  const nodesById = new Map(snapshot.nodes.map((item) => [item.view.id, item]));
  const groupIds = new Set(snapshot.groups.map((item) => item.id));
  const subscriptionIds = new Set(snapshot.subscriptions.map((item) => item.id));
  const detailIds = new Set(snapshot.details.map((item) => item.id));
  const credentialIds = new Set(snapshot.credentials.map((item) => item.id));
  const routingIds = new Set(snapshot.routing.items.map((item) => item.id));
  if (nodeIds.size !== snapshot.nodes.length || groupIds.size !== snapshot.groups.length ||
      subscriptionIds.size !== snapshot.subscriptions.length || detailIds.size !== snapshot.details.length ||
      credentialIds.size !== snapshot.credentials.length || detailIds.size !== nodeIds.size ||
      routingIds.size !== snapshot.routing.items.length ||
      snapshot.core.hasLanAuthPassword !== (snapshot.lanCredentials !== null) ||
      (snapshot.core.lanAuthEnabled && snapshot.lanCredentials === null) ||
      !snapshot.routing.items.some((item) => item.id === snapshot.routing.activeRulesetId)) return false;
  if (snapshot.nodes.some((item) => !item.view.id || (item.subscriptionId !== null && !subscriptionIds.has(item.subscriptionId))) ||
      snapshot.nodes.some((item) => item.view.hasCredentials !== credentialIds.has(item.view.id)) ||
      snapshot.details.some((item) => {
        const owner = nodesById.get(item.id);
        return !owner || item.port > 65535 || item.protocol !== owner.view.protocol || item.hasCredentials !== owner.view.hasCredentials ||
          item.subscriptionId !== owner.subscriptionId || item.protocolOptions.kind !== item.protocol ||
          item.transportOptions.kind !== item.transport || item.securityOptions.kind !== item.security;
      }) ||
      snapshot.credentials.some((item) => !nodeIds.has(item.id) || !item.value.value) ||
      (snapshot.lanCredentials !== null && (!snapshot.lanCredentials.value || !snapshot.lanCredentials.username)) ||
      snapshot.groups.some((item) => item.nodeIds.some((id) => !nodeIds.has(id)) ||
        (item.selectedNodeId !== null && !item.nodeIds.includes(item.selectedNodeId))) ||
      [snapshot.rules, ...snapshot.routing.items.map((item) => item.rules)].some((items) =>
        items.some((item) => (item.action.kind === "node" && !nodeIds.has(item.action.nodeId)) ||
          (item.action.kind === "group" && !groupIds.has(item.action.groupId)) ||
          item.ports.some((port) => port.first < 1 || port.last > 65535 || port.first > port.last))) ||
      (snapshot.activeTarget?.kind === "node" && !nodeIds.has(snapshot.activeTarget.nodeId)) ||
      (snapshot.activeTarget?.kind === "group" && !groupIds.has(snapshot.activeTarget.groupId))) return false;
  for (const [prefix, next, ids] of [
    ["n-", snapshot.nextNodeNum, nodeIds], ["g-", snapshot.nextGroupNum, groupIds], ["s-", snapshot.nextSubNum, subscriptionIds],
  ] as const) {
    for (const id of ids) {
      if (id.startsWith(prefix) && /^\d+$/.test(id.slice(2)) && Number(id.slice(2)) >= next) return false;
    }
  }
  return true;
}
