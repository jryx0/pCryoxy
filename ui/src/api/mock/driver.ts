// Interactive in-memory sandbox implementing all 27 commands and the full AppEvent stream.
// Honors envelope rules, revision checks, one-shot bound confirmation tokens, and references.
import type {
  ApiError,
  ApiResult,
  AppEvent,
  AppSnapshotDto,
  Command,
  ConfirmationRequest,
  ConflictDto,
  ErrorCode,
  EventPayload,
  NodeHealthDto,
  OperationDto,
  OperationKind,
  Protocol,
  RuleDto,
  RuntimeDto,
  Stamp,
  UpdateOfferDto,
} from "../generated";
import {
  QUERY_COMMANDS,
  REVISIONED_COMMANDS,
  decimal,
  uuidV4,
  type Driver,
  type Envelope,
  type EventListener,
  type Result,
} from "../contract";
import {
  KNOWN_GEO_TAGS,
  buildWorld,
  endpointDisplay,
  type MockNode,
  type MockWorld,
  type ScenarioId,
} from "./scenarios";

interface ConfirmationToken {
  id: string;
  key: string;
  revision: string;
  expiresAt: number;
}

interface PendingConflict {
  dto: ConflictDto;
  operationId: string;
  replacement: MockNode;
}

const PROTOCOL_SCHEMES: Readonly<Record<string, Protocol>> = {
  vless: "vless",
  vmess: "vmess",
  trojan: "trojan",
  ss: "shadowsocks",
  shadowsocks: "shadowsocks",
  hy2: "hysteria2",
  hysteria2: "hysteria2",
  wg: "wireguard",
  wireguard: "wireguard",
  masque: "masque",
};

const OFFER_CATALOG: ReadonlyArray<UpdateOfferDto> = [
  {
    id: "offer-core-26.12.1",
    component: "core",
    version: "26.12.1",
    bridgeVersion: "1.1.0",
    platform: "windows",
    abi: "x86_64-pc-windows-msvc",
    downloadBytes: "31457280",
    compatible: true,
    reasonCode: null,
  },
  {
    id: "offer-core-27.0.0",
    component: "core",
    version: "27.0.0-rc.1",
    bridgeVersion: "2.0.0",
    platform: "windows",
    abi: "x86_64-pc-windows-msvc",
    downloadBytes: "33554432",
    compatible: false,
    reasonCode: "incompatible_version",
  },
  {
    id: "offer-geo-202611260412",
    component: "geo",
    version: "202611260412",
    bridgeVersion: null,
    platform: "windows",
    abi: "any",
    downloadBytes: "11534336",
    compatible: true,
    reasonCode: null,
  },
];

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function confirmationKey(req: ConfirmationRequest): string {
  switch (req.action) {
    case "remove_nodes":
      return `remove_nodes:${[...new Set(req.nodeIds)].sort().join(",")}`;
    case "remove_group":
      return `remove_group:${req.groupId}`;
    case "replace_conflict":
      return `replace_conflict:${req.conflictId}`;
    case "apply_update":
      return `apply_update:${req.offerId}`;
    case "rollback_core":
      return `rollback_core:${req.versionId}`;
    case "export_backup_with_credentials":
      return "export_backup_with_credentials";
    case "import_backup":
      return "import_backup";
  }
}

export class MockDriver implements Driver {
  readonly kind = "mock" as const;
  readonly nativeConfirmation = false;

  private world: MockWorld;
  private listeners = new Set<EventListener>();
  private streamId: string | null = null;
  private sequence = 0n;
  private ops = new Map<string, OperationDto>();
  private opOrder: string[] = [];
  private conflicts = new Map<string, PendingConflict>();
  private confirmations = new Map<string, ConfirmationToken>();
  private timers = new Set<ReturnType<typeof setTimeout>>();
  private trafficTimer: ReturnType<typeof setInterval> | null = null;
  private healthTimer: ReturnType<typeof setInterval> | null = null;
  private uplink = 14_820_000n;
  private downlink = 92_450_000n;
  private nextNodeNum = 20;
  private nextGroupNum = 10;
  private nextSubNum = 10;
  private nextOpNum = 1;
  private nextConflictNum = 1;
  private rrCursor = new Map<string, number>();

  constructor(initial: ScenarioId = "running") {
    this.world = buildWorld(initial, "mock-inst-1", 1n);
    this.recomputeGroups();
    if (this.world.seedConflict) this.installSeedConflict();
    this.startBackgroundLoops();
  }

  getScenario(): ScenarioId {
    return this.world.scenario;
  }

  getRollbackVersions(): string[] {
    return [...this.world.coreHistory];
  }

  getSeededOffers(): UpdateOfferDto[] {
    return clone(this.world.offers);
  }

  /** Switch demo scenario and notify subscribers to resync their snapshot cleanly. */
  loadScenario(scenario: ScenarioId): void {
    this.clearTimers();
    const nextEpoch = this.world.epoch + 1n;
    this.world = buildWorld(scenario, `mock-inst-${nextEpoch}`, nextEpoch);
    this.ops.clear();
    this.opOrder = [];
    this.conflicts.clear();
    this.confirmations.clear();
    this.uplink = scenario === "empty" ? 0n : 14_820_000n;
    this.downlink = scenario === "empty" ? 0n : 92_450_000n;
    this.recomputeGroups();
    if (this.world.seedConflict) this.installSeedConflict();
    this.startBackgroundLoops();
    this.emit({ type: "resync_required" });
  }

  subscribe(listener: EventListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  attachStream(): void {
    // Mock emits directly to subscribers once events_open has set streamId.
  }

  dispose(): void {
    this.clearTimers();
    if (this.trafficTimer !== null) clearInterval(this.trafficTimer);
    if (this.healthTimer !== null) clearInterval(this.healthTimer);
    this.trafficTimer = null;
    this.healthTimer = null;
    this.listeners.clear();
  }

  private clearTimers(): void {
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
  }

  private schedule(ms: number, fn: () => void): void {
    const id = setTimeout(() => {
      this.timers.delete(id);
      fn();
    }, ms);
    this.timers.add(id);
  }

  private stamp(): Stamp {
    return {
      configRevision: this.world.revision.toString(),
      instanceId: this.world.instanceId,
      epoch: this.world.epoch.toString(),
    };
  }

  private runtimeDto(): RuntimeDto {
    return { ...clone(this.world.runtime), stamp: this.stamp() };
  }

  private snapshot(): AppSnapshotDto {
    return {
      apiVersion: 1,
      stamp: this.stamp(),
      runtime: this.runtimeDto(),
      healthSettings: { ...this.world.health },
      nodeCount: this.world.nodes.length,
      groups: clone(this.world.groups),
      geoVersion: this.world.runtime.geoVersion,
      operations: this.opOrder.slice(-12).map((id) => clone(this.ops.get(id)!)),
    };
  }

  private ok<T>(value: T): ApiResult<T> {
    return { ok: true, value, stamp: this.stamp() };
  }

  private err<T>(
    code: ErrorCode,
    field: string | null = null,
    retryable = false,
    operationId: string | null = null,
  ): ApiResult<T> {
    const error: ApiError = { code, messageKey: code, field, retryable, operationId };
    return { ok: false, error, stamp: this.stamp() };
  }

  private emit(payload: EventPayload): void {
    if (!this.streamId) return;
    this.sequence += 1n;
    const event: AppEvent = {
      apiVersion: 1,
      streamId: this.streamId,
      sequence: this.sequence.toString(),
      stamp: this.stamp(),
      payload,
    };
    for (const l of this.listeners) l(event);
  }

  private recordOp(kind: OperationKind, state: OperationDto["state"], progress: number | null = null): OperationDto {
    const id = `op-${this.nextOpNum++}`;
    const op: OperationDto = { id, kind, state, progress, error: null, stamp: this.stamp() };
    this.ops.set(id, op);
    this.opOrder.push(id);
    if (this.opOrder.length > 30) {
      const oldest = this.opOrder.shift();
      if (oldest) this.ops.delete(oldest);
    }
    this.emit({ type: "operation_changed", operation: clone(op) });
    return op;
  }

  private updateOp(id: string, patch: Partial<Pick<OperationDto, "state" | "progress" | "error">>): void {
    const cur = this.ops.get(id);
    if (!cur) return;
    const next: OperationDto = { ...cur, ...patch, stamp: this.stamp() };
    this.ops.set(id, next);
    this.emit({ type: "operation_changed", operation: clone(next) });
  }

  private bumpRevision(): void {
    this.world.revision += 1n;
    this.recomputeGroups();
    this.emit({ type: "configuration_changed", stamp: this.stamp() });
  }

  private validateEnvelope(command: Command, req: Envelope<Command>): ErrorCode | null {
    if (req.apiVersion !== 1 || !UUID_RE.test(req.requestId)) return "invalid_input";
    if (REVISIONED_COMMANDS.has(command)) {
      if (req.expectedRevision === null) return "invalid_input";
      const expected = decimal(req.expectedRevision);
      if (expected === null) return "invalid_input";
      if (expected !== this.world.revision) return "revision_conflict";
      if (this.world.writesFrozen) return "disk_memory_diverged";
    } else if (QUERY_COMMANDS.has(command)) {
      if (req.expectedRevision !== null) return "invalid_input";
    } else if (req.expectedRevision !== null && decimal(req.expectedRevision) === null) {
      return "invalid_input";
    }
    return null;
  }

  private consumeConfirmation(tokenId: string, req: ConfirmationRequest): ErrorCode | null {
    const token = this.confirmations.get(tokenId);
    if (!token) return "confirmation_required";
    this.confirmations.delete(tokenId);
    if (Date.now() > token.expiresAt) return "confirmation_required";
    if (token.key !== confirmationKey(req)) return "confirmation_required";
    if (token.revision !== this.world.revision.toString()) return "revision_conflict";
    return null;
  }

  private installSeedConflict(): void {
    const existing = this.world.nodes.find((n) => n.view.id === "n-8") ?? this.world.nodes[0];
    if (!existing) return;
    const op = this.recordOp("import", "awaiting_user", 50);
    const conflictId = `cf-${this.nextConflictNum++}`;
    this.conflicts.set(conflictId, {
      operationId: op.id,
      dto: {
        id: conflictId,
        existingNodeId: existing.view.id,
        differingFields: ["label", "credentials", "tls.sni"],
      },
      replacement: {
        view: { ...existing.view, label: "冲突样本-东京（新凭据）" },
        fingerprint: existing.fingerprint,
        subscriptionId: existing.subscriptionId,
      },
    });
  }

  private startBackgroundLoops(): void {
    if (this.trafficTimer !== null) clearInterval(this.trafficTimer);
    if (this.healthTimer !== null) clearInterval(this.healthTimer);

    this.trafficTimer = setInterval(() => {
      if (!this.streamId || this.world.runtime.phase !== "ready") return;
      const up = BigInt(18_000 + Math.floor(Math.random() * 145_000));
      const down = BigInt(110_000 + Math.floor(Math.random() * 980_000));
      this.uplink += up;
      this.downlink += down;
      this.emit({
        type: "traffic",
        uplinkBytes: this.uplink.toString(),
        downlinkBytes: this.downlink.toString(),
        sampleAt: new Date().toISOString(),
      });
    }, 1000);

    this.healthTimer = setInterval(() => {
      if (!this.streamId || this.world.runtime.phase !== "ready" || this.world.nodes.length === 0) return;
      const items: NodeHealthDto[] = [];
      for (const n of this.world.nodes) {
        if (this.world.stuckIsolated.has(n.view.id)) continue;
        if (n.view.health === "unknown" || n.view.health === "isolated") continue;
        const base = n.view.latencyMs ?? 80;
        const jitter = Math.round((Math.random() - 0.5) * 14);
        const latency = Math.max(12, Math.min(480, base + jitter));
        n.view.latencyMs = latency;
        items.push({ nodeId: n.view.id, health: n.view.health, latencyMs: latency });
      }
      if (items.length > 0) {
        this.recomputeGroups();
        this.emit({ type: "node_health_batch", items });
      }
    }, 4500);
  }

  private recomputeGroups(): void {
    const byId = new Map(this.world.nodes.map((n) => [n.view.id, n.view]));
    for (const g of this.world.groups) {
      const members = g.nodeIds.map((id) => byId.get(id)).filter((v): v is NonNullable<typeof v> => !!v);
      const usable = members.filter((m) => m.health === "active" || m.health === "degraded");
      if (g.strategy === "failover") {
        const active = members.find((m) => m.health === "active") ?? usable[0] ?? null;
        g.selectedNodeId = active ? active.id : null;
      } else if (g.strategy === "lowest_latency") {
        const measured = usable.filter((m) => m.latencyMs !== null);
        if (measured.length === 0) {
          g.selectedNodeId = usable[0]?.id ?? null;
        } else {
          measured.sort((a, b) => (a.latencyMs ?? 9999) - (b.latencyMs ?? 9999));
          const best = measured[0]!;
          const current = measured.find((m) => m.id === g.selectedNodeId);
          // Sticky within toleranceMs to avoid flapping.
          g.selectedNodeId =
            current && (current.latencyMs ?? 9999) - (best.latencyMs ?? 9999) <= g.toleranceMs ? current.id : best.id;
        }
      } else {
        // round_robin only includes `active` nodes; empty pool fails closed (selectedNodeId = null).
        const actives = members.filter((m) => m.health === "active");
        if (actives.length === 0) {
          g.selectedNodeId = null;
        } else {
          const idx = (this.rrCursor.get(g.id) ?? 0) % actives.length;
          g.selectedNodeId = actives[idx]!.id;
        }
      }
    }
  }

  private parseShareLinks(text: string): { parsed: MockNode[]; invalid: boolean } {
    const lines = text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    if (lines.length === 0) return { parsed: [], invalid: true };
    const parsed: MockNode[] = [];
    for (const line of lines) {
      const m = /^([a-zA-Z0-9]+):\/\/([^#?\s]+)(?:\?[^#\s]*)?(?:#(.*))?$/.exec(line);
      if (!m) return { parsed: [], invalid: true };
      const proto = PROTOCOL_SCHEMES[m[1]!.toLowerCase()];
      if (!proto) return { parsed: [], invalid: true };
      const authority = m[2]!;
      const atIdx = authority.lastIndexOf("@");
      const hostPort = atIdx >= 0 ? authority.slice(atIdx + 1) : authority;
      let host = hostPort;
      let port = 443;
      const ipv6 = /^\[([^\]]+)\]:(\d+)$/.exec(hostPort);
      if (ipv6) {
        host = ipv6[1]!;
        port = Number(ipv6[2]);
      } else {
        const colon = hostPort.lastIndexOf(":");
        if (colon > 0) {
          host = hostPort.slice(0, colon);
          port = Number(hostPort.slice(colon + 1));
        }
      }
      if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
        return { parsed: [], invalid: true };
      }
      let rawLabel = m[3] ? m[3].trim() : "";
      if (rawLabel) {
        try {
          rawLabel = decodeURIComponent(rawLabel);
        } catch {
          // Keep raw fragment if percent-encoding is malformed.
        }
      }
      const id = `n-${this.nextNodeNum++}`;
      const label = (rawLabel || `${proto.toUpperCase()}-${id}`).slice(0, 48);
      parsed.push({
        view: {
          id,
          label,
          protocol: proto,
          endpointDisplay: endpointDisplay(host, port),
          hasCredentials: true,
          health: "unknown",
          latencyMs: null,
        },
        fingerprint: `${proto}|${host.toLowerCase()}|${port}`,
        subscriptionId: null,
      });
    }
    return { parsed, invalid: false };
  }

  private validateRules(rules: RuleDto[]): ErrorCode | null {
    const nodeIds = new Set(this.world.nodes.map((n) => n.view.id));
    const groupIds = new Set(this.world.groups.map((g) => g.id));
    for (let i = 0; i < rules.length; i++) {
      const r = rules[i]!;
      const empty =
        r.domains.length === 0 &&
        r.ips.length === 0 &&
        r.ports.length === 0 &&
        r.networks.length === 0 &&
        r.sniff.length === 0;
      if (empty && i !== rules.length - 1) return "invalid_input";
      for (const d of r.domains) {
        if (d.kind === "geosite" && !KNOWN_GEO_TAGS.includes(d.tag)) return "geo_tag_missing";
        if (d.kind !== "geosite" && !d.value.trim()) return "invalid_input";
      }
      for (const ip of r.ips) {
        if (ip.kind === "geoip" && !KNOWN_GEO_TAGS.includes(ip.tag)) return "geo_tag_missing";
        if (ip.kind === "cidr" && !ip.value.includes("/")) return "invalid_input";
      }
      for (const p of r.ports) {
        if (p.first < 1 || p.last > 65535 || p.first > p.last) return "invalid_input";
      }
      if (r.action.kind === "node" && !nodeIds.has(r.action.nodeId)) return "invalid_input";
      if (r.action.kind === "group" && !groupIds.has(r.action.groupId)) return "invalid_input";
    }
    return null;
  }

  async invoke<C extends Command>(command: C, request: Envelope<C>): Promise<Result<C>> {
    const envErr = this.validateEnvelope(command, request);
    if (envErr) {
      const field = envErr === "revision_conflict" ? "expected_revision" : null;
      return this.err(envErr, field, envErr === "revision_conflict") as Result<C>;
    }
    return this.dispatch(command, request) as Promise<Result<C>>;
  }

  private async dispatch(command: Command, request: Envelope<Command>): Promise<ApiResult<unknown>> {
    switch (command) {
      case "app_snapshot":
        return this.ok(this.snapshot());

      case "events_open": {
        this.streamId = `stream-${uuidV4().slice(0, 8)}`;
        this.sequence = 1n;
        return this.ok({
          streamId: this.streamId,
          sequence: this.sequence.toString(),
          snapshot: this.snapshot(),
        });
      }

      case "events_close": {
        const p = request.payload as Envelope<"events_close">["payload"];
        const closed = this.streamId === p.streamId;
        if (closed) this.streamId = null;
        return this.ok({ closed });
      }

      case "nodes_list": {
        const p = request.payload as Envelope<"nodes_list">["payload"];
        const limit = Math.max(1, Math.min(200, p.limit || 100));
        const offset = p.cursor ? Number(p.cursor) || 0 : 0;
        const slice = this.world.nodes.slice(offset, offset + limit).map((n) => ({
          ...clone(n.view), ...(n.subscriptionId ? { subscriptionId: n.subscriptionId } : {}),
        }));
        const nextCursor = offset + limit < this.world.nodes.length ? String(offset + limit) : null;
        return this.ok({ items: slice, nextCursor });
      }

      case "node_traffic_snapshot":
        return this.ok({ items: [] });

      case "node_traffic_reset": {
        const op = this.recordOp("config_apply", "applied", 100);
        this.emit({ type: "node_traffic_batch", items: [] });
        return this.ok({ operationId: op.id });
      }

      case "node_credentials_reveal":
      case "node_detail_get":
      case "node_update":
        return this.err("unsupported_capability");

      case "runtime_restart_core":
      case "config_export_backup":
      case "config_import_backup":
      case "app_open_data_dir":
      case "runtime_logs_snapshot":
      case "tun_settings_get":
      case "tun_settings_set":
      case "core_settings_get":
      case "core_settings_set":
      case "active_proxy_target_get":
      case "active_proxy_target_set":
      case "routing_rulesets_get":
      case "routing_rulesets_set":
        return this.err("unsupported_capability");

      case "import_submit": {
        const { input } = request.payload as Envelope<"import_submit">["payload"];
        if (input.kind === "share_links") {
          const { parsed, invalid } = this.parseShareLinks(input.text);
          if (invalid) return this.err("invalid_input", "input");
          const op = this.recordOp("import", "running", 20);
          const fresh: MockNode[] = [];
          const hit: PendingConflict[] = [];
          for (const candidate of parsed) {
            const existing = this.world.nodes.find((n) => n.fingerprint === candidate.fingerprint);
            if (existing) {
              const cid = `cf-${this.nextConflictNum++}`;
              const diff = ["credentials"];
              if (existing.view.label !== candidate.view.label) diff.unshift("label");
              hit.push({
                operationId: op.id,
                dto: { id: cid, existingNodeId: existing.view.id, differingFields: diff },
                replacement: { ...candidate, view: { ...candidate.view, id: existing.view.id } },
              });
            } else {
              fresh.push(candidate);
            }
          }
          this.schedule(260, () => {
            if (fresh.length > 0) {
              this.world.nodes.push(...fresh);
              this.bumpRevision();
            }
            if (hit.length > 0) {
              for (const c of hit) this.conflicts.set(c.dto.id, c);
              this.updateOp(op.id, { state: "awaiting_user", progress: 60 });
            } else {
              this.updateOp(op.id, { state: "applied", progress: 100 });
            }
          });
          return this.ok({ operationId: op.id });
        }

        if (input.kind === "subscription_create") {
          let parsedUrl: URL;
          try {
            parsedUrl = new URL(input.url.trim());
          } catch {
            return this.err("invalid_input", "url");
          }
          if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
            return this.err("invalid_input", "url");
          }
          const op = this.recordOp("import", "running", 25);
          const id = `s-${this.nextSubNum++}`;
          const label = `订阅-${parsedUrl.hostname.split(".")[0] || id}`;
          this.schedule(350, () => {
            const added: MockNode[] = [
              {
                view: {
                  id: `n-${this.nextNodeNum++}`,
                  label: `${label}-01`,
                  protocol: "vless",
                  endpointDisplay: endpointDisplay(`${id}a.example.invalid`, 443),
                  hasCredentials: true,
                  health: "active",
                  latencyMs: 62,
                },
                fingerprint: `vless|${id}a.example.invalid|443`,
                subscriptionId: id,
              },
              {
                view: {
                  id: `n-${this.nextNodeNum++}`,
                  label: `${label}-02`,
                  protocol: "trojan",
                  endpointDisplay: endpointDisplay(`${id}b.example.invalid`, 443),
                  hasCredentials: true,
                  health: "active",
                  latencyMs: 95,
                },
                fingerprint: `trojan|${id}b.example.invalid|443`,
                subscriptionId: id,
              },
            ];
            this.world.nodes.push(...added);
            this.world.subs.push({
              id,
              label,
              enabled: true,
              intervalSeconds: 3600,
              fetchMode: "direct",
              remarkFilter: "",
              filterMode: "exclude",
              sortOrder: 0,
              memo: "",
              userAgent: null,
              customHeaders: [],
              url: input.url,
              lastRefreshAt: new Date().toISOString(),
              nodeCount: added.length,
            });
            this.bumpRevision();
            this.updateOp(op.id, { state: "applied", progress: 100 });
          });
          return this.ok({ operationId: op.id });
        }

        if (input.kind === "subscription_url_replace") {
          const sub = this.world.subs.find((s) => s.id === input.subscriptionId);
          if (!sub) return this.err("invalid_input", "subscriptionId");
          try {
            const u = new URL(input.url.trim());
            if (u.protocol !== "https:" && u.protocol !== "http:") return this.err("invalid_input", "url");
          } catch {
            return this.err("invalid_input", "url");
          }
          const op = this.recordOp("secret_replace", "running", 30);
          this.schedule(260, () => {
            sub.url = input.url;
            sub.lastRefreshAt = new Date().toISOString();
            this.bumpRevision();
            this.updateOp(op.id, { state: "applied", progress: 100 });
          });
          return this.ok({ operationId: op.id });
        }

        // node_credentials via import_submit
        const target = this.world.nodes.find((n) => n.view.id === input.nodeId);
        if (!target || !input.value.trim()) return this.err("invalid_input");
        const op = this.recordOp("secret_replace", "running", 40);
        this.schedule(220, () => {
          target.view.hasCredentials = true;
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "import_from_file": {
        const p = request.payload as Envelope<"import_from_file">["payload"];
        if (!p.importTicket.trim()) return this.err("invalid_input");
        const op = this.recordOp("import", "running", 25);
        this.schedule(320, () => {
          const id = `n-${this.nextNodeNum++}`;
          this.world.nodes.push({
            view: {
              id,
              label: `文件导入-${id}`,
              protocol: "vless",
              endpointDisplay: endpointDisplay(`${id}.file.invalid`, 443),
              hasCredentials: true,
              health: "unknown",
              latencyMs: null,
            },
            fingerprint: `vless|${id}.file.invalid|443`,
            subscriptionId: null,
          });
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "conflicts_list": {
        const p = request.payload as Envelope<"conflicts_list">["payload"];
        const items = [...this.conflicts.values()]
          .filter((c) => !p.operationId || c.operationId === p.operationId)
          .map((c) => clone(c.dto));
        return this.ok({ items });
      }

      case "conflict_resolve": {
        const p = request.payload as Envelope<"conflict_resolve">["payload"];
        const entry = this.conflicts.get(p.conflictId);
        if (!entry) return this.err("invalid_input", "conflictId");
        if (p.resolution === "replace_confirmed") {
          if (!p.confirmationId) return this.err("confirmation_required");
          const cErr = this.consumeConfirmation(p.confirmationId, {
            action: "replace_conflict",
            conflictId: p.conflictId,
          });
          if (cErr) return this.err(cErr);
        }
        const op = this.recordOp("import", "running", 50);
        this.conflicts.delete(p.conflictId);
        this.schedule(240, () => {
          if (p.resolution === "replace_confirmed") {
            const idx = this.world.nodes.findIndex((n) => n.view.id === entry.dto.existingNodeId);
            if (idx >= 0) {
              this.world.nodes[idx] = {
                ...entry.replacement,
                view: {
                  ...entry.replacement.view,
                  health: this.world.nodes[idx]!.view.health,
                  latencyMs: this.world.nodes[idx]!.view.latencyMs,
                },
              };
            }
            this.bumpRevision();
          }
          const remaining = [...this.conflicts.values()].some((c) => c.operationId === entry.operationId);
          if (!remaining) {
            this.updateOp(entry.operationId, {
              state: p.resolution === "cancel" ? "cancelled" : "applied",
              progress: 100,
            });
          }
          this.updateOp(op.id, {
            state: p.resolution === "cancel" ? "cancelled" : "applied",
            progress: 100,
          });
        });
        return this.ok({ operationId: op.id });
      }

      case "node_credentials_replace": {
        const p = request.payload as Envelope<"node_credentials_replace">["payload"];
        const node = this.world.nodes.find((n) => n.view.id === p.nodeId);
        if (!node || !p.value.trim()) return this.err("invalid_input", "value");
        const op = this.recordOp("secret_replace", "running", 35);
        this.schedule(240, () => {
          node.view.hasCredentials = true;
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "nodes_remove": {
        const p = request.payload as Envelope<"nodes_remove">["payload"];
        const ids = [...new Set(p.nodeIds)];
        if (ids.length === 0) return this.err("invalid_input", "nodeIds");
        const cErr = this.consumeConfirmation(p.confirmationId, { action: "remove_nodes", nodeIds: ids });
        if (cErr) return this.err(cErr);
        const idSet = new Set(ids);
        const referencedByGroup = this.world.groups.some((g) => g.nodeIds.some((id) => idSet.has(id)));
        const referencedByRule = this.world.rules.some(
          (r) => r.action.kind === "node" && idSet.has(r.action.nodeId),
        );
        if (referencedByGroup || referencedByRule) return this.err("referenced");
        const op = this.recordOp("config_apply", "running", 40);
        this.schedule(240, () => {
          this.world.nodes = this.world.nodes.filter((n) => !idSet.has(n.view.id));
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "subscriptions_list":
        return this.ok({ items: clone(this.world.subs).sort((a, b) => a.sortOrder - b.sortOrder) });

      case "subscription_upsert": {
        const p = request.payload as Envelope<"subscription_upsert">["payload"];
        const sub = p.id === null ? undefined : this.world.subs.find((s) => s.id === p.id);
        if ((p.id !== null && !sub) || !p.label.trim() || p.label.length > 256 ||
            !Number.isInteger(p.intervalSeconds) || p.intervalSeconds < 0 || p.intervalSeconds > 0xffffffff ||
            (p.sortOrder != null && (!Number.isInteger(p.sortOrder) || p.sortOrder < -2147483648 || p.sortOrder > 2147483647)) ||
            (p.memo != null && new TextEncoder().encode(p.memo).length > 4096)) {
          return this.err("invalid_input");
        }
        if (p.remarkFilter != null &&
            (new TextEncoder().encode(p.remarkFilter).length > 256 ||
             /[\\.^$*+?()[\]{}\p{Cc}]/u.test(p.remarkFilter) ||
             (p.remarkFilter !== "" && p.remarkFilter.split("|").some((part) => !part)))) {
          return this.err("invalid_input", "remarkFilter");
        }
        const userAgent = p.userAgent == null ? sub?.userAgent ?? null : p.userAgent || null;
        const headers = p.customHeaders ?? sub?.customHeaders ?? [];
        const names = new Set<string>();
        if ((userAgent !== null && (userAgent.length > 256 || !/^[\x20-\x7e]*$/.test(userAgent))) || headers.length > 16) {
          return this.err("invalid_input");
        }
        for (const header of headers) {
          const name = header.name.toLowerCase();
          if (!/^[!#$%&'*+.^_`|~0-9a-z-]{1,64}$/i.test(header.name) ||
              ["host", "content-length", "transfer-encoding", "connection", "proxy-authorization", "upgrade", "te"].includes(name) ||
              (name === "user-agent" && userAgent !== null) || names.has(name) ||
              new TextEncoder().encode(header.value).length > 512 || /[\x00-\x08\x0a-\x1f\x7f]/.test(header.value)) {
            return this.err("invalid_input");
          }
          names.add(name);
        }
        if (p.url) {
          try {
            const url = new URL(p.url);
            if ((url.protocol !== "http:" && url.protocol !== "https:") || p.url.length > 8192 || /[\x00-\x1f\x7f]/.test(p.url)) {
              return this.err("invalid_input", "url");
            }
          } catch {
            return this.err("invalid_input", "url");
          }
        }
        const op = this.recordOp("config_apply", "running", 50);
        this.schedule(200, () => {
          if (sub) {
            Object.assign(sub, { label: p.label, url: p.url, enabled: p.enabled, intervalSeconds: p.intervalSeconds, fetchMode: p.fetchMode,
              remarkFilter: p.remarkFilter ?? sub.remarkFilter, filterMode: p.filterMode ?? sub.filterMode,
              sortOrder: p.sortOrder ?? sub.sortOrder, memo: p.memo ?? sub.memo, userAgent, customHeaders: clone(headers) });
          } else {
            this.world.subs.push({
              id: `s-${this.nextSubNum++}`, label: p.label, url: p.url, enabled: p.enabled,
              intervalSeconds: p.intervalSeconds, fetchMode: p.fetchMode, remarkFilter: p.remarkFilter ?? "",
              filterMode: p.filterMode ?? "exclude", sortOrder: p.sortOrder ?? 0, memo: p.memo ?? "",
              userAgent, customHeaders: clone(headers), lastRefreshAt: null, nodeCount: 0,
            });
          }
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "subscription_nodes_set": {
        const p = request.payload as Envelope<"subscription_nodes_set">["payload"];
        const selected = new Set(p.nodeIds);
        if (!this.world.subs.some((sub) => sub.id === p.id) || selected.size !== p.nodeIds.length ||
            p.nodeIds.some((id) => !this.world.nodes.some((node) => node.view.id === id))) {
          return this.err("invalid_input");
        }
        const op = this.recordOp("config_apply", "running", 50);
        this.schedule(200, () => {
          for (const node of this.world.nodes) {
            if (selected.has(node.view.id)) node.subscriptionId = p.id;
            else if (node.subscriptionId === p.id) node.subscriptionId = null;
          }
          for (const sub of this.world.subs) {
            sub.nodeCount = this.world.nodes.filter((node) => node.subscriptionId === sub.id).length;
          }
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "subscription_settings_set": {
        const p = request.payload as Envelope<"subscription_settings_set">["payload"];
        const sub = this.world.subs.find((s) => s.id === p.id);
        if (!sub || !Number.isInteger(p.intervalSeconds) || p.intervalSeconds < 0 || p.intervalSeconds > 0xffffffff) {
          return this.err("invalid_input", "intervalSeconds");
        }
        const op = this.recordOp("config_apply", "running", 50);
        this.schedule(200, () => {
          sub.enabled = p.enabled;
          sub.intervalSeconds = p.intervalSeconds;
          if (p.fetchMode !== undefined && p.fetchMode !== null) sub.fetchMode = p.fetchMode;
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "subscription_refresh": {
        const p = request.payload as Envelope<"subscription_refresh">["payload"];
        const sub = this.world.subs.find((s) => s.id === p.id);
        if (!sub) return this.err("invalid_input", "id");
        if (!sub.url) return this.err("invalid_input", "url");
        if (!sub.enabled) return this.err("unsupported_capability");
        const op = this.recordOp("subscription_refresh", "running", 20);
        this.schedule(520, () => {
          sub.lastRefreshAt = new Date().toISOString();
          if (sub.nodeCount === 0) {
            const nid = `n-${this.nextNodeNum++}`;
            this.world.nodes.push({
              view: {
                id: nid,
                label: `${sub.label}-01`,
                protocol: "vless",
                endpointDisplay: endpointDisplay(`${sub.id}.example.invalid`, 443),
                hasCredentials: true,
                health: "active",
                latencyMs: 74,
              },
              fingerprint: `vless|${sub.id}.example.invalid|443`,
              subscriptionId: sub.id,
            });
            sub.nodeCount = 1;
          }
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "groups_list":
        return this.ok({ items: clone(this.world.groups) });

      case "group_upsert": {
        const p = request.payload as Envelope<"group_upsert">["payload"];
        if (!p.label.trim()) return this.err("invalid_input", "label");
        if (p.nodeIds.length === 0) return this.err("invalid_input", "members");
        const groupIdSet = new Set(this.world.groups.map((g) => g.id));
        if (p.nodeIds.some((id) => groupIdSet.has(id))) {
          return this.err("nested_group_not_supported", "members");
        }
        const nodeIdSet = new Set(this.world.nodes.map((n) => n.view.id));
        if (p.nodeIds.some((id) => !nodeIdSet.has(id))) {
          return this.err("invalid_input", "members");
        }
        const op = this.recordOp("config_apply", "running", 40);
        this.schedule(260, () => {
          const uniqueNodes = [...new Set(p.nodeIds)];
          if (p.id) {
            const existing = this.world.groups.find((g) => g.id === p.id);
            if (existing) {
              existing.label = p.label.trim();
              existing.strategy = p.strategy;
              existing.nodeIds = uniqueNodes;
              existing.toleranceMs = Math.max(0, Math.min(5000, p.toleranceMs));
            }
          } else {
            this.world.groups.push({
              id: `g-${this.nextGroupNum++}`,
              label: p.label.trim(),
              strategy: p.strategy,
              nodeIds: uniqueNodes,
              toleranceMs: Math.max(0, Math.min(5000, p.toleranceMs)),
              selectedNodeId: null,
            });
          }
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "group_remove": {
        const p = request.payload as Envelope<"group_remove">["payload"];
        const cErr = this.consumeConfirmation(p.confirmationId, { action: "remove_group", groupId: p.id });
        if (cErr) return this.err(cErr);
        const referenced = this.world.rules.some((r) => r.action.kind === "group" && r.action.groupId === p.id);
        if (referenced) return this.err("referenced");
        const op = this.recordOp("config_apply", "running", 40);
        this.schedule(220, () => {
          this.world.groups = this.world.groups.filter((g) => g.id !== p.id);
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "rules_get":
        return this.ok({ rules: clone(this.world.rules) });

      case "rules_replace": {
        const p = request.payload as Envelope<"rules_replace">["payload"];
        const rErr = this.validateRules(p.rules);
        if (rErr) return this.err(rErr, "rules");
        const op = this.recordOp("config_apply", "queued", 10);
        this.schedule(260, () => this.updateOp(op.id, { state: "running", progress: 55 }));
        this.schedule(720, () => {
          this.world.rules = clone(p.rules);
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "health_settings_set": {
        const p = request.payload as Envelope<"health_settings_set">["payload"];
        if (
          p.intervalMs < 5000 ||
          p.timeoutMs < 500 ||
          p.concurrency < 1 ||
          p.concurrency > 64 ||
          p.failuresToIsolate < 1 ||
          p.successesToRecover < 1
        ) {
          return this.err("invalid_input");
        }
        const op = this.recordOp("config_apply", "running", 50);
        this.schedule(220, () => {
          this.world.health = { ...p };
          this.bumpRevision();
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "probe_start": {
        const p = request.payload as Envelope<"probe_start">["payload"];
        if (this.world.runtime.phase !== "ready") return this.err("core_unavailable");
        const targets =
          p.nodeIds.length > 0
            ? this.world.nodes.filter((n) => p.nodeIds.includes(n.view.id))
            : this.world.nodes;
        if (targets.length === 0) return this.err("invalid_input", "nodeIds");
        const op = this.recordOp("probe", "running", 15);
        this.schedule(480, () => {
          const items: NodeHealthDto[] = targets.map((n) => {
            if (this.world.stuckIsolated.has(n.view.id)) {
              n.view.health = "isolated";
              n.view.latencyMs = null;
            } else {
              const ms = 28 + Math.floor(Math.random() * 190);
              n.view.latencyMs = ms;
              n.view.health = ms > 175 ? "degraded" : "active";
            }
            return { nodeId: n.view.id, health: n.view.health, latencyMs: n.view.latencyMs };
          });
          this.recomputeGroups();
          this.emit({ type: "node_health_batch", items });
          this.emit({ type: "configuration_changed", stamp: this.stamp() });
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "runtime_set": {
        const p = request.payload as Envelope<"runtime_set">["payload"];
        if (p.action === "start" && p.mode === "vpn" && this.world.runtime.platform === "windows") {
          return this.err("unsupported_capability");
        }
        const op = this.recordOp("runtime", "running", 20);
        if (p.action === "start") {
          this.world.runtime.connectionMode = p.mode;
          this.world.runtime.phase = "starting";
          this.emit({ type: "runtime_changed", runtime: this.runtimeDto() });
          this.schedule(520, () => {
            this.world.epoch += 1n;
            this.world.runtime.phase = "ready";
            this.emit({ type: "runtime_changed", runtime: this.runtimeDto() });
            this.updateOp(op.id, { state: "applied", progress: 100 });
          });
        } else {
          this.schedule(260, () => {
            this.world.runtime.phase = "stopped";
            this.emit({ type: "runtime_changed", runtime: this.runtimeDto() });
            this.updateOp(op.id, { state: "applied", progress: 100 });
          });
        }
        return this.ok({ operationId: op.id });
      }

      case "updates_check": {
        const p = request.payload as Envelope<"updates_check">["payload"];
        const offers = OFFER_CATALOG.filter((o) => o.component === p.component);
        this.world.offers = clone([...OFFER_CATALOG]);
        return this.ok({ offers: clone(offers) });
      }

      case "update_apply": {
        const p = request.payload as Envelope<"update_apply">["payload"];
        const cErr = this.consumeConfirmation(p.confirmationId, { action: "apply_update", offerId: p.offerId });
        if (cErr) return this.err(cErr);
        const offer = OFFER_CATALOG.find((o) => o.id === p.offerId);
        if (!offer) return this.err("invalid_input", "offerId");
        if (!offer.compatible) return this.err(offer.reasonCode ?? "incompatible_version");
        const op = this.recordOp(offer.component === "core" ? "core_update" : "geo_update", "running", 25);
        this.schedule(700, () => {
          if (offer.component === "core") {
            if (this.world.runtime.coreVersion) {
              this.world.coreHistory.unshift(`core-${this.world.runtime.coreVersion}`);
            }
            this.world.runtime.coreVersion = offer.version;
            if (offer.bridgeVersion) this.world.runtime.bridgeVersion = offer.bridgeVersion;
          } else {
            this.world.runtime.geoVersion = offer.version;
          }
          this.emit({ type: "runtime_changed", runtime: this.runtimeDto() });
          this.updateOp(op.id, { state: "applied", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "core_rollback": {
        const p = request.payload as Envelope<"core_rollback">["payload"];
        const cErr = this.consumeConfirmation(p.confirmationId, { action: "rollback_core", versionId: p.versionId });
        if (cErr) return this.err(cErr);
        const idx = this.world.coreHistory.indexOf(p.versionId);
        if (idx < 0) return this.err("invalid_input", "versionId");
        const op = this.recordOp("core_update", "running", 30);
        this.schedule(550, () => {
          const prev = this.world.runtime.coreVersion;
          this.world.coreHistory.splice(idx, 1);
          if (prev) this.world.coreHistory.push(`core-${prev}`);
          this.world.runtime.coreVersion = p.versionId.replace(/^core-/, "");
          this.emit({ type: "runtime_changed", runtime: this.runtimeDto() });
          this.updateOp(op.id, { state: "rolled_back", progress: 100 });
        });
        return this.ok({ operationId: op.id });
      }

      case "operation_get": {
        const p = request.payload as Envelope<"operation_get">["payload"];
        const op = this.ops.get(p.operationId);
        return op ? this.ok(clone(op)) : this.err("operation_not_found");
      }

      case "operation_cancel": {
        const p = request.payload as Envelope<"operation_cancel">["payload"];
        const op = this.ops.get(p.operationId);
        if (!op) return this.err("operation_not_found");
        if (op.state === "applied" || op.state === "failed" || op.state === "cancelled") {
          return this.err("cannot_cancel");
        }
        this.updateOp(op.id, { state: "cancelled" });
        return this.ok(clone(this.ops.get(op.id)!));
      }

      case "confirmation_open": {
        const p = request.payload as ConfirmationRequest;
        const id = `cfm-${uuidV4().slice(0, 12)}`;
        this.confirmations.set(id, {
          id,
          key: confirmationKey(p),
          revision: this.world.revision.toString(),
          expiresAt: Date.now() + 60_000,
        });
        return this.ok({ confirmationId: id });
      }
    }
  }
}
