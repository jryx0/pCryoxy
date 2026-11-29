// Thin, hand-written helpers around the generated contract. Never edit generated.ts.
import type { ApiResult, AppEvent, Command, CommandContracts, Request } from "./generated";

export type Payload<C extends Command> = CommandContracts[C]["payload"];
export type Value<C extends Command> = CommandContracts[C]["value"];
export type Envelope<C extends Command> = Request<Payload<C>>;
export type Result<C extends Command> = ApiResult<Value<C>>;

/** Mirrors `Command::requires_revision` in plugin-sdk/src/public_dto.rs. */
export const REVISIONED_COMMANDS: ReadonlySet<Command> = new Set<Command>([
  "import_submit",
  "import_from_file",
  "conflict_resolve",
  "node_credentials_replace",
  "node_update",
  "nodes_remove",
  "subscription_upsert",
  "subscription_nodes_set",
  "subscription_settings_set",
  "subscription_refresh",
  "group_upsert",
  "group_remove",
  "rules_replace",
  "routing_rulesets_set",
  "active_proxy_target_set",
  "health_settings_set",
  "core_settings_set",
  "tun_settings_set",
  "runtime_restart_core",
  "config_export_backup",
  "config_import_backup",
]);

/** Mirrors `Command::is_query`; queries must send `expectedRevision: null`. */
export const QUERY_COMMANDS: ReadonlySet<Command> = new Set<Command>([
  "app_snapshot",
  "runtime_logs_snapshot",
  "nodes_list",
  "node_traffic_snapshot",
  "connection_logs_snapshot",
  "node_credentials_reveal",
  "node_detail_get",
  "conflicts_list",
  "subscriptions_list",
  "groups_list",
  "rules_get",
  "routing_rulesets_get",
  "active_proxy_target_get",
  "core_settings_get",
  "tun_settings_get",
  "updates_check",
  "operation_get",
]);

export const EVENT_NAME = "pcryoxy://event";
export const WEBSOCKET_PATH = "/api/v1/events";
export const restPath = (command: Command): string => `/api/v1/commands/${command}`;

export type DriverKind = "mock" | "tauri" | "http";

export type EventListener = (event: AppEvent) => void;

/** Transport driver: business code never talks to a driver directly, only via ApiClient. */
export interface Driver {
  readonly kind: DriverKind;
  /** True when `confirmation_open` is answered by a trusted native backend dialog (Tauri). */
  readonly nativeConfirmation: boolean;
  invoke<C extends Command>(command: C, request: Envelope<C>): Promise<Result<C>>;
  /** Raw (unordered, unchecked) event feed; ApiClient applies the sequence cursor. */
  subscribe(listener: EventListener): () => void;
  /** Called after `events_open` succeeded so stream based drivers can attach. */
  attachStream(streamId: string, sequence: string): void;
  dispose(): void;
}

/** Decimal u64 strings compared without precision loss. */
export function decimal(value: string | null | undefined): bigint | null {
  if (!value || !/^\d+$/.test(value)) return null;
  try {
    return BigInt(value);
  } catch {
    return null;
  }
}

/** RFC 4122 v4, 36 chars, lower-case, hyphenated (accepted by `validate_envelope`). */
export function uuidV4(): string {
  const c = globalThis.crypto;
  if (c && typeof c.randomUUID === "function") return c.randomUUID().toLowerCase();
  const bytes = new Uint8Array(16);
  c.getRandomValues(bytes);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
