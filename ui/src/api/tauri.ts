// Tauri IPC driver without @tauri-apps/api: uses the injected __TAURI_INTERNALS__ bridge.
// Ready for M2 PC-14a: once the Rust side registers the 27 commands, no UI change is needed.
import type { AppEvent, Command } from "./generated";
import { EVENT_NAME, type Driver, type Envelope, type EventListener, type Result } from "./contract";

export class TransportUnavailableError extends Error {
  constructor(
    readonly driver: string,
    readonly command: string,
    readonly detail: string,
  ) {
    super(`${driver} transport unavailable for ${command}`);
  }
}

export function tauriAvailable(): boolean {
  return typeof window !== "undefined" && !!window.__TAURI_INTERNALS__;
}

export async function stageImportFile(file: File): Promise<string> {
  if (!tauriAvailable()) throw new TransportUnavailableError("tauri", "__pcryoxy_import_stage_file", "not running inside Tauri");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const payload = Array.from(bytes);
  try {
    return await window.__TAURI_INTERNALS__!.invoke<string>("__pcryoxy_import_stage_file", {
      bytes: payload,
    });
  } finally {
    bytes.fill(0);
    payload.fill(0);
  }
}

interface TauriEvent<T> {
  event: string;
  id: number;
  payload: T;
}

export class TauriDriver implements Driver {
  readonly kind = "tauri" as const;
  readonly nativeConfirmation = true;
  private listeners = new Set<EventListener>();
  private eventId: number | null = null;
  private disposed = false;
  private readonly eventReady: Promise<boolean>;

  constructor() {
    this.eventReady = this.listen();
  }

  private get internals() {
    const internals = window.__TAURI_INTERNALS__;
    if (!internals) throw new TransportUnavailableError("tauri", "*", "not running inside a Tauri webview");
    return internals;
  }

  private async listen(): Promise<boolean> {
    if (!tauriAvailable()) return false;
    try {
      const handler = this.internals.transformCallback<TauriEvent<AppEvent>>((evt) => {
        for (const l of this.listeners) l(evt.payload);
      });
      this.eventId = await this.internals.invoke<number>("plugin:event|listen", {
        event: EVENT_NAME,
        target: { kind: "Any" },
        handler,
      });
      if (this.disposed) this.unlisten();
      return true;
    } catch {
      return false;
    }
  }

  private unlisten(): void {
    if (this.eventId === null || !tauriAvailable()) return;
    const eventId = this.eventId;
    this.eventId = null;
    void this.internals.invoke("plugin:event|unlisten", { event: EVENT_NAME, eventId }).catch(() => undefined);
  }

  async invoke<C extends Command>(command: C, request: Envelope<C>): Promise<Result<C>> {
    if (command === "events_open" && !(await this.eventReady)) {
      throw new TransportUnavailableError("tauri", command, "实时事件订阅失败");
    }
    try {
      return await this.internals.invoke<Result<C>>(command, { request });
    } catch (err) {
      // Typical message when backend commands are not registered yet: "command X not found".
      const detail = typeof err === "string" ? err : err instanceof Error ? err.message : "unknown";
      throw new TransportUnavailableError("tauri", command, detail.slice(0, 200));
    }
  }

  subscribe(listener: EventListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  attachStream(): void {
    // Tauri emits on the global `pcryoxy://event` channel; nothing to attach per stream.
  }

  dispose(): void {
    this.disposed = true;
    this.listeners.clear();
    this.unlisten();
  }
}
