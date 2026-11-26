// HTTP/WebSocket driver skeleton for M3/M4 (PC-20 daemon web console).
// POST /api/v1/commands/<command> with the Request envelope; events over WS /api/v1/events.
import type { AppEvent, Command } from "./generated";
import {
  WEBSOCKET_PATH,
  restPath,
  type Driver,
  type Envelope,
  type EventListener,
  type Result,
} from "./contract";
import { TransportUnavailableError } from "./tauri";

export class HttpDriver implements Driver {
  readonly kind = "http" as const;
  readonly nativeConfirmation = false;
  private listeners = new Set<EventListener>();
  private socket: WebSocket | null = null;
  private readonly base: string;

  constructor(base: string = typeof location !== "undefined" ? location.origin : "http://127.0.0.1") {
    this.base = base.replace(/\/$/, "");
  }

  async invoke<C extends Command>(command: C, request: Envelope<C>): Promise<Result<C>> {
    let response: Response;
    try {
      response = await fetch(this.base + restPath(command), {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "same-origin",
        cache: "no-store",
        body: JSON.stringify(request),
      });
    } catch {
      throw new TransportUnavailableError("http", command, "network error");
    }
    const type = response.headers.get("content-type") ?? "";
    if (!type.includes("application/json")) {
      throw new TransportUnavailableError("http", command, `HTTP ${response.status}`);
    }
    // ApiResult is returned for both 2xx and error statuses by the daemon contract.
    return (await response.json()) as Result<C>;
  }

  subscribe(listener: EventListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  attachStream(streamId: string, sequence: string): void {
    this.closeSocket();
    const url = new URL(WEBSOCKET_PATH, this.base);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    url.searchParams.set("streamId", streamId);
    url.searchParams.set("after", sequence);
    try {
      const socket = new WebSocket(url);
      socket.onmessage = (msg) => {
        if (typeof msg.data !== "string") return;
        let event: AppEvent;
        try {
          event = JSON.parse(msg.data) as AppEvent;
        } catch {
          return;
        }
        for (const l of this.listeners) l(event);
      };
      // Losing the socket means events may be missed: force a snapshot resync.
      socket.onclose = () => {
        if (this.socket !== socket) return;
        this.socket = null;
        const resync: AppEvent = {
          apiVersion: 1,
          streamId: "",
          sequence: "0",
          stamp: { configRevision: "0", instanceId: null, epoch: null },
          payload: { type: "resync_required" },
        };
        for (const l of this.listeners) l(resync);
      };
      this.socket = socket;
    } catch {
      this.socket = null;
    }
  }

  private closeSocket(): void {
    const s = this.socket;
    this.socket = null;
    if (s) s.close();
  }

  dispose(): void {
    this.listeners.clear();
    this.closeSocket();
  }
}
