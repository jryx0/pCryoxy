// Unified dual-channel ApiClient: wraps Request envelopes, event sequence cursors,
// driver switching (mock / tauri / http), and ADR-02 Option A confirmation flow.
import type {
  ApiError,
  AppEvent,
  Command,
  ConfirmationRequest,
  EventSubscriptionDto,
  Stamp,
} from "./generated";
import {
  REVISIONED_COMMANDS,
  uuidV4,
  type Driver,
  type DriverKind,
  type Envelope,
  type Payload,
  type Result,
} from "./contract";
import { transportError } from "./errors";
import { EventCursor } from "./events";
import { HttpDriver } from "./http";
import { MockDriver } from "./mock/driver";
import type { ScenarioId } from "./mock/scenarios";
import { TauriDriver, TransportUnavailableError } from "./tauri";

export interface ConfirmationPromptContext {
  request: ConfirmationRequest;
  title: string;
  summary: string;
  targets: string[];
  count: number;
  revision: string;
}

export type ConfirmationHandler = (ctx: ConfirmationPromptContext) => Promise<boolean>;

export type ConfirmationOutcome =
  | { ok: true; confirmationId: string }
  | { ok: false; cancelled: true }
  | { ok: false; cancelled: false; error: ApiError };

export interface ClientCallbacks {
  onEvent?: (event: AppEvent) => void;
  onResync?: (sub: EventSubscriptionDto) => void;
  onDriverUnavailable?: (driver: DriverKind, detail: string) => void;
}

const NIL_STREAM_ID = "00000000-0000-4000-8000-000000000000";

export class ApiClient {
  private driver: Driver;
  private stamp: Stamp = { configRevision: "0", instanceId: null, epoch: null };
  private cursor: EventCursor | null = null;
  private streamId: string | null = null;
  private unsubDriver: (() => void) | null = null;
  private confirmHandler: ConfirmationHandler | null = null;
  private resyncing = false;
  private eventEpoch = 0;
  private activeOpenEpoch: number | null = null;
  private callbacks: ClientCallbacks;

  constructor(callbacks: ClientCallbacks = {}, initialDriver: DriverKind = "mock") {
    this.callbacks = callbacks;
    this.driver = this.createDriver(initialDriver);
  }

  get driverKind(): DriverKind {
    return this.driver.kind;
  }

  get driverIdentity(): object {
    return this.driver;
  }

  get currentStamp(): Stamp {
    return this.stamp;
  }

  getMockDriver(): MockDriver | null {
    return this.driver instanceof MockDriver ? this.driver : null;
  }

  setConfirmationHandler(handler: ConfirmationHandler): void {
    this.confirmHandler = handler;
  }

  private createDriver(kind: DriverKind, httpBase?: string): Driver {
    switch (kind) {
      case "mock":
        return new MockDriver("running");
      case "tauri":
        return new TauriDriver();
      case "http":
        return new HttpDriver(httpBase);
    }
  }

  async call<C extends Command>(command: C, payload: Payload<C>): Promise<Result<C>> {
    const driver = this.driver;
    const request: Envelope<C> = {
      apiVersion: 1,
      requestId: uuidV4(),
      expectedRevision: REVISIONED_COMMANDS.has(command) ? this.stamp.configRevision : null,
      payload,
    };
    try {
      const result = await driver.invoke(command, request);
      if (this.driver !== driver) {
        return { ok: false, error: transportError("core_unavailable", true), stamp: this.stamp };
      }
      this.stamp = result.stamp;
      return result;
    } catch (err) {
      if (this.driver !== driver) {
        return { ok: false, error: transportError("core_unavailable", true), stamp: this.stamp };
      }
      if (err instanceof TransportUnavailableError) {
        this.callbacks.onDriverUnavailable?.(driver.kind, err.detail);
        return { ok: false, error: transportError("core_unavailable", true), stamp: this.stamp };
      }
      return { ok: false, error: transportError("internal_error", true), stamp: this.stamp };
    }
  }

  /**
   * ADR-02 Option A confirmation flow:
   * - Tauri: invokes `confirmation_open` directly so the OS native dialog prompts the user.
   * - Mock / HTTP: prompts the structured modal with target summary + configRevision first,
   *   then calls `confirmation_open` to mint a one-shot bound `confirmationId`.
   */
  async requestConfirmation(
    request: ConfirmationRequest,
    meta: Pick<ConfirmationPromptContext, "title" | "summary" | "targets" | "count">,
  ): Promise<ConfirmationOutcome> {
    const driver = this.driver;
    const stamp = { ...this.stamp };
    if (!driver.nativeConfirmation) {
      if (!this.confirmHandler) {
        return { ok: false, cancelled: false, error: transportError("confirmation_required", false) };
      }
      const accepted = await this.confirmHandler({
        request,
        title: meta.title,
        summary: meta.summary,
        targets: meta.targets,
        count: meta.count,
        revision: this.stamp.configRevision,
      });
      if (!accepted) {
        return { ok: false, cancelled: true };
      }
      if (this.driver !== driver) {
        return { ok: false, cancelled: false, error: transportError("core_unavailable", true) };
      }
      if (this.stamp.configRevision !== stamp.configRevision || this.stamp.instanceId !== stamp.instanceId ||
          this.stamp.epoch !== stamp.epoch) {
        return { ok: false, cancelled: false, error: transportError("revision_conflict", true) };
      }
    }

    const res = await this.call("confirmation_open", request);
    if (!res.ok) {
      return { ok: false, cancelled: false, error: res.error };
    }
    if (!res.value.confirmationId) {
      return { ok: false, cancelled: true };
    }
    return { ok: true, confirmationId: res.value.confirmationId };
  }

  async openEvents(): Promise<Result<"events_open">> {
    const epoch = ++this.eventEpoch;
    const driver = this.driver;
    this.detachEvents();
    this.activeOpenEpoch = epoch;
    this.unsubDriver = driver.subscribe((event) => {
      if (this.eventEpoch !== epoch || this.driver !== driver) return;
      this.handleRawEvent(event);
    });
    try {
      const res = await this.call("events_open", {});
      if (this.eventEpoch !== epoch || this.driver !== driver) {
        return { ok: false, error: transportError("core_unavailable", true), stamp: this.stamp };
      }
      if (!res.ok) {
        this.detachEvents();
        return res;
      }
      this.stamp = res.value.snapshot.stamp;
      this.streamId = res.value.streamId;
      this.cursor = new EventCursor(res.value.streamId, res.value.sequence);
      driver.attachStream(res.value.streamId, res.value.sequence);
      return res;
    } finally {
      if (this.activeOpenEpoch === epoch) {
        this.activeOpenEpoch = null;
      }
    }
  }

  async closeEvents(): Promise<void> {
    const sid = this.streamId;
    const hadPendingOpen = this.activeOpenEpoch !== null;
    this.eventEpoch += 1;
    this.activeOpenEpoch = null;
    this.detachEvents();
    if (sid !== null || hadPendingOpen) {
      await this.call("events_close", { streamId: sid ?? NIL_STREAM_ID });
    }
  }

  private detachEvents(): void {
    this.streamId = null;
    this.cursor = null;
    if (this.unsubDriver) {
      this.unsubDriver();
      this.unsubDriver = null;
    }
  }

  private handleRawEvent(event: AppEvent): void {
    if (event.payload.type === "resync_required") {
      void this.triggerResync();
      return;
    }
    if (!this.cursor) return;
    const decision = this.cursor.observe(event);
    if (decision === "ignore") return;
    if (decision === "resync") {
      void this.triggerResync();
      return;
    }
    this.stamp = event.stamp;
    this.callbacks.onEvent?.(event);
  }

  async triggerResync(): Promise<void> {
    if (this.resyncing) return;
    this.resyncing = true;
    const startDriver = this.driver;
    const beforeCloseEpoch = this.eventEpoch;
    try {
      await this.closeEvents();
      if (this.eventEpoch !== beforeCloseEpoch + 1 || this.driver !== startDriver) {
        return;
      }
      const res = await this.openEvents();
      if (res.ok && this.streamId === res.value.streamId && this.driver === startDriver) {
        this.callbacks.onResync?.(res.value);
      }
    } finally {
      this.resyncing = false;
    }
  }

  async switchDriver(kind: DriverKind, httpBase?: string): Promise<Result<"events_open">> {
    await this.closeEvents();
    this.driver.dispose();
    this.stamp = { configRevision: "0", instanceId: null, epoch: null };
    this.driver = this.createDriver(kind, httpBase);
    return this.openEvents();
  }

  async switchMockScenario(scenario: ScenarioId): Promise<void> {
    if (!(this.driver instanceof MockDriver)) {
      await this.closeEvents();
      this.driver.dispose();
      this.driver = new MockDriver(scenario);
      const res = await this.openEvents();
      if (res.ok && this.streamId === res.value.streamId) this.callbacks.onResync?.(res.value);
      return;
    }
    this.driver.loadScenario(scenario);
    await this.triggerResync();
  }

  dispose(): void {
    const sid = this.streamId;
    const hadPendingOpen = this.activeOpenEpoch !== null;
    this.eventEpoch += 1;
    this.activeOpenEpoch = null;
    this.detachEvents();
    if (sid !== null || hadPendingOpen) {
      const request: Envelope<"events_close"> = {
        apiVersion: 1,
        requestId: uuidV4(),
        expectedRevision: null,
        payload: { streamId: sid ?? NIL_STREAM_ID },
      };
      void this.driver.invoke("events_close", request).catch(() => undefined);
    }
    this.driver.dispose();
  }
}
