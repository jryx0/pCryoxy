// Event ordering cursor, mirrors `EventCursor::observe` in public_dto.rs.
import type { AppEvent } from "./generated";
import { decimal } from "./contract";

export type CursorDecision = "apply" | "ignore" | "resync";

export class EventCursor {
  private streamId: string;
  private sequence: bigint;

  constructor(streamId: string, sequence: string) {
    const parsed = decimal(sequence);
    if (parsed === null) throw new Error("invalid_sequence");
    this.streamId = streamId;
    this.sequence = parsed;
  }

  observe(event: AppEvent): CursorDecision {
    const seq = decimal(event.sequence);
    if (seq === null || event.streamId !== this.streamId) return "resync";
    if (seq <= this.sequence) return "ignore";
    if (seq !== this.sequence + 1n) return "resync";
    this.sequence = seq;
    return "apply";
  }
}
