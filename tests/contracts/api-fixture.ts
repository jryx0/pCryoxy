import type { Accepted, ApiResult, AppEvent } from "../../ui/src/api/generated.js";

const stamp = {
  configRevision: "18446744073709551615",
  instanceId: "instance-test-1",
  epoch: "7",
};

const fixture: { result: ApiResult<Accepted>; event: AppEvent } = {
  result: { ok: true, value: { operationId: "op-test-1" }, stamp },
  event: {
    apiVersion: 1,
    streamId: "stream-test-1",
    sequence: "8",
    stamp,
    payload: {
      type: "traffic",
      uplinkBytes: "18446744073709551615",
      downlinkBytes: "2",
      sampleAt: "2026-01-01T00:00:00Z",
    },
  },
};

console.log(JSON.stringify(fixture));
