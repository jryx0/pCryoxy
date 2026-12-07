import { strict as assert } from "node:assert";
import { after, afterEach, before, test } from "node:test";
import { createServer } from "vite";

let server;
let ApiClient;

const NIL_STREAM_ID = "00000000-0000-4000-8000-000000000000";
const STAMP = { configRevision: "1", instanceId: "inst-1", epoch: "1" };

before(async () => {
  server = await createServer({ server: { middlewareMode: true }, appType: "custom" });
  ({ ApiClient } = await server.ssrLoadModule("/ui/src/api/client.ts"));
});

after(async () => {
  await server?.close();
});

afterEach(() => {
  delete globalThis.window;
});

function installTauriStub() {
  let nextCallbackId = 1;
  const callbacks = new Map();
  let eventListenerId = null;
  let openCount = 0;
  let pendingOpenResolve = null;
  let pendingOpenEnteredResolve = null;
  const pendingOpenEntered = new Promise((resolve) => {
    pendingOpenEnteredResolve = resolve;
  });
  const closeRequests = [];

  globalThis.window = {
    __TAURI_INTERNALS__: {
      transformCallback(fn) {
        const id = nextCallbackId++;
        callbacks.set(id, fn);
        return id;
      },
      async invoke(cmd, args) {
        if (cmd === "plugin:event|listen") {
          eventListenerId = args.handler;
          return 1;
        }
        if (cmd === "plugin:event|unlisten") {
          eventListenerId = null;
          return null;
        }
        if (cmd === "events_open") {
          openCount += 1;
          if (openCount === 1) {
            return {
              ok: true,
              value: {
                streamId: "11111111-1111-4000-8000-000000000001",
                sequence: "0",
                snapshot: {
                  stamp: STAMP,
                  runtime: {
                    phase: "ready",
                    coreVersion: "26.11.9",
                    bridgeVersion: "1.1.0",
                    activeNodeId: null,
                    socksPort: 10808,
                    httpPort: 10809,
                    tunEnabled: false,
                    uptimeSeconds: "0",
                  },
                  nodes: [],
                  groups: [],
                  subscriptions: [],
                  rulesCount: 0,
                },
              },
              stamp: STAMP,
            };
          }
          pendingOpenEnteredResolve();
          return await new Promise((resolve) => {
            pendingOpenResolve = resolve;
          });
        }
        if (cmd === "events_close") {
          closeRequests.push(args.request.payload.streamId);
          return {
            ok: true,
            value: { closed: true },
            stamp: STAMP,
          };
        }
        throw new Error(`unexpected tauri command: ${cmd}`);
      },
    },
  };

  return {
    closeRequests,
    pendingOpenEntered,
    emitResyncRequired() {
      const cb = callbacks.get(eventListenerId);
      assert.ok(cb, "tauri event listener should be registered");
      cb({
        event: "pcryoxy://event",
        id: 1,
        payload: {
          apiVersion: 1,
          streamId: "11111111-1111-4000-8000-000000000001",
          sequence: "1",
          stamp: STAMP,
          payload: { type: "resync_required" },
        },
      });
    },
    resolvePendingOpen(result) {
      assert.ok(pendingOpenResolve, "pending events_open should exist");
      const resolve = pendingOpenResolve;
      pendingOpenResolve = null;
      resolve(result);
    },
  };
}

test("closeEvents during pending resync open sends cancel and suppresses stale onResync", async () => {
  const stub = installTauriStub();
  let resyncCount = 0;
  const client = new ApiClient(
    {
      onResync: () => {
        resyncCount += 1;
      },
    },
    "tauri",
  );
  try {
    const initial = await client.openEvents();
    assert.equal(initial.ok, true);

    stub.emitResyncRequired();
    await stub.pendingOpenEntered;
    assert.equal(stub.closeRequests.length, 1);

    await client.closeEvents();
    assert.equal(stub.closeRequests.length, 2);
    assert.equal(stub.closeRequests[1], NIL_STREAM_ID);

    stub.resolvePendingOpen({
      ok: true,
      value: {
        streamId: "22222222-2222-4000-8000-000000000002",
        sequence: "0",
        snapshot: { stamp: STAMP },
      },
      stamp: STAMP,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(resyncCount, 0);
  } finally {
    client.dispose();
  }
});

test("switchDriver during pending resync open preserves new MockDriver listener", async () => {
  const stub = installTauriStub();
  let resyncCount = 0;
  const events = [];
  const client = new ApiClient(
    {
      onEvent: (event) => {
        events.push(event.payload.type);
      },
      onResync: () => {
        resyncCount += 1;
      },
    },
    "tauri",
  );
  try {
    const initial = await client.openEvents();
    assert.equal(initial.ok, true);

    stub.emitResyncRequired();
    await stub.pendingOpenEntered;

    const switched = await client.switchDriver("mock");
    assert.equal(switched.ok, true);
    assert.equal(client.driverKind, "mock");
    assert.equal(stub.closeRequests.length, 2);
    assert.equal(stub.closeRequests[1], NIL_STREAM_ID);

    const r1 = await client.call("runtime_restart_core", {});
    assert.equal(r1.ok, true);
    const countBeforeStale = events.length;
    assert.ok(countBeforeStale >= 1);

    stub.resolvePendingOpen({
      ok: true,
      value: {
        streamId: "33333333-3333-4000-8000-000000000003",
        sequence: "0",
        snapshot: { stamp: STAMP },
      },
      stamp: STAMP,
    });
    await new Promise((resolve) => setTimeout(resolve, 20));

    const r2 = await client.call("runtime_restart_core", {});
    assert.equal(r2.ok, true);
    assert.ok(events.length > countBeforeStale);
    assert.equal(resyncCount, 0);
  } finally {
    client.dispose();
  }
});
