import { strict as assert } from "node:assert";
import { after, before, test } from "node:test";
import { createServer } from "vite";

let server;
let MockDriver;

before(async () => {
  server = await createServer({ server: { middlewareMode: true }, appType: "custom" });
  ({ MockDriver } = await server.ssrLoadModule("/ui/src/api/mock/driver.ts"));
});

after(async () => {
  await server?.close();
});

test("mock connection log snapshot and clear follow the public contract", async () => {
  const driver = new MockDriver("running");
  try {
    const envelope = (expectedRevision, payload = {}) => ({ apiVersion: 1, requestId: crypto.randomUUID(), expectedRevision, payload });
    const snapshot = await driver.invoke("connection_logs_snapshot", envelope(null));
    assert.equal(snapshot.ok, true);
    assert.equal(snapshot.value.enabled, true);
    assert.equal(snapshot.value.capacity, 500);
    assert.ok(snapshot.value.items.length > 0);
    for (const item of snapshot.value.items) {
      assert.match(item.id, /^\d+$/);
      assert.ok(["active", "closed", "error"].includes(item.status));
      assert.equal(item.endedAt === null, item.status === "active");
    }
    const cleared = await driver.invoke("connection_logs_clear", envelope(snapshot.stamp.configRevision));
    assert.equal(cleared.ok, true);
    const empty = await driver.invoke("connection_logs_snapshot", envelope(null));
    assert.deepEqual(empty.value.items, []);
  } finally {
    driver.dispose();
  }
});
