import { strict as assert } from "node:assert";
import { after, before, test } from "node:test";
import { createServer } from "vite";

let server;
let MockDriver;
let ApiClient;

before(async () => {
  server = await createServer({ server: { middlewareMode: true }, appType: "custom" });
  ({ MockDriver } = await server.ssrLoadModule("/ui/src/api/mock/driver.ts"));
  ({ ApiClient } = await server.ssrLoadModule("/ui/src/api/client.ts"));
});

after(async () => {
  await server?.close();
});

function harness() {
  const driver = new MockDriver("running");
  let revision = "42";
  async function call(command, payload, write = true) {
    const result = await driver.invoke(command, {
      apiVersion: 1, requestId: crypto.randomUUID(), expectedRevision: write ? revision : null, payload,
    });
    revision = result.stamp.configRevision;
    return result;
  }
  async function confirmation(action) {
    const result = await call("confirmation_open", { action }, false);
    assert.equal(result.ok, true);
    return result.value.confirmationId;
  }
  return { driver, call, confirmation };
}

test("plaintext backup strips credentials and subscription URLs and restores configuration", async () => {
  const { driver, call, confirmation } = harness();
  try {
    assert.equal((await call("node_credentials_replace", { nodeId: "n-1", value: "fixture-secret" })).ok, true);
    const exported = await call("config_export_backup", { includeCredentials: false, password: null, confirmationId: null });
    assert.equal(exported.ok, true);
    const bytes = driver.takeBackupExport(exported.value.exportTicket);
    const text = new TextDecoder().decode(bytes);
    assert.equal(text.includes("fixture-secret"), false);
    assert.equal(text.includes("https://fixture.invalid/sub-a"), false);
    assert.throws(() => driver.takeBackupExport(exported.value.exportTicket));
    const ticket = driver.stageBackupFile(bytes);
    const imported = await call("config_import_backup", { importTicket: ticket, password: null, confirmationId: await confirmation("import_backup") });
    assert.equal(imported.ok, true);
    const node = await call("node_detail_get", { id: "n-1" }, false);
    assert.equal(node.value.hasCredentials, false);
    const subscriptions = await call("subscriptions_list", {}, false);
    assert.equal(subscriptions.value.items.every((item) => item.url === ""), true);
    bytes.fill(0);
  } finally {
    driver.dispose();
  }
});

test("encrypted backup requires confirmation and restores node and LAN credentials", async () => {
  const { driver, call, confirmation } = harness();
  try {
    await call("node_credentials_replace", { nodeId: "n-1", value: "fixture-secret" });
    const core = (await call("core_settings_get", {}, false)).value;
    Object.assign(core, { allowLan: true, lanPortEnabled: true, lanAuthEnabled: true });
    assert.equal((await call("core_settings_set", { settings: core, lanCredentials: { username: "fixture-user", password: "fixture-password" } })).ok, true);
    const denied = await call("config_export_backup", { includeCredentials: true, password: "fixture-passphrase", confirmationId: null });
    assert.equal(denied.error.code, "confirmation_required");
    const exported = await call("config_export_backup", {
      includeCredentials: true, password: "fixture-passphrase", confirmationId: await confirmation("export_backup_with_credentials"),
    });
    assert.equal(exported.ok, true);
    const bytes = driver.takeBackupExport(exported.value.exportTicket);
    assert.equal(new TextDecoder().decode(bytes).includes("fixture-secret"), false);
    await call("node_credentials_replace", { nodeId: "n-1", value: "changed-fixture" });
    const wrongTicket = driver.stageBackupFile(bytes);
    const wrong = await call("config_import_backup", {
      importTicket: wrongTicket, password: "wrong-passphrase", confirmationId: await confirmation("import_backup"),
    });
    assert.equal(wrong.error.code, "integrity_failed");
    const reused = await call("config_import_backup", {
      importTicket: wrongTicket, password: "fixture-passphrase", confirmationId: await confirmation("import_backup"),
    });
    assert.equal(reused.error.code, "invalid_input");
    const ticket = driver.stageBackupFile(bytes);
    const imported = await call("config_import_backup", {
      importTicket: ticket, password: "fixture-passphrase", confirmationId: await confirmation("import_backup"),
    });
    assert.equal(imported.ok, true);
    const credential = await call("node_credentials_reveal", { id: "n-1" }, false);
    assert.equal(credential.value.value, "fixture-secret");
    const restoredCore = await call("core_settings_get", {}, false);
    assert.equal(restoredCore.value.lanAuthEnabled, true);
    assert.equal(restoredCore.value.hasLanAuthPassword, true);
    const plain = await call("config_export_backup", { includeCredentials: false, password: null, confirmationId: null });
    const redacted = driver.takeBackupExport(plain.value.exportTicket);
    assert.equal(new TextDecoder().decode(redacted).includes("fixture-password"), false);
    bytes.fill(0);
    redacted.fill(0);
  } finally {
    driver.dispose();
  }
});

test("rejects malformed, oversized, and stale-confirmation imports", async () => {
  const { driver, call, confirmation } = harness();
  try {
    assert.throws(() => driver.stageBackupFile(new Uint8Array(4 * 1024 * 1024 + 1)));
    const invalid = new TextEncoder().encode('PCMOCK01{"format":"pcryoxy-mock-v1"}');
    let ticket = driver.stageBackupFile(invalid);
    let result = await call("config_import_backup", { importTicket: ticket, password: null, confirmationId: await confirmation("import_backup") });
    assert.equal(result.error.code, "invalid_input");
    ticket = driver.stageBackupFile(invalid);
    const stale = await confirmation("import_backup");
    await call("node_credentials_replace", { nodeId: "n-1", value: "fixture-secret" });
    result = await call("config_import_backup", { importTicket: ticket, password: null, confirmationId: stale });
    assert.equal(result.error.code, "revision_conflict");
    driver.discardBackupFile(ticket);
  } finally {
    driver.dispose();
  }
});

test("confirmation cannot silently move to a new revision or driver", async () => {
  const client = new ApiClient();
  try {
    assert.equal((await client.openEvents()).ok, true);
    client.setConfirmationHandler(async () => {
      await client.call("node_credentials_replace", { nodeId: "n-1", value: "fixture-secret" });
      return true;
    });
    const meta = { title: "fixture", summary: "fixture", targets: [], count: 1 };
    const stale = await client.requestConfirmation({ action: "import_backup" }, meta);
    assert.equal(stale.ok, false);
    assert.equal(stale.error.code, "revision_conflict");
    client.setConfirmationHandler(async () => {
      await client.switchDriver("mock");
      return true;
    });
    const switched = await client.requestConfirmation({ action: "import_backup" }, meta);
    assert.equal(switched.ok, false);
    assert.equal(switched.error.code, "core_unavailable");
  } finally {
    client.dispose();
  }
});
