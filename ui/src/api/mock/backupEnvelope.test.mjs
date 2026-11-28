import { strict as assert } from "node:assert";
import { test } from "node:test";
import { BackupEnvelopeError, MAX_BACKUP_SIZE, openBackupEnvelope, sealBackupEnvelope } from "./backupEnvelope.ts";

const password = "fixture-passphrase";
const fixture = Uint8Array.from(Buffer.from(
  "50435259424b303100030d40000102030405060708090a0b0c0d0e0f" +
  "101112131415161718191a1b000000000000000e" +
  "38595ec942bcb4cef7b0d158ca7f54905aca23f8307deabb455a86e6da82",
  "hex",
));

test("opens the independent secure-store fixture and round-trips", async () => {
  const plaintext = await openBackupEnvelope(password, fixture);
  assert.equal(new TextDecoder().decode(plaintext), "fixture-backup");
  const sealed = await sealBackupEnvelope(password, plaintext);
  assert.deepEqual(await openBackupEnvelope(password, sealed), plaintext);
});

test("rejects wrong passwords, tampering, and invalid inputs", async () => {
  const isError = (code) => (error) => error instanceof BackupEnvelopeError && error.code === code;
  const sealed = await sealBackupEnvelope(password, new TextEncoder().encode("fixture"));
  await assert.rejects(() => openBackupEnvelope("wrong-password", sealed), isError("integrity_failed"));
  const tampered = sealed.slice();
  tampered[13] ^= 1;
  await assert.rejects(() => openBackupEnvelope(password, tampered), isError("integrity_failed"));
  const invalidIterations = sealed.slice();
  new DataView(invalidIterations.buffer).setUint32(8, 1_000_001);
  await assert.rejects(() => openBackupEnvelope(password, invalidIterations), isError("integrity_failed"));
  const invalidLength = sealed.slice();
  new DataView(invalidLength.buffer).setBigUint64(40, 100n);
  await assert.rejects(() => openBackupEnvelope(password, invalidLength), isError("integrity_failed"));
  await assert.rejects(() => sealBackupEnvelope("short", new Uint8Array()), isError("invalid_input"));
  await assert.rejects(() => sealBackupEnvelope("x".repeat(1025), new Uint8Array()), isError("invalid_input"));
  await assert.rejects(() => sealBackupEnvelope(password, new Uint8Array(MAX_BACKUP_SIZE)), isError("invalid_input"));
});
