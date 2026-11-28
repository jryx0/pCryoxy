const MAGIC = new TextEncoder().encode("PCRYBK01");
const HEADER_SIZE = 48;
const TAG_SIZE = 16;
const ITERATIONS = 200_000;
const MAX_ITERATIONS = 1_000_000;
export const MAX_BACKUP_SIZE = 4 * 1024 * 1024;

export class BackupEnvelopeError extends Error {
  readonly code: "invalid_input" | "integrity_failed";

  constructor(code: "invalid_input" | "integrity_failed") {
    super(code);
    this.code = code;
  }
}

async function deriveKey(password: string, salt: Uint8Array<ArrayBuffer>, iterations: number): Promise<CryptoKey> {
  const bytes = new TextEncoder().encode(password);
  try {
    if ([...password].length < 8 || bytes.length > 1024) throw new BackupEnvelopeError("invalid_input");
    const material = await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    bytes.fill(0);
  }
}

export async function sealBackupEnvelope(password: string, plaintext: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  if (plaintext.length > MAX_BACKUP_SIZE - HEADER_SIZE - TAG_SIZE) throw new BackupEnvelopeError("invalid_input");
  const header = new Uint8Array(HEADER_SIZE);
  const view = new DataView(header.buffer);
  header.set(MAGIC);
  view.setUint32(8, ITERATIONS);
  header.set(crypto.getRandomValues(new Uint8Array(16)), 12);
  header.set(crypto.getRandomValues(new Uint8Array(12)), 28);
  view.setBigUint64(40, BigInt(plaintext.length));
  const key = await deriveKey(password, header.slice(12, 28), ITERATIONS);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: header.slice(28, 40), additionalData: header },
    key,
    plaintext,
  ));
  const output = new Uint8Array(header.length + encrypted.length);
  output.set(header);
  output.set(encrypted, header.length);
  encrypted.fill(0);
  return output;
}

export async function openBackupEnvelope(password: string, backup: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  if (backup.length < HEADER_SIZE + TAG_SIZE || backup.length > MAX_BACKUP_SIZE ||
      !MAGIC.every((byte, index) => backup[index] === byte)) throw new BackupEnvelopeError("integrity_failed");
  const header = backup.slice(0, HEADER_SIZE);
  const view = new DataView(header.buffer);
  const iterations = view.getUint32(8);
  if (iterations < ITERATIONS || iterations > MAX_ITERATIONS ||
      view.getBigUint64(40) !== BigInt(backup.length - HEADER_SIZE - TAG_SIZE)) {
    throw new BackupEnvelopeError("integrity_failed");
  }
  const key = await deriveKey(password, header.slice(12, 28), iterations);
  try {
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: header.slice(28, 40), additionalData: header },
      key,
      backup.slice(HEADER_SIZE),
    ));
  } catch (error) {
    if (error instanceof DOMException && error.name === "OperationError") throw new BackupEnvelopeError("integrity_failed");
    throw error;
  }
}
