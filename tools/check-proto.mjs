import { createHash, randomUUID } from "node:crypto";
import { readFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const protoc = process.argv[2];
if (!protoc || process.argv.length !== 3) {
  throw new Error("usage: node tools/check-proto.mjs <absolute-path-to-protoc>");
}
const lock = JSON.parse(readFileSync(join(root, "crates/plugin-xray/proto.lock"), "utf8"));
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
for (const file of [...lock.files, ...lock.typescript.files]) {
  if (sha256(readFileSync(join(root, file.path))) !== file.sha256) {
    throw new Error(`source digest mismatch: ${file.path}`);
  }
}
function run(args, input) {
  const result = spawnSync(protoc, args, { cwd: root, input });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(result.stderr.toString());
  return result.stdout;
}
const version = run(["--version"]).toString().trim();
if (version !== lock.protoc.versionOutput) throw new Error(`unexpected protoc version: ${version}`);
const temporary = join(tmpdir(), `pcryoxy-descriptor-${randomUUID()}.pb`);
let descriptor;
try {
  const command = lock.protoc.command.map((arg) =>
    arg.startsWith("--descriptor_set_out=") ? `--descriptor_set_out=${temporary}` : arg,
  );
  run(command);
  descriptor = readFileSync(temporary);
} finally {
  try {
    unlinkSync(temporary);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}
const stored = readFileSync(join(root, lock.descriptor.path));
if (!descriptor.equals(stored) || sha256(descriptor) !== lock.descriptor.sha256) {
  throw new Error("descriptor differs from locked output");
}
const include = join(dirname(dirname(resolve(protoc))), "include");
const decoded = run(
  ["--decode=google.protobuf.FileDescriptorSet", `--proto_path=${include}`, "google/protobuf/descriptor.proto"],
  descriptor,
).toString();
let pkg = "";
let service = "";
let inMethod = false;
const methods = [];
const descriptorFiles = [];
for (const line of decoded.split(/\r?\n/)) {
  let match;
  if ((match = /^  name: "([^"]+\.proto)"$/.exec(line))) descriptorFiles.push(match[1]);
  else if ((match = /^  package: "([^"]+)"$/.exec(line))) pkg = match[1];
  else if (line === "  service {") service = "?";
  else if (service && (match = /^    name: "([^"]+)"$/.exec(line))) service = match[1];
  else if (service && line === "    method {") inMethod = true;
  else if (inMethod && (match = /^      name: "([^"]+)"$/.exec(line))) {
    methods.push(`/${pkg}.${service}/${match[1]}`);
    inMethod = false;
  } else if (line === "  }") service = "";
}
const expectedFiles = lock.files
  .filter((file) => file.path.endsWith(".proto"))
  .map((file) => file.path.replace(/^crates\/plugin-xray\/proto\//, "").replace(/^native\/xray-bridge\//, ""))
  .sort();
if (JSON.stringify(descriptorFiles.sort()) !== JSON.stringify(expectedFiles)) {
  throw new Error("descriptor import closure does not match the locked proto files");
}
const actual = methods.sort();
const expected = [...lock.methods].sort();
if (JSON.stringify(actual) !== JSON.stringify(expected)) {
  throw new Error(`RPC method mismatch:\n${actual.join("\n")}`);
}
console.log(`verified ${lock.files.length} proto and ${lock.typescript.files.length} TypeScript file digests, descriptor, and ${actual.length} RPC methods`);
for (const method of actual) console.log(method);
