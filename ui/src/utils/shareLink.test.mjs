import assert from "node:assert/strict";
import { test } from "node:test";
import { shareLink } from "./shareLink.ts";

const node = {
  label: "测试 #1", address: "2001:db8::1", port: 443, protocolOptions: { kind: "trojan" },
  transportOptions: { kind: "grpc", multiMode: true }, securityOptions: {
    kind: "tls", alpn: ["h2"], fingerprint: null, allowInsecure: false,
  }, sni: "example.invalid", pathOrServiceName: "service/one", finalMask: null,
};

test("escapes credentials, IPv6 authority and labels independently of transport parameters", () => {
  const uri = new URL(shareLink(node, "a@b:#/?"));
  assert.equal(decodeURIComponent(uri.username), "a@b:#/?");
  assert.equal(uri.host, "[2001:db8::1]:443");
  assert.equal(decodeURIComponent(uri.hash.slice(1)), node.label);
  assert.equal(uri.searchParams.get("serviceName"), "service/one");
  assert.equal(uri.searchParams.get("multiMode"), "true");
  assert.equal(uri.searchParams.get("alpn"), "h2");
});

test("VMess retains Unicode labels in its encoded JSON", () => {
  const link = shareLink({ ...node, protocolOptions: { kind: "vmess", cipher: "none", alterId: 0 } }, "example");
  const decoded = JSON.parse(Buffer.from(link.slice("vmess://".length), "base64").toString("utf8"));
  assert.equal(decoded.ps, node.label);
  assert.equal(decoded.type, "multi");
  assert.equal(decoded.scy, "zero");
});

test("declines configurations that would lose settings on re-import", () => {
  assert.equal(shareLink({ ...node, transportOptions: { kind: "xhttp", keepAlivePeriodMs: 2000 } }, "example"), null);
  assert.equal(shareLink({ ...node, finalMask: [{}] }, "example"), null);
});
