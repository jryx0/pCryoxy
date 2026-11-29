import type { NodeDetailDto } from "../api/generated";

function base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  try { return btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join("")); }
  finally { bytes.fill(0); }
}

// Return null rather than exporting a link that silently drops non-portable settings.
export function shareLink(node: NodeDetailDto, credential: string): string | null {
  const p = node.protocolOptions, t = node.transportOptions, s = node.securityOptions;
  if (!credential || node.finalMask?.length || (t.kind === "xhttp" && t.keepAlivePeriodMs !== null)) return null;
  if (p.kind === "wireguard" || p.kind === "masque") return null;
  const host = node.address.includes(":") && !node.address.startsWith("[") ? `[${node.address}]` : node.address;
  const endpoint = `${host}:${node.port}`, fragment = `#${encodeURIComponent(node.label)}`;
  const transport = t.kind === "websocket" ? "ws" : t.kind;
  if (p.kind === "vmess") {
    if (s.kind === "reality" || (t.kind === "websocket" && (t.maxEarlyData || t.earlyDataHeader)) || (t.kind === "xhttp" && t.mode !== "auto")) return null;
    return `vmess://${base64(JSON.stringify({ v: "2", ps: node.label, add: node.address, port: node.port, id: credential, aid: p.alterId,
      scy: p.cipher === "none" ? "zero" : p.cipher, net: transport, type: t.kind === "grpc" && t.multiMode ? "multi" : "none",
      path: node.pathOrServiceName ?? "", tls: s.kind, sni: node.sni ?? "", alpn: s.kind === "tls" ? s.alpn.join(",") : "",
      fp: s.kind === "tls" ? s.fingerprint ?? "" : "", allowInsecure: s.kind === "tls" && s.allowInsecure }))}`;
  }
  if (p.kind === "shadowsocks") {
    if (t.kind !== "raw" || s.kind !== "none") return null;
    return `ss://${base64(`${p.cipher}:${credential}`).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"")}@${endpoint}${fragment}`;
  }
  const q = new URLSearchParams();
  if (p.kind === "hysteria2") {
    if (t.kind !== "native" || s.kind !== "tls" || s.fingerprint) return null;
    q.set("cc", p.congestionControl);
    if (p.hopIntervalSeconds !== null) q.set("hopInterval", String(p.hopIntervalSeconds));
  } else {
    q.set("type", transport); q.set("security", s.kind);
    if (p.kind === "vless") { q.set("flow", p.flow); q.set("encryption", p.encryption); }
    if (node.pathOrServiceName) q.set(t.kind === "grpc" ? "serviceName" : "path", node.pathOrServiceName);
    if (t.kind === "xhttp") q.set("mode", t.mode.replace("_","-"));
    if (t.kind === "grpc" && t.multiMode) q.set("multiMode", "true");
    if (t.kind === "websocket") {
      if (t.maxEarlyData) q.set("ed", String(t.maxEarlyData));
      if (t.earlyDataHeader) q.set("earlyDataHeaderName", t.earlyDataHeader);
    }
  }
  if (node.sni) q.set("sni", node.sni);
  if (s.kind !== "none" && s.fingerprint) q.set("fp", s.fingerprint);
  if (s.kind === "tls") {
    if (s.alpn.length) q.set("alpn", s.alpn.join(","));
    if (s.allowInsecure) q.set(p.kind === "hysteria2" ? "insecure" : "allowInsecure", "1");
  } else if (s.kind === "reality") {
    if (p.kind !== "vless") return null;
    q.set("pbk", s.publicKey); q.set("sid", s.shortId);
    if (s.spiderX) q.set("spx", s.spiderX);
    if (s.mldsa65Verify) q.set("pqv", s.mldsa65Verify);
  }
  return `${p.kind}://${encodeURIComponent(credential)}@${endpoint}?${q}${fragment}`;
}
