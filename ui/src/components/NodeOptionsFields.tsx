import { For, Show } from "solid-js";
import type { NodeDetailDto, NodeSecurityOptions, NodeShadowsocksCipher, NodeTransportOptions, NodeVlessFlow, NodeVmessCipher, NodeXhttpMode, NodeCongestionControl } from "../api/generated";
import { WireguardFields } from "./WireguardFields";

const flows: NodeVlessFlow[] = ["none", "xtls-rprx-vision"];
const vmessCiphers: NodeVmessCipher[] = ["auto", "aes-128-gcm", "chacha20-poly1305", "none"];
const ssCiphers: NodeShadowsocksCipher[] = ["aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"];
const congestion: NodeCongestionControl[] = ["cubic", "bbr", "brutal"];
const xhttpModes: NodeXhttpMode[] = ["auto", "packet_up", "stream_up", "stream_one"];

export function NodeOptionsFields(props: { detail: NodeDetailDto; onChange: (patch: Partial<NodeDetailDto>) => void }) {
  const vless = () => { const value = props.detail.protocolOptions; return value.kind === "vless" ? value : null; };
  const vmess = () => { const value = props.detail.protocolOptions; return value.kind === "vmess" ? value : null; };
  const shadowsocks = () => { const value = props.detail.protocolOptions; return value.kind === "shadowsocks" ? value : null; };
  const hy2 = () => { const value = props.detail.protocolOptions; return value.kind === "hysteria2" ? value : null; };
  const masque = () => { const value = props.detail.protocolOptions; return value.kind === "masque" ? value : null; };
  const wireguard = () => { const value = props.detail.protocolOptions; return value.kind === "wireguard" ? value : null; };
  const xhttp = () => { const value = props.detail.transportOptions; return value.kind === "xhttp" ? value : null; };
  const websocket = () => { const value = props.detail.transportOptions; return value.kind === "websocket" ? value : null; };
  const grpc = () => { const value = props.detail.transportOptions; return value.kind === "grpc" ? value : null; };
  const tls = () => { const value = props.detail.securityOptions; return value.kind === "tls" ? value : null; };
  const reality = () => { const value = props.detail.securityOptions; return value.kind === "reality" ? value : null; };
  const nativeTransport = () => ["hysteria2", "wireguard", "masque"].includes(props.detail.protocol);
  const changeTransport = (kind: string) => {
    let options: NodeTransportOptions;
    switch (kind) {
      case "raw": options = { kind }; break;
      case "xhttp": options = { kind, mode: "auto", keepAlivePeriodMs: null }; break;
      case "websocket": options = { kind, maxEarlyData: 0, earlyDataHeader: null }; break;
      case "httpupgrade": options = { kind }; break;
      case "grpc": options = { kind, multiMode: false }; break;
      case "quic": options = { kind }; break;
      case "native": options = { kind }; break;
      default: return;
    }
    props.onChange({ transport: options.kind, transportOptions: options });
  };
  const changeSecurity = (kind: string) => {
    let options: NodeSecurityOptions;
    switch (kind) {
      case "none": options = { kind }; break;
      case "tls": options = { kind, alpn: [], fingerprint: null, allowInsecure: false }; break;
      case "reality": options = { kind, publicKey: "", shortId: "", spiderX: null, fingerprint: null, mldsa65Verify: null }; break;
      default: return;
    }
    props.onChange({ security: options.kind, securityOptions: options });
  };

  return <>
    <Show when={vless()}>{(value) => <>
      <label class="field-group">VLESS Flow<select class="select" value={value().flow} onChange={(e) => {
        const flow = flows.find((item) => item === e.currentTarget.value);
        if (flow) props.onChange({ protocolOptions: { ...value(), flow } });
      }}><For each={flows}>{(item) => <option value={item}>{item}</option>}</For></select></label>
      <label class="field-group">VLESS Encryption<input class="input" value={value().encryption} onInput={(e) => props.onChange({ protocolOptions: { ...value(), encryption: e.currentTarget.value } })} /></label>
    </>}</Show>
    <Show when={vmess()}>{(value) => <>
      <label class="field-group">VMess Alter ID<input class="input" type="number" min="0" value={value().alterId} onInput={(e) => props.onChange({ protocolOptions: { ...value(), alterId: Number(e.currentTarget.value) } })} /></label>
      <label class="field-group">VMess 加密<select class="select" value={value().cipher} onChange={(e) => {
        const cipher = vmessCiphers.find((item) => item === e.currentTarget.value);
        if (cipher) props.onChange({ protocolOptions: { ...value(), cipher } });
      }}><For each={vmessCiphers}>{(item) => <option value={item}>{item}</option>}</For></select></label>
    </>}</Show>
    <Show when={shadowsocks()}>{(value) => <label class="field-group">Shadowsocks 加密<select class="select" value={value().cipher} onChange={(e) => {
      const cipher = ssCiphers.find((item) => item === e.currentTarget.value);
      if (cipher) props.onChange({ protocolOptions: { ...value(), cipher } });
    }}><For each={ssCiphers}>{(item) => <option value={item}>{item}</option>}</For></select></label>}</Show>
    <Show when={hy2()}>{(value) => <>
      <label class="field-group">拥塞控制<select class="select" value={value().congestionControl} onChange={(e) => {
        const choice = congestion.find((item) => item === e.currentTarget.value);
        if (choice) props.onChange({ protocolOptions: { ...value(), congestionControl: choice } });
      }}><For each={congestion}>{(item) => <option value={item}>{item}</option>}</For></select></label>
      <label class="field-group">端口跳跃间隔（秒）<input class="input" type="number" min="1" value={value().hopIntervalSeconds ?? ""} onInput={(e) => props.onChange({ protocolOptions: { ...value(), hopIntervalSeconds: e.currentTarget.value ? Number(e.currentTarget.value) : null } })} /></label>
    </>}</Show>
    <Show when={masque()}>{(value) => <>
      <label class="field-group">拥塞控制<select class="select" value={value().congestionControl} onChange={(e) => {
        const choice = congestion.find((item) => item === e.currentTarget.value);
        if (choice) props.onChange({ protocolOptions: { ...value(), congestionControl: choice } });
      }}><For each={congestion}>{(item) => <option value={item}>{item}</option>}</For></select></label>
      <label class="field-group">远端 DNS（每行一个）<textarea class="textarea" value={value().remoteDns.join("\n")} onChange={(e) => props.onChange({ protocolOptions: { ...value(), remoteDns: e.currentTarget.value.split("\n").map((item) => item.trim()).filter(Boolean) } })} /></label>
    </>}</Show>
    <Show when={wireguard()}>{(value) => <WireguardFields config={value().config} onChange={(config) => props.onChange({ protocolOptions: { ...value(), config, legacyPeerIps: null, legacyReserved: null } })} />}</Show>
    <label class="field-group">传输协议<select class="select" value={props.detail.transportOptions.kind} onChange={(e) => changeTransport(e.currentTarget.value)}>
      <Show when={!nativeTransport()} fallback={<option value="native">native</option>}>
        <option value="raw">raw</option><option value="xhttp">xhttp</option><option value="websocket">websocket</option><option value="httpupgrade">httpupgrade</option><option value="grpc">grpc</option><option value="quic">quic</option>
      </Show>
    </select></label>
    <label class="field-group">TLS / 安全<select class="select" value={props.detail.securityOptions.kind} onChange={(e) => changeSecurity(e.currentTarget.value)}>
      <option value="none">none</option><option value="tls">tls</option><option value="reality">reality</option>
    </select></label>
    <Show when={xhttp()}>{(value) => <>
      <label class="field-group">XHTTP 模式<select class="select" value={value().mode} onChange={(e) => {
        const mode = xhttpModes.find((item) => item === e.currentTarget.value);
        if (mode) props.onChange({ transportOptions: { ...value(), mode } });
      }}><For each={xhttpModes}>{(item) => <option value={item}>{item}</option>}</For></select></label>
      <label class="field-group">XHTTP 保活间隔（毫秒）<input class="input" type="number" min="1" value={value().keepAlivePeriodMs ?? ""} onInput={(e) => props.onChange({ transportOptions: { ...value(), keepAlivePeriodMs: e.currentTarget.value ? Number(e.currentTarget.value) : null } })} /></label>
    </>}</Show>
    <Show when={websocket()}>{(value) => <>
      <label class="field-group">WebSocket Early Data<input class="input" type="number" min="0" value={value().maxEarlyData} onInput={(e) => props.onChange({ transportOptions: { ...value(), maxEarlyData: Number(e.currentTarget.value) } })} /></label>
      <label class="field-group">Early Data Header<input class="input" value={value().earlyDataHeader ?? ""} onInput={(e) => props.onChange({ transportOptions: { ...value(), earlyDataHeader: e.currentTarget.value || null } })} /></label>
    </>}</Show>
    <Show when={grpc()}>{(value) => <label><input type="checkbox" checked={value().multiMode} onChange={(e) => props.onChange({ transportOptions: { ...value(), multiMode: e.currentTarget.checked } })} /> gRPC Multi Mode</label>}</Show>
    <Show when={tls()}>{(value) => <>
      <label class="field-group">TLS ALPN（逗号分隔）<input class="input" value={value().alpn.join(",")} onChange={(e) => props.onChange({ securityOptions: { ...value(), alpn: e.currentTarget.value.split(",").map((item) => item.trim()).filter(Boolean) } })} /></label>
      <label class="field-group">TLS Fingerprint<input class="input" value={value().fingerprint ?? ""} onInput={(e) => props.onChange({ securityOptions: { ...value(), fingerprint: e.currentTarget.value || null } })} /></label>
      <label><input type="checkbox" checked={value().allowInsecure} onChange={(e) => props.onChange({ securityOptions: { ...value(), allowInsecure: e.currentTarget.checked } })} /> 允许不安全 TLS</label>
    </>}</Show>
    <Show when={reality()}>{(value) => <>
      <label class="field-group">REALITY Public Key<input class="input" value={value().publicKey} onInput={(e) => props.onChange({ securityOptions: { ...value(), publicKey: e.currentTarget.value } })} /></label>
      <label class="field-group">REALITY Short ID<input class="input" value={value().shortId} onInput={(e) => props.onChange({ securityOptions: { ...value(), shortId: e.currentTarget.value } })} /></label>
      <label class="field-group">REALITY Spider X<input class="input" value={value().spiderX ?? ""} onInput={(e) => props.onChange({ securityOptions: { ...value(), spiderX: e.currentTarget.value || null } })} /></label>
      <label class="field-group">REALITY Fingerprint<input class="input" value={value().fingerprint ?? ""} onInput={(e) => props.onChange({ securityOptions: { ...value(), fingerprint: e.currentTarget.value || null } })} /></label>
      <label class="field-group">ML-DSA-65 Verify<input class="input" value={value().mldsa65Verify ?? ""} onInput={(e) => props.onChange({ securityOptions: { ...value(), mldsa65Verify: e.currentTarget.value || null } })} /></label>
    </>}</Show>
  </>;
}
