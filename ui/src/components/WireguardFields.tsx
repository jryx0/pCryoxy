import { Index, Show } from "solid-js";
import type { NodeWireguardConfig, NodeWireguardPeer } from "../api/generated";

type PublicKey = NodeWireguardPeer["publicKey"];

function isPublicKey(bytes: number[]): bytes is PublicKey {
  return bytes.length === 32;
}

function decodeKey(value: string): PublicKey | null {
  try {
    const bytes = Array.from(atob(value.trim()), (character) => character.charCodeAt(0));
    return isPublicKey(bytes) ? bytes : null;
  } catch (error) {
    if (error instanceof DOMException && error.name === "InvalidCharacterError") return null;
    throw error;
  }
}

function encodeKey(key: PublicKey): string {
  return key.every((byte) => byte === 0) ? "" : btoa(String.fromCharCode(...key));
}

export function WireguardFields(props: { config: NodeWireguardConfig | null; onChange: (config: NodeWireguardConfig) => void }) {
  const update = (patch: Partial<NodeWireguardConfig>) => {
    if (props.config) props.onChange({ ...props.config, ...patch });
  };
  const updatePeer = (index: number, patch: Partial<NodeWireguardPeer>) => {
    if (!props.config) return;
    update({ peers: props.config.peers.map((peer, i) => i === index ? { ...peer, ...patch } : peer) });
  };
  const addPeer = () => {
    if (!props.config) return;
    const key = Array<number>(32).fill(0);
    if (!isPublicKey(key)) return;
    update({ peers: [...props.config.peers, { publicKey: key, address: "", port: 51820, allowedIps: [], hasPresharedKey: false, keepAliveSeconds: 0 }] });
  };

  return <div class="view-stack">
    <strong>WireGuard 配置</strong>
    <Show when={props.config} fallback={<p class="secondary">旧版节点缺少完整 WireGuard 配置；当前宿主不支持在此转换，请重新导入完整配置。</p>}>{(config) => <>
      <label class="field-group">本地地址（每行一个 CIDR）<textarea class="textarea" value={config().addresses.join("\n")} onChange={(e) => update({ addresses: e.currentTarget.value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean) })} /></label>
      <label class="field-group">WireGuard MTU<input class="input" type="number" min="1" value={config().mtu ?? ""} onInput={(e) => update({ mtu: e.currentTarget.value ? Number(e.currentTarget.value) : null })} /></label>
      <label class="field-group">Reserved（三个字节，逗号分隔）<input class="input" value={config().reserved?.join(",") ?? ""} onInput={(e) => e.currentTarget.setCustomValidity("")} onChange={(e) => {
        const text = e.currentTarget.value.trim();
        if (!text) { update({ reserved: null }); return; }
        const parts = text.split(",").map((part) => part.trim());
        const bytes = parts.map(Number);
        if (parts.length !== 3 || parts.some((part) => !/^\d+$/.test(part)) || bytes.some((byte) => !Number.isInteger(byte) || byte < 0 || byte > 255)) {
          e.currentTarget.setCustomValidity("请输入三个 0–255 的整数。"); e.currentTarget.reportValidity(); return;
        }
        const [first, second, third] = bytes;
        if (first === undefined || second === undefined || third === undefined) return;
        update({ reserved: [first, second, third] });
      }} /></label>
      <p class="secondary">更换 Peer 公钥会解除原公钥关联的预共享密钥，请重新输入。</p>
      <Index each={config().peers}>{(peer, index) => <div class="panel view-stack">
        <div class="toolbar"><strong>Peer {index + 1}</strong><button type="button" class="btn btn-xs btn-danger" onClick={() => update({ peers: config().peers.filter((_, i) => i !== index) })}>移除 Peer</button></div>
        <label class="field-group">Peer 公钥（Base64）<input class="input" required value={encodeKey(peer().publicKey)} onChange={(e) => {
          const key = decodeKey(e.currentTarget.value);
          if (!key || key.every((byte) => byte === 0)) { e.currentTarget.setCustomValidity("请输入有效的 32 字节 Base64 公钥。"); e.currentTarget.reportValidity(); return; }
          e.currentTarget.setCustomValidity("");
          const changed = key.some((byte, i) => byte !== peer().publicKey[i]);
          updatePeer(index, { publicKey: key, ...(changed ? { hasPresharedKey: false } : {}) });
        }} onInput={(e) => e.currentTarget.setCustomValidity("")} /></label>
        <label class="field-group">Peer 地址<input class="input" required value={peer().address} onInput={(e) => updatePeer(index, { address: e.currentTarget.value })} /></label>
        <label class="field-group">Peer 端口<input class="input" type="number" min="1" max="65535" required value={peer().port} onInput={(e) => updatePeer(index, { port: Number(e.currentTarget.value) })} /></label>
        <label class="field-group">Allowed IP（每行一个 CIDR）<textarea class="textarea" value={peer().allowedIps.join("\n")} onChange={(e) => updatePeer(index, { allowedIps: e.currentTarget.value.split(/\r?\n/).map((value) => value.trim()).filter(Boolean) })} /></label>
        <label class="field-group">Keep Alive（秒）<input class="input" type="number" min="0" value={peer().keepAliveSeconds} onInput={(e) => updatePeer(index, { keepAliveSeconds: Number(e.currentTarget.value) })} /></label>
      </div>}</Index>
      <button type="button" class="btn btn-sm" disabled={config().peers.length >= 16} onClick={addPeer}>新增 Peer</button>
    </>}</Show>
  </div>;
}
