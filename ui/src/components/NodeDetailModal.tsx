import { Index, Show, createSignal, onCleanup, onMount } from "solid-js";
import { errorText } from "../api/errors";
import type { NodeDetailDto, NodeUpdateRequest, WireguardPresharedKeyInput } from "../api/generated";
import { apiClient, store } from "../state/store";
import { NodeOptionsFields } from "./NodeOptionsFields";
import { FinalMaskEditor } from "./FinalMaskEditor";
import { Icon } from "./Icon";

export function NodeDetailModal(props: { id: string; onClose: () => void }) {
  const [detail, setDetail] = createSignal<NodeDetailDto | null>(null);
  const [credential, setCredential] = createSignal("");
  const [username, setUsername] = createSignal("");
  const [revealed, setRevealed] = createSignal(false);
  const [credentialChanged, setCredentialChanged] = createSignal(false);
  const [maskChanged, setMaskChanged] = createSignal(false);
  const [preshared, setPreshared] = createSignal<Array<WireguardPresharedKeyInput & { changed: boolean }>>([]);
  const [error, setError] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);
  let mounted = true;

  const clear = () => {
    setCredential("");
    setUsername("");
    setRevealed(false);
    setCredentialChanged(false);
    setPreshared([]);
  };
  onCleanup(() => { mounted = false; clear(); });
  const close = () => { clear(); props.onClose(); };

  onMount(async () => {
    const result = await apiClient.call("node_detail_get", { id: props.id });
    if (!mounted) return;
    if (result.ok) {
      setDetail(result.value);
      const options = result.value.protocolOptions;
      if (options.kind === "wireguard" && options.config) {
        setPreshared(options.config.peers.map((peer) => ({ publicKey: peer.publicKey, value: null, changed: false })));
      }
    }
    else setError(errorText(result.error));
  });

  const reveal = async () => {
    if (revealed()) { setRevealed(false); return; }
    if (credentialChanged()) { setRevealed(true); return; }
    const result = await apiClient.call("node_credentials_reveal", { id: props.id });
    if (!mounted) return;
    if (!result.ok) { setError(errorText(result.error)); return; }
    if (credentialChanged()) return;
    setCredential(result.value.value);
    setUsername(result.value.username ?? "");
    setPreshared((previous) => previous.map((entry) => {
      const revealedKey = result.value.wireguardPresharedKeys?.find((key) => key.publicKey.every((byte, index) => byte === entry.publicKey[index]));
      return entry.changed ? entry : { ...entry, value: revealedKey?.value ?? null };
    }));
    setRevealed(true);
  };

  const update = (patch: Partial<NodeDetailDto>) => {
    if (patch.protocolOptions?.kind === "wireguard" && patch.protocolOptions.config) {
      const peers = patch.protocolOptions.config.peers;
      setPreshared((previous) => peers.map((peer) => previous.find((entry) => entry.publicKey.every((byte, i) => byte === peer.publicKey[i])) ?? { publicKey: peer.publicKey, value: null, changed: false }));
    }
    setDetail((current) => current ? { ...current, ...patch } : null);
  };
  const save = async (event: Event) => {
    event.preventDefault();
    const current = detail();
    if (!current || busy()) return;
    if (credentialChanged() && current.protocol === "masque" && (!username() || !credential())) {
      setError("修改 MASQUE 凭据时必须同时填写用户名和密码。");
      return;
    }
    if (maskChanged() && current.finalMask?.some((mask) => mask.kind === "unsupported")) {
      setError("修改 FinalMask 前必须先移除所有未支持项。");
      return;
    }
    const payload: NodeUpdateRequest = {
      id: current.id,
      label: current.label,
      address: current.address,
      port: current.port,
      protocolOptions: current.protocolOptions,
      sni: current.sni,
      pathOrServiceName: current.pathOrServiceName,
      transportOptions: current.transportOptions,
      securityOptions: current.securityOptions,
      credentials: credentialChanged() && current.protocol !== "wireguard" && current.protocol !== "masque" ? credential() : null,
    };
    if (maskChanged()) payload.finalMask = current.finalMask;
    if (credentialChanged() && current.protocol === "masque") {
      payload.masqueCredentials = { username: username(), password: credential() };
    }
    const changedKeys = preshared().filter((entry) => entry.changed).map(({ publicKey, value }) => ({ publicKey, value }));
    if (current.protocol === "wireguard" && (credentialChanged() || changedKeys.length > 0)) {
      payload.wireguardCredentials = { privateKey: credentialChanged() ? credential() : null, presharedKeys: changedKeys };
    }
    setBusy(true);
    setError(null);
    const result = await apiClient.call("node_update", payload);
    if (!mounted) return;
    setBusy(false);
    if (!result.ok) { setError(errorText(result.error)); return; }
    store.pushToast("success", "节点修改已提交。");
    close();
  };

  return <div class="overlay-backdrop" role="dialog" aria-modal="true" aria-labelledby="node-detail-title">
    <form class="modal-card modal-card-wide" onSubmit={(event) => void save(event)}>
      <div class="modal-header"><h2 class="modal-title" id="node-detail-title"><Icon name="edit"/>节点详情与编辑</h2><button type="button" class="btn btn-ghost" onClick={close}>关闭</button></div>
      <div class="modal-body">
        <Show when={detail()} fallback={<span>正在读取节点详情…</span>}>
          {(node) => <>
            <label class="field-group">别名<input class="input" required value={node().label} onInput={(e) => update({ label: e.currentTarget.value })} /></label>
            <label class="field-group">地址<input class="input" required value={node().address} onInput={(e) => update({ address: e.currentTarget.value })} /></label>
            <label class="field-group">端口<input class="input" type="number" min="1" max="65535" required value={node().port} onInput={(e) => update({ port: Number(e.currentTarget.value) })} /></label>
            <div class="secondary">{node().protocol.toUpperCase()} · {node().transport} · {node().security}</div>
            <Show when={node().protocol === "masque"}>
              <label class="field-group">用户名<input class="input" autocomplete="off" value={username()} onInput={(e) => { setUsername(e.currentTarget.value); setCredentialChanged(true); }} /></label>
            </Show>
            <label class="field-group">用户 ID / 密码
              <span class="toolbar-group">
                <input class="input" style={{ flex: "1" }} type={revealed() ? "text" : "password"} autocomplete="off" value={credential()} placeholder={node().hasCredentials ? "点击眼睛查看，或输入新凭据" : "输入凭据"} onInput={(e) => { setCredential(e.currentTarget.value); setCredentialChanged(true); }} />
                <button type="button" class="btn" aria-label="查看或隐藏凭据" onClick={() => void reveal()}>◉</button>
                <Show when={node().protocol === "vless" || node().protocol === "vmess" || node().protocol === "trojan"}>
                  <button type="button" class="btn" onClick={() => { setCredential(crypto.randomUUID()); setCredentialChanged(true); setRevealed(true); }}>生成</button>
                </Show>
                <button type="button" class="btn" disabled={!revealed()} onClick={() => void navigator.clipboard.writeText(credential()).catch(() => store.pushToast("error", "复制失败。"))}>复制</button>
              </span>
            </label>
            <Show when={node().protocol === "wireguard" && preshared().length > 0}>
              <Index each={preshared()}>{(entry, index) => <label class="field-group">
                WireGuard Peer {index + 1} 预共享密钥（清空表示移除）
                <input class="input" type={revealed() ? "text" : "password"} autocomplete="off" value={entry().value ?? ""} placeholder="留空并不修改" onInput={(e) => setPreshared((previous) => previous.map((item, i) => i === index ? { ...item, value: e.currentTarget.value || null, changed: true } : item))} />
              </label>}</Index>
            </Show>
            <label class="field-group">SNI<input class="input" value={node().sni ?? ""} onInput={(e) => update({ sni: e.currentTarget.value || null })} /></label>
            <label class="field-group">路径 / 服务名<input class="input" value={node().pathOrServiceName ?? ""} onInput={(e) => update({ pathOrServiceName: e.currentTarget.value || null })} /></label>
            <NodeOptionsFields detail={node()} onChange={update} />
            <FinalMaskEditor masks={node().finalMask} onChange={(masks) => { setMaskChanged(true); update({ finalMask: masks }); }} />
          </>}
        </Show>
        <Show when={error()}>{(message) => <div class="alert alert-danger" role="alert">{message()}</div>}</Show>
      </div>
      <div class="modal-footer"><button type="button" class="btn" onClick={close}>取消</button><button type="submit" class="btn btn-primary" disabled={!detail() || busy()}>保存</button></div>
    </form>
  </div>;
}
