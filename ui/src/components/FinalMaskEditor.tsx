import { Index, Show } from "solid-js";
import type { NodeFinalMask, NodeMaskRange } from "../api/generated";

export function FinalMaskEditor(props: { masks: NodeFinalMask[] | null; onChange: (masks: NodeFinalMask[] | null) => void }) {
  const replace = (index: number, mask: NodeFinalMask) => props.onChange((props.masks ?? []).map((item, i) => i === index ? mask : item));
  const add = (kind: string) => {
    let mask: NodeFinalMask;
    switch (kind) {
      case "none": mask = { kind: "none" }; break;
      case "udp_mkcp_original": mask = { kind: "udp_mkcp_original" }; break;
      case "udp_mkcp_header": mask = { kind: "udp_mkcp_header", id: 0, domain: null }; break;
      case "tcp_fragment": mask = { kind: "tcp_fragment", packets: { kind: "tls_hello" }, length: { from: 100, to: 200 }, delay: { from: 10, to: 20 }, maxSplit: { from: 1, to: 2 } }; break;
      default: return;
    }
    props.onChange([...(props.masks ?? []), mask]);
  };
  return <div class="view-stack">
    <strong>FinalMask</strong>
    <p class="secondary">未支持或含敏感值的旧配置默认保留；要修改列表须先移除所有未支持项。</p>
    <Index each={props.masks ?? []}>{(item, index) => {
      const fragment = () => { const value = item(); return value.kind === "tcp_fragment" ? value : null; };
      const header = () => { const value = item(); return value.kind === "udp_mkcp_header" ? value : null; };
      const name = () => { const value = item(); return value.kind === "unsupported" ? `不支持：${value.maskType}` : value.kind; };
      const packetRange = () => { const packets = fragment()?.packets; return packets?.kind === "range" ? packets : null; };
      return <div class="panel">
        <div class="toolbar"><span>{name()}</span>
          <button type="button" class="btn btn-xs btn-danger" onClick={() => props.onChange((props.masks ?? []).filter((_, i) => i !== index))}>移除</button>
        </div>
        <Show when={fragment()}>{(value) => <>
          <label class="field-group">分片包类型<select class="select" value={value().packets.kind} onChange={(e) => {
            const kind = e.currentTarget.value;
            const packets = kind === "all" ? { kind: "all" as const } : kind === "range" ? { kind: "range" as const, from: "1", to: "2" } : { kind: "tls_hello" as const };
            replace(index, { ...value(), packets });
          }}><option value="all">all</option><option value="tls_hello">tls_hello</option><option value="range">range</option></select></label>
          <Show when={value().packets.kind === "range"}>
            <label class="field-group">包范围起点<input class="input" type="number" min="1" value={packetRange()?.from ?? ""} onInput={(e) => {
              const packets = value().packets;
              if (packets.kind === "range") replace(index, { ...value(), packets: { ...packets, from: e.currentTarget.value } });
            }} /></label>
            <label class="field-group">包范围终点<input class="input" type="number" min="1" value={packetRange()?.to ?? ""} onInput={(e) => {
              const packets = value().packets;
              if (packets.kind === "range") replace(index, { ...value(), packets: { ...packets, to: e.currentTarget.value } });
            }} /></label>
          </Show>
          <Index each={["length", "delay", "maxSplit"] as const}>{(key) => <label class="field-group">{key()} 范围
            <span class="toolbar-group">
              <input class="input" type="number" aria-label={`${key()} 范围起点`} value={value()[key()].from} onInput={(e) => {
                const range: NodeMaskRange = { ...value()[key()], from: Number(e.currentTarget.value) };
                replace(index, { ...value(), [key()]: range });
              }} />
              <input class="input" type="number" aria-label={`${key()} 范围终点`} value={value()[key()].to} onInput={(e) => {
                const range: NodeMaskRange = { ...value()[key()], to: Number(e.currentTarget.value) };
                replace(index, { ...value(), [key()]: range });
              }} />
            </span>
          </label>}</Index>
        </>}</Show>
        <Show when={header()}>{(value) => <>
          <label class="field-group">mKCP Header ID<input class="input" type="number" min="0" max="5" value={value().id} onInput={(e) => replace(index, { ...value(), id: Number(e.currentTarget.value) })} /></label>
          <label class="field-group">域名<input class="input" value={value().domain ?? ""} onInput={(e) => replace(index, { ...value(), domain: e.currentTarget.value || null })} /></label>
        </>}</Show>
      </div>;
    }}</Index>
    <select class="select" aria-label="新增 FinalMask" value="" onChange={(e) => { add(e.currentTarget.value); e.currentTarget.value = ""; }}>
      <option value="">新增 FinalMask…</option><option value="none">none</option><option value="tcp_fragment">tcp_fragment</option><option value="udp_mkcp_header">udp_mkcp_header</option><option value="udp_mkcp_original">udp_mkcp_original</option>
    </select>
    <Show when={props.masks !== null}><button type="button" class="btn btn-xs" onClick={() => props.onChange(null)}>清除全部 FinalMask</button></Show>
  </div>;
}
