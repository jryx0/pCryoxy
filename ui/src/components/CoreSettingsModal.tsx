import { For, Show, createSignal, onCleanup, onMount } from "solid-js";
import { errorText } from "../api/errors";
import { tauriAvailable } from "../api/tauri";
import type { CoreSettingsDto, DnsQueryStrategy, DomainStrategy, HealthSettingsDto, RuntimeLogLevel, TunSettingsDto, TunStack } from "../api/generated";
import { apiClient, store } from "../state/store";

export type SettingsSection = "core" | "dns" | "tun" | "backup";

export function CoreSettingsModal(props: { section: SettingsSection; onClose: () => void }) {
  const [core, setCore] = createSignal<CoreSettingsDto | null>(null);
  const [tun, setTun] = createSignal<TunSettingsDto | null>(null);
  const [health, setHealth] = createSignal<HealthSettingsDto | null>(store.snapshot()?.healthSettings ?? null);
  const [lanUser, setLanUser] = createSignal("");
  const [lanPassword, setLanPassword] = createSignal("");
  const [backupPassword, setBackupPassword] = createSignal("");
  const [includeCredentials, setIncludeCredentials] = createSignal(false);
  const [backupFile, setBackupFile] = createSignal<File | null>(null);
  const [error, setError] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);
  let mounted = true;
  const clear = () => { setLanUser(""); setLanPassword(""); setBackupPassword(""); setBackupFile(null); };
  onCleanup(() => { mounted = false; clear(); });
  const close = () => { clear(); props.onClose(); };
  const fail = (message: string) => { if (mounted) setError(message); };
  const updateCore = (patch: Partial<CoreSettingsDto>) => setCore((current) => current ? { ...current, ...patch } : null);
  const updateTun = (patch: Partial<TunSettingsDto>) => setTun((current) => current ? { ...current, ...patch } : null);
  const updateHealth = (patch: Partial<HealthSettingsDto>) => setHealth((current) => current ? { ...current, ...patch } : null);

  onMount(async () => {
    if (props.section === "core" || props.section === "dns") {
      const result = await apiClient.call("core_settings_get", {});
      if (!mounted) return;
      if (result.ok) setCore(result.value); else fail(errorText(result.error));
    } else if (props.section === "tun") {
      const result = await apiClient.call("tun_settings_get", {});
      if (!mounted) return;
      if (result.ok) setTun(result.value); else fail(errorText(result.error));
    }
  });

  const save = async (event: Event) => {
    event.preventDefault();
    if (busy()) return;
    setBusy(true); setError(null);
    if (props.section === "tun") {
      const current = tun();
      if (!current) { setBusy(false); return; }
      const result = await apiClient.call("tun_settings_set", current);
      if (!mounted) return;
      setBusy(false);
      if (!result.ok) { fail(errorText(result.error)); return; }
    } else {
      const current = core();
      if (!current) { setBusy(false); return; }
      const credentials = lanUser() || lanPassword() ? { username: lanUser(), password: lanPassword() } : null;
      const result = await apiClient.call("core_settings_set", { settings: current, lanCredentials: credentials });
      if (!mounted) return;
      if (!result.ok) { setBusy(false); fail(errorText(result.error)); return; }
      const healthValue = health();
      if (props.section === "core" && healthValue && JSON.stringify(healthValue) !== JSON.stringify(store.snapshot()?.healthSettings)) {
        const healthResult = await apiClient.call("health_settings_set", healthValue);
        if (!mounted) return;
        if (!healthResult.ok) { setBusy(false); fail(`基础设置已保存；健康设置失败：${errorText(healthResult.error)}`); return; }
      }
      setBusy(false);
    }
    store.pushToast("success", "设置已提交。");
    close();
  };

  const backup = async (mode: "export" | "import") => {
    if (busy()) return;
    const identity = apiClient.driverIdentity;
    const mock = apiClient.getMockDriver();
    const isTauri = apiClient.driverKind === "tauri" && tauriAvailable();
    if (!mock && !isTauri) { fail("当前通道不支持备份文件票据传输。"); return; }
    const current = () => mounted && apiClient.driverIdentity === identity;
    const selectedBackup = backupFile();
    const include = includeCredentials();
    const password = backupPassword();
    if (mode === "import" && !selectedBackup) { fail("请选择备份文件。"); return; }
    if (mode === "import" && selectedBackup && selectedBackup.size > 4 * 1024 * 1024) { fail("备份文件不能超过 4 MiB。"); return; }
    if (mode === "export" && include && !password) { fail("含凭据备份需要口令。"); return; }
    setBusy(true); setError(null);
    try {
      let confirmationId: string | null = null;
      if (mode === "import" || include) {
        const action = mode === "import" ? "import_backup" : "export_backup_with_credentials";
        const confirmation = await apiClient.requestConfirmation({ action }, {
          title: mode === "import" ? "确认导入备份" : "确认导出含凭据备份",
          summary: mode === "import" ? "导入会替换当前配置。" : "导出文件包含加密的节点凭据。",
          targets: [], count: 1,
        });
        if (!current()) return;
        if (!confirmation.ok) {
          if (!confirmation.cancelled) fail(errorText(confirmation.error));
          return;
        }
        confirmationId = confirmation.confirmationId;
      }
      if (mode === "export") {
        const result = await apiClient.call("config_export_backup", { includeCredentials: include, password: include ? password : null, confirmationId });
        if (!result.ok) { fail(errorText(result.error)); return; }
        const bytes = mock ? null : await window.__TAURI_INTERNALS__!.invoke<number[]>("__pcryoxy_backup_take_export", { ticket: result.value.exportTicket });
        const buffer = mock ? mock.takeBackupExport(result.value.exportTicket) : new Uint8Array(bytes!);
        try {
          if (!current()) return;
          const url = URL.createObjectURL(new Blob([buffer], { type: "application/octet-stream" }));
          const link = document.createElement("a");
          link.href = url; link.download = mock ? "pcryoxy-mock-backup.pcrybk" : "pcryoxy-backup.pcrybk"; link.click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        } finally { buffer.fill(0); bytes?.fill(0); }
      } else {
        const file = selectedBackup;
        if (!file || !confirmationId) return;
        const buffer = new Uint8Array(await file.arrayBuffer());
        let ticket: string | null = null;
        try {
          if (!current()) return;
          if (mock) {
            ticket = mock.stageBackupFile(buffer);
          } else {
            const bytes = Array.from(buffer);
            try {
              ticket = await window.__TAURI_INTERNALS__!.invoke<string>("__pcryoxy_backup_stage_file", { bytes });
            } finally { bytes.fill(0); }
          }
        }
        finally { buffer.fill(0); }
        try {
          if (!current()) return;
          const result = await apiClient.call("config_import_backup", { importTicket: ticket, password: password || null, confirmationId });
          if (!current()) return;
          if (!result.ok) { fail(errorText(result.error)); return; }
        } finally {
          if (mock && ticket) mock.discardBackupFile(ticket);
        }
      }
      if (!current()) return;
      store.pushToast("success", mode === "import" ? "备份导入已提交。" : "备份已导出。");
      close();
    } catch {
      fail("备份文件传输失败。");
    } finally {
      if (mounted) setBusy(false);
    }
  };

  const title = { core: "参数设置", dns: "DNS 设置", tun: "Tun 模式设置", backup: "备份和还原" }[props.section];
  return <div class="overlay-backdrop" role="dialog" aria-modal="true" aria-labelledby="core-settings-title">
    <form class="modal-card modal-card-wide" onSubmit={(event) => void save(event)}>
      <div class="modal-header"><h2 class="modal-title" id="core-settings-title">{title}</h2><button type="button" class="btn btn-ghost" onClick={close}>关闭</button></div>
      <div class="modal-body">
        <Show when={props.section === "core" && core()}>{(_value) => {
          const value = () => core()!;
          return <>
            <label class="field-group">主监听端口<input class="input" type="number" min="1" max="65535" value={value().primaryPort} onInput={(e) => updateCore({ primaryPort: Number(e.currentTarget.value) })} /></label>
            <label><input type="checkbox" checked={value().secondaryEnabled} onChange={(e) => updateCore({ secondaryEnabled: e.currentTarget.checked })} /> 启用第二本地端口</label>
            <label class="field-group">第二端口<input class="input" type="number" min="1" max="65535" value={value().secondaryPort} onInput={(e) => updateCore({ secondaryPort: Number(e.currentTarget.value) })} /></label>
            <label class="field-group">第二端口协议<select class="select" value={value().secondaryProtocol} onChange={(e) => updateCore({ secondaryProtocol: e.currentTarget.value === "socks" ? "socks" : "http" })}><option value="http">HTTP</option><option value="socks">SOCKS</option></select></label>
            <label><input type="checkbox" checked={value().enableUdp} onChange={(e) => updateCore({ enableUdp: e.currentTarget.checked })} /> 启用 UDP</label>
            <label><input type="checkbox" checked={value().sniffingEnabled} onChange={(e) => updateCore({ sniffingEnabled: e.currentTarget.checked })} /> 启用流量探测</label>
            <div class="toolbar-group"><For each={["http", "tls", "quic"] as const}>{(protocol) => <label><input type="checkbox" checked={value().sniffDestOverride.includes(protocol)} onChange={(e) => updateCore({ sniffDestOverride: e.currentTarget.checked ? [...value().sniffDestOverride, protocol] : value().sniffDestOverride.filter((item) => item !== protocol) })} /> {protocol}</label>}</For></div>
            <label><input type="checkbox" checked={value().sniffRouteOnly} onChange={(e) => updateCore({ sniffRouteOnly: e.currentTarget.checked })} /> 仅限路由探测</label>
            <label><input type="checkbox" checked={value().allowLan} onChange={(e) => updateCore({ allowLan: e.currentTarget.checked })} /> 允许局域网（主端口无认证）</label>
            <label><input type="checkbox" checked={value().lanPortEnabled} onChange={(e) => updateCore({ lanPortEnabled: e.currentTarget.checked })} /> 独立局域网端口</label>
            <label class="field-group">局域网端口<input class="input" type="number" min="1" max="65535" value={value().lanPort} onInput={(e) => updateCore({ lanPort: Number(e.currentTarget.value) })} /></label>
            <label><input type="checkbox" checked={value().lanAuthEnabled} onChange={(e) => updateCore({ lanAuthEnabled: e.currentTarget.checked })} /> 独立端口认证</label>
            <label class="field-group">新认证用户名<input class="input" autocomplete="off" value={lanUser()} onInput={(e) => setLanUser(e.currentTarget.value)} /></label>
            <label class="field-group">新认证密码（留空保留）<input class="input" type="password" autocomplete="off" value={lanPassword()} onInput={(e) => setLanPassword(e.currentTarget.value)} /></label>
            <label class="field-group">默认 TLS 指纹<input class="input" value={value().defaultFingerprint ?? ""} onInput={(e) => updateCore({ defaultFingerprint: e.currentTarget.value || null })} /></label>
            <label class="field-group">默认 User-Agent<input class="input" value={value().defaultUserAgent ?? ""} onInput={(e) => updateCore({ defaultUserAgent: e.currentTarget.value || null })} /></label>
            <label><input type="checkbox" checked={value().muxEnabled} onChange={(e) => updateCore({ muxEnabled: e.currentTarget.checked })} /> 启用 Mux</label>
            <label class="field-group">Mux 并发<input class="input" type="number" min="1" max="64" value={value().muxConcurrency} onInput={(e) => updateCore({ muxConcurrency: Number(e.currentTarget.value) })} /></label>
            <label class="field-group">Mux XUDP 并发<input class="input" type="number" min="1" max="1024" value={value().muxXudpConcurrency} onInput={(e) => updateCore({ muxXudpConcurrency: Number(e.currentTarget.value) })} /></label>
            <label class="field-group">域名策略<select class="select" value={value().domainStrategy} onChange={(e) => updateCore({ domainStrategy: e.currentTarget.value as DomainStrategy })}><option>AsIs</option><option>IPIfNonMatch</option><option>IPOnDemand</option></select></label>
            <label class="field-group">日志等级<select class="select" value={value().logLevel} onChange={(e) => updateCore({ logLevel: e.currentTarget.value as RuntimeLogLevel })}><For each={["none", "error", "warning", "info", "debug"]}>{(level) => <option>{level}</option>}</For></select></label>
            <label><input type="checkbox" checked={value().logToFile} onChange={(e) => updateCore({ logToFile: e.currentTarget.checked })} /> 日志落盘</label>
            <Show when={health()}>{(h) => <div class="view-stack">
              <strong>健康探测</strong>
              <For each={[
                ["intervalMs", "间隔（毫秒）", 5000, 3600000], ["timeoutMs", "超时（毫秒）", 500, 30000],
                ["concurrency", "并发", 1, 16], ["failuresToIsolate", "隔离阈值", 1, 10], ["successesToRecover", "恢复阈值", 1, 10],
              ] as const}>{([key, label, min, max]) => <label class="field-group">{label}<input class="input" type="number" min={min} max={max} value={h()[key]} onInput={(e) => updateHealth({ [key]: Number(e.currentTarget.value) })} /></label>}</For>
            </div>}</Show>
          </>;
        }}</Show>
        <Show when={props.section === "dns" && core()}>{(_value) => {
          const dns = () => core()!.dns;
          const updateDns = (patch: Partial<CoreSettingsDto["dns"]>) => updateCore({ dns: { ...dns(), ...patch } });
          return <>
            <label class="field-group">直连 DNS（每行地址，可用 | 分隔域名后缀）
              <textarea class="textarea" value={dns().directServers.map((server) => [server.address, ...server.domains].join("|")).join("\n")} onChange={(e) => updateDns({ directServers: e.currentTarget.value.split(/\r?\n/).filter(Boolean).map((line) => { const [address = "", ...domains] = line.split("|"); return { address, domains }; }) })} />
            </label>
            <label class="field-group">远端 DNS（每行一个）<textarea class="textarea" value={dns().remoteServers.join("\n")} onChange={(e) => updateDns({ remoteServers: e.currentTarget.value.split(/\r?\n/).filter(Boolean) })} /></label>
            <label class="field-group">查询策略<select class="select" value={dns().queryStrategy} onChange={(e) => updateDns({ queryStrategy: e.currentTarget.value as DnsQueryStrategy })}><option>UseIP</option><option>UseIPv4</option><option>UseIPv6</option></select></label>
            <label><input type="checkbox" checked={dns().disableCache} onChange={(e) => updateDns({ disableCache: e.currentTarget.checked })} /> 禁用缓存</label>
          </>;
        }}</Show>
        <Show when={props.section === "tun" && tun()}>{(_value) => {
          const value = () => tun()!;
          return <>
            <p class="secondary">Windows 当前仅支持编辑配置，启动 Tun 受平台能力门控。</p>
            <label><input type="checkbox" checked={value().autoRoute} onChange={(e) => updateTun({ autoRoute: e.currentTarget.checked })} /> 自动路由</label>
            <label><input type="checkbox" checked={value().strictRoute} onChange={(e) => updateTun({ strictRoute: e.currentTarget.checked })} /> 严格路由</label>
            <label><input type="checkbox" checked={value().enableIpv6} onChange={(e) => updateTun({ enableIpv6: e.currentTarget.checked })} /> 启用 IPv6</label>
            <label class="field-group">网络栈<select class="select" value={value().stack} onChange={(e) => updateTun({ stack: e.currentTarget.value as TunStack })}><option>system</option><option>gvisor</option><option>mixed</option></select></label>
            <label class="field-group">MTU<input class="input" type="number" min="576" max="9000" value={value().mtu} onInput={(e) => updateTun({ mtu: Number(e.currentTarget.value) })} /></label>
            <label class="field-group">IPv4 CIDR<input class="input" value={value().ipv4Cidr ?? ""} onInput={(e) => updateTun({ ipv4Cidr: e.currentTarget.value || null })} /></label>
            <label class="field-group">IPv6 CIDR<input class="input" value={value().ipv6Cidr ?? ""} onInput={(e) => updateTun({ ipv6Cidr: e.currentTarget.value || null })} /></label>
            <label class="field-group">排除路由（每行一个 CIDR）<textarea class="textarea" value={value().routeExcludeCidrs.join("\n")} onChange={(e) => updateTun({ routeExcludeCidrs: e.currentTarget.value.split(/\r?\n/).filter(Boolean) })} /></label>
          </>;
        }}</Show>
        <Show when={props.section === "backup"}>
          <Show when={apiClient.driverKind === "mock"}><div class="alert">Mock 备份仅用于演示，不可与真实宿主互导。</div></Show>
          <label><input type="checkbox" checked={includeCredentials()} onChange={(e) => setIncludeCredentials(e.currentTarget.checked)} /> 导出含凭据备份</label>
          <label class="field-group">备份口令<input class="input" type="password" autocomplete="off" value={backupPassword()} onInput={(e) => setBackupPassword(e.currentTarget.value)} /></label>
          <button type="button" class="btn" disabled={busy()} onClick={() => void backup("export")}>导出备份</button>
          <label class="field-group">导入文件<input type="file" onChange={(e) => setBackupFile(e.currentTarget.files?.[0] ?? null)} /></label>
          <button type="button" class="btn" disabled={busy()} onClick={() => void backup("import")}>导入备份</button>
        </Show>
        <Show when={error()}>{(message) => <div class="alert alert-danger" role="alert">{message()}</div>}</Show>
      </div>
      <div class="modal-footer"><button type="button" class="btn" onClick={close}>关闭</button><Show when={props.section !== "backup"}><button type="submit" class="btn btn-primary" disabled={busy() || (props.section === "tun" ? !tun() : !core())}>保存</button></Show></div>
    </form>
  </div>;
}
