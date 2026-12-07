#[cfg(windows)]
mod client_mode;
#[cfg_attr(not(windows), allow(dead_code))]
mod portable;

#[cfg(windows)]
mod desktop {
    use std::path::Path;
    use std::sync::Arc;

    use plugin_sdk::public_dto::{
        ApiError, ApiResult, Command, EVENT_NAME, Empty, ErrorCode, False, Request, Stamp, True,
    };
    use runtime_host::{
        ConfirmationBackend, HostConfig, HostPaths, WindowsMessageBoxConfirmation,
        WindowsRegistryProxy, open_windows,
    };
    use serde_json::Value;
    use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
    use tokio::sync::Mutex;
    use zeroize::Zeroizing;

    type Host =
        runtime_host::WindowsRuntimeHost<WindowsRegistryProxy, WindowsMessageBoxConfirmation>;

    enum DesktopState {
        Standalone {
            host: Arc<Mutex<Host>>,
            _lock: crate::portable::PortableLock,
        },
        Client(Arc<crate::client_mode::ClientState>),
    }

    fn show_main(app: &AppHandle) {
        if let Some(window) = app.get_webview_window("main")
            && window
                .show()
                .and_then(|()| window.unminimize())
                .and_then(|()| window.set_focus())
                .is_err()
        {
            eprintln!("failed to restore the main window");
        }
    }

    fn tray_runtime_request(
        phase: plugin_sdk::public_dto::RuntimePhase,
        mode: plugin_sdk::public_dto::ConnectionMode,
        stamp: Stamp,
        request_id: String,
    ) -> Option<Value> {
        use plugin_sdk::public_dto::RuntimePhase;
        let action = match phase {
            RuntimePhase::Ready => "stop",
            RuntimePhase::Stopped | RuntimePhase::Failed => "start",
            RuntimePhase::Starting | RuntimePhase::Replaying => return None,
        };
        Some(serde_json::json!({
            "apiVersion": 1, "requestId": request_id, "expectedRevision": stamp.config_revision,
            "payload": { "action": action, "mode": mode }
        }))
    }

    // Both operations run under the same host lock and use the same dispatch path as IPC.
    async fn toggle_from_tray(app: AppHandle) {
        use plugin_sdk::public_dto::AppSnapshotDto;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let next_id = || {
            format!(
                "70637279-6f78-4000-8000-{:012x}",
                NEXT.fetch_add(1, Ordering::Relaxed)
            )
        };
        let state = app.state::<DesktopState>();
        let query = serde_json::json!({"apiVersion":1,"requestId":next_id(),"expectedRevision":null,"payload":{}});
        let success = match &*state {
            DesktopState::Standalone { host, .. } => {
                let mut host = host.lock().await;
                let snapshot = host.dispatch(Command::AppSnapshot, query).await;
                let success = if let Ok(ApiResult::Ok { value, stamp, .. }) =
                    serde_json::from_value::<ApiResult<AppSnapshotDto>>(snapshot)
                {
                    let Some(request) = tray_runtime_request(
                        value.runtime.phase,
                        value.runtime.connection_mode,
                        stamp,
                        next_id(),
                    ) else {
                        return;
                    };
                    host.dispatch(Command::RuntimeSet, request)
                        .await
                        .get("ok")
                        .and_then(Value::as_bool)
                        == Some(true)
                } else {
                    false
                };
                let events = host.drain_events();
                drop(host);
                emit_events(&app, events);
                success
            }
            DesktopState::Client(client) => {
                let snapshot = client.dispatch(&app, Command::AppSnapshot, query).await;
                if let Ok(ApiResult::Ok { value, stamp, .. }) =
                    serde_json::from_value::<ApiResult<AppSnapshotDto>>(snapshot)
                {
                    let Some(request) = tray_runtime_request(
                        value.runtime.phase,
                        value.runtime.connection_mode,
                        stamp,
                        next_id(),
                    ) else {
                        return;
                    };
                    client
                        .dispatch(&app, Command::RuntimeSet, request)
                        .await
                        .get("ok")
                        .and_then(Value::as_bool)
                        == Some(true)
                } else {
                    false
                }
            }
        };
        let tooltip = if success {
            "pCryoxy"
        } else {
            eprintln!("tray runtime command failed");
            "pCryoxy · 代理操作失败，请打开主界面查看运行状态"
        };
        if let Some(icon) = app.tray_by_id("workbench")
            && icon.set_tooltip(Some(tooltip)).is_err()
        {
            eprintln!("failed to update tray status");
        }
        if !success {
            show_main(&app);
        }
    }

    fn install_tray(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
        use tauri::menu::{Menu, MenuItem};
        use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
        let item = |id, label| MenuItem::with_id(app, id, label, true, None::<&str>);
        let show = item("tray-show", "显示主界面")?;
        let toggle = item("tray-toggle", "启动 / 停止代理")?;
        let exit = item("tray-exit", "彻底退出")?;
        let menu = Menu::with_items(app, &[&show, &toggle, &exit])?;
        TrayIconBuilder::with_id("workbench")
            .icon(
                app.default_window_icon()
                    .ok_or("missing desktop icon")?
                    .clone(),
            )
            .tooltip("pCryoxy")
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_tray_icon_event(|icon, event| {
                if matches!(
                    event,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                ) {
                    show_main(icon.app_handle());
                }
            })
            .on_menu_event(|app, event| match event.id().as_ref() {
                "tray-show" => show_main(app),
                "tray-toggle" => {
                    tauri::async_runtime::spawn(toggle_from_tray(app.clone()));
                }
                "tray-exit" => app.exit(0),
                _ => {}
            })
            .build(app)?;
        Ok(())
    }

    fn build_main_window(
        app: &tauri::App,
        webview_data_dir: &Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
            .title("pCryoxy")
            .inner_size(1280.0, 800.0)
            .data_directory(webview_data_dir.to_path_buf())
            .build()?;
        Ok(())
    }

    fn emit_events(app: &AppHandle, events: Vec<plugin_sdk::public_dto::AppEvent>) {
        for event in events {
            if let Ok(event) = serde_json::to_value(event) {
                let _ = app.emit(EVENT_NAME, event);
            }
        }
    }

    async fn dispatch_and_emit(
        app: &AppHandle,
        state: &State<'_, DesktopState>,
        command: Command,
        request: Value,
    ) -> Value {
        match &**state {
            DesktopState::Standalone { host, .. } => {
                let (reply, events) = {
                    let mut host = host.lock().await;
                    let reply = host.dispatch(command, request).await;
                    (reply, host.drain_events())
                };
                emit_events(app, events);
                reply
            }
            DesktopState::Client(client) => client.dispatch(app, command, request).await,
        }
    }

    async fn dispatch_subscription_and_emit(
        app: &AppHandle,
        state: &State<'_, DesktopState>,
        command: Command,
        request: Value,
    ) -> Value {
        match &**state {
            DesktopState::Standalone { host, .. } => {
                let prepared = {
                    let mut host = host.lock().await;
                    host.prepare_subscription_download(command, request)
                };
                let (cached, pending) = match prepared {
                    Ok(prepared) => prepared,
                    Err(reply) => return reply,
                };
                if let Some(reply) = cached {
                    return reply;
                }
                let pending =
                    pending.expect("subscription preparation must produce work or a cached reply");
                let downloaded = pending.download().await;
                let (reply, events) = {
                    let mut host = host.lock().await;
                    let reply = match downloaded {
                        Ok(downloaded) => host.complete_subscription_download(downloaded).await,
                        Err(failure) => {
                            let (completion, code) = *failure;
                            host.complete_subscription_error(completion, code)
                        }
                    };
                    (reply, host.drain_events())
                };
                emit_events(app, events);
                reply
            }
            DesktopState::Client(client) => client.dispatch(app, command, request).await,
        }
    }

    macro_rules! public_command {
        ($function:ident, $command:ident) => {
            #[tauri::command]
            async fn $function(
                app: AppHandle,
                state: State<'_, DesktopState>,
                request: Value,
            ) -> Result<Value, String> {
                Ok(dispatch_and_emit(&app, &state, Command::$command, request).await)
            }
        };
    }

    public_command!(app_snapshot, AppSnapshot);
    public_command!(runtime_logs_snapshot, RuntimeLogsSnapshot);
    public_command!(nodes_list, NodesList);
    public_command!(node_traffic_snapshot, NodeTrafficSnapshot);
    public_command!(node_traffic_reset, NodeTrafficReset);
    public_command!(connection_logs_snapshot, ConnectionLogsSnapshot);
    public_command!(connection_logs_clear, ConnectionLogsClear);
    public_command!(import_from_file, ImportFromFile);
    public_command!(conflicts_list, ConflictsList);
    public_command!(conflict_resolve, ConflictResolve);
    public_command!(node_credentials_replace, NodeCredentialsReplace);
    public_command!(node_credentials_reveal, NodeCredentialsReveal);
    public_command!(node_detail_get, NodeDetailGet);
    public_command!(node_update, NodeUpdate);
    public_command!(nodes_remove, NodesRemove);
    public_command!(subscriptions_list, SubscriptionsList);
    public_command!(subscription_upsert, SubscriptionUpsert);
    public_command!(subscription_nodes_set, SubscriptionNodesSet);
    public_command!(subscription_settings_set, SubscriptionSettingsSet);
    public_command!(groups_list, GroupsList);
    public_command!(group_upsert, GroupUpsert);
    public_command!(group_remove, GroupRemove);
    public_command!(rules_get, RulesGet);
    public_command!(rules_replace, RulesReplace);
    public_command!(routing_rulesets_get, RoutingRulesetsGet);
    public_command!(routing_rulesets_set, RoutingRulesetsSet);
    public_command!(active_proxy_target_get, ActiveProxyTargetGet);
    public_command!(active_proxy_target_set, ActiveProxyTargetSet);
    public_command!(health_settings_set, HealthSettingsSet);
    public_command!(core_settings_get, CoreSettingsGet);
    public_command!(core_settings_set, CoreSettingsSet);
    public_command!(tun_settings_get, TunSettingsGet);
    public_command!(tun_settings_set, TunSettingsSet);
    public_command!(probe_start, ProbeStart);
    public_command!(runtime_set, RuntimeSet);
    public_command!(runtime_restart_core, RuntimeRestartCore);
    public_command!(config_export_backup, ConfigExportBackup);
    public_command!(config_import_backup, ConfigImportBackup);
    public_command!(updates_check, UpdatesCheck);
    public_command!(update_apply, UpdateApply);
    public_command!(core_rollback, CoreRollback);
    public_command!(operation_get, OperationGet);
    public_command!(operation_cancel, OperationCancel);
    public_command!(events_open, EventsOpen);
    public_command!(events_close, EventsClose);

    fn open_data_dir_with(
        request: Value,
        stamp: Stamp,
        path: &std::path::Path,
        open: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
    ) -> Result<Value, String> {
        let code = match serde_json::from_value::<Request<Empty>>(request) {
            Ok(request) => request.validate_envelope(Command::AppOpenDataDir).err(),
            Err(_) => Some(ErrorCode::InvalidInput),
        };
        let code = code.or_else(|| {
            std::fs::canonicalize(path)
                .and_then(|resolved| open(&resolved))
                .err()
                .map(|error| {
                    if error.kind() == std::io::ErrorKind::PermissionDenied {
                        ErrorCode::PermissionDenied
                    } else {
                        ErrorCode::InternalError
                    }
                })
        });
        let result = if let Some(code) = code {
            ApiResult::Err {
                ok: False,
                error: ApiError::new(code, None, None),
                stamp,
            }
        } else {
            ApiResult::Ok {
                ok: True,
                value: Empty {},
                stamp,
            }
        };
        serde_json::to_value(result).map_err(|_| "internal_error".to_owned())
    }

    #[tauri::command]
    async fn app_open_data_dir(
        state: State<'_, DesktopState>,
        request: Value,
    ) -> Result<Value, String> {
        let (stamp, path) = match &*state {
            DesktopState::Standalone { host, .. } => {
                let host = host.lock().await;
                (host.stamp(), host.config().paths.root.clone())
            }
            DesktopState::Client(client) => (client.stamp(), client.data_dir().to_path_buf()),
        };
        open_data_dir_with(request, stamp, &path, |path| {
            let windows = std::env::var_os("WINDIR")
                .ok_or_else(|| std::io::Error::other("Windows directory unavailable"))?;
            std::process::Command::new(std::path::PathBuf::from(windows).join("explorer.exe"))
                .arg(explorer_path(path))
                .spawn()?;
            Ok(())
        })
    }

    fn explorer_path(path: &std::path::Path) -> std::path::PathBuf {
        use std::path::{Component, Prefix};

        let mut components = path.components();
        let Some(Component::Prefix(prefix)) = components.next() else {
            return path.to_owned();
        };
        let mut result = match prefix.kind() {
            Prefix::VerbatimDisk(drive) => {
                std::path::PathBuf::from(format!("{}:\\", char::from(drive)))
            }
            Prefix::VerbatimUNC(server, share) => {
                let mut prefix = std::ffi::OsString::from(r"\\");
                prefix.push(server);
                prefix.push(r"\");
                prefix.push(share);
                std::path::PathBuf::from(prefix)
            }
            _ => return path.to_owned(),
        };
        for component in components {
            if !matches!(component, Component::RootDir) {
                result.push(component.as_os_str());
            }
        }
        result
    }

    #[tauri::command]
    async fn import_submit(
        app: AppHandle,
        state: State<'_, DesktopState>,
        request: Value,
    ) -> Result<Value, String> {
        if matches!(
            request
                .pointer("/payload/input/kind")
                .and_then(Value::as_str),
            Some("subscription_create" | "subscription_url_replace")
        ) {
            Ok(dispatch_subscription_and_emit(&app, &state, Command::ImportSubmit, request).await)
        } else {
            Ok(dispatch_and_emit(&app, &state, Command::ImportSubmit, request).await)
        }
    }

    #[tauri::command]
    async fn subscription_refresh(
        app: AppHandle,
        state: State<'_, DesktopState>,
        request: Value,
    ) -> Result<Value, String> {
        Ok(
            dispatch_subscription_and_emit(&app, &state, Command::SubscriptionRefresh, request)
                .await,
        )
    }

    #[tauri::command]
    async fn confirmation_open(
        app: AppHandle,
        state: State<'_, DesktopState>,
        request: Value,
    ) -> Result<Value, String> {
        match &*state {
            DesktopState::Standalone { host, .. } => {
                let prepared = {
                    let mut host = host.lock().await;
                    host.prepare_confirmation(request)
                };
                let (cached, pending) = match prepared {
                    Ok(prepared) => prepared,
                    Err(reply) => return Ok(reply),
                };
                if let Some(reply) = cached {
                    return Ok(reply);
                }
                let pending = pending.ok_or_else(|| "confirmation_prepare_failed".to_owned())?;
                let (prompt, completion) = pending.into_parts();
                let accepted = tokio::task::spawn_blocking(move || {
                    WindowsMessageBoxConfirmation.confirm(prompt)
                })
                .await
                .map_err(|_| "confirmation_task_failed".to_owned())?;
                let (reply, events) = {
                    let mut host = host.lock().await;
                    let reply = host.complete_confirmation(completion, accepted);
                    (reply, host.drain_events())
                };
                emit_events(&app, events);
                Ok(reply)
            }
            DesktopState::Client(client) => Ok(client
                .dispatch(&app, Command::ConfirmationOpen, request)
                .await),
        }
    }

    #[tauri::command]
    async fn __pcryoxy_import_stage_file(
        state: State<'_, DesktopState>,
        bytes: Vec<u8>,
    ) -> Result<String, String> {
        match &*state {
            DesktopState::Standalone { host, .. } => host
                .lock()
                .await
                .stage_import_file(Zeroizing::new(bytes))
                .map_err(|_| "invalid_import_file".to_owned()),
            DesktopState::Client(_) => Err("unsupported_capability".to_owned()),
        }
    }

    #[tauri::command]
    async fn __pcryoxy_backup_take_export(
        state: State<'_, DesktopState>,
        ticket: String,
    ) -> Result<Vec<u8>, String> {
        match &*state {
            DesktopState::Standalone { host, .. } => host
                .lock()
                .await
                .take_backup_export(&ticket)
                .map_err(|_| "invalid_backup_ticket".to_owned()),
            DesktopState::Client(_) => Err("unsupported_capability".to_owned()),
        }
    }

    #[tauri::command]
    async fn __pcryoxy_backup_stage_file(
        state: State<'_, DesktopState>,
        bytes: Vec<u8>,
    ) -> Result<String, String> {
        match &*state {
            DesktopState::Standalone { host, .. } => host
                .lock()
                .await
                .stage_backup_file(Zeroizing::new(bytes))
                .map_err(|_| "invalid_backup_file".to_owned()),
            DesktopState::Client(_) => Err("unsupported_capability".to_owned()),
        }
    }

    fn emit_and_stop(app: &AppHandle) {
        let Some(state) = app.try_state::<DesktopState>() else {
            return;
        };
        match &*state {
            DesktopState::Standalone { host, .. } => {
                let host = Arc::clone(host);
                tauri::async_runtime::block_on(async move {
                    let mut host = host.lock().await;
                    if host.stop_public().await.is_err() {
                        eprintln!("runtime shutdown failed");
                    }
                });
            }
            DesktopState::Client(client) => {
                let client = Arc::clone(client);
                tauri::async_runtime::block_on(async move {
                    client.disconnect().await;
                });
            }
        }
    }

    fn start_scheduler_loop(app: AppHandle) {
        tauri::async_runtime::spawn(async move {
            let Some(state) = app.try_state::<DesktopState>() else {
                return;
            };
            let DesktopState::Standalone { host, .. } = &*state else {
                return;
            };
            let host = Arc::clone(host);
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            interval.tick().await;
            let mut last_probe = tokio::time::Instant::now();
            loop {
                interval.tick().await;
                let events = {
                    let mut host = host.lock().await;
                    if host.traffic_tick().await.is_err() {
                        eprintln!("node traffic sampling failed");
                    }
                    if last_probe.elapsed() >= host.probe_interval() {
                        let _ = host.probe_tick().await;
                        last_probe = tokio::time::Instant::now();
                    }
                    host.drain_events()
                };
                emit_events(&app, events);
            }
        });
    }

    fn start_subscription_loop(app: AppHandle) {
        tauri::async_runtime::spawn(async move {
            let Some(state) = app.try_state::<DesktopState>() else {
                return;
            };
            let DesktopState::Standalone { host, .. } = &*state else {
                return;
            };
            let host = Arc::clone(host);
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            loop {
                interval.tick().await;
                let (pending, events) = {
                    let mut host = host.lock().await;
                    let pending =
                        match host.scheduled_subscription_download(std::time::Instant::now()) {
                            Ok(pending) => pending,
                            Err(reply) => {
                                host.record_scheduled_subscription_failure(&reply);
                                None
                            }
                        };
                    (pending, host.drain_events())
                };
                emit_events(&app, events);
                let Some(pending) = pending else { continue };
                let result = pending.download().await;
                let events = {
                    let mut host = host.lock().await;
                    let reply = match result {
                        Ok(downloaded) => host.complete_subscription_download(downloaded).await,
                        Err(failure) => {
                            let (completion, code) = *failure;
                            host.complete_subscription_error(completion, code)
                        }
                    };
                    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
                        host.record_scheduled_subscription_failure(&reply);
                    }
                    host.drain_events()
                };
                emit_events(&app, events);
            }
        });
    }

    fn show_startup_error(message: &str) {
        const MB_OK: u32 = 0x0000_0000;
        const MB_ICONERROR: u32 = 0x0000_0010;
        const MB_SETFOREGROUND: u32 = 0x0001_0000;
        const MB_TOPMOST: u32 = 0x0004_0000;

        #[link(name = "user32")]
        unsafe extern "system" {
            fn MessageBoxW(
                h_wnd: *mut std::ffi::c_void,
                lp_text: *const u16,
                lp_caption: *const u16,
                u_type: u32,
            ) -> i32;
        }

        let text: Vec<u16> = message.encode_utf16().chain([0]).collect();
        let caption: Vec<u16> = "pCryoxy".encode_utf16().chain([0]).collect();
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST,
            );
        }
    }

    fn fail_startup_and_exit(message: &str) -> ! {
        show_startup_error(message);
        std::process::exit(1);
    }

    fn setup_desktop(app: &mut tauri::App) -> Result<(), Box<dyn std::error::Error>> {
        let executable =
            std::env::current_exe().map_err(|_| "pCryoxy executable path unavailable")?;
        let exe_dir = executable
            .parent()
            .ok_or("pCryoxy executable has no parent")?;
        let legacy = app.path().app_local_data_dir().ok();
        match crate::portable::acquire_data_root(exe_dir, legacy.as_deref()) {
            Ok(crate::portable::DataRootResolution::Standalone { data_dir, lock }) => {
                // C18 discipline: data root lock is acquired before creating data/webview or building WebView2.
                let webview_dir = crate::portable::prepare_webview_data_dir(&data_dir)?;
                let core = crate::portable::core_path(exe_dir);
                let config = HostConfig::windows(
                    HostPaths::new(data_dir),
                    core,
                    "https://www.gstatic.com/generate_204",
                );
                let host = open_windows(
                    config,
                    Arc::new(WindowsRegistryProxy),
                    Arc::new(WindowsMessageBoxConfirmation),
                )
                .map_err(|error| format!("runtime initialization: {error}"))?;
                app.manage(DesktopState::Standalone {
                    host: host.into_shared(),
                    _lock: lock,
                });
                install_tray(app)?;
                build_main_window(app, &webview_dir)?;
                start_scheduler_loop(app.handle().clone());
                start_subscription_loop(app.handle().clone());
                Ok(())
            }
            Ok(crate::portable::DataRootResolution::LockedByPeer { data_dir }) => {
                let client =
                    crate::client_mode::ClientState::connect(data_dir.clone()).map_err(|code| {
                        let code_str = serde_json::to_value(code)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_else(|| "unknown".to_owned());
                        format!("数据目录已被其他实例锁定，但无法连接后台服务（{code_str}）。")
                    })?;
                // Client mode does not hold PortableLock; isolate WebView2 cache under a client-scoped
                // subdirectory or data/webview after confirming peer ownership.
                let webview_dir = crate::portable::prepare_webview_data_dir(&data_dir)?;
                app.manage(DesktopState::Client(Arc::new(client)));
                install_tray(app)?;
                build_main_window(app, &webview_dir)?;
                Ok(())
            }
            Err(error) => Err(format!("pCryoxy 无法安全访问数据目录：{error}").into()),
        }
    }

    pub fn run() {
        let app = tauri::Builder::default()
            .setup(|app| {
                if let Err(error) = setup_desktop(app) {
                    fail_startup_and_exit(&error.to_string());
                }
                Ok(())
            })
            .on_window_event(|window, event| {
                if window.label() == "main"
                    && let tauri::WindowEvent::CloseRequested { api, .. } = event
                {
                    if window.hide().is_ok() {
                        api.prevent_close();
                    } else {
                        eprintln!("failed to hide main window; proceeding with shutdown");
                    }
                }
            })
            .invoke_handler(tauri::generate_handler![
                app_snapshot,
                app_open_data_dir,
                runtime_logs_snapshot,
                nodes_list,
                node_traffic_snapshot,
                node_traffic_reset,
                connection_logs_snapshot,
                connection_logs_clear,
                import_submit,
                import_from_file,
                conflicts_list,
                conflict_resolve,
                node_credentials_replace,
                node_credentials_reveal,
                node_detail_get,
                node_update,
                nodes_remove,
                subscriptions_list,
                subscription_upsert,
                subscription_nodes_set,
                subscription_settings_set,
                subscription_refresh,
                groups_list,
                group_upsert,
                group_remove,
                rules_get,
                rules_replace,
                routing_rulesets_get,
                routing_rulesets_set,
                active_proxy_target_get,
                active_proxy_target_set,
                health_settings_set,
                core_settings_get,
                core_settings_set,
                tun_settings_get,
                tun_settings_set,
                probe_start,
                runtime_set,
                runtime_restart_core,
                config_export_backup,
                config_import_backup,
                __pcryoxy_backup_take_export,
                __pcryoxy_backup_stage_file,
                updates_check,
                update_apply,
                core_rollback,
                operation_get,
                operation_cancel,
                confirmation_open,
                events_open,
                events_close,
                __pcryoxy_import_stage_file,
            ])
            .build(tauri::generate_context!());

        let app = match app {
            Ok(app) => app,
            Err(error) => fail_startup_and_exit(&format!("pCryoxy 初始化失败：{error}")),
        };

        app.run(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                emit_and_stop(app);
            }
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn tray_toggle_preserves_mode_and_revision_and_skips_transitions() {
            use plugin_sdk::public_dto::{ConnectionMode, RuntimePhase, RuntimeRequest};
            for (phase, expected) in [
                (RuntimePhase::Ready, Some("stop")),
                (RuntimePhase::Stopped, Some("start")),
                (RuntimePhase::Failed, Some("start")),
                (RuntimePhase::Starting, None),
                (RuntimePhase::Replaying, None),
            ] {
                let request = tray_runtime_request(
                    phase,
                    ConnectionMode::SystemProxy,
                    Stamp {
                        config_revision: "42".into(),
                        instance_id: None,
                        epoch: None,
                    },
                    "70637279-6f78-4000-8000-000000000001".into(),
                );
                assert_eq!(
                    request
                        .as_ref()
                        .and_then(|r| r["payload"]["action"].as_str()),
                    expected
                );
                if let Some(request) = request {
                    assert_eq!(request["payload"]["mode"], "system_proxy");
                    assert_eq!(request["expectedRevision"], "42");
                    let typed: Request<RuntimeRequest> = serde_json::from_value(request).unwrap();
                    assert!(typed.validate_envelope(Command::RuntimeSet).is_ok());
                }
            }
        }

        fn stamp() -> Stamp {
            Stamp {
                config_revision: "1".into(),
                instance_id: None,
                epoch: None,
            }
        }

        #[test]
        fn open_data_dir_validates_request_and_hides_path() {
            let called = std::cell::Cell::new(false);
            let path = std::env::current_dir().unwrap().join(".");
            let resolved = std::fs::canonicalize(&path).unwrap();
            let invalid = open_data_dir_with(serde_json::json!({}), stamp(), &path, |_| {
                called.set(true);
                Ok(())
            })
            .unwrap();
            assert_eq!(invalid["error"]["code"], "invalid_input");
            assert!(!called.get());
            let valid = serde_json::json!({
                "apiVersion": 1,
                "requestId": "00000000-0000-4000-8000-000000000001",
                "expectedRevision": null,
                "payload": {}
            });
            let reply = open_data_dir_with(valid.clone(), stamp(), &path, |opened| {
                assert_eq!(opened, resolved);
                called.set(true);
                Ok(())
            })
            .unwrap();
            assert!(called.get());
            assert_eq!(reply["ok"], true);
            assert!(
                !reply
                    .to_string()
                    .contains(&path.to_string_lossy().to_string())
            );
            let failure = open_data_dir_with(valid.clone(), stamp(), &path, |_| {
                Err(std::io::Error::other("fixture-private-path"))
            })
            .unwrap();
            assert_eq!(failure["error"]["code"], "internal_error");
            assert!(!failure.to_string().contains("fixture-private-path"));
            let missing = path.join("fixture-nonexistent-directory");
            let failure = open_data_dir_with(valid, stamp(), &missing, |_| {
                panic!("missing directory must not be opened")
            })
            .unwrap();
            assert_eq!(failure["error"]["code"], "internal_error");
        }

        #[test]
        fn explorer_accepts_canonical_disk_and_unc_paths() {
            assert_eq!(
                explorer_path(std::path::Path::new(r"\\?\C:\fixture\folder")),
                std::path::PathBuf::from(r"C:\fixture\folder")
            );
            assert_eq!(
                explorer_path(std::path::Path::new(r"\\?\UNC\fixture\share\folder")),
                std::path::PathBuf::from(r"\\fixture\share\folder")
            );
        }
    }
}

#[cfg(not(windows))]
fn run_non_windows() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("failed to run pCryoxy");
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    desktop::run();
    #[cfg(not(windows))]
    run_non_windows();
}
