#[cfg(windows)]
mod desktop {
    use std::sync::Arc;

    use plugin_sdk::public_dto::{Command, EVENT_NAME};
    use runtime_host::{
        HostConfig, HostPaths, WindowsMessageBoxConfirmation, WindowsRegistryProxy, open_windows,
    };
    use serde_json::Value;
    use tauri::{AppHandle, Emitter, Manager, State};
    use tokio::sync::Mutex;
    use zeroize::Zeroizing;

    type Host =
        runtime_host::WindowsRuntimeHost<WindowsRegistryProxy, WindowsMessageBoxConfirmation>;

    struct DesktopState {
        host: Arc<Mutex<Host>>,
    }

    macro_rules! public_command {
        ($function:ident, $command:ident) => {
            #[tauri::command]
            async fn $function(
                state: State<'_, DesktopState>,
                request: Value,
            ) -> Result<Value, String> {
                Ok(state
                    .host
                    .lock()
                    .await
                    .dispatch(Command::$command, request)
                    .await)
            }
        };
    }

    public_command!(app_snapshot, AppSnapshot);
    public_command!(nodes_list, NodesList);
    public_command!(import_submit, ImportSubmit);
    public_command!(import_from_file, ImportFromFile);
    public_command!(conflicts_list, ConflictsList);
    public_command!(conflict_resolve, ConflictResolve);
    public_command!(node_credentials_replace, NodeCredentialsReplace);
    public_command!(nodes_remove, NodesRemove);
    public_command!(subscriptions_list, SubscriptionsList);
    public_command!(subscription_settings_set, SubscriptionSettingsSet);
    public_command!(subscription_refresh, SubscriptionRefresh);
    public_command!(groups_list, GroupsList);
    public_command!(group_upsert, GroupUpsert);
    public_command!(group_remove, GroupRemove);
    public_command!(rules_get, RulesGet);
    public_command!(rules_replace, RulesReplace);
    public_command!(health_settings_set, HealthSettingsSet);
    public_command!(probe_start, ProbeStart);
    public_command!(runtime_set, RuntimeSet);
    public_command!(updates_check, UpdatesCheck);
    public_command!(update_apply, UpdateApply);
    public_command!(core_rollback, CoreRollback);
    public_command!(operation_get, OperationGet);
    public_command!(operation_cancel, OperationCancel);
    public_command!(confirmation_open, ConfirmationOpen);
    public_command!(events_open, EventsOpen);
    public_command!(events_close, EventsClose);

    #[tauri::command]
    async fn __pcryoxy_import_stage_file(
        state: State<'_, DesktopState>,
        bytes: Vec<u8>,
    ) -> Result<String, String> {
        state
            .host
            .lock()
            .await
            .stage_import_file(Zeroizing::new(bytes))
            .map_err(|_| "invalid_import_file".to_owned())
    }

    fn emit_and_stop(app: &AppHandle) {
        let Some(state) = app.try_state::<DesktopState>() else {
            return;
        };
        let host = Arc::clone(&state.host);
        tauri::async_runtime::block_on(async move {
            let mut host = host.lock().await;
            let _ = host.stop_public().await;
        });
    }

    fn start_scheduler_loop(app: AppHandle) {
        tauri::async_runtime::spawn(async move {
            let Some(state) = app.try_state::<DesktopState>() else {
                return;
            };
            let host = Arc::clone(&state.host);
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                interval.tick().await;
                let events = {
                    let mut host = host.lock().await;
                    let _ = host.probe_tick().await;
                    host.drain_events()
                };
                for event in events {
                    if let Ok(event) = serde_json::to_value(event) {
                        let _ = app.emit(EVENT_NAME, event);
                    }
                }
            }
        });
    }

    pub fn run() {
        tauri::Builder::default()
            .setup(|app| {
                let data_dir = app
                    .path()
                    .app_local_data_dir()
                    .map_err(|_| "pCryoxy data directory unavailable")?;
                let executable =
                    std::env::current_exe().map_err(|_| "pCryoxy executable path unavailable")?;
                let core = executable
                    .parent()
                    .ok_or("pCryoxy executable has no parent")?
                    .join("xray.exe");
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
                app.manage(DesktopState {
                    host: host.into_shared(),
                });
                start_scheduler_loop(app.handle().clone());
                Ok(())
            })
            .invoke_handler(tauri::generate_handler![
                app_snapshot,
                nodes_list,
                import_submit,
                import_from_file,
                conflicts_list,
                conflict_resolve,
                node_credentials_replace,
                nodes_remove,
                subscriptions_list,
                subscription_settings_set,
                subscription_refresh,
                groups_list,
                group_upsert,
                group_remove,
                rules_get,
                rules_replace,
                health_settings_set,
                probe_start,
                runtime_set,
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
            .build(tauri::generate_context!())
            .expect("failed to build pCryoxy")
            .run(|app, event| {
                if matches!(
                    event,
                    tauri::RunEvent::Exit | tauri::RunEvent::ExitRequested { .. }
                ) {
                    emit_and_stop(app);
                }
            });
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
