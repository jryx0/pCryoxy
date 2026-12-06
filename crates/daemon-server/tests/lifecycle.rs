#![cfg(any(windows, target_os = "linux"))]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use daemon_server::WriterGuard;
use runtime_host::HostPaths;

struct Fixture(HostPaths);

impl Fixture {
    fn new(name: &str) -> Self {
        let variable = if cfg!(windows) {
            "LOCALAPPDATA"
        } else {
            "HOME"
        };
        let home = PathBuf::from(std::env::var_os(variable).expect("fixture home directory"));
        let path = home.join(format!(".pcryoxy-pc18-{name}-{}", std::process::id()));
        assert!(!path.exists());
        Self(HostPaths::new(path))
    }

    fn lock(&self) -> WriterGuard {
        WriterGuard::acquire(&self.0).unwrap_or_else(|code| {
            daemon_server::service::report(code);
            panic!("fixture writer lock");
        })
    }

    fn run(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_pcryoxy-daemon"))
            .arg("--data-dir")
            .arg(&self.0.root)
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        #[cfg(windows)]
        if let Ok(marker) = fs::read(self.0.vault.join("key-id")) {
            assert_eq!(marker.len(), 16);
            let id: String = marker.iter().map(|byte| format!("{byte:02x}")).collect();
            let cleanup = Command::new("cmdkey")
                .arg(format!("/delete:pCryoxy/v1/{id}/master"))
                .output()
                .expect("delete this fixture's credential");
            assert!(
                cleanup.status.success(),
                "fixture credential cleanup failed"
            );
        }
        if self.0.root.exists() {
            fs::remove_dir_all(&self.0.root).expect("remove isolated daemon fixture");
        }
    }
}

fn failed_with(output: Output, code: &str) {
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && message.contains(code),
        "{output:?}"
    );
}

#[test]
fn another_process_cannot_take_or_remove_the_writer_lock() {
    let fixture = Fixture::new("lock");
    let guard = fixture.lock();
    failed_with(fixture.run(), "permission_denied");
    assert!(fixture.0.root.join(".writer.lock").is_file());
    drop(guard);
    drop(fixture.lock());
}

#[test]
fn damaged_pointer_and_orphaned_vault_are_never_reinitialized() {
    let fixture = Fixture::new("recovery");
    drop(fixture.lock());
    let pointer = fixture.0.root.join("state.pointer.json");
    let bytes = b"{broken pointer";
    fs::write(&pointer, bytes).unwrap();
    failed_with(fixture.run(), "disk_memory_diverged");
    assert_eq!(fs::read(&pointer).unwrap(), bytes);
    fs::remove_file(&pointer).unwrap();
    fs::create_dir(&fixture.0.vault).unwrap();
    let marker = fixture.0.vault.join("fixture-marker");
    fs::write(&marker, b"orphaned fixture").unwrap();
    failed_with(fixture.run(), "repair_required");
    assert!(!pointer.exists());
    assert_eq!(fs::read(marker).unwrap(), b"orphaned fixture");
}

#[test]
fn recovers_committed_snapshot_and_survives_empty_connections_after_each_rebind() {
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use daemon_server::service::run_local;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    let fixture = Fixture::new("ipc");
    let guard = fixture.lock();
    let endpoint = daemon_server::ipc::LocalIpc::endpoint(&guard);
    drop(guard);
    let pointer = fixture.0.root.join("state.pointer.json");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut committed = None;
        for round in 0..3 {
            let (stop, waiter) = oneshot::channel();
            let paths = fixture.0.clone();
            let early_endpoint = endpoint.clone();
            let daemon = tokio::spawn(async move {
                let result = run_local(paths, async {
                    // The endpoint is bound, but its spawned accept loop has
                    // not been polled yet on this single-thread executor.
                    empty_connection(&early_endpoint).await.unwrap();
                    let _ = waiter.await;
                }).await;
                if let Err(code) = result {
                    daemon_server::service::report(code);
                }
                result
            });
            for _ in 0..8 {
                tokio::time::timeout(Duration::from_secs(5), async {
                    loop {
                        if empty_connection(&endpoint).await.is_ok() { break; }
                        assert!(!daemon.is_finished(), "daemon failed before empty connection");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }).await.unwrap();
                tokio::time::sleep(Duration::from_millis(10)).await;
                assert!(!daemon.is_finished(), "empty connection terminated daemon");
            }
            let mut connection = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Ok(stream) = connect(&endpoint).await { break stream; }
                    assert!(!daemon.is_finished(), "daemon failed before listening");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.unwrap();
            #[cfg(target_os = "linux")]
            {
                assert_eq!(fs::metadata(&endpoint).unwrap().permissions().mode() & 0o777, 0o600);
                assert_eq!(fs::metadata(&fixture.0.root).unwrap().permissions().mode() & 0o777, 0o700);
            }
            for (id, command) in ["app_snapshot", "runtime_restart_core"].into_iter().enumerate() {
                let mut request = json!({
                    "command": command, "request": {
                        "apiVersion": 1, "requestId": format!("00000000-0000-4000-8000-{id:012x}"), "payload": {}
                    }
                });
                if command == "runtime_restart_core" {
                    request["request"]["expectedRevision"] = json!("1");
                }
                let bytes = serde_json::to_vec(&request).unwrap();
                connection.write_u32(bytes.len() as u32).await.unwrap();
                connection.write_all(&bytes).await.unwrap();
                let reply: Value = tokio::time::timeout(Duration::from_secs(5), async {
                    let size = connection.read_u32().await.unwrap();
                    let mut bytes = vec![0; size as usize];
                    connection.read_exact(&mut bytes).await.unwrap();
                    serde_json::from_slice(&bytes).unwrap()
                }).await.unwrap();
                if command == "app_snapshot" {
                    assert_eq!(reply["stamp"]["configRevision"], "1");
                    assert_eq!(reply["value"]["runtime"]["phase"], "stopped");
                    assert_eq!(reply["value"]["runtime"]["supportStatus"], "planned");
                } else {
                    assert_eq!(reply["error"]["code"], "unsupported_capability");
                }
            }
            stop.send(()).unwrap();
            let result = tokio::time::timeout(Duration::from_secs(10), daemon).await.unwrap().unwrap();
            if let Err(code) = result {
                daemon_server::service::report(code);
                panic!("daemon failed to shut down");
            }
            drop(connection);
            #[cfg(target_os = "linux")]
            assert!(!endpoint.exists());
            let bytes = fs::read(&pointer).unwrap();
            assert_eq!(committed.get_or_insert_with(|| bytes.clone()), &bytes);
            if round == 0 {
                fs::write(fixture.0.snapshot_path(2), b"uncommitted snapshot").unwrap();
                fs::write(fixture.0.root.join("state.pointer.pending"), b"incomplete commit").unwrap();
            }
        }
        assert_eq!(fs::read(fixture.0.snapshot_path(2)).unwrap(), b"uncommitted snapshot");
        let mut state: Value = serde_json::from_slice(committed.as_ref().unwrap()).unwrap();
        state["configRevision"] = json!(2);
        let mismatched = serde_json::to_vec(&state).unwrap();
        fs::write(&pointer, &mismatched).unwrap();
        failed_with(fixture.run(), "disk_memory_diverged");
        assert_eq!(fs::read(&pointer).unwrap(), mismatched);
    });
}

#[cfg(target_os = "linux")]
async fn connect(path: &std::path::Path) -> std::io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(path).await
}

#[cfg(windows)]
async fn connect(
    path: &std::path::Path,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    tokio::net::windows::named_pipe::ClientOptions::new().open(path)
}

async fn empty_connection(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(windows)]
    // Unlike Tokio's client, this holds no pending overlapped read that can
    // delay handle closure until the IO completion queue is polled.
    drop(fs::OpenOptions::new().read(true).write(true).open(path)?);
    #[cfg(target_os = "linux")]
    drop(connect(path).await?);
    Ok(())
}

#[test]
fn writer_guard_and_std_try_lock_are_mutually_exclusive() {
    use std::fs::{OpenOptions, TryLockError};

    let fixture = Fixture::new("writer-lock-mutex");
    let guard = fixture.lock();
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.0.root.join(".writer.lock"))
        .expect("open writer lock");
    assert!(matches!(
        lock_file.try_lock(),
        Err(TryLockError::WouldBlock)
    ));
    drop(guard);

    lock_file.try_lock().expect("lock after guard drop");
    assert!(WriterGuard::acquire(&fixture.0).is_err());
    drop(lock_file);
}

#[cfg(windows)]
#[test]
fn rapid_win32_connect_disconnect_stress_recovers_endpoint() {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::time::Duration;

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut c_void,
        ) -> *mut c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    let fixture = Fixture::new("stress-232");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (stop, shutdown) = tokio::sync::oneshot::channel();
        let paths = fixture.0.clone();
        let daemon = tokio::spawn(async move {
            daemon_server::service::run_local(paths, async {
                let _ = shutdown.await;
            })
            .await
        });

        let snap_req = serde_json::json!({
            "apiVersion": 1,
            "requestId": "00000000-0000-4000-8000-000000000001",
            "expectedRevision": null,
            "payload": {}
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let client = loop {
            if let Ok(client) =
                daemon_server::ipc::client::DaemonClient::for_data_root(&fixture.0.root)
                && client
                    .send_command(
                        plugin_sdk::public_dto::Command::AppSnapshot,
                        snap_req.clone(),
                        |_| Box::pin(async { false }),
                    )
                    .await
                    .is_ok()
            {
                break client;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "daemon did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        client.disconnect().await;

        let endpoint = client.endpoint().to_path_buf();
        tokio::task::spawn_blocking(move || {
            let wide: Vec<u16> = endpoint
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            for _ in 0..1000 {
                let handle = unsafe {
                    CreateFileW(
                        wide.as_ptr(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        ptr::null_mut(),
                        OPEN_EXISTING,
                        0,
                        ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    unsafe {
                        CloseHandle(handle);
                    }
                }
                std::thread::yield_now();
            }
        })
        .await
        .unwrap();

        let reply = client
            .send_command(
                plugin_sdk::public_dto::Command::AppSnapshot,
                serde_json::json!({
                    "apiVersion": 1,
                    "requestId": "00000000-0000-4000-8000-000000000002",
                    "expectedRevision": null,
                    "payload": {}
                }),
                |_| Box::pin(async { false }),
            )
            .await
            .ok()
            .expect("daemon client recovers after 1000 immediate drops");
        assert_eq!(reply["ok"], true);
        client.disconnect().await;

        let _ = stop.send(());
        let res = tokio::time::timeout(Duration::from_secs(10), daemon)
            .await
            .unwrap()
            .unwrap();
        assert!(res.is_ok());
    });
}

#[cfg(windows)]
#[test]
fn writer_guard_rejects_untrusted_lock_dacl_hardlink_and_blocks_replace() {
    use plugin_sdk::public_dto::ErrorCode;

    let fixture = Fixture::new("lock-r1");
    let guard = fixture.lock();
    let lock_path = fixture.0.root.join(".writer.lock");
    assert!(
        fs::rename(&lock_path, fixture.0.root.join(".writer.lock.replaced")).is_err(),
        "held .writer.lock must reject rename"
    );
    assert!(
        matches!(
            WriterGuard::acquire(&fixture.0),
            Err(ErrorCode::PermissionDenied)
        ),
        "second writer must be rejected while lock is held"
    );
    drop(guard);

    // Grant Everyone modify access on .writer.lock -> must be rejected.
    let status = Command::new("icacls")
        .arg(&lock_path)
        .args(["/grant", "*S-1-1-0:(M)"])
        .status()
        .unwrap();
    assert!(status.success());
    assert!(matches!(
        WriterGuard::acquire(&fixture.0),
        Err(ErrorCode::PermissionDenied)
    ));
    fs::remove_file(&lock_path).unwrap();

    // Hardlinked .writer.lock -> must be rejected.
    let other = fixture.0.root.join("other-file");
    fs::write(&other, b"").unwrap();
    fs::hard_link(&other, &lock_path).unwrap();
    assert!(matches!(
        WriterGuard::acquire(&fixture.0),
        Err(ErrorCode::PermissionDenied)
    ));
    fs::remove_file(&lock_path).unwrap();
    fs::remove_file(&other).unwrap();
}
