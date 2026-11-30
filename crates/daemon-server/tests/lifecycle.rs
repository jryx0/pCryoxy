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

#[cfg(target_os = "linux")]
#[test]
fn linux_recovers_committed_snapshot_and_rebinds_after_each_join() {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use daemon_server::service::run_local;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio::sync::oneshot;

    let fixture = Fixture::new("ipc");
    let endpoint = fixture.0.root.join("control.sock");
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
            let daemon = tokio::spawn(async {
                let result = run_local(paths, async { let _ = waiter.await; }).await;
                if let Err(code) = result {
                    daemon_server::service::report(code);
                }
                result
            });
            let mut connection = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Ok(stream) = UnixStream::connect(&endpoint).await { break stream; }
                    assert!(!daemon.is_finished(), "daemon failed before listening");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.unwrap();
            assert_eq!(fs::metadata(&endpoint).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&fixture.0.root).unwrap().permissions().mode() & 0o777, 0o700);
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
