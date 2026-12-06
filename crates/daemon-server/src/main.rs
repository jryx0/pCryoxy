#[cfg(any(windows, target_os = "linux"))]
mod native {
    use std::ffi::OsStr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use daemon_server::service::{DaemonOptions, report, run_local_with_options};
    use plugin_sdk::public_dto::ErrorCode;
    use runtime_host::HostPaths;

    static STOP: AtomicBool = AtomicBool::new(false);

    #[cfg(target_os = "linux")]
    extern "C" fn signal(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }

    #[cfg(target_os = "linux")]
    fn install_signal_handler() -> Result<(), ErrorCode> {
        // sigaction receives a C-ABI handler that only writes a lock-free atomic.
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = signal as *const () as usize;
            if libc::sigemptyset(&mut action.sa_mask) != 0
                || libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) != 0
                || libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0
            {
                return Err(ErrorCode::InternalError);
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    unsafe extern "system" fn signal(kind: u32) -> i32 {
        use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
        if matches!(kind, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
            STOP.store(true, Ordering::Relaxed);
            1
        } else {
            0
        }
    }

    #[cfg(windows)]
    fn install_signal_handler() -> Result<(), ErrorCode> {
        use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
        // The handler has process lifetime and only writes an atomic.
        if unsafe { SetConsoleCtrlHandler(Some(signal), 1) } == 0 {
            return Err(ErrorCode::InternalError);
        }
        Ok(())
    }

    fn parse_args<I, S>(args: I) -> Result<Option<DaemonOptions>, ErrorCode>
    where
        I: IntoIterator<Item = S>,
        S: Into<std::ffi::OsString>,
    {
        let mut iter = args.into_iter().map(Into::into);
        let Some(first) = iter.next() else {
            return Err(ErrorCode::InvalidInput);
        };
        if first == OsStr::new("--help") && iter.next().is_none() {
            return Ok(None);
        }
        let mut data_dir: Option<PathBuf> = None;
        let mut core_dir: Option<PathBuf> = None;
        let mut current = Some(first);
        while let Some(flag) = current {
            if flag == OsStr::new("--data-dir") {
                if data_dir.is_some() {
                    return Err(ErrorCode::InvalidInput);
                }
                let Some(val) = iter.next() else {
                    return Err(ErrorCode::InvalidInput);
                };
                if val.is_empty() {
                    return Err(ErrorCode::InvalidInput);
                }
                data_dir = Some(PathBuf::from(val));
            } else if flag == OsStr::new("--core-dir") {
                if core_dir.is_some() {
                    return Err(ErrorCode::InvalidInput);
                }
                let Some(val) = iter.next() else {
                    return Err(ErrorCode::InvalidInput);
                };
                if val.is_empty() {
                    return Err(ErrorCode::InvalidInput);
                }
                core_dir = Some(PathBuf::from(val));
            } else {
                return Err(ErrorCode::InvalidInput);
            }
            current = iter.next();
        }
        let Some(root) = data_dir else {
            return Err(ErrorCode::InvalidInput);
        };
        Ok(Some(DaemonOptions {
            paths: HostPaths::new(root),
            core_dir,
            socks_port: None,
            probe_port: None,
            proxy_enabled: None,
        }))
    }

    fn run() -> Result<(), ErrorCode> {
        let Some(options) = parse_args(std::env::args_os().skip(1))? else {
            print!("{}", include_str!("usage.txt"));
            return Ok(());
        };
        install_signal_handler()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ErrorCode::InternalError)?;
        runtime.block_on(run_local_with_options(options, async {
            while !STOP.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }))
    }

    pub fn main() -> std::process::ExitCode {
        match run() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(code) => {
                report(code);
                std::process::ExitCode::FAILURE
            }
        }
    }
}

#[cfg(any(windows, target_os = "linux"))]
fn main() -> std::process::ExitCode {
    native::main()
}

#[cfg(not(any(windows, target_os = "linux")))]
fn main() -> std::process::ExitCode {
    eprintln!("pcryoxy-daemon: unsupported_capability");
    std::process::ExitCode::FAILURE
}
