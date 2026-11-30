#[cfg(any(windows, target_os = "linux"))]
mod native {
    use std::ffi::OsStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use daemon_server::service::{report, run_local};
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

    fn run() -> Result<(), ErrorCode> {
        let mut args = std::env::args_os().skip(1);
        let Some(flag) = args.next() else {
            return Err(ErrorCode::InvalidInput);
        };
        if flag == OsStr::new("--help") && args.len() == 0 {
            print!("{}", include_str!("usage.txt"));
            return Ok(());
        }
        let paths = match (flag == OsStr::new("--data-dir"), args.next(), args.next()) {
            (true, Some(path), None) if !path.is_empty() => HostPaths::new(path),
            _ => return Err(ErrorCode::InvalidInput),
        };
        install_signal_handler()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ErrorCode::InternalError)?;
        runtime.block_on(run_local(paths, async {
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
