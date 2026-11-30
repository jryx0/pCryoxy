use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use core_updater::geo::GeoLock;
use core_updater::{Error, ErrorCode, Result};

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !(2..=3).contains(&args.len()) {
        return Err(Error(ErrorCode::InvalidInput));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&args[0])
        .map_err(|_| Error(ErrorCode::InvalidInput))?
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error(ErrorCode::InvalidInput))?;
    let lock = GeoLock::from_json(&bytes)?;
    let source = PathBuf::from(&args[1]);
    let cancelled = AtomicBool::new(false);
    lock.verify_directory(&source, &cancelled)?;
    if let Some(destination) = args.get(2) {
        let destination = PathBuf::from(destination);
        if !destination.is_absolute() {
            return Err(Error(ErrorCode::InvalidInput));
        }
        if destination
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Error(ErrorCode::InvalidInput));
        }
        for path in destination.ancestors() {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        if metadata.file_attributes() & 0x400 != 0 {
                            return Err(Error(ErrorCode::PermissionDenied));
                        }
                    }
                    if metadata.file_type().is_symlink() {
                        return Err(Error(ErrorCode::PermissionDenied));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(Error(ErrorCode::PermissionDenied)),
            }
        }
        std::fs::create_dir_all(&destination).map_err(|_| Error(ErrorCode::InternalError))?;
        if std::fs::canonicalize(&source).map_err(|_| Error(ErrorCode::InvalidInput))?
            == std::fs::canonicalize(&destination).map_err(|_| Error(ErrorCode::InvalidInput))?
        {
            return Err(Error(ErrorCode::InvalidInput));
        }
        for asset in &lock.assets {
            let target = destination.join(&asset.unpacked.filename);
            if target.is_symlink() {
                return Err(Error(ErrorCode::PermissionDenied));
            }
            if target.exists() {
                let metadata = std::fs::symlink_metadata(&target)
                    .map_err(|_| Error(ErrorCode::PermissionDenied))?;
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if metadata.file_attributes() & 0x400 != 0 {
                        return Err(Error(ErrorCode::PermissionDenied));
                    }
                }
                if !metadata.is_file() {
                    return Err(Error(ErrorCode::PermissionDenied));
                }
                std::fs::remove_file(&target).map_err(|_| Error(ErrorCode::InternalError))?;
            }
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(|_| Error(ErrorCode::InternalError))?;
            let input = std::fs::File::open(source.join(&asset.unpacked.filename))
                .map_err(|_| Error(ErrorCode::InternalError))?;
            std::io::copy(&mut input.take(asset.unpacked.size + 1), &mut output)
                .map_err(|_| Error(ErrorCode::InternalError))?;
            output
                .sync_all()
                .map_err(|_| Error(ErrorCode::InternalError))?;
        }
        lock.verify_directory(&destination, &cancelled)?;
    }
    println!(
        "Verified Geo base: {} ({} bytes)",
        lock.dataset_id,
        lock.assets.iter().map(|a| a.unpacked.size).sum::<u64>()
    );
    Ok(())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Geo pack validation failed: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
