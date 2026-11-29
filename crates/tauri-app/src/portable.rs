//! Portable layout: user data lives in `<exe_dir>/data` and the pinned core
//! in `<exe_dir>/cores/xray/<version>/`, so the whole program directory is
//! self-contained. Legacy installs are migrated by copy, never by move.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const XRAY_CORE_VERSION: &str = "v26.11.9";
const DATA_DIR: &str = "data";
const MIGRATION_STAGING: &str = ".data-migrating";
const POINTER_NAME: &str = "state.pointer.json";

/// Prefers the versioned multi-core layout and falls back to a core placed
/// directly next to the executable (legacy layout and test fixtures).
pub fn core_path(exe_dir: &Path) -> PathBuf {
    let nested = exe_dir
        .join("cores")
        .join("xray")
        .join(XRAY_CORE_VERSION)
        .join("xray.exe");
    if nested.is_file() {
        nested
    } else {
        exe_dir.join("xray.exe")
    }
}

/// Picks the data directory: `<exe_dir>/data` when it can be created and
/// written, otherwise the legacy per-user directory. A legacy directory that
/// already holds state is copied into a fresh portable directory first; if
/// that copy fails the legacy directory keeps being used for this run.
pub fn resolve_data_dir(exe_dir: &Path, legacy: Option<&Path>) -> Option<PathBuf> {
    let portable = exe_dir.join(DATA_DIR);
    if !is_writable_dir(&portable) {
        return legacy.map(Path::to_path_buf);
    }
    if let Some(legacy) = legacy
        && needs_migration(legacy, &portable)
        && migrate(legacy, exe_dir, &portable).is_err()
    {
        return Some(legacy.to_path_buf());
    }
    Some(portable)
}

fn is_writable_dir(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".write-probe-{}", std::process::id()));
    let created = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok();
    let _ = fs::remove_file(&probe);
    created
}

fn needs_migration(legacy: &Path, portable: &Path) -> bool {
    if !legacy.join(POINTER_NAME).is_file() || portable.join(POINTER_NAME).exists() {
        return false;
    }
    let same = match (fs::canonicalize(legacy), fs::canonicalize(portable)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    };
    !same && is_empty_dir(portable)
}

fn is_empty_dir(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

fn migrate(legacy: &Path, exe_dir: &Path, portable: &Path) -> io::Result<()> {
    let staging = exe_dir.join(MIGRATION_STAGING);
    if fs::symlink_metadata(&staging).is_ok() {
        fs::remove_dir_all(&staging)?;
    }
    let result = copy_tree(legacy, &staging)
        .and_then(|()| fs::remove_dir(portable))
        .and_then(|()| fs::rename(&staging, portable));
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
        let _ = fs::create_dir_all(portable);
    }
    result
}

/// Copies regular files and directories only; links and reparse points are
/// skipped so the copy can never escape the legacy directory.
fn copy_tree(source: &Path, target: &Path) -> io::Result<()> {
    fs::create_dir(target)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let kind = fs::symlink_metadata(entry.path())?.file_type();
        let destination = target.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &destination)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), &destination)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "pc15a-ux6-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn core_lookup_prefers_versioned_directory_and_falls_back_to_exe_dir() {
        let root = temp_root("core");
        assert_eq!(core_path(&root), root.join("xray.exe"));
        let nested = root.join("cores").join("xray").join(XRAY_CORE_VERSION);
        fs::create_dir_all(&nested).unwrap();
        assert_eq!(core_path(&root), root.join("xray.exe"));
        fs::write(nested.join("xray.exe"), b"fixture").unwrap();
        assert_eq!(core_path(&root), nested.join("xray.exe"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn portable_directory_wins_over_legacy_and_migrates_by_copy() {
        let root = temp_root("migrate");
        let exe_dir = root.join("app");
        let legacy = root.join("legacy");
        fs::create_dir_all(exe_dir.clone()).unwrap();
        fs::create_dir_all(legacy.join("snapshots")).unwrap();
        fs::write(legacy.join(POINTER_NAME), b"{\"fixture\":1}").unwrap();
        fs::write(legacy.join("snapshots").join("1.snapshot"), b"snap").unwrap();

        let resolved = resolve_data_dir(&exe_dir, Some(&legacy)).unwrap();
        assert_eq!(resolved, exe_dir.join(DATA_DIR));
        assert_eq!(
            fs::read(resolved.join(POINTER_NAME)).unwrap(),
            b"{\"fixture\":1}"
        );
        assert_eq!(
            fs::read(resolved.join("snapshots").join("1.snapshot")).unwrap(),
            b"snap"
        );
        assert!(legacy.join(POINTER_NAME).is_file(), "legacy data is kept");
        assert!(!exe_dir.join(MIGRATION_STAGING).exists());

        // Existing portable state is never overwritten by a later legacy copy.
        fs::write(legacy.join(POINTER_NAME), b"{\"fixture\":2}").unwrap();
        let again = resolve_data_dir(&exe_dir, Some(&legacy)).unwrap();
        assert_eq!(
            fs::read(again.join(POINTER_NAME)).unwrap(),
            b"{\"fixture\":1}"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn fresh_install_uses_empty_portable_directory_without_legacy_state() {
        let root = temp_root("fresh");
        let exe_dir = root.join("app");
        let legacy = root.join("legacy-empty");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&legacy).unwrap();
        let resolved = resolve_data_dir(&exe_dir, Some(&legacy)).unwrap();
        assert_eq!(resolved, exe_dir.join(DATA_DIR));
        assert!(is_empty_dir(&resolved));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unwritable_portable_location_falls_back_to_legacy_directory() {
        let root = temp_root("readonly");
        // A regular file where the executable directory should be makes the
        // portable data directory impossible to create.
        let exe_dir = root.join("not-a-directory");
        fs::write(&exe_dir, b"file").unwrap();
        let legacy = root.join("legacy");
        assert_eq!(resolve_data_dir(&exe_dir, Some(&legacy)), Some(legacy));
        assert_eq!(resolve_data_dir(&exe_dir, None), None);
        fs::remove_dir_all(root).unwrap();
    }
}
