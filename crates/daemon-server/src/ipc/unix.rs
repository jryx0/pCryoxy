use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;

use plugin_sdk::public_dto::ErrorCode;
use tokio::net::{UnixListener, UnixStream};

use crate::WriterGuard;
use crate::contract::{Peer, TransportEvidence};
use crate::storage::current_uid;

pub(super) type Address = PathBuf;
pub(super) type Stream = UnixStream;

pub(super) fn address(writer: &WriterGuard) -> Address {
    writer.paths().root.join("control.sock")
}

pub(super) fn local_peer() -> Result<Peer, ErrorCode> {
    Ok(Peer::Unix(current_uid()))
}

pub(super) fn evidence(stream: &Stream) -> Result<TransportEvidence, ErrorCode> {
    let peer = stream
        .peer_cred()
        .map_err(|_| ErrorCode::PermissionDenied)?;
    Ok(TransportEvidence(Peer::Unix(peer.uid())))
}

pub(super) struct Listener {
    listener: UnixListener,
    address: Address,
    inode: (u64, u64),
}

impl Listener {
    pub(super) async fn bind(address: Address) -> Result<Self, ErrorCode> {
        let parent = address.parent().ok_or(ErrorCode::InvalidInput)?;
        let meta = fs::symlink_metadata(parent).map_err(|_| ErrorCode::PermissionDenied)?;
        if !meta.is_dir() || meta.uid() != current_uid() || meta.mode() & 0o777 != 0o700 {
            return Err(ErrorCode::PermissionDenied);
        }
        match fs::symlink_metadata(&address) {
            Ok(meta) if meta.file_type().is_socket() && meta.uid() == current_uid() => {
                match tokio::time::timeout(super::IO_TIMEOUT, UnixStream::connect(&address)).await {
                    Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(&address).map_err(|_| ErrorCode::PermissionDenied)?;
                    }
                    _ => return Err(ErrorCode::PermissionDenied),
                }
            }
            Ok(_) => return Err(ErrorCode::PermissionDenied),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(ErrorCode::PermissionDenied),
        }
        let listener = UnixListener::bind(&address).map_err(|_| ErrorCode::PermissionDenied)?;
        let meta = fs::symlink_metadata(&address).map_err(|_| ErrorCode::InternalError)?;
        let listener = Self {
            listener,
            address,
            inode: (meta.dev(), meta.ino()),
        };
        if fs::set_permissions(&listener.address, fs::Permissions::from_mode(0o600)).is_err() {
            listener.release()?;
            return Err(ErrorCode::PermissionDenied);
        }
        Ok(listener)
    }

    pub(super) async fn accept(&mut self) -> io::Result<Stream> {
        loop {
            match self.listener.accept().await {
                Ok((stream, _)) => return Ok(stream),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::WouldBlock
                    ) =>
                {
                    tokio::task::yield_now().await
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn release(self) -> Result<(), ErrorCode> {
        let Self {
            listener,
            address,
            inode,
        } = self;
        drop(listener);
        let meta = fs::symlink_metadata(&address).map_err(|_| ErrorCode::InternalError)?;
        if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != inode {
            return Err(ErrorCode::PermissionDenied);
        }
        fs::remove_file(address).map_err(|_| ErrorCode::InternalError)
    }
}
