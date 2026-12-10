//! std's interface to the enclave runner. The rest of std talks to the runner
//! only through these functions.

use enclave_runner_client::{Client, Error, IoError};

pub use enclave_runner_client::{Addr, ConnectionInfo};

use crate::fmt::{self, Display, Formatter};
use crate::io;
use crate::os::unix::io::RawFd;
use crate::os::unix::prelude::FromRawFd;
use crate::sys::fd::FileDesc;
use crate::sys::fortanixvme::registry::ConnectionRegistry;

// A wrapper over `enclave_runner_client::Client`. If the runner
// listens on a different port than the default one, we will only
// need to change this function, keeping the rest of the code unchanged.
fn client() -> Client {
    Client::default()
}

/// Opens a TCP connection to `addr` through the runner, and returns the
/// enclave's end of it.
pub fn connect(addr: &str) -> io::Result<FileDesc> {
    let (fd, info) = client().open_proxy_connection(addr).map_err(io_error)?;
    register(fd, info)
}

/// Makes the runner listen on `addr`, and returns the enclave's vsock listener.
pub fn bind(addr: &str) -> io::Result<FileDesc> {
    let (fd, info) = client().bind_socket(addr).map_err(io_error)?;
    register(fd, info)
}

/// Waits for a connection on the listener at `enclave_port`. Returns the local
/// and peer addresses, and the runner's vsock port.
pub fn accept(enclave_port: u32) -> io::Result<(Addr, Addr, u32)> {
    client().accept(enclave_port).map_err(io_error)
}

pub fn close(enclave_port: u32) -> io::Result<()> {
    client().close_connection(enclave_port).map_err(io_error)
}

pub fn args() -> io::Result<Vec<String>> {
    client().args().map_err(io_error)
}

pub fn exit(code: i32) -> ! {
    client().exit(code)
}

/// Takes ownership of the fd in `info` and records `info` in the registry, so
/// the runner is told when the fd is closed.
fn register(fd: RawFd, info: ConnectionInfo) -> io::Result<FileDesc> {
    let fd = unsafe { FileDesc::from_raw_fd(fd) };
    ConnectionRegistry::insert(&fd, info);
    Ok(fd)
}

#[derive(Debug)]
struct ErrorWrapper(Error);

impl crate::error::Error for ErrorWrapper {}

impl Display for ErrorWrapper {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        self.0.fmt(f)
    }
}

fn io_error(err: Error) -> io::Error {
    match err {
        Error::SystemError(errno) => io::Error::from_raw_os_error(errno),
        Error::InvalidInput => io::Error::new(io::ErrorKind::InvalidInput, ErrorWrapper(err)),
        Error::IoError(ref kind) => io::Error::new(io_error_kind(kind), ErrorWrapper(err)),
        _ => io::Error::new(io::ErrorKind::Other, ErrorWrapper(err)),
    }
}

fn io_error_kind(kind: &IoError) -> io::ErrorKind {
    match kind {
        IoError::NotFound => io::ErrorKind::NotFound,
        IoError::PermissionDenied => io::ErrorKind::PermissionDenied,
        IoError::ConnectionRefused => io::ErrorKind::ConnectionRefused,
        IoError::ConnectionReset => io::ErrorKind::ConnectionReset,
        IoError::HostUnreachable => io::ErrorKind::HostUnreachable,
        IoError::NetworkUnreachable => io::ErrorKind::NetworkUnreachable,
        IoError::ConnectionAborted => io::ErrorKind::ConnectionAborted,
        IoError::NotConnected => io::ErrorKind::NotConnected,
        IoError::AddrInUse => io::ErrorKind::AddrInUse,
        IoError::AddrNotAvailable => io::ErrorKind::AddrNotAvailable,
        IoError::NetworkDown => io::ErrorKind::NetworkDown,
        IoError::BrokenPipe => io::ErrorKind::BrokenPipe,
        IoError::AlreadyExists => io::ErrorKind::AlreadyExists,
        IoError::WouldBlock => io::ErrorKind::WouldBlock,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::NotADirectory => io::ErrorKind::NotADirectory,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::IsADirectory => io::ErrorKind::IsADirectory,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::DirectoryNotEmpty => io::ErrorKind::DirectoryNotEmpty,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::ReadOnlyFilesystem => io::ErrorKind::ReadOnlyFilesystem,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::FilesystemLoop => io::ErrorKind::FilesystemLoop,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::StaleNetworkFileHandle => {
            io::ErrorKind::StaleNetworkFileHandle
        }
        IoError::InvalidInput => io::ErrorKind::InvalidInput,
        IoError::InvalidData => io::ErrorKind::InvalidData,
        IoError::TimedOut => io::ErrorKind::TimedOut,
        IoError::WriteZero => io::ErrorKind::WriteZero,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::StorageFull => io::ErrorKind::StorageFull,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::NotSeekable => io::ErrorKind::NotSeekable,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::FilesystemQuotaExceeded => io::ErrorKind::QuotaExceeded,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::FileTooLarge => io::ErrorKind::FileTooLarge,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::ResourceBusy => io::ErrorKind::ResourceBusy,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::ExecutableFileBusy => io::ErrorKind::ExecutableFileBusy,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::Deadlock => io::ErrorKind::Deadlock,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::CrossesDevices => io::ErrorKind::CrossesDevices,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::TooManyLinks => io::ErrorKind::TooManyLinks,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        //fortanix_vme_abi::ErrorKind::FilenameTooLong => io::ErrorKind::FilenameTooLong,
        //#[unstable(feature = "io_error_more", issue = "86442")]
        IoError::ArgumentListTooLong => io::ErrorKind::ArgumentListTooLong,
        IoError::Interrupted => io::ErrorKind::Interrupted,
        IoError::Unsupported => io::ErrorKind::Unsupported,
        IoError::UnexpectedEof => io::ErrorKind::UnexpectedEof,
        IoError::OutOfMemory => io::ErrorKind::OutOfMemory,
        IoError::Other => io::ErrorKind::Other,
        //#[unstable(feature = "io_error_uncategorized", issue = "none")]
        IoError::Uncategorized => io::ErrorKind::Uncategorized,
    }
}