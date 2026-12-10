use enclave_runner_client::{ConnectionInfo};

use crate::collections::HashMap;
use crate::io::{self};
use crate::ops::Deref;
use crate::os::fd::raw::{AsRawFd, RawFd};
use crate::sync::{Arc, OnceLock, RwLock};
use crate::sys::cvt;
use crate::sys::fortanixvme::client;

pub struct ConnectionGuard(ConnectionInfo);

impl Deref for ConnectionGuard {
    type Target = ConnectionInfo;

    fn deref(&self) -> &ConnectionInfo {
        &self.0
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let _ = client::close(self.enclave_port());
    }
}


pub struct ConnectionRegistry;

impl ConnectionRegistry {
    // FIXME: Use the FNV crate for the Fowler–Noll–Vo hash function for better performance (requires upstream changes).
    fn map() -> &'static RwLock<HashMap<RawFd, Arc<ConnectionGuard>>> {
        static CONNECTION_INFO: OnceLock<RwLock<HashMap<RawFd, Arc<ConnectionGuard>>>> =
            OnceLock::new();
        CONNECTION_INFO.get_or_init(|| RwLock::new(HashMap::new()))
    }

    pub fn insert<FD: AsRawFd>(fd: &FD, info: ConnectionInfo) {
        let raw_fd = fd.as_raw_fd();
        let prev = {
            let mut map = Self::map().write().expect("ConnectionInfo RwLock poisoned");
            map.insert(raw_fd, Arc::new(ConnectionGuard(info)))
        };
        Self::drop_stale(raw_fd, prev);
    }

    pub fn remove<FD: AsRawFd>(fd: &FD) {
        let raw_fd = fd.as_raw_fd();
        let mut map = Self::map().write().expect("ConnectionInfo RwLock poisoned");
        let info = map.remove(&raw_fd);
        // Instruct the runner to close the connection nicely, before we close it in the enclave to
        // ensure file descriptors and ports won't be reused before existing references are cleaned
        // up in the runner.
        drop(info);
        unsafe {
            // Now there's no mapping anymore, we can close the actual fd
            // Note that errors are ignored when closing a file descriptor. The
            // reason for this is that if an error occurs we don't actually know if
            // the file descriptor was closed or not, and if we retried (for
            // something like EINTR), we might close another valid file descriptor
            // opened after we closed ours.
            let _ = libc::close(raw_fd);
        }
    }

    pub fn get<FD: AsRawFd>(fd: &FD) -> Option<Arc<ConnectionGuard>> {
        let raw_fd = fd.as_raw_fd();
        Self::map()
            .read()
            .expect("ConnectionInfo RwLock poisoned")
            .get(&raw_fd)
            .cloned()
    }

    pub fn duplicate_fd(fd: RawFd) -> io::Result<RawFd> {
        let (dup, stale) = {
            let mut map = Self::map().write().expect("ConnectionInfo RwLock poisoned");
            let info = map.get(&fd).ok_or(io::Error::from(io::ErrorKind::InvalidData))?.clone();
            let dup = cvt(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) })?;
            assert!(dup != fd);
            (dup, map.insert(dup, info))
        };
        Self::drop_stale(fd, stale);
        Ok(dup)
    }

    /// Handles an entry that `insert` or `duplicate_fd` replaced: the registry
    /// already had an entry for an fd number the kernel just handed out again.
    /// This happens when an fd is closed without going through std (e.g.
    /// `into_raw_fd` followed by `libc::close`), so `remove` never ran.
    /// 
    /// TODO [RTE-1411] It may be possible that the stale vsock port is reused
    /// on another connection. If so, the runner's entry for it now belongs to
    /// the new connection, and sending `Close` would remove it instead. This is
    /// unlikely: vsock ports are 32-bit and the enclave picks them at random in
    /// 1024..=u32::MAX (vsock's `random_port`), so the odds are ~1 in 4
    /// billion.
    fn drop_stale(raw_fd: RawFd, stale: Option<Arc<ConnectionGuard>>) {
        if let Some(stale) = stale {
            rtprintpanic!(
                "warning: stale connection info for fd {raw_fd}: the fd was closed without \
                 going through std (e.g. `into_raw_fd` followed by `libc::close`); closing \
                 the old runner connection\n"
            );
            // Tells the runner to close the old connection, unless another fd
            // created by `duplicate_fd` still shares this guard.
            drop(stale);
        }
    }
}
