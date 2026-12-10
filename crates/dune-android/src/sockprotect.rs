//! Unix-socket FD-protect server for upstream engines that run as separate
//! processes (MasterDnsVPN).
//!
//! Wire protocol, matching the upstream Go client
//! (`internal/sockprotect.ProtectFD`): the client connects to our stream
//! socket, sends one SCM_RIGHTS message carrying its upstream socket FD plus
//! a single payload byte `0x01`, then reads one status byte. We call
//! `VpnService.protect(fd)` through the Kotlin `protectFd` helper and reply
//! `0x01` on success, `0x00` on any failure. The client waits for the verdict
//! (5s deadline) before connecting/binding the socket, so a protected verdict
//! guarantees the socket does not re-enter our own TUN.

use dune_domain::DuneError;
use jni::objects::JValue;
use std::{
    io::{self, Write},
    os::fd::{AsRawFd, RawFd},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::Duration,
};

pub const STATUS_PROTECTED: u8 = 0x01;
pub const STATUS_FAILED: u8 = 0x00;
const REQUEST_BYTE: u8 = 0x01;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT: usize = 32;
const MAX_FDS_PER_MESSAGE: usize = 4;
const ACCEPT_POLL: Duration = Duration::from_millis(10);

type ProtectFn = Arc<dyn Fn(i32) -> bool + Send + Sync>;

struct ServerInner {
    stop: AtomicBool,
    active: AtomicUsize,
    protect: ProtectFn,
}

struct ActiveGuard(Arc<ServerInner>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Listening FD-protect server. Owns the accept thread; `stop` (or drop)
/// terminates it and removes the socket file.
pub struct FdProtectServer {
    path: PathBuf,
    inner: Arc<ServerInner>,
    thread: Option<JoinHandle<()>>,
}

impl FdProtectServer {
    /// Start with the production JNI protect implementation.
    pub fn start(path: impl Into<PathBuf>) -> Result<Self, DuneError> {
        Self::start_with_protect(path, Arc::new(protect_fd_jni))
    }

    /// Start at the default socket path inside the app files directory
    /// (`$DUNE_DATA_DIR`, set from Android `Context.getFilesDir()` during
    /// app initialization).
    pub fn start_default() -> Result<Self, DuneError> {
        Self::start(default_socket_path())
    }

    pub fn start_with_protect(
        path: impl Into<PathBuf>,
        protect: ProtectFn,
    ) -> Result<Self, DuneError> {
        let path = path.into();
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(DuneError::InvalidConfig(
                "FD protect socket path must be absolute".into(),
            ));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| DuneError::Engine(error.to_string()))?;
        }
        // Remove a stale socket from a previous process; the files
        // directory is app-private, so replacing it cannot hijack another
        // principal's endpoint.
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(DuneError::Engine(error.to_string())),
        }
        let listener = std::os::unix::net::UnixListener::bind(&path)
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| DuneError::Engine(error.to_string()))?;
        }
        let inner = Arc::new(ServerInner {
            stop: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            protect,
        });
        let thread_inner = Arc::clone(&inner);
        let thread = std::thread::Builder::new()
            .name("dune-fd-protect".into())
            .spawn(move || accept_loop(listener, thread_inner))
            .map_err(|error| DuneError::Engine(error.to_string()))?;
        Ok(Self {
            path,
            inner,
            thread: Some(thread),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_running(&self) -> bool {
        self.thread.is_some()
    }

    pub fn stop(&mut self) -> Result<(), DuneError> {
        self.inner.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| DuneError::Engine("FD protect server thread panicked".into()))?;
        }
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(DuneError::Engine(error.to_string())),
        }
        Ok(())
    }
}

impl Drop for FdProtectServer {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

pub fn socket_path_in(files_dir: &Path) -> PathBuf {
    files_dir.join("masterdnsvpn-protect.sock")
}

pub fn default_socket_path() -> PathBuf {
    socket_path_in(
        &std::env::var_os("DUNE_DATA_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(|| PathBuf::from("/data/user/0/org.dune.client/files")),
    )
}

fn accept_loop(listener: std::os::unix::net::UnixListener, inner: Arc<ServerInner>) {
    let _ = listener.set_nonblocking(true);
    while !inner.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if inner.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT {
                    inner.active.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }
                let handler_inner = Arc::clone(&inner);
                let spawned = std::thread::Builder::new()
                    .name("dune-fd-protect-conn".into())
                    .spawn(move || {
                        let _guard = ActiveGuard(Arc::clone(&handler_inner));
                        handle_connection(stream, &handler_inner);
                    });
                if spawned.is_err() {
                    inner.active.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => std::thread::sleep(ACCEPT_POLL),
        }
    }
}

fn handle_connection(mut stream: std::os::unix::net::UnixStream, inner: &ServerInner) {
    let _ = stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
    let status = match recv_message(stream.as_raw_fd()) {
        Ok((payload, fds)) => {
            let protected =
                payload.first() == Some(&REQUEST_BYTE) && fds.len() == 1 && (inner.protect)(fds[0]);
            for fd in fds {
                close_fd(fd);
            }
            if protected {
                STATUS_PROTECTED
            } else {
                STATUS_FAILED
            }
        }
        Err(_) => STATUS_FAILED,
    };
    let _ = stream.write_all(&[status]);
}

/// Receive one message plus any SCM_RIGHTS descriptors it carries.
/// Returns the payload bytes and the descriptor numbers (ownership passes to
/// the caller, who must close them).
fn recv_message(fd: RawFd) -> io::Result<(Vec<u8>, Vec<RawFd>)> {
    let mut payload = vec![0_u8; 64];
    let mut control = vec![0_u8; control_capacity()];
    let mut attempts = 0;
    loop {
        attempts += 1;
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
            iov_len: payload.len(),
        };
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        header.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
        header.msg_controllen = control.len() as _;
        let received = unsafe { libc::recvmsg(fd, &mut header, 0) };
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted && attempts <= 10 {
                continue;
            }
            return Err(error);
        }
        let payload_len = received as usize;
        payload.truncate(payload_len);
        let truncated = header.msg_flags & libc::MSG_CTRUNC != 0;
        let mut fds = Vec::new();
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&header) };
        while !cmsg.is_null() {
            let level = unsafe { (*cmsg).cmsg_level };
            let kind = unsafe { (*cmsg).cmsg_type };
            let length = unsafe { (*cmsg).cmsg_len } as usize;
            if level == libc::SOL_SOCKET && kind == libc::SCM_RIGHTS {
                let header_len = unsafe { libc::CMSG_LEN(0) } as usize;
                if length >= header_len {
                    let count = (length - header_len) / std::mem::size_of::<libc::c_int>();
                    let data = unsafe { libc::CMSG_DATA(cmsg) }.cast::<libc::c_int>();
                    for index in 0..count {
                        fds.push(unsafe { *data.add(index) });
                    }
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&header, cmsg) };
        }
        if truncated {
            // The sender offered more descriptors than our buffer holds
            // (the kernel closed the excess). Close what did arrive and
            // fail the handshake closed rather than guessing.
            for fd in fds {
                close_fd(fd);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SCM_RIGHTS message truncated",
            ));
        }
        return Ok((payload, fds));
    }
}

fn control_capacity() -> usize {
    unsafe {
        libc::CMSG_SPACE((MAX_FDS_PER_MESSAGE * std::mem::size_of::<libc::c_int>()) as u32) as usize
    }
}

fn close_fd(fd: RawFd) {
    unsafe {
        libc::close(fd);
    }
}

fn protect_fd_jni(fd: i32) -> bool {
    let outcome = (|| -> Result<bool, DuneError> {
        let mut env = crate::jni_env()?;
        let class = crate::vpn_service_class()?;
        let result = env
            .call_static_method(class, "protectFd", "(I)Z", &[JValue::Int(fd)])
            .map_err(crate::jni_error)?;
        if env.exception_check().unwrap_or(false) {
            env.exception_clear().ok();
            return Err(DuneError::Engine("Android VpnService.protect threw".into()));
        }
        result.z().map_err(crate::jni_error)
    })();
    matches!(outcome, Ok(true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::Read,
        os::{
            fd::FromRawFd,
            unix::{fs::PermissionsExt, net::UnixStream},
        },
    };

    /// Client side of the wire protocol, mirroring the Go client's
    /// `WriteMsgUnix`: one payload byte plus one SCM_RIGHTS descriptor.
    fn send_fd(stream: &UnixStream, payload: &[u8], fd_to_send: Option<RawFd>) {
        let mut control_words = vec![0_i32; MAX_FDS_PER_MESSAGE];
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut iov = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
            iov_len: payload.len(),
        };
        header.msg_iov = &mut iov;
        header.msg_iovlen = 1;
        if let Some(fd) = fd_to_send {
            control_words[0] = fd;
            header.msg_control = control_words.as_mut_ptr().cast::<libc::c_void>();
            header.msg_controllen =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as _;
        }
        if let Some(fd) = fd_to_send {
            let cmsg = unsafe { libc::CMSG_FIRSTHDR(&header) };
            assert!(!cmsg.is_null());
            unsafe {
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
                *libc::CMSG_DATA(cmsg).cast::<libc::c_int>() = fd;
            }
        }
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), &header, 0) };
        assert_eq!(sent, payload.len() as isize);
    }

    fn read_status(path: &Path) -> (UnixStream, u8) {
        let stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        (stream, 0)
    }

    #[test]
    fn socket_path_is_inside_the_given_directory() {
        assert_eq!(
            socket_path_in(Path::new("/data/user/0/org.dune.client/files")),
            PathBuf::from("/data/user/0/org.dune.client/files/masterdnsvpn-protect.sock")
        );
        assert!(
            default_socket_path().file_name().unwrap().to_string_lossy()
                == "masterdnsvpn-protect.sock"
        );
        assert!(default_socket_path().is_absolute());
    }

    #[test]
    fn relative_socket_path_is_rejected() {
        assert!(matches!(
            FdProtectServer::start("relative.sock"),
            Err(DuneError::InvalidConfig(_))
        ));
    }

    #[test]
    fn protect_round_trip_matches_upstream_wire_protocol() {
        let directory = tempfile::tempdir().unwrap();
        let socket_path = socket_path_in(directory.path());
        // A real file descriptor to hand over; the server must receive a
        // duplicate referring to the same file, protect-check it, and close
        // only its own copy.
        let target_path = directory.path().join("target.bin");
        std::fs::write(&target_path, b"payload").unwrap();
        let target = std::fs::File::open(&target_path).unwrap();
        let target_ino = {
            use std::os::unix::fs::MetadataExt;
            target.metadata().unwrap().ino()
        };
        let seen_fd = Arc::new(std::sync::Mutex::new(None::<u64>));
        let seen_clone = Arc::clone(&seen_fd);
        let verdict = Arc::new(AtomicBool::new(true));
        let verdict_clone = Arc::clone(&verdict);
        let server = FdProtectServer::start_with_protect(
            &socket_path,
            Arc::new(move |fd| {
                use std::os::unix::fs::MetadataExt;
                let file = unsafe { std::fs::File::from_raw_fd(fd) };
                let ino = file.metadata().unwrap().ino();
                std::mem::forget(file);
                *seen_clone.lock().unwrap() = Some(ino);
                verdict_clone.load(Ordering::SeqCst)
            }),
        )
        .unwrap();
        assert!(server.is_running());
        assert_eq!(
            std::fs::metadata(&socket_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let (mut stream, _) = read_status(&socket_path);
        send_fd(&stream, &[REQUEST_BYTE], Some(target.as_raw_fd()));
        let mut status = [0_u8; 1];
        stream.read_exact(&mut status).unwrap();
        assert_eq!(status[0], STATUS_PROTECTED);
        assert_eq!(*seen_fd.lock().unwrap(), Some(target_ino));
        drop(stream);

        // A refusal verdict is reported as 0x00, matching the Go client,
        // which treats anything but 0x01 as an error.
        verdict.store(false, Ordering::SeqCst);
        let (mut stream, _) = read_status(&socket_path);
        send_fd(&stream, &[REQUEST_BYTE], Some(target.as_raw_fd()));
        let mut status = [0_u8; 1];
        stream.read_exact(&mut status).unwrap();
        assert_eq!(status[0], STATUS_FAILED);
        drop(stream);

        // No descriptor attached: failure status, no hang.
        let (mut stream, _) = read_status(&socket_path);
        send_fd(&stream, &[REQUEST_BYTE], None);
        let mut status = [0_u8; 1];
        stream.read_exact(&mut status).unwrap();
        assert_eq!(status[0], STATUS_FAILED);
        drop(stream);
        drop(target);

        let mut server = server;
        server.stop().unwrap();
        assert!(!server.is_running());
        assert!(!socket_path.exists());
        // Idempotent stop.
        server.stop().unwrap();
    }

    #[test]
    fn start_replaces_stale_socket_file() {
        let directory = tempfile::tempdir().unwrap();
        let socket_path = socket_path_in(directory.path());
        std::fs::write(&socket_path, b"stale").unwrap();
        let server =
            FdProtectServer::start_with_protect(&socket_path, Arc::new(|_| false)).unwrap();
        assert!(socket_path.exists());
        drop(server);
        assert!(!socket_path.exists());
    }
}
