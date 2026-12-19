use std::ffi::{c_char, c_void, CString};
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: i32) {
    SIGNAL_STOP.store(true, Ordering::SeqCst);
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerCred {
    pub(crate) pid: i32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

extern "C" {
    fn geteuid() -> u32;
    fn lchown(path: *const c_char, owner: u32, group: u32) -> i32;
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    #[cfg(target_os = "linux")]
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> i32;
}

pub(crate) fn install_shutdown_signals() {
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    const SIG_ERR: usize = usize::MAX;
    unsafe {
        if signal(SIGINT, handle_shutdown_signal) == SIG_ERR {
            eprintln!("warn: failed to install SIGINT shutdown handler");
        }
        if signal(SIGTERM, handle_shutdown_signal) == SIG_ERR {
            eprintln!("warn: failed to install SIGTERM shutdown handler");
        }
    }
}

pub(crate) fn shutdown_requested() -> bool {
    SIGNAL_STOP.load(Ordering::SeqCst)
}

#[cfg(target_os = "linux")]
const SOL_SOCKET: i32 = 1;
#[cfg(target_os = "linux")]
const SO_PEERCRED: i32 = 17;

pub(crate) fn current_euid() -> u32 {
    unsafe { geteuid() }
}

pub(crate) fn lchown_path(path: &Path, uid: Option<u32>, gid: Option<u32>) -> std::io::Result<()> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let u = uid.unwrap_or(u32::MAX);
    let g = gid.unwrap_or(u32::MAX);
    let rc = unsafe { lchown(cpath.as_ptr(), u, g) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn peer_cred(stream: &UnixStream) -> std::io::Result<PeerCred> {
    let mut cred = PeerCred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<PeerCred>() as u32;
    let rc = unsafe {
        getsockopt(
            stream.as_raw_fd(),
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut PeerCred).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 && len == std::mem::size_of::<PeerCred>() as u32 {
        Ok(cred)
    } else {
        Err(std::io::Error::last_os_error())
    }
}
