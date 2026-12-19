//! UDS socket directory hardening, secure binding, and SO_PEERCRED authorization.

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use crate::state::DaemonCtx;
#[cfg(unix)]
use crate::sys;

/// Resolve the gid the socket should be group-owned by. Numeric
/// LITEHTTPD_FW_SOCK_GID wins; otherwise look up comma-separated
/// LITEHTTPD_FW_SOCK_GROUP (default "nogroup,nobody") in /etc/group.
pub(crate) fn sock_group_gid() -> Option<u32> {
    if let Ok(g) = std::env::var("LITEHTTPD_FW_SOCK_GID") {
        let trimmed = g.trim();
        if !trimmed.is_empty() {
            match trimmed.parse::<u32>() {
                Ok(gid) => return Some(gid),
                Err(_) => {
                    eprintln!(
                        "warn: invalid LITEHTTPD_FW_SOCK_GID='{}', falling back to group lookup",
                        trimmed
                    );
                }
            }
        }
    }
    let content = std::fs::read_to_string("/etc/group").ok()?;
    let groups: Vec<String> = match std::env::var("LITEHTTPD_FW_SOCK_GROUP") {
        Ok(g) if !g.trim().is_empty() => g
            .split([',', ' '])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => vec!["nogroup".to_string(), "nobody".to_string()],
    };
    for want in &groups {
        for line in content.lines() {
            let cols: Vec<&str> = line.split(':').collect();
            if cols.len() >= 3 && cols[0] == want {
                if let Ok(gid) = cols[2].parse::<u32>() {
                    return Some(gid);
                }
            }
        }
    }
    None
}

pub(crate) fn allowed_peer_uid() -> Option<u32> {
    std::env::var("LITEHTTPD_FW_ALLOWED_UID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
}

/// Ensure the socket parent directory is owned by the daemon's euid (root in
/// production), is not a symlink, and is not group/world writable. Refuses to
/// proceed if an untrusted user can tamper with directory entries (prevents
/// nobody -> root symlink/TOCTOU privilege escalation).
#[cfg(unix)]
pub(crate) fn prepare_secure_sock_dir(dir: &Path, sock_gid: Option<u32>) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let euid = sys::current_euid();

    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing symlink socket directory: {}",
                    dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "socket parent is not a directory: {}",
                    dir.display()
                ));
            }
            if meta.uid() != euid {
                return Err(format!(
                    "unsafe socket directory owner (uid={}, expected {}): {}",
                    meta.uid(),
                    euid,
                    dir.display()
                ));
            }
            let mode = meta.mode() & 0o777;
            if (mode & 0o027) != 0 {
                return Err(format!(
                    "unsafe socket directory mode {:04o} (must not allow group write or other access): {}",
                    mode,
                    dir.display()
                ));
            }
            if euid == 0 {
                if let Some(gid) = sock_gid {
                    if meta.gid() != gid {
                        sys::lchown_path(dir, Some(0), Some(gid)).map_err(|e| {
                            format!("cannot chgrp socket directory {}: {}", dir.display(), e)
                        })?;
                    }
                    if mode != 0o750 {
                        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750))
                            .map_err(|e| {
                                format!("cannot chmod socket directory {}: {}", dir.display(), e)
                            })?;
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::os::unix::fs::DirBuilderExt;
            if let Some(parent) = dir.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        format!("cannot create parent dir {}: {}", parent.display(), err)
                    })?;
                }
            }
            let target_mode = if euid == 0 { 0o750 } else { 0o700 };
            std::fs::DirBuilder::new()
                .mode(target_mode)
                .create(dir)
                .map_err(|err| format!("cannot create socket dir {}: {}", dir.display(), err))?;
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|err| format!("cannot stat socket dir {}: {}", dir.display(), err))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "created socket parent is not a real directory: {}",
                    dir.display()
                ));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(target_mode))
                .map_err(|err| format!("cannot chmod socket dir {}: {}", dir.display(), err))?;
            if euid == 0 {
                if let Some(gid) = sock_gid {
                    sys::lchown_path(dir, Some(0), Some(gid)).map_err(|err| {
                        format!("cannot chgrp socket dir {}: {}", dir.display(), err)
                    })?;
                }
            }
        }
        Err(e) => {
            return Err(format!("cannot stat socket dir {}: {}", dir.display(), e));
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn bind_secure_socket(
    sock_path: &Path,
    sock_gid: Option<u32>,
) -> Result<UnixListener, String> {
    if let Some(dir) = sock_path.parent() {
        if !dir.as_os_str().is_empty() {
            prepare_secure_sock_dir(dir, sock_gid)?;
        }
    }

    // Remove a stale socket entry safely (symlink_metadata does not follow symlinks).
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        if meta.is_dir() {
            return Err(format!(
                "refusing to remove directory at socket path: {}",
                sock_path.display()
            ));
        }
        std::fs::remove_file(sock_path)
            .map_err(|e| format!("cannot remove stale {}: {}", sock_path.display(), e))?;
    }

    // Parent directory is already verified root-owned (or euid-owned) with
    // mode <= 0750 (no group write, no other access), so non-privileged users
    // cannot traverse or tamper with entries. Set 0660 first while root:root,
    // then lchown to worker group to grant worker connect permission atomically.
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("cannot bind {}: {}", sock_path.display(), e))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o660))
            .map_err(|e| format!("cannot chmod {}: {}", sock_path.display(), e))?;
    }

    if sys::current_euid() == 0 {
        if let Some(gid) = sock_gid {
            if let Err(e) = sys::lchown_path(sock_path, Some(0), Some(gid)) {
                eprintln!("warn: cannot chgrp socket to gid {}: {}", gid, e);
            }
        } else {
            eprintln!(
                "warn: LITEHTTPD_FW_SOCK_GROUP not found; socket stays root-owned \
                 (set LITEHTTPD_FW_SOCK_GID if the web worker cannot connect)"
            );
        }
    }

    Ok(listener)
}

#[cfg(target_os = "linux")]
fn peer_in_supplementary_group(pid: i32, expected_uid: u32, want_gid: u32) -> bool {
    if pid <= 0 {
        return false;
    }
    let path = format!("/proc/{}/status", pid);
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let mut uid_matches = false;
    let mut in_group = false;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // /proc/<pid>/status Uid: real effective saved fs — guard against PID reuse
            uid_matches = rest
                .split_whitespace()
                .take(2)
                .filter_map(|tok| tok.parse::<u32>().ok())
                .any(|u| u == expected_uid);
        } else if let Some(rest) = line.strip_prefix("Groups:") {
            in_group = rest
                .split_whitespace()
                .filter_map(|tok| tok.parse::<u32>().ok())
                .any(|g| g == want_gid);
        }
    }
    uid_matches && in_group
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerAuth {
    pub(crate) allowed: bool,
    pub(crate) is_admin: bool,
}

#[cfg(unix)]
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn classify_peer_cred<F>(
    cred: sys::PeerCred,
    euid: u32,
    allowed_uid: Option<u32>,
    allowed_gid: Option<u32>,
    supp_check: F,
) -> PeerAuth
where
    F: FnOnce(i32, u32, u32) -> bool,
{
    if cred.uid == 0 || cred.uid == euid {
        return PeerAuth {
            allowed: true,
            is_admin: true,
        };
    }
    if let Some(uid) = allowed_uid {
        if cred.uid == uid {
            return PeerAuth {
                allowed: true,
                is_admin: false,
            };
        }
    }
    if let Some(gid) = allowed_gid {
        if cred.gid == gid || supp_check(cred.pid, cred.uid, gid) {
            return PeerAuth {
                allowed: true,
                is_admin: false,
            };
        }
    }
    PeerAuth {
        allowed: false,
        is_admin: false,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn peer_auth(stream: &UnixStream, ctx: &DaemonCtx) -> PeerAuth {
    let cred = match sys::peer_cred(stream) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("warn: SO_PEERCRED failed: {}", e);
            return PeerAuth {
                allowed: false,
                is_admin: false,
            };
        }
    };
    let euid = sys::current_euid();
    let auth = classify_peer_cred(
        cred,
        euid,
        ctx.allowed_uid,
        ctx.allowed_gid,
        peer_in_supplementary_group,
    );
    if !auth.allowed {
        eprintln!(
            "warn: rejected unauthorized UDS peer pid={} uid={} gid={}",
            cred.pid, cred.uid, cred.gid
        );
    }
    auth
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn peer_auth(_stream: &UnixStream, _ctx: &DaemonCtx) -> PeerAuth {
    // Fail-closed admin privilege on platforms without Linux SO_PEERCRED.
    PeerAuth {
        allowed: true,
        is_admin: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[cfg(unix)]
    fn is_peer_cred_authorized<F>(
        cred: sys::PeerCred,
        euid: u32,
        allowed_uid: Option<u32>,
        allowed_gid: Option<u32>,
        supp_check: F,
    ) -> bool
    where
        F: FnOnce(i32, u32, u32) -> bool,
    {
        classify_peer_cred(cred, euid, allowed_uid, allowed_gid, supp_check).allowed
    }

    #[test]
    fn prepare_secure_sock_dir_rejects_group_writable_and_symlink() {
        let base = std::env::temp_dir().join(format!("litehttpd-fwdir-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let unsafe_dir = base.join("unsafe");
        std::fs::create_dir(&unsafe_dir).unwrap();
        std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(prepare_secure_sock_dir(&unsafe_dir, None).is_err());

        let safe_dir = base.join("safe");
        std::fs::create_dir(&safe_dir).unwrap();
        std::fs::set_permissions(&safe_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(prepare_secure_sock_dir(&safe_dir, None).is_ok());

        let link_dir = base.join("link");
        std::os::unix::fs::symlink(&safe_dir, &link_dir).unwrap();
        assert!(prepare_secure_sock_dir(&link_dir, None).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn prepare_secure_sock_dir_creates_missing_and_rejects_world_accessible_or_file() {
        let base =
            std::env::temp_dir().join(format!("litehttpd-fwdir-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // Creates a missing leaf directory with safe permissions
        let created = base.join("newdir");
        assert!(prepare_secure_sock_dir(&created, None).is_ok());
        let mode = std::fs::symlink_metadata(&created)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode & 0o027, 0);

        // Rejects world-readable (0755) directory
        let world_dir = base.join("world");
        std::fs::create_dir(&world_dir).unwrap();
        std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare_secure_sock_dir(&world_dir, None).is_err());

        // Rejects non-directory file at parent path
        let reg = base.join("notadir");
        std::fs::write(&reg, b"x").unwrap();
        assert!(prepare_secure_sock_dir(&reg, None).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn peer_cred_authorization_enforces_uid_gid_and_supplementary_groups() {
        let root_cred = sys::PeerCred {
            pid: 10,
            uid: 0,
            gid: 0,
        };
        assert!(is_peer_cred_authorized(
            root_cred,
            1000,
            None,
            None,
            |_, _, _| false
        ));

        let same_euid = sys::PeerCred {
            pid: 11,
            uid: 1000,
            gid: 1000,
        };
        assert!(is_peer_cred_authorized(
            same_euid,
            1000,
            None,
            None,
            |_, _, _| false
        ));

        let worker_uid = sys::PeerCred {
            pid: 12,
            uid: 65534,
            gid: 99,
        };
        assert!(is_peer_cred_authorized(
            worker_uid,
            0,
            Some(65534),
            None,
            |_, _, _| false
        ));
        assert!(!is_peer_cred_authorized(
            worker_uid,
            0,
            Some(1001),
            Some(65534),
            |_, _, _| false
        ));

        // Primary GID match
        let worker_gid = sys::PeerCred {
            pid: 13,
            uid: 65534,
            gid: 65534,
        };
        assert!(is_peer_cred_authorized(
            worker_gid,
            0,
            None,
            Some(65534),
            |_, _, _| false
        ));

        // Supplementary GID match
        assert!(is_peer_cred_authorized(
            worker_uid,
            0,
            None,
            Some(65534),
            |pid, uid, gid| pid == 12 && uid == 65534 && gid == 65534
        ));
    }
}
