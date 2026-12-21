use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

pub const MAX_WHITELIST_NOTE_BYTES: usize = 128;
/// Maximum persisted database file size (8 MiB) to prevent OOM DoS on load.
pub const MAX_DB_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Persisted block entry: `(ip, blocked_at_unix_secs, ttl_secs, source)`.
pub type PersistRecord = (String, u64, Option<u64>, String);

/// Persisted dynamic whitelist entry: `(target, added_at_unix_secs, note)`.
pub type WhitelistRecord = (String, u64, String);

/// Strip `\t`, `\r`, `\n`, and all control characters from a whitelist note,
/// and truncate cleanly on a UTF-8 char boundary to at most `MAX_WHITELIST_NOTE_BYTES`.
pub fn sanitize_note(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch == '\t' || ch == '\r' || ch == '\n' || ch.is_control() {
            continue;
        }
        let next_len = out.len() + ch.len_utf8();
        if next_len > MAX_WHITELIST_NOTE_BYTES {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

pub fn normalize_source(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim) {
        Some("brute-force") => "brute-force",
        Some("rate-limit") => "rate-limit",
        Some("bot-challenge") => "bot-challenge",
        Some("ai-policy") => "ai-policy",
        Some("waf") => "waf",
        Some("worker") => "worker",
        Some("manual") => "manual",
        _ => "manual",
    }
}

pub fn db_path() -> PathBuf {
    std::env::var("LITEHTTPD_FW_DB")
        .unwrap_or_else(|_| "/var/lib/litehttpd/firewall.db".to_string())
        .into()
}

pub fn resolve_whitelist_db_path(wl_env: Option<&str>, fw_env: Option<&str>) -> PathBuf {
    if let Some(raw) = wl_env.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(raw);
    }
    match fw_env.map(str::trim).filter(|s| !s.is_empty()) {
        Some(fw_db) => {
            let p = Path::new(fw_db);
            match p.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir.join("whitelist.db"),
                _ => PathBuf::from("whitelist.db"),
            }
        }
        None => PathBuf::from("/var/lib/litehttpd/whitelist.db"),
    }
}

pub fn whitelist_db_path() -> PathBuf {
    let wl_env = std::env::var("LITEHTTPD_FW_WHITELIST_DB").ok();
    let fw_env = std::env::var("LITEHTTPD_FW_DB").ok();
    resolve_whitelist_db_path(wl_env.as_deref(), fw_env.as_deref())
}

fn atomic_write_0600(path: &Path, content: &str, default_base: &str) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write symlink db",
            ));
        }
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            let existed = dir.exists();
            if !existed {
                fs::create_dir_all(dir)?;
            }
            // Only tighten mode on directories we just created or our dedicated
            // state dir — never chmod shared directories like /tmp if overridden.
            #[cfg(unix)]
            if !existed || dir == Path::new("/var/lib/litehttpd") {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
    }

    let pid = std::process::id();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(default_base);

    // Create a unique sibling temp file with O_CREAT|O_EXCL and mode 0600,
    // fsync it, then atomically rename over the target path.
    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..16 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{}.tmp.{}.{}", base, pid, seq));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let tmp_path = tmp_path.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate unique temp file",
        )
    })?;
    let mut file = file.unwrap();

    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    #[cfg(unix)]
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    // Best-effort parent directory fsync so the atomic rename survives power loss.
    if let Ok(dir_fd) = fs::File::open(parent) {
        let _ = dir_fd.sync_all();
    }
    Ok(())
}

/// Atomically save blocked IPs to `path` with mode 0600.
/// Each entry: (ip, blocked_at_unix_secs, ttl_secs, source).
pub fn save_to_path(path: &Path, entries: &[PersistRecord]) -> std::io::Result<()> {
    let mut content = String::new();
    for (ip, ts, ttl, source) in entries {
        let ttl_str = match ttl {
            Some(t) => t.to_string(),
            None => String::new(),
        };
        let src = normalize_source(Some(source.as_str()));
        content.push_str(&format!("{}\t{}\t{}\t{}\n", ip, ts, ttl_str, src));
    }
    atomic_write_0600(path, &content, "firewall.db")
}

/// Atomically save dynamic whitelist entries to `path` with mode 0600.
/// Format: `target\tadded_at\tnote\n`.
pub fn save_whitelist_to_path(path: &Path, entries: &[WhitelistRecord]) -> std::io::Result<()> {
    let mut content = String::new();
    for (target, added_at, note) in entries {
        let clean_note = sanitize_note(note);
        content.push_str(&format!("{}\t{}\t{}\n", target, added_at, clean_note));
    }
    atomic_write_0600(path, &content, "whitelist.db")
}

/// Save blocked IPs to the configured database path. Returns true on success.
pub fn save(entries: &[PersistRecord]) -> bool {
    let path = db_path();
    if let Err(e) = save_to_path(&path, entries) {
        eprintln!("warn: failed to persist {}: {}", path.display(), e);
        return false;
    }
    true
}

fn read_bounded_utf8(path: &Path, max_bytes: u64, label: &str) -> std::io::Result<Option<String>> {
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    const ELOOP: i32 = 62;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(crate::metrics::O_NOFOLLOW | crate::metrics::O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        Err(e) if e.raw_os_error() == Some(ELOOP) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to load symlink {}", label),
            ));
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to load non-regular {}", label),
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds maximum size of {} bytes", label, max_bytes),
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} exceeds maximum size of {} bytes", label, max_bytes),
        ));
    }
    let content = String::from_utf8(buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(content))
}

/// Load blocked IPs from a given path, returning an explicit error on symlinks,
/// non-regular files, invalid UTF-8, or files exceeding `MAX_DB_FILE_BYTES` (8 MiB).
pub fn try_load_from_path(path: &Path) -> std::io::Result<Vec<PersistRecord>> {
    let mut out = Vec::new();
    let content = match read_bounded_utf8(path, MAX_DB_FILE_BYTES, "db")? {
        Some(c) => c,
        None => return Ok(out),
    };
    for line in content.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 2 {
            let ip = parts[0].trim().to_string();
            let ts: u64 = match parts[1].trim().parse() {
                Ok(v) => v,
                Err(_) => {
                    eprintln!(
                        "warn: skipping corrupt timestamp in {}: {}",
                        path.display(),
                        line
                    );
                    continue;
                }
            };
            let ttl: Option<u64> = match parts.get(2).map(|s| s.trim()) {
                None | Some("") => None,
                Some(s) => match s.parse::<u64>() {
                    Ok(v) => Some(v),
                    Err(_) => {
                        eprintln!("warn: skipping corrupt TTL in {}: {}", path.display(), line);
                        continue; // skip corrupt TTL line
                    }
                },
            };
            let source = normalize_source(parts.get(3).copied()).to_string();
            out.push((ip, ts, ttl, source));
        }
    }
    Ok(out)
}

/// Load blocked IPs from a given path. Refuses symlinks and files > 8 MiB, returning
/// Vec of (ip, timestamp_secs, ttl_secs, source). Backward compatible with legacy
/// 2- or 3-column files (defaulting source to "manual").
pub fn load_from_path(path: &Path) -> Vec<PersistRecord> {
    match try_load_from_path(path) {
        Ok(records) => records,
        Err(e) => {
            eprintln!("warn: failed to load db {}: {}", path.display(), e);
            Vec::new()
        }
    }
}

/// Load blocked IPs from the configured database path.
pub fn load() -> Vec<PersistRecord> {
    load_from_path(&db_path())
}

/// Load dynamic whitelist entries from `path`, returning an explicit error on symlinks,
/// non-regular files, invalid UTF-8, or files exceeding `MAX_DB_FILE_BYTES` (8 MiB).
pub fn try_load_whitelist_from_path(path: &Path) -> std::io::Result<Vec<WhitelistRecord>> {
    let mut out = Vec::new();
    let content = match read_bounded_utf8(path, MAX_DB_FILE_BYTES, "whitelist db")? {
        Some(c) => c,
        None => return Ok(out),
    };
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let target = match parts.next() {
            Some(t) => t.trim().to_string(),
            None => continue,
        };
        let added_at: u64 = match parts.next().map(str::trim) {
            Some(s) => match s.parse() {
                Ok(v) => v,
                Err(_) => {
                    eprintln!(
                        "warn: skipping corrupt timestamp in {}: {}",
                        path.display(),
                        line
                    );
                    continue;
                }
            },
            None => {
                eprintln!(
                    "warn: skipping malformed whitelist line in {}: {}",
                    path.display(),
                    line
                );
                continue;
            }
        };
        let note = sanitize_note(parts.next().unwrap_or(""));
        out.push((target, added_at, note));
    }
    Ok(out)
}

/// Load dynamic whitelist entries from `path`. Refuses symlinks, non-regular files,
/// and files > 8 MiB. Format: `target\tadded_at\tnote\n`.
pub fn load_whitelist_from_path(path: &Path) -> Vec<WhitelistRecord> {
    match try_load_whitelist_from_path(path) {
        Ok(records) => records,
        Err(e) => {
            eprintln!(
                "warn: failed to load whitelist db {}: {}",
                path.display(),
                e
            );
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_and_load_roundtrip_with_0600() {
        let dir =
            std::env::temp_dir().join(format!("litehttpd-persist-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let db = dir.join("firewall.db");

        let entries = vec![
            (
                "203.0.113.10".to_string(),
                1700000000,
                Some(300),
                "rate-limit".to_string(),
            ),
            (
                "2001:db8::1".to_string(),
                1700000100,
                None,
                "bot-challenge".to_string(),
            ),
            (
                "203.0.113.0/24".to_string(),
                1700000200,
                Some(3600),
                "manual".to_string(),
            ),
            (
                "2001:db8:abcd::/48".to_string(),
                1700000300,
                None,
                "manual".to_string(),
            ),
        ];
        save_to_path(&db, &entries).expect("save should succeed");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&db).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_from_path(&db);
        assert_eq!(loaded, entries);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_is_backward_compatible_with_legacy_3col_db() {
        let dir =
            std::env::temp_dir().join(format!("litehttpd-persist-legacy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("firewall.db");
        fs::write(
            &db,
            "203.0.113.1\t1700000000\t60\n203.0.113.2\t1700000010\t\n203.0.113.3\t1700000020\t120\tunknown-src\n",
        )
        .unwrap();

        let loaded = load_from_path(&db);
        assert_eq!(
            loaded,
            vec![
                (
                    "203.0.113.1".to_string(),
                    1700000000,
                    Some(60),
                    "manual".to_string()
                ),
                (
                    "203.0.113.2".to_string(),
                    1700000010,
                    None,
                    "manual".to_string()
                ),
                (
                    "203.0.113.3".to_string(),
                    1700000020,
                    Some(120),
                    "manual".to_string()
                ),
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_does_not_chmod_preexisting_parent_dir() {
        let dir =
            std::env::temp_dir().join(format!("litehttpd-persist-perm-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();

        let db = dir.join("firewall.db");
        save_to_path(
            &db,
            &[(
                "203.0.113.1".to_string(),
                1700000000,
                Some(60),
                "brute-force".to_string(),
            )],
        )
        .unwrap();

        #[cfg(unix)]
        {
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o755);
            let db_mode = fs::metadata(&db).unwrap().permissions().mode() & 0o777;
            assert_eq!(db_mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_skips_corrupt_ttl_lines() {
        let dir =
            std::env::temp_dir().join(format!("litehttpd-persist-corrupt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("firewall.db");
        fs::write(
            &db,
            "203.0.113.1\t1700000000\t60\trate-limit\n203.0.113.2\t1700000000\tnotanumber\n203.0.113.3\tbadts\t60\n",
        )
        .unwrap();

        let loaded = load_from_path(&db);
        assert_eq!(
            loaded,
            vec![(
                "203.0.113.1".to_string(),
                1700000000,
                Some(60),
                "rate-limit".to_string()
            )]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_overwrite_leaves_no_temp_files_and_handles_missing_file() {
        let dir = std::env::temp_dir().join(format!(
            "litehttpd-persist-overwrite-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let db = dir.join("firewall.db");

        // Missing file loads cleanly as empty
        assert!(load_from_path(&db).is_empty());

        save_to_path(
            &db,
            &[(
                "203.0.113.1".to_string(),
                1700000000,
                Some(60),
                "manual".to_string(),
            )],
        )
        .unwrap();
        save_to_path(
            &db,
            &[(
                "203.0.113.2".to_string(),
                1700000050,
                None,
                "bot-challenge".to_string(),
            )],
        )
        .unwrap();

        assert_eq!(
            load_from_path(&db),
            vec![(
                "203.0.113.2".to_string(),
                1700000050,
                None,
                "bot-challenge".to_string()
            )]
        );

        // No temporary sibling files should remain in the directory
        let remaining: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["firewall.db".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_symlink_db() {
        let dir =
            std::env::temp_dir().join(format!("litehttpd-persist-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let real = dir.join("real.db");
        fs::write(&real, "203.0.113.1\t1700000000\t60\n").unwrap();
        let link = dir.join("firewall.db");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let err = try_load_from_path(&link).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(load_from_path(&link).is_empty());
        assert!(save_to_path(&link, &[]).is_err());

        // Non-regular special device (/dev/null) is refused without blocking.
        let dev_err = try_load_from_path(Path::new("/dev/null")).unwrap_err();
        assert_eq!(dev_err.kind(), std::io::ErrorKind::InvalidInput);

        // New worker/ai-policy/waf sources round-trip without collapsing to manual.
        let src_db = dir.join("sources.db");
        let records = vec![
            (
                "203.0.113.2".to_string(),
                1700000000,
                Some(60),
                "worker".to_string(),
            ),
            (
                "203.0.113.3".to_string(),
                1700000000,
                Some(60),
                "ai-policy".to_string(),
            ),
            (
                "203.0.113.4".to_string(),
                1700000000,
                Some(60),
                "waf".to_string(),
            ),
        ];
        save_to_path(&src_db, &records).unwrap();
        assert_eq!(load_from_path(&src_db), records);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn whitelist_atomic_save_load_sanitize_and_symlink_guard() {
        let dir =
            std::env::temp_dir().join(format!("litehttpd-wl-persist-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let db = dir.join("whitelist.db");

        // sanitize_note strips tabs/newlines/control chars and truncates on UTF-8 boundary
        assert_eq!(
            resolve_whitelist_db_path(Some("/custom/wl.db"), Some("/other/fw.db")),
            PathBuf::from("/custom/wl.db")
        );
        assert_eq!(
            resolve_whitelist_db_path(None, Some("/var/tmp/fw/firewall.db")),
            PathBuf::from("/var/tmp/fw/whitelist.db")
        );
        assert_eq!(
            resolve_whitelist_db_path(Some("   "), Some("firewall.db")),
            PathBuf::from("whitelist.db")
        );
        assert_eq!(
            resolve_whitelist_db_path(None, None),
            PathBuf::from("/var/lib/litehttpd/whitelist.db")
        );
        assert_eq!(sanitize_note("  office\tvpn\r\n\x07ok  "), "officevpnok");
        let long_ascii = "a".repeat(200);
        assert_eq!(sanitize_note(&long_ascii).len(), MAX_WHITELIST_NOTE_BYTES);
        let long_utf8 = "中".repeat(60); // 180 bytes (3 bytes each)
        let trunc = sanitize_note(&long_utf8);
        assert!(trunc.len() <= MAX_WHITELIST_NOTE_BYTES);
        assert_eq!(trunc.len() % 3, 0);

        let entries = vec![
            (
                "203.0.113.10".to_string(),
                1700000000,
                "office\tvpn\nmain".to_string(),
            ),
            ("198.51.100.0/24".to_string(), 1700000100, "".to_string()),
        ];
        save_whitelist_to_path(&db, &entries).expect("save whitelist should succeed");

        #[cfg(unix)]
        {
            let mode = fs::metadata(&db).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_whitelist_from_path(&db);
        assert_eq!(
            loaded,
            vec![
                (
                    "203.0.113.10".to_string(),
                    1700000000,
                    "officevpnmain".to_string()
                ),
                ("198.51.100.0/24".to_string(), 1700000100, "".to_string()),
            ]
        );

        #[cfg(unix)]
        {
            let link = dir.join("wl_link.db");
            std::os::unix::fs::symlink(&db, &link).unwrap();
            assert!(load_whitelist_from_path(&link).is_empty());
            assert!(save_whitelist_to_path(&link, &entries).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_oversized_db_and_whitelist_files() {
        let dir =
            std::env::temp_dir().join(format!("litehttpd-persist-oversize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let fw_big = dir.join("firewall.db");
        let wl_big = dir.join("whitelist.db");
        let oversized = vec![b'a'; (MAX_DB_FILE_BYTES + 1) as usize];
        fs::write(&fw_big, &oversized).unwrap();
        fs::write(&wl_big, &oversized).unwrap();

        let fw_err = try_load_from_path(&fw_big).unwrap_err();
        assert_eq!(fw_err.kind(), std::io::ErrorKind::InvalidData);
        assert!(fw_err.to_string().contains("maximum size"));
        assert!(load_from_path(&fw_big).is_empty());

        let wl_err = try_load_whitelist_from_path(&wl_big).unwrap_err();
        assert_eq!(wl_err.kind(), std::io::ErrorKind::InvalidData);
        assert!(wl_err.to_string().contains("maximum size"));
        assert!(load_whitelist_from_path(&wl_big).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
