use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Persisted block entry: `(ip, blocked_at_unix_secs, ttl_secs, source)`.
pub type PersistRecord = (String, u64, Option<u64>, String);

pub fn normalize_source(raw: Option<&str>) -> &'static str {
    match raw.map(str::trim) {
        Some("brute-force") => "brute-force",
        Some("rate-limit") => "rate-limit",
        Some("bot-challenge") => "bot-challenge",
        Some("manual") => "manual",
        _ => "manual",
    }
}

pub fn db_path() -> PathBuf {
    std::env::var("LITEHTTPD_FW_DB")
        .unwrap_or_else(|_| "/var/lib/litehttpd/firewall.db".to_string())
        .into()
}

/// Atomically save blocked IPs to `path` with mode 0600.
/// Each entry: (ip, blocked_at_unix_secs, ttl_secs, source).
pub fn save_to_path(path: &Path, entries: &[PersistRecord]) -> std::io::Result<()> {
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

    let mut content = String::new();
    for (ip, ts, ttl, source) in entries {
        let ttl_str = match ttl {
            Some(t) => t.to_string(),
            None => String::new(),
        };
        let src = normalize_source(Some(source.as_str()));
        content.push_str(&format!("{}\t{}\t{}\t{}\n", ip, ts, ttl_str, src));
    }

    let pid = std::process::id();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("firewall.db");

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

/// Save blocked IPs to the configured database path. Returns true on success.
pub fn save(entries: &[PersistRecord]) -> bool {
    let path = db_path();
    if let Err(e) = save_to_path(&path, entries) {
        eprintln!("warn: failed to persist {}: {}", path.display(), e);
        return false;
    }
    true
}

/// Load blocked IPs from a given path. Refuses symlinks and returns Vec of
/// (ip, timestamp_secs, ttl_secs, source). Backward compatible with legacy
/// 2- or 3-column files (defaulting source to "manual").
pub fn load_from_path(path: &Path) -> Vec<PersistRecord> {
    let mut out = Vec::new();
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            eprintln!("warn: refusing to load symlink db {}", path.display());
            return out;
        }
        Ok(meta) if !meta.is_file() => return out,
        Err(_) => return out,
        Ok(_) => {}
    }
    if let Ok(content) = fs::read_to_string(path) {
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
    }
    out
}

/// Load blocked IPs from the configured database path.
pub fn load() -> Vec<PersistRecord> {
    load_from_path(&db_path())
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

        assert!(load_from_path(&link).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
