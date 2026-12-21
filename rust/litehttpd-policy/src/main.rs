//! Offline Ed25519 `.htaccess` policy signing, verification, and manifest CLI
//! for LiteHTTPD (`litehttpd-policy`).
//!
//! Pure `std` only (zero external crates), MSRV Rust 1.75.0 (`edition = "2021"`).
//!
//! Subcommands:
//!   keygen            Generate a new Ed25519 signing keypair (0600 atomic private key)
//!   sign              Sign one `.htaccess` file (or a directory tree with `--recursive`)
//!   verify            Verify `.htaccess` + `.sig` against a keyring (and optional manifest)
//!   manifest-gen      Generate a read-only `policy-manifest.txt` from signed files
//!   inspect           Display parsed fields of an `LHTSIG-V1` signature file
//!   bot-keygen        Generate an RFC 9421 Web Bot Auth Ed25519 signing keypair
//!   bot-sign          Generate RFC 9421 Signature / Signature-Input test headers
//!   bot-verify-bundle Validate a compiled `verified-bots.conf` trust bundle
//!   vault-touch-stamp Safely touch `<lsws-root>/conf/worker_vault.conf.stamp` (O_NOFOLLOW/futimens)
//!
//! Exit codes:
//!   0  - Success
//!   1  - CLI usage, I/O, or safety refusal error
//!   2  - Cryptographic verification or manifest enforcement failure

use std::env;
#[cfg(unix)]
use std::ffi::{c_char, c_int, c_uint, c_void, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use litehttpd_core::b64::{decode_strict, encode_base64url_unpadded, encode_standard};
use litehttpd_core::ed25519;
use litehttpd_core::policysig::{
    self, is_valid_ident, normalize_scope, LHT_POLICY_DOMAIN_MAX, LHT_POLICY_KID_MAX,
    LHT_POLICY_MAX_CLOCK_SKEW_SEC, LHT_PSIG_OK,
};
use litehttpd_core::webbotauth::{
    self, BotSignRequest, VerifiedBotBundle, LHT_VB_MAX_BUNDLE_BYTES,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_WALK_DEPTH: usize = 64;
const MAX_HTACCESS_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_NOFOLLOW: i32 = 0o100_000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NOFOLLOW: i32 = 0o400_000;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NONBLOCK: i32 = 0o4_000;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_NONBLOCK: i32 = 0x0004;

// Linux arch allowlist is intentionally fail-closed so uncalibrated architectures
// fail at compile time rather than passing wrong kernel fcntl bitmasks.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const O_DIRECTORY: i32 = 0o40_000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_DIRECTORY: i32 = 0o200_000;

#[cfg(target_os = "macos")]
const O_DIRECTORY: i32 = 0x0010_0000;

#[cfg(target_os = "freebsd")]
const O_DIRECTORY: i32 = 0x0002_0000;

#[cfg(target_os = "linux")]
const O_RDONLY: i32 = 0;
#[cfg(target_os = "linux")]
const O_WRONLY: i32 = 1;
#[cfg(target_os = "linux")]
const O_CREAT: i32 = 0o100;
#[cfg(target_os = "linux")]
const O_CLOEXEC: i32 = 0o2_000_000;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_RDONLY: i32 = 0;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_WRONLY: i32 = 1;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_CREAT: i32 = 0x0200;

#[cfg(target_os = "macos")]
const O_CLOEXEC: i32 = 0x0100_0000;

#[cfg(target_os = "freebsd")]
const O_CLOEXEC: i32 = 0x0010_0000;

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))
))]
compile_error!("unsupported Unix target for calibrated O_NOFOLLOW/O_DIRECTORY/O_CLOEXEC constants");

#[cfg(unix)]
extern "C" {
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
    fn futimens(fd: c_int, times: *const c_void) -> c_int;
    fn geteuid() -> c_uint;
}

fn print_usage() {
    eprintln!(
        "litehttpd-policy {VERSION}\n\n\
         Offline Ed25519 .htaccess policy integrity & Web Bot Auth CLI for LiteHTTPD.\n\n\
         Usage:\n\
         \x20 litehttpd-policy keygen --kid <id> --private-out <key> [--public-out <pub>] [--force]\n\
         \x20 litehttpd-policy sign --key <key> --root <walk-root> [--domain <dom>] [--version <N>]\n\
         \x20                       [--expires <ts|+Nd|+Nh>] [--access-filename <name>] [--recursive] <path>\n\
         \x20 litehttpd-policy verify --keyring <ring> --root <walk-root> [--domain <dom>]\n\
         \x20                         [--manifest <file>] [--sig <sig>] [--now <ts>] [--clock-skew <sec>] <file>\n\
         \x20 litehttpd-policy manifest-gen --root <walk-root> [--domain <dom>] [--access-filename <name>] [--out <file>]\n\
         \x20 litehttpd-policy inspect <sig-file>\n\
         \x20 litehttpd-policy bot-keygen --kid <id> --bot <bot-id> --private-out <key> [--public-out <conf>] [--force]\n\
         \x20 litehttpd-policy bot-sign --key <key> [--kid <id>] --authority <host> [--scheme https|http]\n\
         \x20                           [--method GET|HEAD] [--uri </path?q>] [--signature-agent <val>]\n\
         \x20                           [--agent-dict] [--authority-only] [--created <ts>] [--expires <ts|+Ns|+Nh>]\n\
         \x20                           [--nonce <str>] [--label <sig1>]\n\
         \x20 litehttpd-policy bot-verify-bundle <verified-bots.conf>\n\
         \x20 litehttpd-policy vault-touch-stamp [--lsws-root] <lsws-root>\n\
         \x20 litehttpd-policy -V | --version\n"
    );
}

fn now_unix_secs() -> Result<i64, String> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is before UNIX_EPOCH".to_string())?;
    Ok(dur.as_secs() as i64)
}

fn read_urandom(buf: &mut [u8]) -> Result<(), String> {
    let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
    f.read_exact(buf)
        .map_err(|e| format!("read /dev/urandom: {e}"))
}

fn read_regular_nofollow_ex(
    path: &Path,
    max_bytes: u64,
    reject_mode_mask: u32,
) -> Result<Vec<u8>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta_before = f
        .metadata()
        .map_err(|e| format!("fstat {}: {e}", path.display()))?;
    if !meta_before.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    #[cfg(unix)]
    if reject_mode_mask != 0 && (meta_before.mode() & reject_mode_mask) != 0 {
        return Err(format!(
            "{}: insecure private key permissions {:04o} (must not be group/world accessible; run chmod 600)",
            path.display(),
            meta_before.mode() & 0o7777
        ));
    }
    #[cfg(not(unix))]
    let _ = reject_mode_mask;
    if meta_before.len() > max_bytes {
        return Err(format!(
            "{}: file size {} exceeds limit {}",
            path.display(),
            meta_before.len(),
            max_bytes
        ));
    }
    let cap = usize::try_from(meta_before.len())
        .map_err(|_| format!("{}: file size overflows usize", path.display()))?;
    let mut data = Vec::with_capacity(cap.min(65_536));
    (&mut f)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if data.len() as u64 > max_bytes {
        return Err(format!("{}: grew past limit during read", path.display()));
    }
    let meta_after = f
        .metadata()
        .map_err(|e| format!("fstat post-read {}: {e}", path.display()))?;
    if !meta_after.file_type().is_file() || data.len() as u64 != meta_before.len() {
        return Err(format!(
            "{}: file changed concurrently during read",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        let same_snapshot = meta_after.dev() == meta_before.dev()
            && meta_after.ino() == meta_before.ino()
            && meta_after.len() == meta_before.len()
            && meta_after.mtime() == meta_before.mtime()
            && meta_after.mtime_nsec() == meta_before.mtime_nsec()
            && meta_after.ctime() == meta_before.ctime()
            && meta_after.ctime_nsec() == meta_before.ctime_nsec();
        if !same_snapshot {
            return Err(format!(
                "{}: file changed concurrently during read",
                path.display()
            ));
        }
    }
    Ok(data)
}

fn read_regular_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    read_regular_nofollow_ex(path, max_bytes, 0)
}

/// Atomically write `content` to `dest` via a unique same-directory temp file
/// created with `O_CREAT | O_EXCL | O_NOFOLLOW` and `mode`.
/// Never follows an existing symlink at `dest`; refuses to overwrite existing
/// files unless `force == true`.
fn write_atomic_safe(dest: &Path, content: &[u8], mode: u32, force: bool) -> Result<(), String> {
    // Refuse symlink or non-regular target even when --force is set.
    match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "{}: refusing to overwrite symlink or non-regular file",
                    dest.display()
                ));
            }
            if !force {
                return Err(format!(
                    "{}: already exists (pass --force to replace)",
                    dest.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("lstat {}: {e}", dest.display())),
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: invalid destination filename", dest.display()))?;

    let mut rand_tag = [0u8; 8];
    read_urandom(&mut rand_tag)?;
    let mut hex_tag = String::with_capacity(16);
    for b in &rand_tag {
        hex_tag.push_str(&format!("{b:02x}"));
    }
    let tmp_path = parent.join(format!(".{fname}.tmp.{}.{hex_tag}", process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(mode).custom_flags(O_NOFOLLOW);

    let write_res = (|| -> Result<(), String> {
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        f.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| format!("fchmod {}: {e}", tmp_path.display()))?;
        f.write_all(content)
            .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if force {
        if let Err(e) = fs::rename(&tmp_path, dest) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("rename to {}: {e}", dest.display()));
        }
    } else {
        // Hard-link avoids TOCTOU overwrite when !force.
        if let Err(e) = fs::hard_link(&tmp_path, dest) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("link to {}: {e}", dest.display()));
        }
        let _ = fs::remove_file(&tmp_path);
    }
    Ok(())
}

struct PrivateKey {
    kid: String,
    seed: [u8; 32],
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        ed25519::zeroize_bytes(&mut self.seed);
    }
}

fn load_private_key_ex(path: &Path, allow_long_kid: bool) -> Result<PrivateKey, String> {
    let mut raw = read_regular_nofollow_ex(path, 4096, 0o077)?;
    let res = (|| -> Result<PrivateKey, String> {
        let text = core::str::from_utf8(&raw)
            .map_err(|_| format!("{}: non-UTF-8 key file", path.display()))?;
        let mut lines = text.split('\n');
        let hdr = lines
            .next()
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .unwrap_or("");
        if hdr != "LHTKEY-V1" {
            return Err(format!(
                "{}: invalid private key header (expected LHTKEY-V1)",
                path.display()
            ));
        }
        let mut kid: Option<String> = None;
        let mut alg_ok = false;
        let mut seed_arr: Option<[u8; 32]> = None;

        for raw_line in lines {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let eq = line
                .find('=')
                .ok_or_else(|| format!("{}: malformed key line", path.display()))?;
            let k = &line[..eq];
            let v = &line[eq + 1..];
            match k {
                "kid" => {
                    let ok_kid = if allow_long_kid {
                        !v.is_empty()
                            && v.len() <= 128
                            && v.bytes()
                                .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
                    } else {
                        is_valid_ident(v, LHT_POLICY_KID_MAX)
                    };
                    if kid.is_some() || !ok_kid {
                        return Err(format!("{}: invalid or duplicate kid", path.display()));
                    }
                    kid = Some(v.to_string());
                }
                "alg" => {
                    if alg_ok || v != "ed25519" {
                        return Err(format!("{}: unsupported alg", path.display()));
                    }
                    alg_ok = true;
                }
                "seed" => {
                    if seed_arr.is_some() {
                        return Err(format!("{}: duplicate seed", path.display()));
                    }
                    let mut dec = decode_strict(v.as_bytes())
                        .map_err(|_| format!("{}: invalid seed base64", path.display()))?;
                    if dec.len() != 32 {
                        ed25519::zeroize_bytes(&mut dec);
                        return Err(format!("{}: seed must be 32 bytes", path.display()));
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&dec);
                    ed25519::zeroize_bytes(&mut dec);
                    seed_arr = Some(arr);
                }
                _ => return Err(format!("{}: unknown field '{k}'", path.display())),
            }
        }
        if !alg_ok {
            return Err(format!("{}: missing alg=ed25519", path.display()));
        }
        Ok(PrivateKey {
            kid: kid.ok_or_else(|| format!("{}: missing kid", path.display()))?,
            seed: seed_arr.ok_or_else(|| format!("{}: missing seed", path.display()))?,
        })
    })();
    ed25519::zeroize_bytes(&mut raw);
    res
}

fn load_private_key(path: &Path) -> Result<PrivateKey, String> {
    load_private_key_ex(path, false)
}

fn parse_expires_arg(arg: &str) -> Result<i64, String> {
    if arg == "0" {
        return Ok(0);
    }
    if let Some(rest) = arg.strip_prefix('+') {
        if rest.len() < 2 {
            return Err(format!("invalid relative expires: {arg}"));
        }
        let unit = rest.as_bytes()[rest.len() - 1];
        let num_str = &rest[..rest.len() - 1];
        let num: i64 = num_str
            .parse()
            .map_err(|_| format!("invalid relative expires number: {arg}"))?;
        if num <= 0 {
            return Err(format!("relative expires must be > 0: {arg}"));
        }
        let mult: i64 = match unit {
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86400,
            _ => {
                return Err(format!(
                    "invalid relative expires unit (use s/m/h/d): {arg}"
                ))
            }
        };
        let now = now_unix_secs()?;
        return now
            .checked_add(
                num.checked_mul(mult)
                    .ok_or_else(|| "expires overflow".to_string())?,
            )
            .ok_or_else(|| "expires overflow".to_string());
    }
    let ts: i64 = arg
        .parse()
        .map_err(|_| format!("invalid unix timestamp: {arg}"))?;
    if ts < 0 {
        return Err("expires timestamp must be >= 0".to_string());
    }
    Ok(ts)
}

fn compute_scope(root: &Path, target: &Path) -> Result<String, String> {
    let real_root = fs::canonicalize(root)
        .map_err(|e| format!("canonicalize --root {}: {e}", root.display()))?;
    let real_target = fs::canonicalize(target)
        .map_err(|e| format!("canonicalize target {}: {e}", target.display()))?;
    let rel = real_target.strip_prefix(&real_root).map_err(|_| {
        format!(
            "target {} is not inside --root {}",
            real_target.display(),
            real_root.display()
        )
    })?;
    let rel_str = rel
        .to_str()
        .ok_or_else(|| "non-UTF-8 relative path".to_string())?;
    normalize_scope(rel_str).map_err(|e| format!("invalid scope '{rel_str}': {e}"))
}

fn sig_path_for(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".sig");
    PathBuf::from(os)
}

fn cmd_keygen(args: &[String]) -> i32 {
    let mut kid: Option<String> = None;
    let mut priv_out: Option<PathBuf> = None;
    let mut pub_out: Option<PathBuf> = None;
    let mut force = false;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--kid" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --kid requires a value");
                    return 1;
                }
                kid = Some(args[i].clone());
            }
            "--private-out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --private-out requires a path");
                    return 1;
                }
                priv_out = Some(PathBuf::from(&args[i]));
            }
            "--public-out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --public-out requires a path");
                    return 1;
                }
                pub_out = Some(PathBuf::from(&args[i]));
            }
            "--force" => force = true,
            other => {
                eprintln!("error: unknown option '{other}'");
                return 1;
            }
        }
        i += 1;
    }

    let kid = match kid {
        Some(k) if is_valid_ident(&k, LHT_POLICY_KID_MAX) => k,
        _ => {
            eprintln!("error: valid --kid (1..=32 [A-Za-z0-9._-]) is required");
            return 1;
        }
    };
    let priv_path = match priv_out {
        Some(p) => p,
        None => {
            eprintln!("error: --private-out is required");
            return 1;
        }
    };

    let mut seed = [0u8; 32];
    if let Err(e) = read_urandom(&mut seed) {
        eprintln!("error: {e}");
        return 1;
    }
    let pk = ed25519::pubkey_from_seed(&seed);
    let mut seed_b64 = encode_standard(&seed);
    let mut priv_content = format!("LHTKEY-V1\nkid={kid}\nalg=ed25519\nseed={seed_b64}\n");
    let pub_line = format!("{kid}=ed25519:{}\n", encode_standard(&pk));

    let write_priv_res = write_atomic_safe(&priv_path, priv_content.as_bytes(), 0o600, force);

    ed25519::zeroize_bytes(&mut seed);
    unsafe {
        ed25519::zeroize_bytes(seed_b64.as_bytes_mut());
        ed25519::zeroize_bytes(priv_content.as_bytes_mut());
    }

    if let Err(e) = write_priv_res {
        eprintln!("error: {e}");
        return 1;
    }

    if let Some(pub_path) = pub_out {
        if let Err(e) = write_atomic_safe(&pub_path, pub_line.as_bytes(), 0o644, force) {
            eprintln!("error: {e}");
            return 1;
        }
    }
    print!("{pub_line}");
    0
}

fn collect_targets_recursive(
    dir: &Path,
    access_filename: &str,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if depth > MAX_WALK_DEPTH {
        return Err(format!("directory nesting exceeds {MAX_WALK_DEPTH}"));
    }
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("read_dir entry: {e}"))?;
        entries.push(entry.path());
    }
    entries.sort();
    for p in entries {
        let meta = fs::symlink_metadata(&p).map_err(|e| format!("lstat {}: {e}", p.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_targets_recursive(&p, access_filename, depth + 1, out)?;
        } else if meta.file_type().is_file()
            && p.file_name().and_then(|n| n.to_str()) == Some(access_filename)
        {
            out.push(p);
        }
    }
    Ok(())
}

fn cmd_sign(args: &[String]) -> i32 {
    let mut key_path: Option<PathBuf> = None;
    let mut root_path: Option<PathBuf> = None;
    let mut domain = "default".to_string();
    let mut version: u64 = 1;
    let mut expires: i64 = 0;
    let mut access_filename = ".htaccess".to_string();
    let mut recursive = false;
    let mut out_path: Option<PathBuf> = None;
    let mut target: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --key requires a path");
                    return 1;
                }
                key_path = Some(PathBuf::from(&args[i]));
            }
            "--root" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --root requires a path");
                    return 1;
                }
                root_path = Some(PathBuf::from(&args[i]));
            }
            "--domain" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --domain requires a value");
                    return 1;
                }
                domain = args[i].clone();
            }
            "--version" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --version requires an integer >= 1");
                    return 1;
                }
                version = match args[i].parse::<u64>() {
                    Ok(v) if v >= 1 => v,
                    _ => {
                        eprintln!("error: --version must be an integer >= 1");
                        return 1;
                    }
                };
            }
            "--expires" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --expires requires a timestamp or +Nd/+Nh");
                    return 1;
                }
                expires = match parse_expires_arg(&args[i]) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return 1;
                    }
                };
            }
            "--access-filename" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --access-filename requires a value");
                    return 1;
                }
                access_filename = args[i].clone();
            }
            "--out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --out requires a path");
                    return 1;
                }
                out_path = Some(PathBuf::from(&args[i]));
            }
            "--recursive" => recursive = true,
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option '{arg}'");
                return 1;
            }
            positional => {
                if target.is_some() {
                    eprintln!("error: unexpected extra argument '{positional}'");
                    return 1;
                }
                target = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    if !is_valid_ident(&domain, LHT_POLICY_DOMAIN_MAX) {
        eprintln!("error: invalid --domain");
        return 1;
    }
    let key_path = match key_path {
        Some(p) => p,
        None => {
            eprintln!("error: --key is required");
            return 1;
        }
    };
    let root_path = match root_path {
        Some(p) => p,
        None => {
            eprintln!("error: --root is required (scope binding)");
            return 1;
        }
    };
    let target = match target {
        Some(p) => p,
        None => {
            eprintln!("error: target file or directory is required");
            return 1;
        }
    };
    if recursive && out_path.is_some() {
        eprintln!("error: --out cannot be combined with --recursive");
        return 1;
    }

    let priv_key = match load_private_key(&key_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };

    let targets: Vec<PathBuf> = if recursive {
        let mut found = Vec::new();
        if let Err(e) = collect_targets_recursive(&target, &access_filename, 0, &mut found) {
            eprintln!("error: {e}");
            return 1;
        }
        found
    } else {
        vec![target]
    };

    for file_path in targets {
        let scope = match compute_scope(&root_path, &file_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        let bytes = match read_regular_nofollow(&file_path, MAX_HTACCESS_BYTES) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        let sig_txt = match policysig::sign_bundle(
            &priv_key.seed,
            &domain,
            &scope,
            version,
            &priv_key.kid,
            expires,
            &bytes,
        ) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: sign {}: {e}", file_path.display());
                return 1;
            }
        };
        let dest = out_path.clone().unwrap_or_else(|| sig_path_for(&file_path));
        if let Err(e) = write_atomic_safe(&dest, sig_txt.as_bytes(), 0o644, true) {
            eprintln!("error: {e}");
            return 1;
        }
        println!(
            "signed {} -> {} (domain={} scope={} version={} kid={})",
            file_path.display(),
            dest.display(),
            domain,
            scope,
            version,
            priv_key.kid
        );
    }
    0
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut keyring_path: Option<PathBuf> = None;
    let mut root_path: Option<PathBuf> = None;
    let mut manifest_path: Option<PathBuf> = None;
    let mut sig_override: Option<PathBuf> = None;
    let mut domain = "default".to_string();
    let mut now_override: Option<i64> = None;
    let mut clock_skew: i64 = 0;
    let mut target: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--keyring" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --keyring requires a path");
                    return 1;
                }
                keyring_path = Some(PathBuf::from(&args[i]));
            }
            "--root" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --root requires a path");
                    return 1;
                }
                root_path = Some(PathBuf::from(&args[i]));
            }
            "--manifest" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --manifest requires a path");
                    return 1;
                }
                manifest_path = Some(PathBuf::from(&args[i]));
            }
            "--sig" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --sig requires a path");
                    return 1;
                }
                sig_override = Some(PathBuf::from(&args[i]));
            }
            "--domain" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --domain requires a value");
                    return 1;
                }
                domain = args[i].clone();
            }
            "--now" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --now requires a unix timestamp");
                    return 1;
                }
                now_override = match args[i].parse::<i64>() {
                    Ok(v) if v >= 0 => Some(v),
                    _ => {
                        eprintln!("error: invalid --now timestamp");
                        return 1;
                    }
                };
            }
            "--clock-skew" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --clock-skew requires seconds");
                    return 1;
                }
                clock_skew = match args[i].parse::<i64>() {
                    Ok(v) if (0..=LHT_POLICY_MAX_CLOCK_SKEW_SEC).contains(&v) => v,
                    _ => {
                        eprintln!(
                            "error: --clock-skew must be 0..={LHT_POLICY_MAX_CLOCK_SKEW_SEC}"
                        );
                        return 1;
                    }
                };
            }
            arg if arg.starts_with('-') => {
                eprintln!("error: unknown option '{arg}'");
                return 1;
            }
            positional => {
                if target.is_some() {
                    eprintln!("error: unexpected extra argument '{positional}'");
                    return 1;
                }
                target = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let keyring_path = match keyring_path {
        Some(p) => p,
        None => {
            eprintln!("error: --keyring is required");
            return 1;
        }
    };
    let root_path = match root_path {
        Some(p) => p,
        None => {
            eprintln!("error: --root is required");
            return 1;
        }
    };
    let target = match target {
        Some(p) => p,
        None => {
            eprintln!("error: target .htaccess file is required");
            return 1;
        }
    };

    let ring_bytes = match read_regular_nofollow(&keyring_path, 16384) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let keys = match policysig::parse_keyring(&ring_bytes) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: invalid keyring: {e}");
            return 1;
        }
    };

    let scope = match compute_scope(&root_path, &target) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let ht_bytes = match read_regular_nofollow(&target, MAX_HTACCESS_BYTES) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let sig_path = sig_override.unwrap_or_else(|| sig_path_for(&target));
    let sig_bytes = match read_regular_nofollow(&sig_path, 4096) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("FAIL: cannot read signature {}: {e}", sig_path.display());
            return 2;
        }
    };

    let now = match now_override {
        Some(v) => v,
        None => match now_unix_secs() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        },
    };

    let res = policysig::verify_bundle(
        &ht_bytes, &sig_bytes, &domain, &scope, &keys, now, clock_skew,
    );
    if res.reason_code != LHT_PSIG_OK {
        eprintln!(
            "FAIL: verification rejected (reason_code={}) for domain={} scope={}",
            res.reason_code, domain, scope
        );
        return 2;
    }

    if let Some(mpath) = manifest_path {
        let mbytes = match read_regular_nofollow(&mpath, 65536) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        let entries = match policysig::parse_manifest(&mbytes) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: invalid manifest: {e}");
                return 1;
            }
        };
        for ent in &entries {
            let dl = ent.domain.iter().position(|&b| b == 0).unwrap_or(0);
            let sl = ent.scope.iter().position(|&b| b == 0).unwrap_or(0);
            if &ent.domain[..dl] == domain.as_bytes()
                && &ent.scope[..sl] == scope.as_bytes()
                && res.version < ent.min_version
            {
                eprintln!(
                    "FAIL: rollback detected for {domain} {scope} (version {} < manifest min_version {})",
                    res.version, ent.min_version
                );
                return 2;
            }
        }
    }

    let kid_len = res.kid.iter().position(|&b| b == 0).unwrap_or(0);
    let kid_str = core::str::from_utf8(&res.kid[..kid_len]).unwrap_or("");
    println!(
        "OK: verified domain={} scope={} version={} kid={} expires={}",
        domain, scope, res.version, kid_str, res.expires
    );
    0
}

fn cmd_manifest_gen(args: &[String]) -> i32 {
    let mut root_path: Option<PathBuf> = None;
    let mut domain_filter: Option<String> = None;
    let mut access_filename = ".htaccess".to_string();
    let mut out_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --root requires a path");
                    return 1;
                }
                root_path = Some(PathBuf::from(&args[i]));
            }
            "--domain" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --domain requires a value");
                    return 1;
                }
                domain_filter = Some(args[i].clone());
            }
            "--access-filename" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --access-filename requires a value");
                    return 1;
                }
                access_filename = args[i].clone();
            }
            "--out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --out requires a path");
                    return 1;
                }
                out_path = Some(PathBuf::from(&args[i]));
            }
            other => {
                eprintln!("error: unknown option '{other}'");
                return 1;
            }
        }
        i += 1;
    }

    let root_path = match root_path {
        Some(p) => p,
        None => {
            eprintln!("error: --root is required");
            return 1;
        }
    };
    let mut files = Vec::new();
    if let Err(e) = collect_targets_recursive(&root_path, &access_filename, 0, &mut files) {
        eprintln!("error: {e}");
        return 1;
    }

    let mut out_text = String::from("# LiteHTTPD Policy Integrity Manifest (read-only)\n");
    for f in files {
        let sp = sig_path_for(&f);
        if !sp.exists() {
            continue;
        }
        let sbytes = match read_regular_nofollow(&sp, 4096) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        };
        let parsed = match policysig::parse_signature(&sbytes) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: parse {}: {e}", sp.display());
                return 1;
            }
        };
        if let Some(ref df) = domain_filter {
            if &parsed.domain != df {
                continue;
            }
        }
        out_text.push_str(&format!(
            "{} {} min_version={} required=1\n",
            parsed.domain, parsed.scope, parsed.version
        ));
    }

    if let Some(op) = out_path {
        if let Err(e) = write_atomic_safe(&op, out_text.as_bytes(), 0o644, true) {
            eprintln!("error: {e}");
            return 1;
        }
    } else {
        print!("{out_text}");
    }
    0
}

fn cmd_inspect(args: &[String]) -> i32 {
    if args.len() != 1 {
        eprintln!("error: inspect expects exactly one <sig-file>");
        return 1;
    }
    let p = Path::new(&args[0]);
    let bytes = match read_regular_nofollow(p, 4096) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let parsed = match policysig::parse_signature(&bytes) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("FAIL: invalid LHTSIG-V1: {e}");
            return 2;
        }
    };
    println!("format=LHTSIG-V1");
    println!("domain={}", parsed.domain);
    println!("scope={}", parsed.scope);
    println!("version={}", parsed.version);
    println!("kid={}", parsed.kid);
    println!("alg=ed25519");
    println!("sha256={}", parsed.sha256_hex);
    println!("expires={}", parsed.expires);
    0
}

fn cmd_bot_keygen(args: &[String]) -> i32 {
    let mut kid: Option<String> = None;
    let mut bot_id: Option<String> = None;
    let mut priv_out: Option<PathBuf> = None;
    let mut pub_out: Option<PathBuf> = None;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--kid" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --kid requires a value");
                    return 1;
                }
                kid = Some(args[i].clone());
            }
            "--bot" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --bot requires a value");
                    return 1;
                }
                bot_id = Some(args[i].clone());
            }
            "--private-out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --private-out requires a path");
                    return 1;
                }
                priv_out = Some(PathBuf::from(&args[i]));
            }
            "--public-out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --public-out requires a path");
                    return 1;
                }
                pub_out = Some(PathBuf::from(&args[i]));
            }
            "--force" => force = true,
            other => {
                eprintln!("error: unknown bot-keygen option '{other}'");
                return 1;
            }
        }
        i += 1;
    }

    let Some(kid) = kid else {
        eprintln!("error: --kid <id> is required");
        return 1;
    };
    let Some(bot_id) = bot_id else {
        eprintln!("error: --bot <bot-id> is required");
        return 1;
    };
    let Some(priv_out) = priv_out else {
        eprintln!("error: --private-out <path> is required");
        return 1;
    };
    if kid.is_empty()
        || kid.len() > 128
        || !kid
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
    {
        eprintln!("error: invalid --kid '{kid}'");
        return 1;
    }
    if bot_id.is_empty()
        || bot_id.len() > 63
        || !bot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        eprintln!("error: invalid --bot '{bot_id}'");
        return 1;
    }

    let mut seed = [0u8; 32];
    if let Err(e) = read_urandom(&mut seed) {
        eprintln!("error: {e}");
        return 1;
    }
    let pk = ed25519::pubkey_from_seed(&seed);
    let mut seed_b64 = encode_standard(&seed);
    ed25519::zeroize_bytes(&mut seed);

    let mut priv_text = format!("LHTKEY-V1\nkid={kid}\nalg=ed25519\nseed={seed_b64}\n");
    unsafe {
        ed25519::zeroize_bytes(seed_b64.as_bytes_mut());
    }
    let res = write_atomic_safe(&priv_out, priv_text.as_bytes(), 0o600, force);
    unsafe {
        ed25519::zeroize_bytes(priv_text.as_bytes_mut());
    }
    if let Err(e) = res {
        eprintln!("error: {e}");
        return 1;
    }

    let pub_line = format!(
        "key \"{kid}\" bot={bot_id} alg=ed25519 pub={} expires=0\n",
        encode_base64url_unpadded(&pk)
    );
    if let Some(po) = pub_out {
        if let Err(e) = write_atomic_safe(&po, pub_line.as_bytes(), 0o644, force) {
            eprintln!("error: {e}");
            return 1;
        }
    } else {
        print!("{pub_line}");
    }
    0
}

fn cmd_bot_sign(args: &[String]) -> i32 {
    let mut key_path: Option<PathBuf> = None;
    let mut kid_override: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut scheme = "https".to_string();
    let mut method = "GET".to_string();
    let mut uri = "/".to_string();
    let mut sig_agent: Option<String> = None;
    let mut agent_dict = false;
    let mut authority_only = false;
    let mut created_opt: Option<i64> = None;
    let mut expires_arg = "+300s".to_string();
    let mut nonce_opt: Option<String> = None;
    let mut label = "sig1".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --key requires a path");
                    return 1;
                }
                key_path = Some(PathBuf::from(&args[i]));
            }
            "--kid" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --kid requires a value");
                    return 1;
                }
                kid_override = Some(args[i].clone());
            }
            "--authority" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --authority requires a host");
                    return 1;
                }
                authority = Some(args[i].clone());
            }
            "--scheme" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --scheme requires https or http");
                    return 1;
                }
                scheme = args[i].clone();
            }
            "--method" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --method requires a value");
                    return 1;
                }
                method = args[i].clone();
            }
            "--uri" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --uri requires a path");
                    return 1;
                }
                uri = args[i].clone();
            }
            "--signature-agent" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --signature-agent requires a value");
                    return 1;
                }
                sig_agent = Some(args[i].clone());
            }
            "--agent-dict" => agent_dict = true,
            "--authority-only" => authority_only = true,
            "--created" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --created requires a unix timestamp");
                    return 1;
                }
                match args[i].parse::<i64>() {
                    Ok(v) if v > 0 => created_opt = Some(v),
                    _ => {
                        eprintln!("error: invalid --created '{}'", args[i]);
                        return 1;
                    }
                }
            }
            "--expires" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --expires requires a timestamp or +Ns/+Nh/+Nd");
                    return 1;
                }
                expires_arg = args[i].clone();
            }
            "--nonce" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --nonce requires a value");
                    return 1;
                }
                nonce_opt = Some(args[i].clone());
            }
            "--label" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("error: --label requires a value");
                    return 1;
                }
                label = args[i].clone();
            }
            other => {
                eprintln!("error: unknown bot-sign option '{other}'");
                return 1;
            }
        }
        i += 1;
    }

    let Some(kp) = key_path else {
        eprintln!("error: --key <path> is required");
        return 1;
    };
    let Some(auth) = authority else {
        eprintln!("error: --authority <host> is required");
        return 1;
    };
    let priv_key = match load_private_key_ex(&kp, true) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    let created = match created_opt {
        Some(v) => v,
        None => match now_unix_secs() {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return 1;
            }
        },
    };
    let expires = if let Some(rel) = expires_arg.strip_prefix('+') {
        if rel.len() < 2 {
            eprintln!("error: invalid --expires '{expires_arg}'");
            return 1;
        }
        let unit = rel.as_bytes()[rel.len() - 1];
        let num: i64 = match rel[..rel.len() - 1].parse() {
            Ok(v) if v > 0 => v,
            _ => {
                eprintln!("error: invalid --expires '{expires_arg}'");
                return 1;
            }
        };
        let mult = match unit {
            b's' | b'S' => 1i64,
            b'm' | b'M' => 60i64,
            b'h' | b'H' => 3600i64,
            b'd' | b'D' => 86400i64,
            _ => {
                eprintln!("error: invalid --expires unit in '{expires_arg}'");
                return 1;
            }
        };
        created.saturating_add(num.saturating_mul(mult))
    } else {
        match parse_expires_arg(&expires_arg) {
            Ok(v) if v > 0 => v,
            _ => {
                eprintln!("error: --expires must be > 0 for RFC 9421");
                return 1;
            }
        }
    };

    let kid_ref = kid_override.as_deref().unwrap_or(&priv_key.kid);
    match webbotauth::sign_bot_request(
        &priv_key.seed,
        &BotSignRequest {
            label: &label,
            keyid: kid_ref,
            method: &method,
            scheme: &scheme,
            authority: &auth,
            org_uri: &uri,
            signature_agent: sig_agent.as_deref(),
            signature_agent_dict: agent_dict,
            authority_only,
            created,
            expires,
            nonce: nonce_opt.as_deref(),
        },
    ) {
        Ok((sig_in, sig, sa_opt)) => {
            if let Some(sa) = sa_opt {
                println!("Signature-Agent: {sa}");
            }
            println!("Signature-Input: {sig_in}");
            println!("Signature: {sig}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_bot_verify_bundle(args: &[String]) -> i32 {
    let path_str = match args {
        [single] if !single.starts_with('-') => single.as_str(),
        [flag, val] if flag == "--bundle" => val.as_str(),
        _ => {
            eprintln!(
                "error: bot-verify-bundle expects <verified-bots.conf> or --bundle <verified-bots.conf>"
            );
            return 1;
        }
    };
    let p = Path::new(path_str);
    let bytes = match read_regular_nofollow(p, LHT_VB_MAX_BUNDLE_BYTES as u64) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    match VerifiedBotBundle::parse(&bytes) {
        Ok(b) => {
            let v4_cnt: usize = b.bots.iter().map(|e| e.v4.len()).sum();
            let v6_cnt: usize = b.bots.iter().map(|e| e.v6.len()).sum();
            println!(
                "OK: {} bots={}, keys={}, merged_v4_ranges={}, merged_v6_ranges={}",
                p.display(),
                b.bots.len(),
                b.keys.len(),
                v4_cnt,
                v6_cnt
            );
            0
        }
        Err(e) => {
            eprintln!("FAIL: {}: {e}", p.display());
            2
        }
    }
}

#[cfg(unix)]
fn vault_touch_stamp_in_root(
    lsws_root: &Path,
    require_root_owner: bool,
) -> Result<PathBuf, String> {
    // Strip trailing '/' before open(..., O_NOFOLLOW): on Linux a trailing slash
    // forces symlink resolution on the final path component despite O_NOFOLLOW.
    let raw_bytes = lsws_root.as_os_str().as_bytes();
    if raw_bytes.is_empty() {
        return Err("lsws-root path is empty".to_string());
    }
    let mut trimmed = raw_bytes;
    while trimmed.len() > 1 && trimmed[trimmed.len() - 1] == b'/' {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let root_c =
        CString::new(trimmed).map_err(|_| "lsws-root contains embedded NUL byte".to_string())?;
    let root_fd = unsafe {
        open(
            root_c.as_ptr(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!(
            "open lsws-root '{}' (O_DIRECTORY|O_NOFOLLOW): {}",
            lsws_root.display(),
            std::io::Error::last_os_error()
        ));
    }
    let root_file = unsafe { File::from_raw_fd(root_fd) };
    let root_meta = root_file
        .metadata()
        .map_err(|e| format!("fstat lsws-root '{}': {e}", lsws_root.display()))?;
    if !root_meta.is_dir() {
        return Err(format!("'{}' is not a directory", lsws_root.display()));
    }
    if (root_meta.mode() & 0o022) != 0 {
        return Err(format!(
            "refusing group/world-writable lsws-root '{}' (mode {:04o})",
            lsws_root.display(),
            root_meta.mode() & 0o7777
        ));
    }
    if require_root_owner && root_meta.uid() != 0 {
        return Err(format!(
            "refusing non-root-owned lsws-root '{}' (uid {})",
            lsws_root.display(),
            root_meta.uid()
        ));
    }

    let conf_c = CString::new("conf").map_err(|_| "invalid conf name".to_string())?;
    let conf_fd = unsafe {
        openat(
            root_file.as_raw_fd(),
            conf_c.as_ptr(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        )
    };
    if conf_fd < 0 {
        return Err(format!(
            "openat '{}/conf' (O_DIRECTORY|O_NOFOLLOW): {}",
            lsws_root.display(),
            std::io::Error::last_os_error()
        ));
    }
    let conf_file = unsafe { File::from_raw_fd(conf_fd) };
    let conf_meta = conf_file
        .metadata()
        .map_err(|e| format!("fstat '{}/conf': {e}", lsws_root.display()))?;
    if !conf_meta.is_dir() {
        return Err(format!("'{}/conf' is not a directory", lsws_root.display()));
    }
    if (conf_meta.mode() & 0o022) != 0 {
        return Err(format!(
            "refusing group/world-writable '{}/conf' (mode {:04o})",
            lsws_root.display(),
            conf_meta.mode() & 0o7777
        ));
    }
    let conf_uid = conf_meta.uid();

    let stamp_c =
        CString::new("worker_vault.conf.stamp").map_err(|_| "invalid stamp name".to_string())?;
    let stamp_fd = unsafe {
        openat(
            conf_file.as_raw_fd(),
            stamp_c.as_ptr(),
            O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0o644 as c_uint,
        )
    };
    if stamp_fd < 0 {
        return Err(format!(
            "openat '{}/conf/worker_vault.conf.stamp' (O_NOFOLLOW): {}",
            lsws_root.display(),
            std::io::Error::last_os_error()
        ));
    }
    let stamp_file = unsafe { File::from_raw_fd(stamp_fd) };
    let stamp_meta = stamp_file.metadata().map_err(|e| {
        format!(
            "fstat '{}/conf/worker_vault.conf.stamp': {e}",
            lsws_root.display()
        )
    })?;
    if !stamp_meta.is_file() {
        return Err(format!(
            "refusing non-regular '{}/conf/worker_vault.conf.stamp'",
            lsws_root.display()
        ));
    }
    if stamp_meta.nlink() != 1 {
        return Err(format!(
            "refusing hardlinked '{}/conf/worker_vault.conf.stamp' (nlink={})",
            lsws_root.display(),
            stamp_meta.nlink()
        ));
    }
    if (stamp_meta.mode() & 0o022) != 0 {
        return Err(format!(
            "refusing group/world-writable '{}/conf/worker_vault.conf.stamp' (mode {:04o})",
            lsws_root.display(),
            stamp_meta.mode() & 0o7777
        ));
    }
    if require_root_owner && stamp_meta.uid() != 0 && stamp_meta.uid() != conf_uid {
        return Err(format!(
            "refusing untrusted owner uid={} on '{}/conf/worker_vault.conf.stamp'",
            stamp_meta.uid(),
            lsws_root.display()
        ));
    }

    let rc = unsafe { futimens(stamp_file.as_raw_fd(), std::ptr::null()) };
    if rc != 0 {
        return Err(format!(
            "futimens '{}/conf/worker_vault.conf.stamp': {}",
            lsws_root.display(),
            std::io::Error::last_os_error()
        ));
    }

    Ok(lsws_root.join("conf").join("worker_vault.conf.stamp"))
}

#[cfg(not(unix))]
fn vault_touch_stamp_in_root(
    _lsws_root: &Path,
    _require_root_owner: bool,
) -> Result<PathBuf, String> {
    Err("vault-touch-stamp is only supported on Unix".to_string())
}

fn cmd_vault_touch_stamp(args: &[String]) -> i32 {
    let root_str = match args {
        [single] if !single.starts_with('-') => single.as_str(),
        [flag, val] if flag == "--lsws-root" => val.as_str(),
        _ => {
            eprintln!("error: vault-touch-stamp expects <lsws-root> or --lsws-root <dir>");
            return 1;
        }
    };
    #[cfg(unix)]
    let require_root = unsafe { geteuid() == 0 };
    #[cfg(not(unix))]
    let require_root = false;

    match vault_touch_stamp_in_root(Path::new(root_str), require_root) {
        Ok(stamp) => {
            println!("OK: touched {}", stamp.display());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        process::exit(0);
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("litehttpd-policy {VERSION}");
        process::exit(0);
    }
    let code = match args[0].as_str() {
        "keygen" => cmd_keygen(&args[1..]),
        "sign" => cmd_sign(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "manifest-gen" => cmd_manifest_gen(&args[1..]),
        "inspect" => cmd_inspect(&args[1..]),
        "bot-keygen" => cmd_bot_keygen(&args[1..]),
        "bot-sign" => cmd_bot_sign(&args[1..]),
        "bot-verify-bundle" => cmd_bot_verify_bundle(&args[1..]),
        "vault-touch-stamp" => cmd_vault_touch_stamp(&args[1..]),
        other => {
            eprintln!("error: unknown subcommand '{other}'");
            print_usage();
            1
        }
    };
    process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_sign_manifest_verify_end_to_end() {
        let base = env::temp_dir().join(format!("lht_policy_cli_test_{}", process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("site/admin")).unwrap();
        let priv_key = base.join("priv.key");
        let pub_ring = base.join("pubkeys.txt");
        let ht_root = base.join("site/.htaccess");
        let ht_admin = base.join("site/admin/.htaccess");
        let manifest = base.join("manifest.txt");

        fs::write(&ht_root, b"AIPolicy search=allow ai-train=payment\n").unwrap();
        fs::write(&ht_admin, b"Require all denied\n").unwrap();

        assert_eq!(
            cmd_keygen(&[
                "--kid".into(),
                "ci-1".into(),
                "--private-out".into(),
                priv_key.to_string_lossy().into(),
                "--public-out".into(),
                pub_ring.to_string_lossy().into(),
            ]),
            0
        );
        #[cfg(unix)]
        {
            let m = fs::metadata(&priv_key).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o600);
        }
        // Refuses overwrite without --force
        assert_eq!(
            cmd_keygen(&[
                "--kid".into(),
                "ci-1".into(),
                "--private-out".into(),
                priv_key.to_string_lossy().into(),
            ]),
            1
        );

        assert_eq!(
            cmd_sign(&[
                "--key".into(),
                priv_key.to_string_lossy().into(),
                "--root".into(),
                base.join("site").to_string_lossy().into(),
                "--domain".into(),
                "prod".into(),
                "--version".into(),
                "2".into(),
                "--recursive".into(),
                base.join("site").to_string_lossy().into(),
            ]),
            0
        );

        assert_eq!(
            cmd_manifest_gen(&[
                "--root".into(),
                base.join("site").to_string_lossy().into(),
                "--domain".into(),
                "prod".into(),
                "--out".into(),
                manifest.to_string_lossy().into(),
            ]),
            0
        );

        assert_eq!(
            cmd_verify(&[
                "--keyring".into(),
                pub_ring.to_string_lossy().into(),
                "--root".into(),
                base.join("site").to_string_lossy().into(),
                "--domain".into(),
                "prod".into(),
                "--manifest".into(),
                manifest.to_string_lossy().into(),
                ht_admin.to_string_lossy().into(),
            ]),
            0
        );

        // Cross-directory copy attack MUST fail with exit code 2
        let copy_dest = base.join("site/copied.htaccess");
        fs::copy(&ht_admin, &copy_dest).unwrap();
        fs::copy(sig_path_for(&ht_admin), sig_path_for(&copy_dest)).unwrap();
        assert_eq!(
            cmd_verify(&[
                "--keyring".into(),
                pub_ring.to_string_lossy().into(),
                "--root".into(),
                base.join("site").to_string_lossy().into(),
                "--domain".into(),
                "prod".into(),
                copy_dest.to_string_lossy().into(),
            ]),
            2
        );

        // Private key with group/world-accessible mode MUST be refused.
        #[cfg(unix)]
        {
            fs::set_permissions(&priv_key, fs::Permissions::from_mode(0o640)).unwrap();
            let err640 = load_private_key_ex(&priv_key, false)
                .err()
                .expect("0640 key should be rejected");
            assert!(
                err640.contains("insecure private key permissions"),
                "got: {err640}"
            );
            fs::set_permissions(&priv_key, fs::Permissions::from_mode(0o644)).unwrap();
            let err644 = load_private_key_ex(&priv_key, false)
                .err()
                .expect("0644 key should be rejected");
            assert!(
                err644.contains("insecure private key permissions"),
                "got: {err644}"
            );
            fs::set_permissions(&priv_key, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(load_private_key_ex(&priv_key, false).is_ok());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn read_regular_nofollow_rejects_nonregular_symlink_and_oversized() {
        let base = env::temp_dir().join(format!("lht_policy_read_test_{}", process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let reg = base.join("sample.txt");
        fs::write(&reg, b"0123456789").unwrap();
        assert_eq!(read_regular_nofollow(&reg, 10).unwrap(), b"0123456789");
        assert!(read_regular_nofollow(&reg, 9).is_err());

        #[cfg(unix)]
        {
            assert!(read_regular_nofollow(Path::new("/dev/null"), 1024).is_err());
            let sym = base.join("sym.txt");
            std::os::unix::fs::symlink(&reg, &sym).unwrap();
            assert!(read_regular_nofollow(&sym, 1024).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bot_keygen_sign_and_verify_bundle_roundtrip() {
        let base = env::temp_dir().join(format!("lht_policy_bot_test_{}", process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let priv_key = base.join("bot_priv.key");
        let key_snip = base.join("bot_key.conf");
        let bundle_path = base.join("verified-bots.conf");

        assert_eq!(
            cmd_bot_keygen(&[
                "--kid".into(),
                "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U".into(),
                "--bot".into(),
                "OAI-SearchBot".into(),
                "--private-out".into(),
                priv_key.to_string_lossy().into(),
                "--public-out".into(),
                key_snip.to_string_lossy().into(),
            ]),
            0
        );

        let snip = fs::read_to_string(&key_snip).unwrap();
        let bundle_txt = format!(
            "bot OAI-SearchBot category=search ua=oai-searchbot agent=\"https://chatgpt.com\"\n\
             {snip}\
             cidr 66.249.64.0/19 bot=OAI-SearchBot\n"
        );
        fs::write(&bundle_path, bundle_txt).unwrap();
        assert_eq!(
            cmd_bot_verify_bundle(&[bundle_path.to_string_lossy().into()]),
            0
        );

        assert_eq!(
            cmd_bot_sign(&[
                "--key".into(),
                priv_key.to_string_lossy().into(),
                "--authority".into(),
                "example.com".into(),
                "--uri".into(),
                "/docs?q=1".into(),
                "--signature-agent".into(),
                "https://chatgpt.com".into(),
                "--agent-dict".into(),
                "--nonce".into(),
                "nonce-1".into(),
            ]),
            0
        );

        // Also verify `#`-prefixed key IDs are quoted so bundle comments never truncate them
        let hash_priv = base.join("hash_priv.key");
        let hash_snip = base.join("hash_key.conf");
        assert_eq!(
            cmd_bot_keygen(&[
                "--kid".into(),
                "#frag-kid-2026".into(),
                "--bot".into(),
                "OAI-SearchBot".into(),
                "--private-out".into(),
                hash_priv.to_string_lossy().into(),
                "--public-out".into(),
                hash_snip.to_string_lossy().into(),
            ]),
            0
        );
        let hash_snip_txt = fs::read_to_string(&hash_snip).unwrap();
        fs::write(
            &bundle_path,
            format!("bot OAI-SearchBot category=search ua=oai-searchbot\n{hash_snip_txt}"),
        )
        .unwrap();
        assert_eq!(
            cmd_bot_verify_bundle(&[bundle_path.to_string_lossy().into()]),
            0
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn vault_touch_stamp_enforces_nofollow_hardlink_and_mode_guards() {
        let base = env::temp_dir().join(format!("lht_policy_vault_stamp_{}", process::id()));
        let _ = fs::remove_dir_all(&base);
        let conf_dir = base.join("conf");
        fs::create_dir_all(&conf_dir).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&conf_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // 1. Fresh creation + subsequent update succeed
        let stamp = vault_touch_stamp_in_root(&base, false).unwrap();
        assert_eq!(stamp, conf_dir.join("worker_vault.conf.stamp"));
        assert!(stamp.is_file());
        assert_eq!(fs::metadata(&stamp).unwrap().mode() & 0o022, 0);
        vault_touch_stamp_in_root(&base, false).unwrap();

        // 2. Symlink at worker_vault.conf.stamp MUST be refused (ELOOP)
        let victim = base.join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        fs::remove_file(&stamp).unwrap();
        std::os::unix::fs::symlink(&victim, &stamp).unwrap();
        assert!(vault_touch_stamp_in_root(&base, false).is_err());

        // 3. Hardlink at worker_vault.conf.stamp MUST be refused (nlink > 1)
        fs::remove_file(&stamp).unwrap();
        fs::hard_link(&victim, &stamp).unwrap();
        assert!(vault_touch_stamp_in_root(&base, false).is_err());

        // 4. Group-writable stamp MUST be refused
        fs::remove_file(&stamp).unwrap();
        fs::write(&stamp, b"").unwrap();
        fs::set_permissions(&stamp, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(vault_touch_stamp_in_root(&base, false).is_err());
        fs::set_permissions(&stamp, fs::Permissions::from_mode(0o644)).unwrap();

        // 5. Group-writable conf/ dir MUST be refused
        fs::set_permissions(&conf_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(vault_touch_stamp_in_root(&base, false).is_err());
        fs::set_permissions(&conf_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // 6. Symlinked lsws_root (including with trailing '/') MUST be refused
        let sym_root = env::temp_dir().join(format!("lht_policy_vault_symroot_{}", process::id()));
        let _ = fs::remove_file(&sym_root);
        std::os::unix::fs::symlink(&base, &sym_root).unwrap();
        assert!(vault_touch_stamp_in_root(&sym_root, false).is_err());
        let sym_root_slash = PathBuf::from(format!("{}/", sym_root.display()));
        assert!(vault_touch_stamp_in_root(&sym_root_slash, false).is_err());
        let _ = fs::remove_file(&sym_root);

        // 7. Symlinked conf/ directory MUST be refused
        let alt_conf = base.join("alt_conf");
        fs::create_dir_all(&alt_conf).unwrap();
        fs::set_permissions(&alt_conf, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&conf_dir).unwrap();
        std::os::unix::fs::symlink(&alt_conf, &conf_dir).unwrap();
        assert!(vault_touch_stamp_in_root(&base, false).is_err());

        // 8. require_root_owner = true refuses non-root-owned directory (when run unprivileged)
        if unsafe { geteuid() != 0 } {
            let _ = fs::remove_file(&conf_dir);
            fs::create_dir_all(&conf_dir).unwrap();
            fs::set_permissions(&conf_dir, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(vault_touch_stamp_in_root(&base, true).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }
}
