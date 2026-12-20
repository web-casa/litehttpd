//! Scoped, include-aware OpenLiteSpeed configuration auditor (pure std, Rust 1.75 MSRV).
//!
//! Audits `httpd_config.conf`, referenced `vhconf.conf` / `include` files,
//! `<server_root>/admin/conf/admin_config.conf`, and optional WordPress roots.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::{json_escape, rule_short_description, VERSION};

pub const MAX_INCLUDE_DEPTH: usize = 16;
pub const MAX_FILES: usize = 256;
pub const MAX_INCLUDE_EXPANSIONS: usize = 512;
pub const MAX_GLOB_DIR_ENTRIES: usize = 8192;
pub const MAX_GLOB_MATCHES: usize = 512;
pub const MAX_SINGLE_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BLOCK_DEPTH: usize = 64;

// Linux / BSD architecture-verified open(2)/openat(2) constants (pure std, zero
// external crates). Matches `rust/litehttpd-policy/src/main.rs` and
// `firewalld/src/metrics.rs`.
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

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    ))
))]
compile_error!("verify Linux O_NOFOLLOW/O_NONBLOCK/O_DIRECTORY constants for this target_arch");

#[cfg(target_os = "linux")]
const O_RDONLY: i32 = 0;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
const O_NONBLOCK: i32 = 0o4_000;

#[cfg(target_os = "linux")]
const O_CLOEXEC: i32 = 0o2_000_000;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_RDONLY: i32 = 0;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
const O_NONBLOCK: i32 = 0x0004;

#[cfg(target_os = "macos")]
const O_DIRECTORY: i32 = 0x0010_0000;

#[cfg(target_os = "freebsd")]
const O_DIRECTORY: i32 = 0x0002_0000;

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
    fn open(path: *const std::os::raw::c_char, oflag: i32, ...) -> i32;
    fn openat(dirfd: i32, path: *const std::os::raw::c_char, oflag: i32, ...) -> i32;
}

#[cfg(target_os = "linux")]
const ELOOP_ERRNO: i32 = 40;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const ELOOP_ERRNO: i32 = 62;

fn is_eloop_error(err: &std::io::Error) -> bool {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        if err.raw_os_error() == Some(ELOOP_ERRNO) {
            return true;
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("too many levels of symbolic links") || msg.contains("symlink")
}

/// Open a regular file without following symlinks and without blocking on FIFOs,
/// validating `is_file()` directly on the opened file descriptor (`fstat`).
pub(crate) fn open_regular_nofollow(path: &Path) -> Result<Option<(File, fs::Metadata)>, String> {
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Err(format!("refusing to follow symlink '{}'", path.display()));
                }
                if !m.is_file() {
                    return Err(format!("not a regular file: '{}'", path.display()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot stat '{}': {}", path.display(), e)),
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW | O_NONBLOCK);

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_eloop_error(&e) => {
            return Err(format!("refusing to follow symlink '{}'", path.display()));
        }
        Err(e) => return Err(format!("cannot open '{}': {}", path.display(), e)),
    };

    let meta = file
        .metadata()
        .map_err(|e| format!("cannot fstat '{}': {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: '{}'", path.display()));
    }
    Ok(Some((file, meta)))
}

#[cfg(unix)]
fn cstr_from_os_str(s: &std::ffi::OsStr, label: &Path) -> Result<std::ffi::CString, String> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(s.as_bytes())
        .map_err(|_| format!("invalid NUL byte in path '{}'", label.display()))
}

#[cfg(unix)]
fn format_dir_open_err(path: &Path, err: &std::io::Error) -> String {
    if is_eloop_error(err)
        || fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    {
        format!("refusing to follow symlink '{}'", path.display())
    } else {
        format!("cannot open directory '{}': {}", path.display(), err)
    }
}

#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> Result<Option<File>, String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    // Strip trailing '/' before open(..., O_NOFOLLOW): on Linux a trailing slash
    // forces symlink resolution on the final path component despite O_NOFOLLOW.
    let mut bytes = path.as_os_str().as_bytes();
    while bytes.len() > 1 {
        if let Some(stripped) = bytes.strip_suffix(b"/") {
            bytes = stripped;
        } else {
            break;
        }
    }
    let cpath = std::ffi::CString::new(bytes)
        .map_err(|_| format!("invalid NUL byte in path '{}'", path.display()))?;
    let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    // SAFETY: `cpath` is a valid NUL-terminated C string; `open` returns either
    // a newly-opened owned fd (>= 0) or -1 with errno set.
    let fd = unsafe { open(cpath.as_ptr(), flags) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(format_dir_open_err(path, &err));
    }
    // SAFETY: `fd` is a valid, newly-opened owned file descriptor; `File` closes it on drop.
    Ok(Some(unsafe { File::from_raw_fd(fd) }))
}

/// Open a regular file strictly beneath `root`, walking every intermediate
/// directory component with `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)`
/// and opening the leaf with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
/// Eliminates intermediate-directory check-then-open symlink TOCTOU.
#[cfg(unix)]
fn open_regular_beneath(
    root: &Path,
    target: &Path,
) -> Result<Option<(File, fs::Metadata)>, String> {
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let rel = target.strip_prefix(root).map_err(|_| {
        format!(
            "path '{}' escapes allowed root '{}'",
            target.display(),
            root.display()
        )
    })?;

    let mut segs: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(n) => segs.push(n),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "unexpected path component in '{}'",
                    target.display()
                ));
            }
        }
    }
    let (leaf, dirs) = match segs.split_last() {
        Some(pair) => pair,
        None => return Err(format!("not a regular file: '{}'", target.display())),
    };

    let mut cur_dir = match open_dir_nofollow(root)? {
        Some(f) => f,
        None => return Ok(None),
    };
    let mut cur_path = root.to_path_buf();

    for seg in dirs {
        cur_path.push(seg);
        let cseg = cstr_from_os_str(seg, &cur_path)?;
        let flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
        // SAFETY: `cur_dir` is an open directory fd and `cseg` is a valid
        // NUL-terminated single path component without '/'.
        let fd = unsafe { openat(cur_dir.as_raw_fd(), cseg.as_ptr(), flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(format_dir_open_err(&cur_path, &err));
        }
        // SAFETY: `fd` is a valid, newly-opened owned file descriptor; `File` closes it on drop.
        cur_dir = unsafe { File::from_raw_fd(fd) };
    }

    let cleaf = cstr_from_os_str(leaf, target)?;
    let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
    // SAFETY: `cur_dir` is an open directory fd and `cleaf` is a valid
    // NUL-terminated single path component without '/'.
    let fd = unsafe { openat(cur_dir.as_raw_fd(), cleaf.as_ptr(), flags) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(None);
        }
        if is_eloop_error(&err) {
            return Err(format!("refusing to follow symlink '{}'", target.display()));
        }
        return Err(format!("cannot open '{}': {}", target.display(), err));
    }
    // SAFETY: `fd` is a valid, newly-opened owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot fstat '{}': {}", target.display(), e))?;
    if !meta.is_file() {
        return Err(format!("not a regular file: '{}'", target.display()));
    }
    Ok(Some((file, meta)))
}

#[cfg(not(unix))]
fn open_regular_beneath(
    root: &Path,
    target: &Path,
) -> Result<Option<(File, fs::Metadata)>, String> {
    check_no_symlinks_under(root, target)?;
    open_regular_nofollow(target)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OlsSeverity {
    Info,
    Uncertain,
    Warning,
    Error,
}

impl OlsSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            OlsSeverity::Error => "error",
            OlsSeverity::Warning => "warning",
            OlsSeverity::Info => "info",
            OlsSeverity::Uncertain => "uncertain",
        }
    }

    pub fn text_tag(self) -> &'static str {
        match self {
            OlsSeverity::Error => "ERROR",
            OlsSeverity::Warning => "WARN",
            OlsSeverity::Info => "INFO",
            OlsSeverity::Uncertain => "UNCERTAIN",
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            OlsSeverity::Error => "error",
            OlsSeverity::Warning => "warning",
            OlsSeverity::Info | OlsSeverity::Uncertain => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OlsFinding {
    pub rule_id: &'static str,
    pub severity: OlsSeverity,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OlsSummary {
    pub files_scanned: usize,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub uncertain: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OlsAuditReport {
    pub target: String,
    pub summary: OlsSummary,
    pub findings: Vec<OlsFinding>,
}

impl OlsAuditReport {
    fn from_findings(target: String, files_scanned: usize, findings: Vec<OlsFinding>) -> Self {
        let mut summary = OlsSummary {
            files_scanned,
            errors: 0,
            warnings: 0,
            infos: 0,
            uncertain: 0,
        };
        for f in &findings {
            match f.severity {
                OlsSeverity::Error => summary.errors += 1,
                OlsSeverity::Warning => summary.warnings += 1,
                OlsSeverity::Info => summary.infos += 1,
                OlsSeverity::Uncertain => summary.uncertain += 1,
            }
        }
        Self {
            target,
            summary,
            findings,
        }
    }
}

#[derive(Debug, Clone)]
struct Directive {
    key_lower: String,
    value: String,
    heredoc: Option<String>,
    file: String,
    line: usize,
}

#[derive(Debug, Clone)]
struct Block {
    kind_lower: String,
    name: String,
    file: String,
    line: usize,
    directives: Vec<Directive>,
    blocks: Vec<Block>,
}

impl Block {
    fn new(kind_lower: String, name: String, file: String, line: usize) -> Self {
        Self {
            kind_lower,
            name,
            file,
            line,
            directives: Vec::new(),
            blocks: Vec::new(),
        }
    }

    fn last_directive(&self, key_lower: &str) -> Option<&Directive> {
        self.directives
            .iter()
            .rev()
            .find(|d| d.key_lower == key_lower)
    }

    fn all_directives<'a>(&'a self, key_lower: &'a str) -> impl Iterator<Item = &'a Directive> {
        self.directives
            .iter()
            .filter(move |d| d.key_lower == key_lower)
    }

    fn blocks_of<'a>(&'a self, kind_lower: &'a str) -> impl Iterator<Item = &'a Block> {
        self.blocks
            .iter()
            .filter(move |b| b.kind_lower == kind_lower)
    }
}

#[derive(Debug, Clone, Default)]
struct ScopeVars {
    server_root: String,
    vh_root: Option<String>,
    doc_root: Option<String>,
    vh_name: Option<String>,
}

impl ScopeVars {
    fn expand(&self, input: &str) -> String {
        let mut out = input.to_string();
        if !self.server_root.is_empty() {
            out = out.replace("${SERVER_ROOT}", &self.server_root);
            out = out.replace("$SERVER_ROOT", &self.server_root);
        }
        if let Some(ref v) = self.vh_root {
            out = out.replace("${VH_ROOT}", v);
            out = out.replace("$VH_ROOT", v);
        }
        if let Some(ref v) = self.doc_root {
            out = out.replace("${DOC_ROOT}", v);
            out = out.replace("$DOC_ROOT", v);
        }
        if let Some(ref v) = self.vh_name {
            out = out.replace("${VH_NAME}", v);
            out = out.replace("$VH_NAME", v);
        }
        out
    }
}

struct LoaderState {
    server_root: PathBuf,
    files_scanned: usize,
    total_bytes: u64,
    include_expansions: usize,
    glob_dir_entries: usize,
    glob_matches: usize,
    file_cache: BTreeMap<PathBuf, String>,
    active_stack: BTreeSet<PathBuf>,
    missing_findings: Vec<OlsFinding>,
}

impl LoaderState {
    fn read_checked_file(
        &mut self,
        path: &Path,
        allowed_root: &Path,
        allow_lsws_fallback: bool,
        depth: usize,
    ) -> Result<Option<(PathBuf, String)>, String> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(format!(
                "include depth limit ({}) exceeded at '{}'",
                MAX_INCLUDE_DEPTH,
                path.display()
            ));
        }

        let effective_root = if path.starts_with(allowed_root) {
            allowed_root
        } else if allow_lsws_fallback
            && self.server_root == Path::new("/usr/local/lsws")
            && path.starts_with("/usr/local/lsws")
        {
            Path::new("/usr/local/lsws")
        } else {
            return Err(format!(
                "refusing path '{}' outside allowed OLS config root '{}'",
                path.display(),
                allowed_root.display()
            ));
        };

        check_no_symlinks_under(effective_root, path)?;

        let (file, meta) = match open_regular_beneath(effective_root, path)? {
            Some(pair) => pair,
            None => return Ok(None),
        };

        let canon = fs::canonicalize(path).unwrap_or_else(|_| lexical_normalize(path));
        if self.active_stack.contains(&canon) {
            return Err(format!("include cycle detected at '{}'", path.display()));
        }

        if self.include_expansions >= MAX_INCLUDE_EXPANSIONS {
            return Err(format!(
                "include expansion limit ({}) exceeded at '{}'",
                MAX_INCLUDE_EXPANSIONS,
                path.display()
            ));
        }

        if let Some(cached) = self.file_cache.get(&canon) {
            self.include_expansions += 1;
            return Ok(Some((canon, cached.clone())));
        }

        if self.files_scanned >= MAX_FILES {
            return Err(format!(
                "maximum OLS config file limit ({}) exceeded at '{}'",
                MAX_FILES,
                path.display()
            ));
        }
        if meta.len() > MAX_SINGLE_FILE_BYTES {
            return Err(format!(
                "'{}' exceeds maximum single file size ({} bytes)",
                path.display(),
                MAX_SINGLE_FILE_BYTES
            ));
        }
        if self.total_bytes.saturating_add(meta.len()) > MAX_TOTAL_BYTES {
            return Err(format!(
                "maximum total OLS config size ({} bytes) exceeded at '{}'",
                MAX_TOTAL_BYTES,
                path.display()
            ));
        }

        let mut buf = Vec::new();
        file.take(MAX_SINGLE_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read '{}': {}", path.display(), e))?;
        if (buf.len() as u64) > MAX_SINGLE_FILE_BYTES {
            return Err(format!(
                "'{}' exceeds maximum single file size ({} bytes)",
                path.display(),
                MAX_SINGLE_FILE_BYTES
            ));
        }
        let next_total = self.total_bytes.saturating_add(buf.len() as u64);
        if next_total > MAX_TOTAL_BYTES {
            return Err(format!(
                "maximum total OLS config size ({} bytes) exceeded at '{}'",
                MAX_TOTAL_BYTES,
                path.display()
            ));
        }

        let content = String::from_utf8(buf)
            .map_err(|e| format!("invalid UTF-8 in '{}': {}", path.display(), e))?;

        self.files_scanned += 1;
        self.include_expansions += 1;
        self.total_bytes = next_total;
        self.file_cache.insert(canon.clone(), content.clone());
        Ok(Some((canon, content)))
    }
}

fn make_absolute(path: &Path) -> Result<PathBuf, String> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = env::current_dir().map_err(|e| format!("cannot get current dir: {}", e))?;
        Ok(cwd.join(path))
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// Resolve a relative OLS path (`vhRoot` / `configFile`) against `$SERVER_ROOT`
/// without normalizing away `..` components so confinement and symlink checks still catch them.
fn resolve_against_server_root(server_root: &Path, expanded: &str) -> String {
    let trimmed = expanded.trim();
    if trimmed.is_empty() || Path::new(trimmed).is_absolute() {
        return expanded.to_string();
    }
    let rel = trimmed.trim_end_matches('/');
    if rel.is_empty() {
        return server_root.display().to_string();
    }
    server_root.join(rel).display().to_string()
}

/// Resolve `raw_target` relative to `base_dir`, rejecting any `..` traversal
/// that escapes `allowed_root` (or any symlink encountered along the path).
fn resolve_confined_path(
    base_dir: &Path,
    raw_target: &str,
    allowed_root: &Path,
    allow_lsws_fallback: bool,
) -> Result<(PathBuf, PathBuf), String> {
    let trimmed = unquote_trimmed(raw_target);
    if trimmed.is_empty() {
        return Err("empty path in OLS config directive".to_string());
    }
    let raw_path = Path::new(trimmed);
    let combined = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        base_dir.join(raw_path)
    };

    // Determine which root applies before normalizing away `..`.
    let norm = lexical_normalize(&combined);
    let effective_root = if norm.starts_with(allowed_root) {
        allowed_root.to_path_buf()
    } else if allow_lsws_fallback
        && allowed_root.starts_with("/usr/local/lsws")
        && norm.starts_with("/usr/local/lsws")
    {
        PathBuf::from("/usr/local/lsws")
    } else {
        return Err(format!(
            "path '{}' escapes allowed OLS config root '{}'",
            trimmed,
            allowed_root.display()
        ));
    };

    // Walk un-normalized components to catch `symlink_dir/../file` tricks and
    // any intermediate `..` stepping above `effective_root`.
    let mut cur = PathBuf::new();
    let mut inside_root = false;
    for comp in combined.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if inside_root && cur == effective_root {
                    return Err(format!(
                        "path traversal '{}' escapes OLS config root '{}'",
                        trimmed,
                        effective_root.display()
                    ));
                }
                cur.pop();
            }
            Component::Normal(n) => {
                cur.push(n);
                if inside_root {
                    if let Ok(meta) = fs::symlink_metadata(&cur) {
                        if meta.file_type().is_symlink() {
                            return Err(format!("refusing to follow symlink '{}'", cur.display()));
                        }
                    }
                }
            }
        }
        if cur == effective_root {
            inside_root = true;
        }
    }

    if !norm.starts_with(&effective_root) {
        return Err(format!(
            "path '{}' escapes allowed OLS config root '{}'",
            trimmed,
            effective_root.display()
        ));
    }

    check_no_symlinks_under(&effective_root, &norm)?;
    Ok((norm, effective_root))
}

fn check_no_symlinks_under(base: &Path, target: &Path) -> Result<(), String> {
    // Check `base` itself in case it was not already canonicalized.
    match fs::symlink_metadata(base) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to follow symlink '{}'", base.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("cannot stat '{}': {}", base.display(), e));
        }
    }

    let rel = target.strip_prefix(base).map_err(|_| {
        format!(
            "path '{}' escapes allowed root '{}'",
            target.display(),
            base.display()
        )
    })?;
    let mut cur = base.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(n) => {
                cur.push(n);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!("refusing to follow symlink '{}'", cur.display()));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => {
                        return Err(format!("cannot stat '{}': {}", cur.display(), e));
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "unexpected parent traversal in '{}'",
                    target.display()
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Verify that an optional directory beneath canonicalized `root` does not traverse
/// symlinks in any component and, if it exists, canonicalizes strictly beneath `root`.
fn verify_optional_dir_no_symlink(root: &Path, target: &Path) -> Result<(), String> {
    check_no_symlinks_under(root, target)?;
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to follow symlink '{}'", target.display()));
            }
            if !meta.is_dir() {
                return Err(format!("'{}' is not a directory", target.display()));
            }
            let canon = fs::canonicalize(target)
                .map_err(|e| format!("cannot canonicalize '{}': {}", target.display(), e))?;
            if !canon.starts_with(root) || canon == root {
                return Err(format!(
                    "path '{}' escapes allowed server root '{}'",
                    target.display(),
                    root.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat '{}': {}", target.display(), e)),
    }
}

fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

/// Match a POSIX-style character class starting at `pat[start] == b'['`.
/// Returns `Some((matched, next_index))` if properly closed with `]`, or `None`
/// if unclosed (caller should treat `[` as a literal character).
fn match_char_class(pat: &[u8], start: usize, ch: u8) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= pat.len() {
        return None;
    }
    let negated = pat[i] == b'!' || pat[i] == b'^';
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < pat.len() {
        if pat[i] == b']' && !first {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        first = false;
        let lo = pat[i];
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            let hi = pat[i + 2];
            if ch >= lo && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if ch == lo {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < p.len() && p[pi] == b'[' {
            if let Some((matched, next_pi)) = match_char_class(p, pi, t[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                } else if let Some(sp) = star_pi {
                    pi = sp + 1;
                    star_ti += 1;
                    ti = star_ti;
                } else {
                    return false;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn expand_include_targets(
    base_dir: &Path,
    raw_pattern: &str,
    allowed_root: &Path,
    allow_lsws_fallback: bool,
    dir_entries_seen: &mut usize,
    matches_seen: &mut usize,
) -> Result<(Vec<PathBuf>, PathBuf, bool), String> {
    let trimmed = unquote_trimmed(raw_pattern);
    if !has_glob_meta(trimmed) {
        let (path, eff_root) =
            resolve_confined_path(base_dir, trimmed, allowed_root, allow_lsws_fallback)?;
        return Ok((vec![path], eff_root, false));
    }

    // Validate the static prefix up to the first wildcard segment.
    let combined = if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        base_dir.join(trimmed)
    };

    let mut raw_static_prefix = PathBuf::new();
    let mut wildcard_segs: Vec<String> = Vec::new();
    let mut hit_wildcard = false;
    for comp in combined.components() {
        match comp {
            Component::Prefix(p) if !hit_wildcard => raw_static_prefix.push(p.as_os_str()),
            Component::RootDir if !hit_wildcard => raw_static_prefix.push(comp.as_os_str()),
            Component::CurDir if !hit_wildcard => raw_static_prefix.push(comp.as_os_str()),
            Component::ParentDir if !hit_wildcard => raw_static_prefix.push(comp.as_os_str()),
            Component::Normal(n) => {
                let s = n.to_string_lossy();
                if !hit_wildcard && !has_glob_meta(&s) {
                    raw_static_prefix.push(n);
                } else {
                    hit_wildcard = true;
                    wildcard_segs.push(s.into_owned());
                }
            }
            _ => {
                if hit_wildcard {
                    wildcard_segs.push(comp.as_os_str().to_string_lossy().into_owned());
                }
            }
        }
    }

    if wildcard_segs.iter().any(|s| s == "..") {
        return Err(format!(
            "refusing parent traversal after wildcard in include '{}'",
            trimmed
        ));
    }

    let static_prefix_str = if raw_static_prefix.as_os_str().is_empty() {
        ".".to_string()
    } else {
        raw_static_prefix.to_string_lossy().into_owned()
    };

    let (static_prefix, eff_root) = resolve_confined_path(
        base_dir,
        &static_prefix_str,
        allowed_root,
        allow_lsws_fallback,
    )?;

    let mut results = Vec::new();
    expand_glob_segments(
        &static_prefix,
        &wildcard_segs,
        &eff_root,
        dir_entries_seen,
        matches_seen,
        &mut results,
    )?;
    results.sort();
    Ok((results, eff_root, true))
}

fn expand_glob_segments(
    dir: &Path,
    segs: &[String],
    eff_root: &Path,
    dir_entries_seen: &mut usize,
    matches_seen: &mut usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if segs.is_empty() {
        *matches_seen += 1;
        if *matches_seen > MAX_GLOB_MATCHES {
            return Err(format!(
                "include glob match limit ({}) exceeded at '{}'",
                MAX_GLOB_MATCHES,
                dir.display()
            ));
        }
        out.push(dir.to_path_buf());
        return Ok(());
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot stat '{}': {}", dir.display(), e)),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to follow symlink '{}'", dir.display()));
    }
    if !meta.is_dir() {
        return Ok(());
    }

    let rd = fs::read_dir(dir)
        .map_err(|e| format!("cannot read directory '{}': {}", dir.display(), e))?;
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("read_dir error in '{}': {}", dir.display(), e))?;
        *dir_entries_seen += 1;
        if *dir_entries_seen > MAX_GLOB_DIR_ENTRIES {
            return Err(format!(
                "include glob traversal limit ({} directory entries) exceeded in '{}'",
                MAX_GLOB_DIR_ENTRIES,
                dir.display()
            ));
        }
        entries.push(entry.path());
    }
    entries.sort();

    let pat = &segs[0];
    let rest = &segs[1..];
    for path in entries {
        let fname = match path.file_name().and_then(|s| s.to_str()) {
            Some(n) => n,
            None => continue,
        };
        if !glob_match(pat, fname) {
            continue;
        }
        if !path.starts_with(eff_root) {
            return Err(format!(
                "include match '{}' escapes allowed root '{}'",
                path.display(),
                eff_root.display()
            ));
        }
        let emeta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if emeta.file_type().is_symlink() {
            return Err(format!(
                "refusing to follow symlink matched by include glob: '{}'",
                path.display()
            ));
        }
        if rest.is_empty() {
            if emeta.is_file() {
                *matches_seen += 1;
                if *matches_seen > MAX_GLOB_MATCHES {
                    return Err(format!(
                        "include glob match limit ({}) exceeded at '{}'",
                        MAX_GLOB_MATCHES,
                        path.display()
                    ));
                }
                out.push(path);
            }
        } else if emeta.is_dir() {
            expand_glob_segments(&path, rest, eff_root, dir_entries_seen, matches_seen, out)?;
        }
    }
    Ok(())
}

/// Strip surrounding matching `"..."` or `'...'` quotes after trimming ASCII whitespace.
fn unquote_trimmed(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2 {
        let bytes = t.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return &t[1..t.len() - 1];
        }
    }
    t
}

/// Strip inline `#` comment outside quotes.
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: u8 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

/// Split a single OLS segment into (keyword, rest) respecting quotes.
fn split_key_value(seg: &str) -> Option<(&str, &str)> {
    let t = seg.trim();
    if t.is_empty() {
        return None;
    }
    let bytes = t.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let key = &t[..i];
    let val = t[i..].trim();
    Some((key, val))
}

#[derive(Debug)]
enum SegToken<'a> {
    Text(&'a str),
    OpenBrace,
    CloseBrace,
}

/// Split a comment-stripped line into text chunks and unquoted `{` / `}` tokens,
/// treating `${...}` variable references as ordinary value text rather than block braces.
fn lex_braces(line: &str) -> Result<Vec<SegToken<'_>>, String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut quote: u8 = 0;
    let mut start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            let mut j = i + 2;
            let mut closed = false;
            while j < bytes.len() {
                if bytes[j] == b'}' {
                    closed = true;
                    break;
                }
                j += 1;
            }
            if !closed {
                return Err(format!(
                    "unclosed variable expansion '${{' in '{}'",
                    line.trim()
                ));
            }
            i = j + 1;
            continue;
        } else if b == b'{' || b == b'}' {
            let chunk = line[start..i].trim();
            if !chunk.is_empty() {
                out.push(SegToken::Text(chunk));
            }
            if b == b'{' {
                out.push(SegToken::OpenBrace);
            } else {
                out.push(SegToken::CloseBrace);
            }
            start = i + 1;
        }
        i += 1;
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(SegToken::Text(tail));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn parse_into_block(
    loader: &mut LoaderState,
    file_path: &Path,
    content: &str,
    target: &mut Block,
    vars: &mut ScopeVars,
    include_allowed_root: &Path,
    include_base_dir: Option<&Path>,
    allow_lsws_fallback: bool,
    depth: usize,
) -> Result<(), String> {
    let file_display = file_path.display().to_string();
    let file_dir = include_base_dir
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| file_path.parent().filter(|p| !p.as_os_str().is_empty()))
        .unwrap_or_else(|| Path::new("."));

    // Maintain a stack of nested blocks opened inside this file (with saved scope vars).
    let mut stack: Vec<(Block, ScopeVars)> = Vec::new();
    let mut pending_header: Option<(String, String, usize)> = None;
    let mut heredoc_tag: Option<String> = None;
    let mut heredoc_start_line: usize = 0;
    let mut heredoc_buf = String::new();
    let mut heredoc_target_is_stack = false;
    let mut heredoc_dir_idx: usize = 0;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');

        // Inside a `<<<TAG ... TAG` heredoc.
        if let Some(ref tag) = heredoc_tag {
            if line.trim() == tag.as_str() {
                let block = if heredoc_target_is_stack {
                    stack.last_mut().map(|(b, _)| b)
                } else {
                    Some(&mut *target)
                };
                if let Some(b) = block {
                    if let Some(dir) = b.directives.get_mut(heredoc_dir_idx) {
                        dir.heredoc = Some(std::mem::take(&mut heredoc_buf));
                    }
                }
                heredoc_tag = None;
            } else {
                heredoc_buf.push_str(line);
                heredoc_buf.push('\n');
            }
            continue;
        }

        let no_comment = strip_comment(line);
        let tokens =
            lex_braces(no_comment).map_err(|e| format!("{}:{}: {}", file_display, line_no, e))?;
        if tokens.is_empty() {
            continue;
        }

        for tok in tokens {
            match tok {
                SegToken::Text(txt) => {
                    if let Some((key, val)) = split_key_value(txt) {
                        // Save pending header in case the next token is `{`.
                        // We push it as a directive immediately ONLY if not followed by `{`.
                        if let Some((pk, pv, pl)) = pending_header.take() {
                            let (cur_block, cur_vars) = match stack.last_mut() {
                                Some((b, v)) => (b, v),
                                None => (&mut *target, &mut *vars),
                            };
                            handle_directive(
                                loader,
                                file_dir,
                                &file_display,
                                pl,
                                pk,
                                pv,
                                cur_block,
                                cur_vars,
                                include_allowed_root,
                                allow_lsws_fallback,
                                depth,
                            )?;
                        }
                        if let Some(after_heredoc) = val.strip_prefix("<<<") {
                            let tag = after_heredoc.trim();
                            let cur_block = match stack.last_mut() {
                                Some((b, _)) => b,
                                None => &mut *target,
                            };
                            let idx_in_block = cur_block.directives.len();
                            cur_block.directives.push(Directive {
                                key_lower: key.to_ascii_lowercase(),
                                value: val.to_string(),
                                heredoc: None,
                                file: file_display.clone(),
                                line: line_no,
                            });
                            if !tag.is_empty() {
                                heredoc_tag = Some(tag.to_string());
                                heredoc_start_line = line_no;
                                heredoc_buf.clear();
                                heredoc_target_is_stack = !stack.is_empty();
                                heredoc_dir_idx = idx_in_block;
                            }
                        } else {
                            pending_header = Some((key.to_string(), val.to_string(), line_no));
                        }
                    }
                }
                SegToken::OpenBrace => {
                    if stack.len() >= MAX_BLOCK_DEPTH {
                        return Err(format!(
                            "block nesting depth limit ({}) exceeded at '{}:{}'",
                            MAX_BLOCK_DEPTH, file_display, line_no
                        ));
                    }
                    let (kind, name, hdr_line) = pending_header
                        .take()
                        .unwrap_or_else(|| (String::new(), String::new(), line_no));
                    let kind_lower = kind.to_ascii_lowercase();
                    let name_clean = unquote_trimmed(&name).to_string();
                    let mut child_vars = stack
                        .last()
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| vars.clone());
                    if kind_lower == "virtualhost" && !name_clean.is_empty() {
                        child_vars.vh_name = Some(name_clean.clone());
                        child_vars.vh_root = None;
                        child_vars.doc_root = None;
                    }
                    let new_block =
                        Block::new(kind_lower, name_clean, file_display.clone(), hdr_line);
                    stack.push((new_block, child_vars));
                }
                SegToken::CloseBrace => {
                    if let Some((pk, pv, pl)) = pending_header.take() {
                        let (cur_block, cur_vars) = match stack.last_mut() {
                            Some((b, v)) => (b, v),
                            None => (&mut *target, &mut *vars),
                        };
                        handle_directive(
                            loader,
                            file_dir,
                            &file_display,
                            pl,
                            pk,
                            pv,
                            cur_block,
                            cur_vars,
                            include_allowed_root,
                            allow_lsws_fallback,
                            depth,
                        )?;
                    }
                    if let Some((finished, _)) = stack.pop() {
                        let parent = match stack.last_mut() {
                            Some((b, _)) => b,
                            None => &mut *target,
                        };
                        parent.blocks.push(finished);
                    }
                }
            }
        }
    }

    if let Some(tag) = heredoc_tag.take() {
        return Err(format!(
            "unterminated heredoc '<<<{}' started at '{}:{}'",
            tag, file_display, heredoc_start_line
        ));
    }

    if let Some((pk, pv, pl)) = pending_header.take() {
        let (cur_block, cur_vars) = match stack.last_mut() {
            Some((b, v)) => (b, v),
            None => (&mut *target, &mut *vars),
        };
        handle_directive(
            loader,
            file_dir,
            &file_display,
            pl,
            pk,
            pv,
            cur_block,
            cur_vars,
            include_allowed_root,
            allow_lsws_fallback,
            depth,
        )?;
    }

    while let Some((finished, _)) = stack.pop() {
        let parent = match stack.last_mut() {
            Some((b, _)) => b,
            None => &mut *target,
        };
        parent.blocks.push(finished);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_directive(
    loader: &mut LoaderState,
    file_dir: &Path,
    file_display: &str,
    line_no: usize,
    key: String,
    value: String,
    target: &mut Block,
    vars: &mut ScopeVars,
    include_allowed_root: &Path,
    allow_lsws_fallback: bool,
    depth: usize,
) -> Result<(), String> {
    let key_lower = key.to_ascii_lowercase();
    if key_lower == "vhroot" {
        let expanded = vars.expand(unquote_trimmed(&value));
        vars.vh_root = Some(resolve_against_server_root(&loader.server_root, &expanded));
    } else if key_lower == "docroot" {
        let expanded = vars.expand(unquote_trimmed(&value));
        vars.doc_root = Some(expanded);
    }

    if key_lower == "include" {
        let expanded = vars.expand(unquote_trimmed(&value));
        let (paths, eff_root, is_glob) = expand_include_targets(
            file_dir,
            &expanded,
            include_allowed_root,
            allow_lsws_fallback,
            &mut loader.glob_dir_entries,
            &mut loader.glob_matches,
        )?;
        for inc_path in paths {
            if let Some((canon, inc_content)) =
                loader.read_checked_file(&inc_path, &eff_root, allow_lsws_fallback, depth + 1)?
            {
                loader.active_stack.insert(canon.clone());
                let res = parse_into_block(
                    loader,
                    &inc_path,
                    &inc_content,
                    target,
                    vars,
                    include_allowed_root,
                    None,
                    allow_lsws_fallback,
                    depth + 1,
                );
                loader.active_stack.remove(&canon);
                res?;
            } else if !is_glob {
                loader.missing_findings.push(OlsFinding {
                    rule_id: "LHT-OLS-005",
                    severity: OlsSeverity::Uncertain,
                    file: file_display.to_string(),
                    line: line_no,
                    message: format!(
                        "Literal include target '{}' not found; configuration audit is incomplete",
                        inc_path.display()
                    ),
                    evidence: format!("include={}, status=not_found", expanded),
                    remediation: format!(
                        "Ensure '{}' exists and is readable, or remove the stale include directive.",
                        inc_path.display()
                    ),
                });
            }
        }
        return Ok(());
    }

    target.directives.push(Directive {
        key_lower,
        value,
        heredoc: None,
        file: file_display.to_string(),
        line: line_no,
    });
    Ok(())
}

fn parse_positive_u64(raw: &str) -> Option<u64> {
    let s = unquote_trimmed(raw);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn parse_env_php_lsapi_children(block: &Block) -> (Option<u64>, bool) {
    let mut found: Option<u64> = None;
    let mut ambiguous = false;
    for dir in block.all_directives("env") {
        let raw = unquote_trimmed(&dir.value);
        // Handle `PHP_LSAPI_CHILDREN=35` (possibly with whitespace around `=` or trailing tokens).
        for part in raw.split_whitespace() {
            let p = unquote_trimmed(part);
            if let Some(rhs) = p.strip_prefix("PHP_LSAPI_CHILDREN=") {
                match parse_positive_u64(rhs) {
                    Some(n) if n > 0 => {
                        found = Some(n);
                        ambiguous = false;
                    }
                    _ => {
                        found = None;
                        ambiguous = true;
                    }
                }
            } else if p == "PHP_LSAPI_CHILDREN" {
                ambiguous = true;
            }
        }
        // Also support `PHP_LSAPI_CHILDREN = 35`.
        if let Some((lhs, rhs)) = raw.split_once('=') {
            if lhs.trim() == "PHP_LSAPI_CHILDREN" && !raw.contains("PHP_LSAPI_CHILDREN=") {
                match parse_positive_u64(rhs) {
                    Some(n) if n > 0 => {
                        found = Some(n);
                        ambiguous = false;
                    }
                    _ => {
                        found = None;
                        ambiguous = true;
                    }
                }
            }
        }
    }
    (found, ambiguous)
}

fn collect_extprocessors<'a>(block: &'a Block, out: &mut Vec<&'a Block>) {
    for sub in &block.blocks {
        if sub.kind_lower == "extprocessor" {
            out.push(sub);
        }
        collect_extprocessors(sub, out);
    }
}

fn audit_extprocessor_rules(
    root: &Block,
    httpd_workers: Option<u64>,
    httpd_workers_ambiguous: bool,
    findings: &mut Vec<OlsFinding>,
) {
    let mut procs = Vec::new();
    collect_extprocessors(root, &mut procs);

    for proc_block in procs {
        let name = if proc_block.name.is_empty() {
            "<unnamed>"
        } else {
            proc_block.name.as_str()
        };

        // LHT-OLS-002: backlog > 100 (applies to any extprocessor).
        if let Some(bl_dir) = proc_block.last_directive("backlog") {
            if let Some(bl) = parse_positive_u64(&bl_dir.value) {
                if bl > 100 {
                    findings.push(OlsFinding {
                        rule_id: "LHT-OLS-002",
                        severity: OlsSeverity::Warning,
                        file: bl_dir.file.clone(),
                        line: bl_dir.line,
                        message: format!(
                            "extprocessor '{}' sets backlog={}, which exceeds OpenLiteSpeed's 100 clamp/fallback limit",
                            name, bl
                        ),
                        evidence: format!("extprocessor={}, backlog={} (> 100)", name, bl),
                        remediation: format!(
                            "Lower 'backlog' to 100 or less in extprocessor '{}' to match OLS startup limits.",
                            name
                        ),
                    });
                }
            }
        }

        // LHT-OLS-001: LSAPI persistConn starvation.
        let is_lsapi = proc_block
            .last_directive("type")
            .map(|d| unquote_trimmed(&d.value).eq_ignore_ascii_case("lsapi"))
            .unwrap_or(false);
        if !is_lsapi {
            continue;
        }
        let persist_dir = match proc_block.last_directive("persistconn") {
            Some(d) => d,
            None => continue,
        };
        if parse_positive_u64(&persist_dir.value) != Some(1) {
            continue;
        }

        // Single-worker deployments cannot suffer multi-worker persistConn starvation.
        if httpd_workers == Some(1) && !httpd_workers_ambiguous {
            continue;
        }

        let max_conns_dir = proc_block.last_directive("maxconns");
        let (max_conns, max_conns_ambig) = match max_conns_dir {
            Some(d) => match parse_positive_u64(&d.value) {
                Some(n) if n > 0 => (Some(n), false),
                _ => (None, true),
            },
            None => (None, false),
        };

        let instances_dir = proc_block.last_directive("instances");
        let (instances, instances_ambig) = match instances_dir {
            Some(d) => match parse_positive_u64(&d.value) {
                Some(n) => (n.max(1), false),
                None => (1, true),
            },
            None => (1, false),
        };

        let (php_children, children_ambig) = parse_env_php_lsapi_children(proc_block);

        let mut missing_or_ambig: Vec<&'static str> = Vec::new();
        if httpd_workers.is_none() || httpd_workers_ambiguous {
            missing_or_ambig.push("httpdWorkers");
        }
        if max_conns.is_none() || max_conns_ambig {
            missing_or_ambig.push("maxConns");
        }
        if php_children.is_none() || children_ambig {
            missing_or_ambig.push("PHP_LSAPI_CHILDREN");
        }
        if instances_ambig {
            missing_or_ambig.push("instances");
        }

        if missing_or_ambig.is_empty() {
            let w = httpd_workers.unwrap();
            let mc = max_conns.unwrap();
            let ch = php_children.unwrap();
            let eff_children = ch.saturating_mul(instances);
            let total_conns = mc.saturating_mul(w);
            if w > 1 && total_conns > eff_children {
                findings.push(OlsFinding {
                    rule_id: "LHT-OLS-001",
                    severity: OlsSeverity::Error,
                    file: persist_dir.file.clone(),
                    line: persist_dir.line,
                    message: format!(
                        "LSAPI extprocessor '{}' has persistConn 1 with {}*{}={} connections exceeding PHP_LSAPI_CHILDREN*max(1,instances)={}",
                        name, w, mc, total_conns, eff_children
                    ),
                    evidence: format!(
                        "extprocessor={}, httpdWorkers={}, persistConn=1, maxConns={}, instances={}, PHP_LSAPI_CHILDREN={} ({} > {})",
                        name, w, mc, instances, ch, total_conns, eff_children
                    ),
                    remediation: format!(
                        "Set 'persistConn 0' in extprocessor '{}', or raise PHP_LSAPI_CHILDREN / lower maxConns so httpdWorkers * maxConns <= PHP_LSAPI_CHILDREN * max(1, instances).",
                        name
                    ),
                });
            }
        } else {
            let w_str = httpd_workers
                .map(|v| v.to_string())
                .unwrap_or_else(|| "omitted/auto".to_string());
            let mc_str = max_conns
                .map(|v| v.to_string())
                .unwrap_or_else(|| "omitted/ambiguous".to_string());
            let ch_str = php_children
                .map(|v| v.to_string())
                .unwrap_or_else(|| "omitted/ambiguous".to_string());
            findings.push(OlsFinding {
                rule_id: "LHT-OLS-001",
                severity: OlsSeverity::Uncertain,
                file: persist_dir.file.clone(),
                line: persist_dir.line,
                message: format!(
                    "LSAPI extprocessor '{}' enables persistConn 1, but {} omitted or ambiguous; cannot confirm worker starvation",
                    name,
                    missing_or_ambig.join(", ")
                ),
                evidence: format!(
                    "extprocessor={}, httpdWorkers={}, persistConn=1, maxConns={}, instances={}, PHP_LSAPI_CHILDREN={}, indeterminate=[{}]",
                    name,
                    w_str,
                    mc_str,
                    instances,
                    ch_str,
                    missing_or_ambig.join(", ")
                ),
                remediation: format!(
                    "Explicitly configure {} to verify capacity, or set 'persistConn 0' in extprocessor '{}' for multi-worker safety.",
                    missing_or_ambig.join(", "),
                    name
                ),
            });
        }
    }
}

fn tuning_or_root_directive<'a>(root: &'a Block, key_lower: &str) -> Option<&'a Directive> {
    let mut found: Option<&'a Directive> = None;
    for tuning in root.blocks_of("tuning") {
        if let Some(d) = tuning.last_directive(key_lower) {
            found = Some(d);
        }
    }
    found.or_else(|| root.last_directive(key_lower))
}

/// LHT-OLS-006: OLS 1.9.6 compression tiering audit using real `httpserver.cpp` defaults.
///
/// Defaults pinned to OLS 1.9.6:
///   enableGzipCompress=1, enableDynGzipCompress=0, gzipCompressLevel=4,
///   gzipAutoUpdateStatic=0, enableBrCompress=4 (non-zero = enabled),
///   brStaticCompressLevel=6, enableZstdCompress=4 (non-zero = enabled),
///   zstdCompressLevel=3, zstdStaticCompressLevel=3, compressibleTypes="default".
fn audit_compression_tiering(root: &Block, entry_file: &str, findings: &mut Vec<OlsFinding>) {
    let d_gzip = tuning_or_root_directive(root, "enablegzipcompress");
    let d_dyn_gzip = tuning_or_root_directive(root, "enabledyngzipcompress");
    let d_gzip_lvl = tuning_or_root_directive(root, "gzipcompresslevel");
    let d_gzip_static = tuning_or_root_directive(root, "gzipautoupdatestatic");
    let d_br = tuning_or_root_directive(root, "enablebrcompress");
    let d_br_static = tuning_or_root_directive(root, "brstaticcompresslevel");
    let d_zstd = tuning_or_root_directive(root, "enablezstdcompress");
    let d_zstd_lvl = tuning_or_root_directive(root, "zstdcompresslevel");
    let d_zstd_static = tuning_or_root_directive(root, "zstdstaticcompresslevel");
    let d_types = tuning_or_root_directive(root, "compressibletypes");

    let enable_gzip = d_gzip
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(1);
    let enable_dyn_gzip = d_dyn_gzip
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(0);
    let gzip_level = d_gzip_lvl
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(4);
    let gzip_auto_static = d_gzip_static
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(0);
    let enable_br = d_br.and_then(|d| parse_positive_u64(&d.value)).unwrap_or(4);
    let br_static_level = d_br_static
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(6);
    let enable_zstd = d_zstd
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(4);
    let zstd_level = d_zstd_lvl
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(3);
    let zstd_static_level = d_zstd_static
        .and_then(|d| parse_positive_u64(&d.value))
        .unwrap_or(3);

    // 1. High dynamic gzip compression level (> 4).
    if enable_dyn_gzip != 0 && gzip_level > 4 {
        let loc = d_gzip_lvl.or(d_dyn_gzip);
        let (file, line) = loc
            .map(|d| (d.file.clone(), d.line))
            .unwrap_or_else(|| (entry_file.to_string(), 1));
        findings.push(OlsFinding {
            rule_id: "LHT-OLS-006",
            severity: OlsSeverity::Warning,
            file,
            line,
            message: format!(
                "high dynamic gzip compression level ({}) increases worker CPU cost on dynamic PHP/API traffic; consider 1..4 for dynamic and higher static pre-compression",
                gzip_level
            ),
            evidence: format!(
                "enableDynGzipCompress={}, gzipCompressLevel={}",
                enable_dyn_gzip, gzip_level
            ),
            remediation: "Lower gzipCompressLevel to 1..4 for dynamic responses and rely on brStaticCompressLevel / zstdStaticCompressLevel for static assets.".to_string(),
        });
    }

    // 2. High dynamic zstd compression level (> 6). Note: enableZstdCompress is non-zero level (0..22).
    if enable_zstd != 0 && zstd_level > 6 {
        let loc = d_zstd_lvl.or(d_zstd);
        let (file, line) = loc
            .map(|d| (d.file.clone(), d.line))
            .unwrap_or_else(|| (entry_file.to_string(), 1));
        findings.push(OlsFinding {
            rule_id: "LHT-OLS-006",
            severity: OlsSeverity::Warning,
            file,
            line,
            message: format!(
                "high dynamic zstd compression level ({}) increases worker CPU cost; consider 1..6 for dynamic and 6..9 for zstdStaticCompressLevel",
                zstd_level
            ),
            evidence: format!(
                "enableZstdCompress={}, zstdCompressLevel={}",
                enable_zstd, zstd_level
            ),
            remediation: "Lower zstdCompressLevel to 1..6 for dynamic traffic and keep 6..9 in zstdStaticCompressLevel for cached static files.".to_string(),
        });
    }

    // 3. Server gzip enabled, but all static pre-compression disabled.
    if enable_gzip != 0 && br_static_level == 0 && zstd_static_level == 0 && gzip_auto_static == 0 {
        let loc = d_br_static.or(d_zstd_static).or(d_gzip_static).or(d_gzip);
        let (file, line) = loc
            .map(|d| (d.file.clone(), d.line))
            .unwrap_or_else(|| (entry_file.to_string(), 1));
        findings.push(OlsFinding {
            rule_id: "LHT-OLS-006",
            severity: OlsSeverity::Info,
            file,
            line,
            message: "server gzip compression is enabled while static pre-compression is disabled (brStaticCompressLevel=0, zstdStaticCompressLevel=0, gzipAutoUpdateStatic=0)".to_string(),
            evidence: format!(
                "enableGzipCompress={}, brStaticCompressLevel=0, zstdStaticCompressLevel=0, gzipAutoUpdateStatic=0",
                enable_gzip
            ),
            remediation: "Enable static pre-compression (e.g. brStaticCompressLevel 6, zstdStaticCompressLevel 6, or gzipAutoUpdateStatic 1) to offload CPU from live requests.".to_string(),
        });
    }

    // 4. Explicit custom compressibleTypes omitting application/json or text/css.
    if let Some(d) = d_types {
        let raw = unquote_trimmed(&d.value).trim();
        let lower = raw.to_ascii_lowercase();
        if !lower.is_empty() && lower != "default" {
            let tokens: Vec<&str> = lower
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|t| !t.is_empty())
                .collect();
            let has_broad_app = tokens
                .iter()
                .any(|&t| t == "default" || t == "application/*" || t == "*/*");
            if !has_broad_app {
                let has_json = tokens.contains(&"application/json");
                let has_css = tokens
                    .iter()
                    .any(|&t| t == "text/css" || t == "text/*" || t == "*/*");
                let mut missing = Vec::new();
                if !has_json {
                    missing.push("application/json");
                }
                if !has_css {
                    missing.push("text/css");
                }
                if !missing.is_empty() {
                    findings.push(OlsFinding {
                        rule_id: "LHT-OLS-006",
                        severity: OlsSeverity::Info,
                        file: d.file.clone(),
                        line: d.line,
                        message: format!(
                            "custom compressibleTypes omits {}; consider restoring 'default' or adding missing MIME types",
                            missing.join(", ")
                        ),
                        evidence: format!("compressibleTypes={}", raw),
                        remediation: "Use 'compressibleTypes default' (already covers text/*, application/javascript, application/json, image/svg+xml) or append the omitted MIME types.".to_string(),
                    });
                }
            }
        }
    }

    // 5. Server compression enabled, but a non-_AdminVHost virtualhost opts out completely.
    let server_compress_on = enable_gzip != 0 || enable_br != 0 || enable_zstd != 0;
    if server_compress_on {
        for vh in root.blocks_of("virtualhost") {
            if vh.name.eq_ignore_ascii_case("_AdminVHost") {
                continue;
            }
            let vh_gzip = match vh.last_directive("enablegzip") {
                Some(d) => (parse_positive_u64(&d.value), Some(d)),
                None => (None, None),
            };
            if vh_gzip.0 != Some(0) {
                continue;
            }
            let vh_br = vh
                .last_directive("enablebr")
                .and_then(|d| parse_positive_u64(&d.value))
                .unwrap_or(0);
            let vh_zstd = vh
                .last_directive("enablezstd")
                .and_then(|d| parse_positive_u64(&d.value))
                .unwrap_or(0);
            if vh_br == 0 && vh_zstd == 0 {
                let d = vh_gzip.1.unwrap();
                let vhost_name = if vh.name.is_empty() {
                    "<unnamed>"
                } else {
                    vh.name.as_str()
                };
                findings.push(OlsFinding {
                    rule_id: "LHT-OLS-006",
                    severity: OlsSeverity::Info,
                    file: d.file.clone(),
                    line: d.line,
                    message: format!(
                        "virtualhost '{}' disables gzip/brotli/zstd compression even though server-level compression is enabled",
                        vhost_name
                    ),
                    evidence: format!(
                        "virtualhost={}, enableGzip=0, enableBr={}, enableZstd={}",
                        vhost_name, vh_br, vh_zstd
                    ),
                    remediation: format!(
                        "Remove 'enableGzip 0' or enable Brotli/Zstd for virtualhost '{}' unless uncompressed responses are intentionally required.",
                        vhost_name
                    ),
                });
            }
        }
    }
}

fn find_litehttpd_module(root: &Block) -> (bool, Option<(String, usize)>) {
    let mut found_enabled = false;
    let mut disabled_loc: Option<(String, usize)> = None;
    for m in root.blocks_of("module") {
        if m.name.eq_ignore_ascii_case("litehttpd_htaccess") {
            match m.last_directive("ls_enabled") {
                Some(d) if parse_positive_u64(&d.value) == Some(0) => {
                    disabled_loc = Some((d.file.clone(), d.line));
                }
                _ => {
                    found_enabled = true;
                }
            }
        }
    }
    (found_enabled, disabled_loc)
}

fn find_allow_override_in_vhost(vh: &Block) -> Option<&Directive> {
    if let Some(d) = vh.last_directive("allowoverride") {
        return Some(d);
    }
    for rw in vh.blocks_of("rewrite") {
        if let Some(d) = rw.last_directive("allowoverride") {
            return Some(d);
        }
    }
    None
}

fn find_auto_load_htaccess_in_vhost(vh: &Block) -> Option<&Directive> {
    for rw in vh.blocks_of("rewrite") {
        if let Some(d) = rw.last_directive("autoloadhtaccess") {
            return Some(d);
        }
    }
    vh.last_directive("autoloadhtaccess")
}

fn allow_override_is_disabled(val: &str) -> bool {
    let v = unquote_trimmed(val);
    v == "0" || v.eq_ignore_ascii_case("none")
}

fn auto_load_htaccess_is_enabled(val: &str) -> bool {
    let v = unquote_trimmed(val);
    v == "1" || v.eq_ignore_ascii_case("on") || v.eq_ignore_ascii_case("yes")
}

fn audit_htaccess_module_and_vhosts(
    root: &Block,
    entry_file: &str,
    findings: &mut Vec<OlsFinding>,
) -> bool {
    let (module_enabled, disabled_loc) = find_litehttpd_module(root);
    if !module_enabled {
        let (file, line, evidence) = match disabled_loc {
            Some((f, l)) => (f, l, "module=litehttpd_htaccess, ls_enabled=0".to_string()),
            None => (
                entry_file.to_string(),
                1,
                "module=litehttpd_htaccess, status=missing".to_string(),
            ),
        };
        findings.push(OlsFinding {
            rule_id: "LHT-OLS-003",
            severity: OlsSeverity::Warning,
            file,
            line,
            message: "Server configuration does not enable 'module litehttpd_htaccess'".to_string(),
            evidence,
            remediation: "Add 'module litehttpd_htaccess { ls_enabled 1 }' in httpd_config.conf to enable LiteHTTPD .htaccess compatibility.".to_string(),
        });
    }

    let srv_allow_override = root.last_directive("allowoverride");
    for vh in root.blocks_of("virtualhost") {
        if vh.name.eq_ignore_ascii_case("_AdminVHost") {
            continue;
        }
        let vhost_name = if vh.name.is_empty() {
            "<unnamed>"
        } else {
            vh.name.as_str()
        };

        let ao_dir = find_allow_override_in_vhost(vh).or(srv_allow_override);
        let auto_dir = find_auto_load_htaccess_in_vhost(vh);

        // When module litehttpd_htaccess is active, OLS native autoLoadHtaccess 1/on/yes
        // double-processes ErrorDocument, Options, and RewriteRule directives.
        if module_enabled {
            if let Some(d) = auto_dir {
                if auto_load_htaccess_is_enabled(&d.value) {
                    let val = unquote_trimmed(&d.value);
                    findings.push(OlsFinding {
                        rule_id: "LHT-OLS-003",
                        severity: OlsSeverity::Warning,
                        file: d.file.clone(),
                        line: d.line,
                        message: format!(
                            "virtualhost '{}' enables 'autoLoadHtaccess {}' alongside 'module litehttpd_htaccess', causing double-processing conflicts (ErrorDocument, Options, RewriteRule)",
                            vhost_name, val
                        ),
                        evidence: format!(
                            "virtualhost={}, autoLoadHtaccess={}, litehttpd_htaccess=enabled",
                            vhost_name, val
                        ),
                        remediation: format!(
                            "Set 'autoLoadHtaccess 0' for virtualhost '{}' so LiteHTTPD handles .htaccess exclusively without double-processing.",
                            vhost_name
                        ),
                    });
                }
            }
        }

        match ao_dir {
            None => {
                findings.push(OlsFinding {
                    rule_id: "LHT-OLS-003",
                    severity: OlsSeverity::Warning,
                    file: vh.file.clone(),
                    line: vh.line,
                    message: format!(
                        "virtualhost '{}' does not set 'allowOverride'",
                        vhost_name
                    ),
                    evidence: format!("virtualhost={}, allowOverride=missing", vhost_name),
                    remediation: format!(
                        "Set 'allowOverride 255' for virtualhost '{}' if .htaccess compatibility is expected.",
                        vhost_name
                    ),
                });
            }
            Some(d) if allow_override_is_disabled(&d.value) => {
                let val = unquote_trimmed(&d.value);
                findings.push(OlsFinding {
                    rule_id: "LHT-OLS-003",
                    severity: OlsSeverity::Warning,
                    file: d.file.clone(),
                    line: d.line,
                    message: format!(
                        "virtualhost '{}' disables .htaccess overrides via 'allowOverride {}'",
                        vhost_name, val
                    ),
                    evidence: format!("virtualhost={}, allowOverride={}", vhost_name, val),
                    remediation: format!(
                        "Set 'allowOverride 255' for virtualhost '{}' if .htaccess overrides are expected.",
                        vhost_name
                    ),
                });
            }
            Some(_) => {}
        }
    }

    module_enabled
}

fn is_wildcard_7080(addr: &str) -> bool {
    let a = unquote_trimmed(addr).trim().to_ascii_lowercase();
    a == "*:7080" || a == "0.0.0.0:7080" || a == "[::]:7080"
}

fn audit_legacy_admin_config(
    loader: &mut LoaderState,
    findings: &mut Vec<OlsFinding>,
) -> Result<(), String> {
    let admin_dir = loader.server_root.join("admin");
    let conf_dir = admin_dir.join("conf");
    let admin_conf = conf_dir.join("admin_config.conf");

    // Only inspect if admin, admin/conf, and admin_config.conf are non-symlink regular entries.
    for (p, expect_dir) in [(&admin_dir, true), (&conf_dir, true), (&admin_conf, false)] {
        match fs::symlink_metadata(p) {
            Ok(m) => {
                if m.file_type().is_symlink() {
                    return Ok(());
                }
                if expect_dir && !m.is_dir() {
                    return Ok(());
                }
                if !expect_dir && !m.is_file() {
                    return Ok(());
                }
            }
            Err(_) => return Ok(()),
        }
    }

    let server_root_clone = loader.server_root.clone();
    let loaded = loader.read_checked_file(&admin_conf, &server_root_clone, false, 0)?;
    let (canon, content) = match loaded {
        Some(pair) => pair,
        None => return Ok(()),
    };

    let mut admin_root = Block::new(
        "root".to_string(),
        String::new(),
        admin_conf.display().to_string(),
        1,
    );
    let mut vars = ScopeVars {
        server_root: server_root_clone.display().to_string(),
        ..ScopeVars::default()
    };
    loader.active_stack.insert(canon.clone());
    let parse_res = parse_into_block(
        loader,
        &admin_conf,
        &content,
        &mut admin_root,
        &mut vars,
        &conf_dir,
        None,
        false,
        0,
    );
    loader.active_stack.remove(&canon);
    parse_res?;

    let admin_php_path = admin_dir.join("fcgi-bin").join("admin_php");
    let admin_php_on_disk = fs::symlink_metadata(&admin_php_path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false);
    let admin_php_in_conf = admin_root.blocks_of("extprocessor").any(|p| {
        p.name.to_ascii_lowercase().contains("admin_php")
            || p.last_directive("path")
                .map(|d| d.value.to_ascii_lowercase().contains("admin_php"))
                .unwrap_or(false)
    });
    let admin_vhost_active = admin_root
        .blocks_of("virtualhost")
        .any(|vh| vh.name.eq_ignore_ascii_case("_AdminVHost"))
        || admin_root.blocks_of("listener").any(|l| {
            l.all_directives("map")
                .any(|d| d.value.to_ascii_lowercase().contains("_adminvhost"))
        });

    if !(admin_php_on_disk || admin_php_in_conf || admin_vhost_active) {
        return Ok(());
    }

    for listener in admin_root.blocks_of("listener") {
        if let Some(addr_dir) = listener.last_directive("address") {
            if is_wildcard_7080(&addr_dir.value) {
                let mut markers = Vec::new();
                if admin_php_on_disk || admin_php_in_conf {
                    markers.push("admin_php");
                }
                if admin_vhost_active {
                    markers.push("_AdminVHost");
                }
                findings.push(OlsFinding {
                    rule_id: "LHT-OLS-004",
                    severity: OlsSeverity::Warning,
                    file: addr_dir.file.clone(),
                    line: addr_dir.line,
                    message: format!(
                        "Legacy OLS WebAdmin listens on {} with {}; consider migrating to zero-PHP litehttpd-admin",
                        unquote_trimmed(&addr_dir.value),
                        markers.join("+")
                    ),
                    evidence: format!(
                        "listener={}, address={}, legacy={}",
                        listener.name,
                        unquote_trimmed(&addr_dir.value),
                        markers.join("+")
                    ),
                    remediation: "Migrate to the zero-PHP litehttpd-admin daemon (e.g. 'litehttpd-admin takeover-7080') or restrict legacy WebAdmin to 127.0.0.1:7080.".to_string(),
                });
            }
        }
    }

    Ok(())
}

fn is_wordpress_root(dir: &Path) -> bool {
    match fs::symlink_metadata(dir) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
        _ => return false,
    }
    let wp_config = dir.join("wp-config.php");
    if fs::symlink_metadata(&wp_config)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
    {
        return true;
    }
    let wp_includes = dir.join("wp-includes");
    fs::symlink_metadata(&wp_includes)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

fn read_small_regular_beneath(root: &Path, path: &Path) -> Option<String> {
    let (file, meta) = open_regular_beneath(root, path).ok()??;
    if meta.len() > MAX_SINGLE_FILE_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_SINGLE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_SINGLE_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Check if a string mentions the WordPress search query parameter `s=` at a token boundary.
fn mentions_query_param_s(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] == b's' && bytes[i + 1] == b'=' {
            let valid_prev = i == 0
                || matches!(
                    bytes[i - 1],
                    b'&' | b'?'
                        | b'|'
                        | b'('
                        | b')'
                        | b'^'
                        | b' '
                        | b'\t'
                        | b','
                        | b':'
                        | b'"'
                        | b'\''
                        | b'b' // \bs=
                        | b']'
                );
            if valid_prev {
                // Reject `\bs=` false match if previous char was `b` without backslash.
                if i >= 1 && bytes[i - 1] == b'b' {
                    if i >= 2 && bytes[i - 2] == b'\\' {
                        return true;
                    }
                } else {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn text_excludes_wp_search_qs(text: &str) -> bool {
    let mut pending_s_cond = false;
    for raw_line in text.lines() {
        let line = strip_comment(raw_line.trim_end_matches('\r')).trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        // Direct OLS/LSCache parameter exclusion lines.
        for key in [
            "donotcacheqs",
            "excludeqs",
            "qsexclude",
            "nocacheqs",
            "qscacheexclude",
            "nocachequery",
            "cacheexcludeqs",
        ] {
            if let Some(rest) = lower.strip_prefix(key) {
                if rest.starts_with(|c: char| c.is_ascii_whitespace() || c == '=') {
                    let rhs = rest.trim_start_matches(|c: char| {
                        c.is_ascii_whitespace() || c == '=' || c == '"' || c == '\''
                    });
                    if rhs
                        .split(|c: char| {
                            c.is_ascii_whitespace() || c == ',' || c == '"' || c == '\''
                        })
                        .any(|tok| tok == "s" || tok == "s=" || tok == "?s=")
                    {
                        return true;
                    }
                }
            }
        }

        if lower.contains("cachekeymodify") && lower.contains("-qs:s") {
            return true;
        }

        // RewriteCond %{QUERY_STRING} ... s=  followed by RewriteRule ... no-cache.
        if lower.starts_with("rewritecond")
            && lower.contains("%{query_string}")
            && mentions_query_param_s(&lower)
        {
            pending_s_cond = true;
            continue;
        }
        if lower.starts_with("rewriterule") {
            if pending_s_cond
                && (lower.contains("no-cache")
                    || lower.contains("nocache")
                    || lower.contains("lscache_no_cache")
                    || lower.contains("cache-lookup:no")
                    || lower.contains("cache-control:no"))
            {
                return true;
            }
            pending_s_cond = false;
        }
    }
    false
}

fn cache_module_qscache_enabled(cache_block: &Block) -> Option<(String, usize)> {
    // Check if module cache is explicitly disabled.
    if let Some(en) = cache_block.last_directive("ls_enabled") {
        if parse_positive_u64(&en.value) == Some(0) {
            return None;
        }
    }

    if let Some(qs) = cache_block.last_directive("qscache") {
        if parse_positive_u64(&qs.value) == Some(1) {
            return Some((qs.file.clone(), qs.line));
        }
        return None;
    }

    // Check `param <<<END_param ... END_param` or `moduleParameters` heredoc.
    for dir in &cache_block.directives {
        if dir.key_lower == "param" || dir.key_lower == "moduleparameters" {
            let body = dir.heredoc.as_deref().unwrap_or(dir.value.as_str());
            for (offset, raw_line) in body.lines().enumerate() {
                let line = strip_comment(raw_line.trim_end_matches('\r')).trim();
                if let Some((k, v)) = split_key_value(line) {
                    if k.eq_ignore_ascii_case("qscache") && parse_positive_u64(v) == Some(1) {
                        return Some((dir.file.clone(), dir.line + offset + 1));
                    }
                }
            }
        }
    }
    None
}

fn cache_block_excludes_s(cache_block: &Block) -> bool {
    for dir in &cache_block.directives {
        if let Some(ref body) = dir.heredoc {
            if text_excludes_wp_search_qs(body) {
                return true;
            }
        }
        let line = format!("{} {}", dir.key_lower, dir.value);
        if text_excludes_wp_search_qs(&line) {
            return true;
        }
    }
    false
}

fn block_has_rewrite_s_exclusion(block: &Block) -> bool {
    for rw in block.blocks_of("rewrite") {
        for dir in rw.all_directives("rules") {
            let body = dir.heredoc.as_deref().unwrap_or(dir.value.as_str());
            if text_excludes_wp_search_qs(body) {
                return true;
            }
        }
    }
    false
}

fn htaccess_blocks_uploads_php(content: &str, require_uploads_path: bool) -> bool {
    let mut in_files_php = false;
    let mut files_depth = 0usize;
    let mut in_ifmod_depth = 0usize;

    for raw_line in content.lines() {
        let line = strip_comment(raw_line.trim_end_matches('\r')).trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        if lower.starts_with("<ifmodule") {
            in_ifmod_depth += 1;
            continue;
        }
        if lower.starts_with("</ifmodule") {
            in_ifmod_depth = in_ifmod_depth.saturating_sub(1);
            continue;
        }

        if lower.starts_with("<filesmatch") || lower.starts_with("<files ") {
            files_depth += 1;
            if lower.contains("php") || lower.contains("phtml") || lower.contains("phar") {
                in_files_php = true;
            }
            continue;
        }
        if lower.starts_with("</filesmatch") || lower.starts_with("</files>") {
            files_depth = files_depth.saturating_sub(1);
            if files_depth == 0 {
                in_files_php = false;
            }
            continue;
        }

        let is_deny = lower.contains("require all denied")
            || lower.contains("deny from all")
            || lower.contains("sethandler none")
            || (lower.starts_with("removehandler") && lower.contains("php"))
            || (lower.starts_with("removetype") && lower.contains("php"))
            || (lower.contains("php_flag") && lower.contains("engine") && lower.contains("off"))
            || (lower.contains("php_admin_flag")
                && lower.contains("engine")
                && lower.contains("off"));

        if is_deny && !require_uploads_path && (in_files_php || files_depth == 0) {
            // Avoid counting unrelated global directives inside an active <IfModule> unless clearly PHP-scoped.
            if in_files_php
                || lower.contains("php")
                || lower.contains("sethandler none")
                || (in_ifmod_depth == 0
                    && (lower.contains("require all denied") || lower.contains("deny from all")))
            {
                return true;
            }
        }

        if lower.starts_with("rewriterule")
            && lower.contains("php")
            && (lower.contains("[f")
                || lower.contains(",f")
                || lower.contains("r=403")
                || lower.contains("forbidden"))
            && (!require_uploads_path || lower.contains("uploads"))
        {
            return true;
        }
    }
    false
}

fn context_blocks_uploads_php(ctx: &Block) -> bool {
    let name_lower = ctx.name.to_ascii_lowercase();
    if !name_lower.contains("wp-content/uploads") {
        return false;
    }

    if let Some(ab) = ctx.last_directive("allowbrowse") {
        if parse_positive_u64(&ab.value) == Some(0) {
            return true;
        }
    }

    for ac in ctx.blocks_of("accesscontrol") {
        for deny in ac.all_directives("deny") {
            let v = unquote_trimmed(&deny.value).to_ascii_lowercase();
            if v == "*" || v == "all" {
                return true;
            }
        }
    }

    for dir in &ctx.directives {
        if (dir.key_lower == "php_flag" || dir.key_lower == "php_admin_flag")
            && dir.value.to_ascii_lowercase().contains("engine")
            && dir.value.to_ascii_lowercase().contains("off")
        {
            return true;
        }
    }

    for rw in ctx.blocks_of("rewrite") {
        for rules in rw.all_directives("rules") {
            let body = rules.heredoc.as_deref().unwrap_or(rules.value.as_str());
            if htaccess_blocks_uploads_php(body, false) {
                return true;
            }
        }
    }

    if name_lower.contains("php") {
        if let Some(h) = ctx.last_directive("handler") {
            if unquote_trimmed(&h.value).eq_ignore_ascii_case("none") {
                return true;
            }
        }
    }

    false
}

fn vhost_blocks_uploads_php(vh: &Block) -> bool {
    for ctx in vh.blocks_of("context") {
        if context_blocks_uploads_php(ctx) {
            return true;
        }
    }
    for rw in vh.blocks_of("rewrite") {
        for rules in rw.all_directives("rules") {
            let body = rules.heredoc.as_deref().unwrap_or(rules.value.as_str());
            if htaccess_blocks_uploads_php(body, true) {
                return true;
            }
        }
    }
    false
}

struct VhostDocRoot {
    vhost_idx: usize,
    vhost_name: Option<String>,
    vhost_file: String,
    vhost_line: usize,
    doc_root: PathBuf,
    blocks_uploads: bool,
    excludes_s: bool,
}

struct WpSite {
    root: PathBuf,
    vhost_idx: Option<usize>,
    vhost_name: Option<String>,
    vhost_file: String,
    vhost_line: usize,
    vhost_blocks_uploads: bool,
    vhost_excludes_s: bool,
}

fn collect_wordpress_sites(
    root: &Block,
    vhost_docroots: &[VhostDocRoot],
    explicit_wp_roots: &[String],
) -> Vec<WpSite> {
    let srv_excludes_s = block_has_rewrite_s_exclusion(root);
    let mut sites: Vec<WpSite> = Vec::new();
    let mut seen_vhost_keys: BTreeSet<(PathBuf, usize)> = BTreeSet::new();
    let mut seen_canons: BTreeSet<PathBuf> = BTreeSet::new();

    for entry in vhost_docroots {
        if is_wordpress_root(&entry.doc_root) {
            let canon =
                fs::canonicalize(&entry.doc_root).unwrap_or_else(|_| entry.doc_root.clone());
            // Key by (canonical docRoot, vhost_idx) so distinct vhosts sharing a
            // docRoot are each audited independently without first-vhost-wins suppression.
            if seen_vhost_keys.insert((canon.clone(), entry.vhost_idx)) {
                seen_canons.insert(canon);
                sites.push(WpSite {
                    root: entry.doc_root.clone(),
                    vhost_idx: Some(entry.vhost_idx),
                    vhost_name: entry.vhost_name.clone(),
                    vhost_file: entry.vhost_file.clone(),
                    vhost_line: entry.vhost_line,
                    vhost_blocks_uploads: entry.blocks_uploads,
                    vhost_excludes_s: entry.excludes_s || srv_excludes_s,
                });
            }
        }
    }

    for raw in explicit_wp_roots {
        let p = PathBuf::from(raw);
        if is_wordpress_root(&p) {
            let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            if seen_canons.insert(canon) {
                sites.push(WpSite {
                    root: p,
                    vhost_idx: None,
                    vhost_name: None,
                    vhost_file: root.file.clone(),
                    vhost_line: 1,
                    vhost_blocks_uploads: false,
                    vhost_excludes_s: srv_excludes_s,
                });
            }
        }
    }

    sites
}

fn format_wp_site_label(site: &WpSite) -> String {
    match site.vhost_name.as_deref() {
        Some(name) if !name.is_empty() => format!("{} (vhost '{}')", site.root.display(), name),
        _ => site.root.display().to_string(),
    }
}

fn push_wp_001_finding(findings: &mut Vec<OlsFinding>, file: String, line: usize, site: &WpSite) {
    let label = format_wp_site_label(site);
    let evidence = match site.vhost_name.as_deref() {
        Some(name) if !name.is_empty() => format!(
            "module=cache, qsCache=1, vhost={}, wp_root={}, s_excluded=false",
            name,
            site.root.display()
        ),
        _ => format!(
            "module=cache, qsCache=1, wp_root={}, s_excluded=false",
            site.root.display()
        ),
    };
    findings.push(OlsFinding {
        rule_id: "LHT-WP-001",
        severity: OlsSeverity::Warning,
        file,
        line,
        message: format!(
            "WordPress detected at '{}' with LSCache 'qsCache 1' enabled without excluding search query '?s='",
            label
        ),
        evidence,
        remediation: "Exclude WordPress search queries ('RewriteCond %{QUERY_STRING} (^|&)s= [NC]' with 'E=Cache-Control:no-cache') or disable qsCache to avoid caching search results.".to_string(),
    });
}

fn audit_wordpress_rules(
    root: &Block,
    wp_sites: &[WpSite],
    litehttpd_module_enabled: bool,
    findings: &mut Vec<OlsFinding>,
) {
    if wp_sites.is_empty() {
        return;
    }

    // Per-site root `.htaccess` `?s=` exclusion check (never OR-aggregated across sites).
    let site_ht_excludes_s: Vec<bool> = wp_sites
        .iter()
        .map(|site| {
            let root_ht = site.root.join(".htaccess");
            read_small_regular_beneath(&site.root, &root_ht)
                .map(|ht| text_excludes_wp_search_qs(&ht))
                .unwrap_or(false)
        })
        .collect();

    // LHT-WP-001: Check server-scope `module cache` individually against every WordPress site.
    for m in root.blocks_of("module") {
        if !m.name.eq_ignore_ascii_case("cache") {
            continue;
        }
        if let Some((file, line)) = cache_module_qscache_enabled(m) {
            if cache_block_excludes_s(m) {
                continue;
            }
            for (site, &ht_ex) in wp_sites.iter().zip(site_ht_excludes_s.iter()) {
                if !site.vhost_excludes_s && !ht_ex {
                    push_wp_001_finding(findings, file.clone(), line, site);
                }
            }
        }
    }

    // LHT-WP-001: Check vhost-scope `module cache` strictly against sites belonging to that vhost.
    let srv_excludes_s = block_has_rewrite_s_exclusion(root);
    for (vh_idx, vh) in root.blocks.iter().enumerate() {
        if vh.kind_lower != "virtualhost" {
            continue;
        }
        let vh_ex = block_has_rewrite_s_exclusion(vh) || srv_excludes_s;
        for m in vh.blocks_of("module") {
            if !m.name.eq_ignore_ascii_case("cache") {
                continue;
            }
            if let Some((file, line)) = cache_module_qscache_enabled(m) {
                if cache_block_excludes_s(m) || vh_ex {
                    continue;
                }
                for (site, &ht_ex) in wp_sites.iter().zip(site_ht_excludes_s.iter()) {
                    if site.vhost_idx == Some(vh_idx) && !ht_ex {
                        push_wp_001_finding(findings, file.clone(), line, site);
                    }
                }
            }
        }
    }

    // LHT-WP-002: Check `wp-content/uploads/` PHP execution guard for each detected WordPress site.
    for site in wp_sites {
        let uploads_ht = site
            .root
            .join("wp-content")
            .join("uploads")
            .join(".htaccess");
        let root_ht = site.root.join(".htaccess");
        let ht_blocks = read_small_regular_beneath(&site.root, &uploads_ht)
            .map(|c| htaccess_blocks_uploads_php(&c, false))
            .unwrap_or(false);
        let root_ht_blocks = read_small_regular_beneath(&site.root, &root_ht)
            .map(|c| htaccess_blocks_uploads_php(&c, true))
            .unwrap_or(false);

        if ht_blocks || root_ht_blocks || site.vhost_blocks_uploads {
            continue;
        }

        let (file, line) = if fs::symlink_metadata(&uploads_ht).is_ok() {
            (uploads_ht.display().to_string(), 1)
        } else {
            (site.vhost_file.clone(), site.vhost_line)
        };
        let label = format_wp_site_label(site);
        let vh_ev = match site.vhost_name.as_deref() {
            Some(name) if !name.is_empty() => format!("vhost={}, ", name),
            _ => String::new(),
        };

        if litehttpd_module_enabled {
            findings.push(OlsFinding {
                rule_id: "LHT-WP-002",
                severity: OlsSeverity::Info,
                file,
                line,
                message: format!(
                    "No explicit PHP execution block in wp-content/uploads/ for '{}'; LiteHTTPD built-in /wp-content/uploads/ guard (mod_htaccess.c) protects this path",
                    label
                ),
                evidence: format!(
                    "{}wp_root={}, uploads_htaccess_blocked=false, vhost_context_blocked=false, litehttpd_htaccess=enabled",
                    vh_ev,
                    site.root.display()
                ),
                remediation: "For defense-in-depth, add a '<FilesMatch \"\\.(?i:php|phtml|phar)$\"> Require all denied </FilesMatch>' rule in wp-content/uploads/.htaccess.".to_string(),
            });
        } else {
            findings.push(OlsFinding {
                rule_id: "LHT-WP-002",
                severity: OlsSeverity::Warning,
                file,
                line,
                message: format!(
                    "WordPress uploads directory at '{}' has no PHP execution block and 'module litehttpd_htaccess' is not enabled",
                    label
                ),
                evidence: format!(
                    "{}wp_root={}, uploads_htaccess_blocked=false, vhost_context_blocked=false, litehttpd_htaccess=disabled",
                    vh_ev,
                    site.root.display()
                ),
                remediation: "Enable 'module litehttpd_htaccess { ls_enabled 1 }' and block PHP execution in wp-content/uploads/.htaccess or via an OLS context block with 'allowBrowse 0'.".to_string(),
            });
        }
    }
}

#[cfg(test)]
pub fn audit_ols_config(config_path: &str, wp_roots: &[String]) -> Result<OlsAuditReport, String> {
    audit_ols_config_with_server_root(config_path, wp_roots, None)
}

pub fn audit_ols_config_with_server_root(
    config_path: &str,
    wp_roots: &[String],
    server_root_override: Option<&Path>,
) -> Result<OlsAuditReport, String> {
    let raw_entry = Path::new(config_path);
    let entry_abs = lexical_normalize(&make_absolute(raw_entry)?);
    let entry_parent = entry_abs
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("cannot determine parent directory of '{}'", config_path))?
        .to_path_buf();

    let (server_root, config_root, entry_read_root, entry_include_dir) = match server_root_override
    {
        Some(sr_raw) => {
            let canon_sr = fs::canonicalize(sr_raw).map_err(|e| {
                format!("cannot access --server-root '{}': {}", sr_raw.display(), e)
            })?;
            if !canon_sr.is_dir() {
                return Err(format!(
                    "--server-root '{}' is not a directory",
                    sr_raw.display()
                ));
            }
            let conf_dir = canon_sr.join("conf");
            verify_optional_dir_no_symlink(&canon_sr, &conf_dir)?;
            let admin_conf_dir = canon_sr.join("admin").join("conf");
            verify_optional_dir_no_symlink(&canon_sr, &admin_conf_dir)?;

            let (entry_read_root, entry_include_dir) = if entry_abs.starts_with(&canon_sr) {
                check_no_symlinks_under(&canon_sr, &entry_abs)?;
                let is_vhconf = entry_abs
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.eq_ignore_ascii_case("vhconf.conf"))
                    .unwrap_or(false);
                let inc_dir = if is_vhconf && entry_abs.starts_with(&conf_dir) {
                    None
                } else {
                    Some(conf_dir.clone())
                };
                (canon_sr.clone(), inc_dir)
            } else {
                check_no_symlinks_under(&entry_parent, &entry_abs)?;
                (entry_parent, Some(conf_dir.clone()))
            };
            (canon_sr, conf_dir, entry_read_root, entry_include_dir)
        }
        None => {
            let conf_dir = entry_parent;
            let srv_root = if conf_dir.file_name().and_then(|n| n.to_str()) == Some("conf") {
                conf_dir
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or(&conf_dir)
                    .to_path_buf()
            } else {
                conf_dir.clone()
            };
            check_no_symlinks_under(&srv_root, &entry_abs)?;
            (srv_root, conf_dir.clone(), conf_dir, None)
        }
    };

    let mut loader = LoaderState {
        server_root: server_root.clone(),
        files_scanned: 0,
        total_bytes: 0,
        include_expansions: 0,
        glob_dir_entries: 0,
        glob_matches: 0,
        file_cache: BTreeMap::new(),
        active_stack: BTreeSet::new(),
        missing_findings: Vec::new(),
    };

    let (entry_canon, entry_content) = loader
        .read_checked_file(&entry_abs, &entry_read_root, false, 0)?
        .ok_or_else(|| format!("cannot read '{}'", config_path))?;

    let mut root = Block::new(
        "root".to_string(),
        String::new(),
        config_path.to_string(),
        1,
    );
    let mut top_vars = ScopeVars {
        server_root: server_root.display().to_string(),
        ..ScopeVars::default()
    };

    loader.active_stack.insert(entry_canon.clone());
    let parse_res = parse_into_block(
        &mut loader,
        &entry_abs,
        &entry_content,
        &mut root,
        &mut top_vars,
        &config_root,
        entry_include_dir.as_deref(),
        false,
        0,
    );
    loader.active_stack.remove(&entry_canon);
    parse_res?;

    let mut findings = std::mem::take(&mut loader.missing_findings);

    // Load referenced `vhconf.conf` (`configFile`) for each `virtualhost` block.
    let mut vhost_docroots: Vec<VhostDocRoot> = Vec::new();
    for (vh_idx, vh) in root.blocks.iter_mut().enumerate() {
        if vh.kind_lower != "virtualhost" {
            continue;
        }
        let vh_name_opt = if vh.name.is_empty() {
            None
        } else {
            Some(vh.name.clone())
        };
        let vh_label = vh_name_opt.as_deref().unwrap_or("<unnamed>").to_string();
        let mut vh_vars = ScopeVars {
            server_root: server_root.display().to_string(),
            vh_name: vh_name_opt.clone(),
            ..ScopeVars::default()
        };
        if let Some(vr) = vh.last_directive("vhroot") {
            let expanded_vr = vh_vars.expand(unquote_trimmed(&vr.value));
            vh_vars.vh_root = Some(resolve_against_server_root(&server_root, &expanded_vr));
        }
        if let Some(dr) = vh.last_directive("docroot") {
            vh_vars.doc_root = Some(vh_vars.expand(unquote_trimmed(&dr.value)));
        }

        if let Some(cf_dir) = vh.last_directive("configfile").cloned() {
            let expanded_cf = vh_vars.expand(unquote_trimmed(&cf_dir.value));
            let (cf_path, eff_root) =
                resolve_confined_path(&server_root, &expanded_cf, &server_root, true)?;
            if let Some((cf_canon, cf_content)) =
                loader.read_checked_file(&cf_path, &eff_root, true, 1)?
            {
                loader.active_stack.insert(cf_canon.clone());
                let res = parse_into_block(
                    &mut loader,
                    &cf_path,
                    &cf_content,
                    vh,
                    &mut vh_vars,
                    &config_root,
                    None,
                    server_root_override.is_none(),
                    1,
                );
                loader.active_stack.remove(&cf_canon);
                res?;
            } else {
                findings.push(OlsFinding {
                    rule_id: "LHT-OLS-005",
                    severity: OlsSeverity::Error,
                    file: cf_dir.file.clone(),
                    line: cf_dir.line,
                    message: format!(
                        "Virtual host '{}' references missing configFile '{}'; cannot verify vhost configuration",
                        vh_label,
                        cf_path.display()
                    ),
                    evidence: format!(
                        "virtualhost={}, configFile={}, status=not_found",
                        vh_label, expanded_cf
                    ),
                    remediation: format!(
                        "Create '{}' or update 'configFile' for virtualhost '{}'.",
                        cf_path.display(),
                        vh_label
                    ),
                });
            }
        }

        if let Some(dr) = vh.last_directive("docroot") {
            let expanded_dr = vh_vars.expand(unquote_trimmed(&dr.value));
            let dr_path = PathBuf::from(&expanded_dr);
            let blocks_up = vhost_blocks_uploads_php(vh);
            let ex_s = block_has_rewrite_s_exclusion(vh);
            vhost_docroots.push(VhostDocRoot {
                vhost_idx: vh_idx,
                vhost_name: vh_name_opt,
                vhost_file: vh.file.clone(),
                vhost_line: vh.line,
                doc_root: dr_path,
                blocks_uploads: blocks_up,
                excludes_s: ex_s,
            });
        }
    }

    findings.extend(std::mem::take(&mut loader.missing_findings));

    // Parse server-scope `httpdWorkers`.
    let (httpd_workers, httpd_workers_ambig) = match root.last_directive("httpdworkers") {
        Some(d) => match parse_positive_u64(&d.value) {
            Some(w) if w > 0 => (Some(w), false),
            _ => (None, true),
        },
        None => (None, false),
    };

    // Rules LHT-OLS-001 & LHT-OLS-002.
    audit_extprocessor_rules(&root, httpd_workers, httpd_workers_ambig, &mut findings);

    // Rule LHT-OLS-003.
    let litehttpd_enabled = audit_htaccess_module_and_vhosts(&root, config_path, &mut findings);

    // Rule LHT-OLS-004.
    audit_legacy_admin_config(&mut loader, &mut findings)?;

    // Rule LHT-OLS-006: OLS 1.9.6 compression tiering audit.
    audit_compression_tiering(&root, config_path, &mut findings);

    // Rules LHT-WP-001 & LHT-WP-002.
    let wp_sites = collect_wordpress_sites(&root, &vhost_docroots, wp_roots);
    audit_wordpress_rules(&root, &wp_sites, litehttpd_enabled, &mut findings);

    Ok(OlsAuditReport::from_findings(
        config_path.to_string(),
        loader.files_scanned,
        findings,
    ))
}

pub fn format_ols_json(report: &OlsAuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{{\"tool\":\"litehttpd-audit\",\"version\":\"{}\",\"mode\":\"ols-config\",\"target\":\"{}\",\"summary\":{{\"files_scanned\":{},\"errors\":{},\"warnings\":{},\"infos\":{},\"uncertain\":{}}},\"findings\":[",
        json_escape(VERSION),
        json_escape(&report.target),
        report.summary.files_scanned,
        report.summary.errors,
        report.summary.warnings,
        report.summary.infos,
        report.summary.uncertain
    ));
    for (i, f) in report.findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"file\":\"{}\",\"line\":{},\"message\":\"{}\",\"evidence\":\"{}\",\"remediation\":\"{}\"}}",
            json_escape(f.rule_id),
            f.severity.as_str(),
            json_escape(&f.file),
            f.line,
            json_escape(&f.message),
            json_escape(&f.evidence),
            json_escape(&f.remediation)
        ));
    }
    out.push_str("]}");
    out
}

pub fn format_ols_text(report: &OlsAuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "==> {} (mode=ols-config, files_scanned={})\n",
        report.target, report.summary.files_scanned
    ));
    for f in &report.findings {
        out.push_str(&format!(
            "  {}:{}: [{}] ({}) {}\n      evidence: {}\n      remediation: {}\n",
            f.file,
            f.line,
            f.severity.text_tag(),
            f.rule_id,
            f.message,
            f.evidence,
            f.remediation
        ));
    }
    out.push_str(&format!(
        "\nSummary: files={}, errors={}, warnings={}, infos={}, uncertain={}\n",
        report.summary.files_scanned,
        report.summary.errors,
        report.summary.warnings,
        report.summary.infos,
        report.summary.uncertain
    ));
    out
}

pub fn format_ols_sarif(report: &OlsAuditReport) -> String {
    let mut rules: BTreeMap<&'static str, &'static str> = BTreeMap::new();
    for f in &report.findings {
        let lvl = f.severity.sarif_level();
        let entry = rules.entry(f.rule_id).or_insert(lvl);
        if lvl == "error" || (lvl == "warning" && *entry == "note") {
            *entry = lvl;
        }
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"litehttpd-audit\",\"version\":\"{}\",\"informationUri\":\"https://github.com/web-casa/litehttpd\",\"rules\":[",
        json_escape(VERSION)
    ));
    for (idx, (rule_id, default_level)) in rules.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"id\":\"{}\",\"shortDescription\":{{\"text\":\"{}\"}},\"defaultConfiguration\":{{\"level\":\"{}\"}}}}",
            json_escape(rule_id),
            json_escape(rule_short_description(rule_id)),
            default_level
        ));
    }
    out.push_str("]}},\"results\":[");

    for (i, f) in report.findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let start_line = if f.line == 0 { 1 } else { f.line };
        let uri = f.file.replace('\\', "/");
        let full_msg = format!(
            "{} (evidence: {}) Hint: {}",
            f.message, f.evidence, f.remediation
        );
        out.push_str(&format!(
            "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
            json_escape(f.rule_id),
            f.severity.sarif_level(),
            json_escape(&full_msg),
            json_escape(&uri),
            start_line
        ));
    }
    out.push_str("]}]}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "lht_ols_audit_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn parses_nested_blocks_quoted_braces_and_comments() {
        let dir = make_temp_dir("nested");
        let conf = dir.join("conf").join("httpd_config.conf");
        write_file(
            &conf,
            r#"
# Top comment
httpdWorkers 2 # inline comment
extprocessor "lsphp" {
    type lsapi
    env "TEST=a#b{c}d"
    env "PHP_LSAPI_CHILDREN=4"
    maxConns 4
    persistConn 1
    backlog 120 # exceeds 100
}
module litehttpd_htaccess {
    ls_enabled 1
}
virtualhost "example.com" {
    docRoot $SERVER_ROOT/www
    allowOverride 255
    rewrite {
        autoLoadHtaccess 0
        rules <<<END_rules
RewriteRule ^foo/{bar}$ /baz # keep inside heredoc
END_rules
    }
}
"#,
        );
        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert_eq!(rep.summary.files_scanned, 1);
        assert_eq!(rep.summary.errors, 1, "findings: {:?}", rep.findings);
        assert_eq!(rep.summary.warnings, 1, "findings: {:?}", rep.findings);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-001" && f.severity == OlsSeverity::Error));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-002" && f.severity == OlsSeverity::Warning));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_include_cycle_without_looping() {
        let dir = make_temp_dir("cycle");
        let conf = dir.join("conf").join("httpd_config.conf");
        let b = dir.join("conf").join("b.conf");
        write_file(&conf, "include b.conf\n");
        write_file(&b, "include httpd_config.conf\n");

        let err = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap_err();
        assert!(err.contains("cycle"), "unexpected err: {}", err);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allows_diamond_includes() {
        let dir = make_temp_dir("diamond");
        let conf = dir.join("conf").join("httpd_config.conf");
        write_file(
            &conf,
            "module litehttpd_htaccess { ls_enabled 1 }\ninclude a.conf\ninclude b.conf\n",
        );
        write_file(&dir.join("conf").join("a.conf"), "include common.conf\n");
        write_file(&dir.join("conf").join("b.conf"), "include common.conf\n");
        write_file(
            &dir.join("conf").join("common.conf"),
            "extprocessor p1 { backlog 150 }\n",
        );

        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert_eq!(rep.summary.files_scanned, 4);
        assert_eq!(rep.summary.warnings, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lexes_braced_variable_references_and_rejects_unclosed_var() {
        let dir = make_temp_dir("braced_vars");
        let conf = dir.join("conf").join("httpd_config.conf");
        let vhconf = dir
            .join("conf")
            .join("vhosts")
            .join("alpha")
            .join("vhconf.conf");
        let extra = dir.join("conf").join("extra").join("01-backlog.conf");

        write_file(
            &conf,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
include ${SERVER_ROOT}/conf/extra/*.conf
virtualhost alpha {
    vhRoot ${SERVER_ROOT}/sites
    configFile ${SERVER_ROOT}/conf/vhosts/${VH_NAME}/vhconf.conf
}
"#,
        );
        write_file(
            &vhconf,
            r#"
vhRoot ${VH_ROOT}/site
docRoot ${VH_ROOT}/public
allowOverride 255
autoLoadHtaccess 0
"#,
        );
        write_file(&extra, "extprocessor extra_p { backlog 150 }\n");

        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert_eq!(rep.summary.files_scanned, 3);
        assert_eq!(rep.summary.errors, 0, "findings: {:?}", rep.findings);
        assert_eq!(rep.summary.warnings, 1, "findings: {:?}", rep.findings);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-002" && f.evidence.contains("extra_p")));

        // Unclosed `${` outside quotes must return an explicit parse error.
        let bad_conf = dir.join("conf").join("bad.conf");
        write_file(&bad_conf, "configFile ${SERVER_ROOT/conf/vhconf.conf\n");
        let err = audit_ols_config(&bad_conf.to_string_lossy(), &[]).unwrap_err();
        assert!(err.contains("unclosed variable expansion"), "err: {}", err);

        // Quoted unclosed `${` stays ordinary string text.
        let toks = lex_braces("env \"LITERAL=${NO_CLOSE\"").unwrap();
        assert_eq!(toks.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reincludes_shared_snippet_across_vhost_scopes_and_caps_amplification() {
        let dir = make_temp_dir("reinclude_scopes");
        let conf = dir.join("conf").join("httpd_config.conf");
        let shared = dir.join("conf").join("shared_vh.conf");
        let vh_a_inc = dir
            .join("conf")
            .join("vhosts")
            .join("site_a")
            .join("extra.conf");
        let vh_b_inc = dir
            .join("conf")
            .join("vhosts")
            .join("site_b")
            .join("extra.conf");

        write_file(
            &conf,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
virtualhost site_a {
    docRoot ${SERVER_ROOT}/www/site_a
    allowOverride 255
    include shared_vh.conf
}
virtualhost site_b {
    docRoot ${SERVER_ROOT}/www/site_b
    allowOverride 255
    include shared_vh.conf
}
"#,
        );
        write_file(
            &shared,
            "include ${SERVER_ROOT}/conf/vhosts/${VH_NAME}/extra.conf\n",
        );
        write_file(&vh_a_inc, "extprocessor proc_a { backlog 110 }\n");
        write_file(&vh_b_inc, "extprocessor proc_b { backlog 120 }\n");

        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        // httpd_config.conf + shared_vh.conf (cached once!) + site_a/extra.conf + site_b/extra.conf
        assert_eq!(rep.summary.files_scanned, 4);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-002" && f.evidence.contains("proc_a")));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-002" && f.evidence.contains("proc_b")));

        // Billion-laughs style include amplification must trip MAX_INCLUDE_EXPANSIONS.
        let bomb_dir = make_temp_dir("inc_bomb");
        let bconf = bomb_dir.join("conf");
        for i in 0..11 {
            let p = bconf.join(format!("b{}.conf", i));
            let next = i + 1;
            write_file(
                &p,
                &format!("include b{}.conf\ninclude b{}.conf\n", next, next),
            );
        }
        write_file(&bconf.join("b11.conf"), "# leaf\n");
        let err = audit_ols_config(&bconf.join("b0.conf").to_string_lossy(), &[]).unwrap_err();
        assert!(err.contains("expansion limit"), "unexpected err: {}", err);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&bomb_dir);
    }

    #[test]
    fn wordpress_rules_do_not_cross_suppress_across_sites_or_vhosts() {
        let dir = make_temp_dir("wp_multisite");
        let wp_a = dir.join("wp_a");
        let wp_b = dir.join("wp_b");
        fs::create_dir_all(wp_a.join("wp-content").join("uploads")).unwrap();
        fs::create_dir_all(wp_b.join("wp-content").join("uploads")).unwrap();
        write_file(&wp_a.join("wp-config.php"), "<?php\n");
        write_file(&wp_b.join("wp-config.php"), "<?php\n");
        // Site A excludes ?s= in its .htaccess and blocks uploads PHP.
        write_file(
            &wp_a.join(".htaccess"),
            "RewriteCond %{QUERY_STRING} (^|&)s= [NC]\nRewriteRule .* - [E=Cache-Control:no-cache]\n",
        );
        write_file(
            &wp_a.join("wp-content").join("uploads").join(".htaccess"),
            "<FilesMatch \"\\.php$\">\nRequire all denied\n</FilesMatch>\n",
        );
        // Site B has NO .htaccess exclusions and NO uploads guard.

        let conf = dir.join("conf").join("httpd_config.conf");
        write_file(
            &conf,
            &format!(
                r#"
module cache {{
    ls_enabled 1
    qsCache 1
}}
virtualhost site_a {{
    docRoot {}
    allowOverride 255
    autoLoadHtaccess 0
}}
virtualhost site_b {{
    docRoot {}
    allowOverride 255
    autoLoadHtaccess 0
}}
"#,
                wp_a.display(),
                wp_b.display()
            ),
        );

        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        let wp001: Vec<&OlsFinding> = rep
            .findings
            .iter()
            .filter(|f| f.rule_id == "LHT-WP-001")
            .collect();
        assert_eq!(wp001.len(), 1, "wp001 findings: {:?}", wp001);
        assert!(wp001[0].evidence.contains("site_b"));
        assert!(wp001[0].evidence.contains(&wp_b.display().to_string()));

        // Two vhosts sharing the SAME docRoot (wp_b): vhost_guarded blocks uploads,
        // vhost_open does NOT -> vhost_open must still trigger LHT-WP-002!
        let conf2 = dir.join("conf").join("httpd_config_shared_docroot.conf");
        write_file(
            &conf2,
            &format!(
                r#"
virtualhost vhost_guarded {{
    docRoot {}
    allowOverride 255
    context /wp-content/uploads/ {{
        allowBrowse 0
    }}
}}
virtualhost vhost_open {{
    docRoot {}
    allowOverride 255
}}
"#,
                wp_b.display(),
                wp_b.display()
            ),
        );

        let rep2 = audit_ols_config(&conf2.to_string_lossy(), &[]).unwrap();
        let wp002: Vec<&OlsFinding> = rep2
            .findings
            .iter()
            .filter(|f| f.rule_id == "LHT-WP-002")
            .collect();
        assert_eq!(wp002.len(), 1, "wp002 findings: {:?}", wp002);
        assert!(wp002[0].evidence.contains("vhost=vhost_open"));
        assert!(!wp002[0].evidence.contains("vhost_guarded"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_nofollow_rejects_fifo_and_symlink_without_blocking() {
        let dir = make_temp_dir("fifo_nofollow");
        let fifo = dir.join("conf").join("pipe.conf");
        fs::create_dir_all(fifo.parent().unwrap()).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should exist on unix");
        assert!(status.success());

        let err = open_regular_nofollow(&fifo).unwrap_err();
        assert!(err.contains("not a regular file"), "err: {}", err);

        // Symlink to a regular file must fail with ELOOP / symlink message.
        let real = dir.join("conf").join("real.conf");
        write_file(&real, "httpdWorkers 1\n");
        let sym = dir.join("conf").join("sym.conf");
        std::os::unix::fs::symlink(&real, &sym).unwrap();
        let err2 = open_regular_nofollow(&sym).unwrap_err();
        assert!(err2.contains("symlink"), "err2: {}", err2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn glob_supports_char_classes_star_prefix_and_budgets() {
        assert!(glob_match("vhost-[0-9].conf", "vhost-5.conf"));
        assert!(!glob_match("vhost-[0-9].conf", "vhost-a.conf"));
        assert!(glob_match("vhost-[!0-9].conf", "vhost-a.conf"));
        assert!(!glob_match("vhost-[!0-9].conf", "vhost-5.conf"));
        assert!(glob_match("a[b.conf", "a[b.conf"));
        assert!(!glob_match("a[b.conf", "ab.conf"));

        let dir = make_temp_dir("glob_classes");
        let cdir = dir.join("conf");
        write_file(&cdir.join("01-a.conf"), "extprocessor p1 { backlog 110 }\n");
        write_file(&cdir.join("02-b.conf"), "extprocessor p2 { backlog 120 }\n");
        write_file(
            &cdir.join("xx-skip.conf"),
            "extprocessor p3 { backlog 130 }\n",
        );

        let mut dir_seen = 0usize;
        let mut match_seen = 0usize;
        let (targets, _, is_glob) = expand_include_targets(
            &cdir,
            "[0-9][0-9]-*.conf",
            &cdir,
            false,
            &mut dir_seen,
            &mut match_seen,
        )
        .unwrap();
        assert!(is_glob);
        assert_eq!(targets.len(), 2);
        assert!(targets.iter().all(|p| !p.ends_with("xx-skip.conf")));

        // Verify empty static prefix (relative `*.conf` with empty base_dir fallback).
        let mut d2 = 0usize;
        let mut m2 = 0usize;
        let (star_targets, _, is_glob2) =
            expand_include_targets(&cdir, "*.conf", &cdir, false, &mut d2, &mut m2).unwrap();
        assert!(is_glob2);
        assert_eq!(star_targets.len(), 3);

        // Verify traversal budget fails immediately when exceeded.
        let mut over_budget = MAX_GLOB_DIR_ENTRIES;
        let mut m3 = 0usize;
        let err = expand_include_targets(&cdir, "*.conf", &cdir, false, &mut over_budget, &mut m3)
            .unwrap_err();
        assert!(err.contains("traversal limit"), "err: {}", err);

        // Verify match budget fails immediately when exceeded.
        let mut d4 = 0usize;
        let mut over_matches = MAX_GLOB_MATCHES;
        let err2 =
            expand_include_targets(&cdir, "*.conf", &cdir, false, &mut d4, &mut over_matches)
                .unwrap_err();
        assert!(err2.contains("match limit"), "err2: {}", err2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_stock_ols_relative_vhroot_and_configfile_against_server_root() {
        let dir = make_temp_dir("stock_ols_rel_paths");
        let conf = dir.join("conf").join("httpd_config.conf");
        let example_vhconf = dir
            .join("conf")
            .join("vhosts")
            .join("Example")
            .join("vhconf.conf");
        let wp_dir = dir.join("Example").join("html");
        fs::create_dir_all(wp_dir.join("wp-content").join("uploads")).unwrap();
        write_file(&wp_dir.join("wp-config.php"), "<?php // example wp\n");

        write_file(
            &conf,
            r#"
module litehttpd_htaccess {
    ls_enabled 1
}
virtualhost Example {
    vhRoot                  Example/
    configFile              conf/vhosts/Example/vhconf.conf
    allowSymbolLink         1
    enableScript            1
    restrained              1
}
virtualhost MissingExample {
    vhRoot                  MissingExample/
    configFile              conf/vhosts/MissingExample/vhconf.conf
}
virtualhost VhRootRelativeCf {
    vhRoot                  CustomSite/
    configFile              $VH_ROOT/conf/vhconf.conf
}
"#,
        );
        // Stock Example vhconf.conf with $VH_ROOT/html/ docRoot and a detectable LHT-OLS-003 issue.
        write_file(
            &example_vhconf,
            r#"
docRoot                   $VH_ROOT/html/
enableGzip                1
rewrite  {
    enable                1
    autoLoadHtaccess      1
}
"#,
        );
        // CustomSite vhconf resolved via relative vhRoot -> $SERVER_ROOT/CustomSite/conf/vhconf.conf.
        let custom_vhconf = dir.join("CustomSite").join("conf").join("vhconf.conf");
        write_file(&custom_vhconf, "allowOverride 255\nautoLoadHtaccess 0\n");

        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        // httpd_config.conf + Example/vhconf.conf + CustomSite/conf/vhconf.conf
        assert_eq!(rep.summary.files_scanned, 3, "findings: {:?}", rep.findings);

        // Zero false LHT-OLS-005 errors for Example and VhRootRelativeCf.
        let ols005: Vec<&OlsFinding> = rep
            .findings
            .iter()
            .filter(|f| f.rule_id == "LHT-OLS-005")
            .collect();
        assert_eq!(ols005.len(), 1, "unexpected LHT-OLS-005: {:?}", ols005);
        assert!(ols005[0].evidence.contains("MissingExample"));
        assert!(!ols005[0].message.contains("conf/conf/"));

        // Example/vhconf.conf was actually loaded and audited (autoLoadHtaccess 1 conflict).
        assert!(rep.findings.iter().any(|f| {
            f.rule_id == "LHT-OLS-003"
                && f.file.ends_with("conf/vhosts/Example/vhconf.conf")
                && f.message.contains("autoLoadHtaccess 1")
                && f.evidence.contains("virtualhost=Example")
        }));

        // vhRoot Example/ resolved to <server_root>/Example/, so docRoot $VH_ROOT/html/ located WordPress.
        assert!(rep.findings.iter().any(|f| {
            f.rule_id == "LHT-WP-002"
                && f.severity == OlsSeverity::Info
                && f.evidence.contains("vhost=Example")
                && f.evidence.contains(&wp_dir.display().to_string())
        }));

        // CustomSite/conf/vhconf.conf loaded cleanly with allowOverride 255 and zero LHT-OLS-003.
        assert!(!rep.findings.iter().any(|f| {
            f.rule_id == "LHT-OLS-003" && f.evidence.contains("virtualhost=VhRootRelativeCf")
        }));

        // Relative configFile escaping server_root must still be rejected.
        let esc_conf = dir.join("conf").join("esc.conf");
        write_file(
            &esc_conf,
            "virtualhost Esc {\n    configFile ../outside/vhconf.conf\n}\n",
        );
        let err = audit_ols_config(&esc_conf.to_string_lossy(), &[]).unwrap_err();
        assert!(
            err.contains("escape") || err.contains("outside"),
            "unexpected err: {}",
            err
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reports_missing_configfile_and_literal_include_and_rejects_unterminated_heredoc() {
        let dir = make_temp_dir("missing_and_heredoc");
        let conf = dir.join("conf").join("httpd_config.conf");
        write_file(
            &conf,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
include missing_literal.conf
virtualhost broken_vh {
    allowOverride 255
    configFile ${SERVER_ROOT}/conf/vhosts/broken_vh/vhconf.conf
}
"#,
        );
        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert!(rep.findings.iter().any(|f| {
            f.rule_id == "LHT-OLS-005"
                && f.severity == OlsSeverity::Uncertain
                && f.evidence.contains("missing_literal.conf")
        }));
        assert!(rep.findings.iter().any(|f| {
            f.rule_id == "LHT-OLS-005"
                && f.severity == OlsSeverity::Error
                && f.evidence.contains("broken_vh")
        }));

        // Unterminated heredoc must return an explicit error.
        let hd_conf = dir.join("conf").join("heredoc_bad.conf");
        write_file(
            &hd_conf,
            "rewrite {\n    rules <<<END_rules\nRewriteEngine On\n",
        );
        let err = audit_ols_config(&hd_conf.to_string_lossy(), &[]).unwrap_err();
        assert!(err.contains("unterminated heredoc"), "err: {}", err);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_in_include_and_entry() {
        use std::os::unix::fs::symlink;
        let dir = make_temp_dir("symlink");
        let secret = dir.join("secret.conf");
        write_file(&secret, "httpdWorkers 2\n");
        let conf = dir.join("conf").join("httpd_config.conf");
        let link = dir.join("conf").join("evil.conf");
        write_file(&conf, "include evil.conf\n");
        symlink(&secret, &link).unwrap();

        let err = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap_err();
        assert!(err.contains("symlink"), "unexpected err: {}", err);

        // Also reject symlink entry path itself.
        let entry_link = dir.join("conf").join("entry_link.conf");
        symlink(&conf, &entry_link).unwrap();
        let err2 = audit_ols_config(&entry_link.to_string_lossy(), &[]).unwrap_err();
        assert!(err2.contains("symlink"), "unexpected err2: {}", err2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_path_traversal_escape() {
        let dir = make_temp_dir("traversal");
        let outside = dir.join("outside.conf");
        write_file(&outside, "httpdWorkers 4\n");
        let conf = dir.join("conf").join("httpd_config.conf");
        write_file(&conf, "include ../outside.conf\n");

        let err = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap_err();
        assert!(
            err.contains("escape") || err.contains("outside"),
            "unexpected err: {}",
            err
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_include_depth_and_file_count_caps() {
        let dir = make_temp_dir("depth");
        let conf_dir = dir.join("conf");
        for i in 0..=(MAX_INCLUDE_DEPTH + 1) {
            let p = conf_dir.join(format!("l{}.conf", i));
            let body = if i <= MAX_INCLUDE_DEPTH {
                format!("include l{}.conf\n", i + 1)
            } else {
                "httpdWorkers 1\n".to_string()
            };
            write_file(&p, &body);
        }
        let err = audit_ols_config(&conf_dir.join("l0.conf").to_string_lossy(), &[]).unwrap_err();
        assert!(err.contains("depth limit"), "unexpected err: {}", err);
        let _ = fs::remove_dir_all(&dir);

        let dir2 = make_temp_dir("maxfiles");
        let cdir2 = dir2.join("conf");
        let mut root_txt = String::new();
        for i in 0..MAX_FILES {
            let name = format!("f{:03}.conf", i);
            write_file(&cdir2.join(&name), "# ok\n");
            root_txt.push_str(&format!("include {}\n", name));
        }
        let root_p = cdir2.join("httpd_config.conf");
        write_file(&root_p, &root_txt);
        let err2 = audit_ols_config(&root_p.to_string_lossy(), &[]).unwrap_err();
        assert!(err2.contains("file limit"), "unexpected err2: {}", err2);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn rule_ols_001_handles_instances_math_and_uncertain() {
        let dir = make_temp_dir("ols001");
        let conf = dir.join("conf").join("httpd_config.conf");
        write_file(
            &conf,
            r#"
httpdWorkers 4
module litehttpd_htaccess { ls_enabled 1 }
# Safe with instances=4: 4 * 10 = 40 <= 10 * 4 = 40
extprocessor safe_lsapi {
    type lsapi
    persistConn 1
    maxConns 10
    instances 4
    env PHP_LSAPI_CHILDREN=10
}
# Starvation error: 4 * 15 = 60 > 10 * 4 = 40
extprocessor bad_lsapi {
    type lsapi
    persistConn 1
    maxConns 15
    instances 4
    env PHP_LSAPI_CHILDREN=10
}
# Uncertain: PHP_LSAPI_CHILDREN omitted
extprocessor ambig_lsapi {
    type lsapi
    persistConn 1
    maxConns 20
}
# Safe: persistConn 0
extprocessor off_lsapi {
    type lsapi
    persistConn 0
    maxConns 100
    env PHP_LSAPI_CHILDREN=10
}
# Ignored: non-lsapi type
extprocessor proxy_ext {
    type proxy
    persistConn 1
    maxConns 100
}
"#,
        );
        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert_eq!(rep.summary.errors, 1, "findings: {:?}", rep.findings);
        assert_eq!(rep.summary.uncertain, 1, "findings: {:?}", rep.findings);
        assert_eq!(rep.summary.warnings, 0, "findings: {:?}", rep.findings);
        assert!(rep
            .findings
            .iter()
            .any(|f| f.severity == OlsSeverity::Error && f.evidence.contains("bad_lsapi")));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.severity == OlsSeverity::Uncertain && f.evidence.contains("ambig_lsapi")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rule_ols_003_and_004_work_accurately() {
        let dir = make_temp_dir("ols003_004");
        let conf = dir.join("conf").join("httpd_config.conf");
        let vhconf = dir
            .join("conf")
            .join("vhosts")
            .join("site")
            .join("vhconf.conf");
        write_file(
            &conf,
            r#"
virtualhost site {
    vhRoot $SERVER_ROOT/www
    configFile $SERVER_ROOT/conf/vhosts/$VH_NAME/vhconf.conf
}
"#,
        );
        write_file(&vhconf, "allowOverride 0\n");

        let admin_conf = dir.join("admin").join("conf").join("admin_config.conf");
        write_file(
            &admin_conf,
            r#"
listener adminListener {
    address *:7080
    map _AdminVHost *
}
virtualhost _AdminVHost {
    docRoot $SERVER_ROOT/admin/html
}
"#,
        );

        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert_eq!(rep.summary.files_scanned, 3);
        assert_eq!(rep.summary.errors, 0);
        // Missing module litehttpd_htaccess + vhost allowOverride 0/autoLoadHtaccess + legacy admin 7080.
        assert!(
            rep.findings
                .iter()
                .any(|f| f.rule_id == "LHT-OLS-003"
                    && f.message.contains("module litehttpd_htaccess"))
        );
        assert!(rep.findings.iter().any(|f| {
            f.rule_id == "LHT-OLS-003"
                && f.file.contains("vhconf.conf")
                && f.line == 1
                && f.evidence.contains("site")
        }));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-004" && f.severity == OlsSeverity::Warning));

        // When module litehttpd_htaccess IS enabled:
        // - autoLoadHtaccess 1/on/yes -> warning (double-processing conflict)
        // - allowOverride 255 + autoLoadHtaccess 0 (or omitted) -> zero LHT-OLS-003 warnings
        // - missing allowOverride -> warning recommending allowOverride 255
        let conf2 = dir.join("conf").join("httpd_config_mod.conf");
        write_file(
            &conf2,
            r#"
module litehttpd_htaccess {
    ls_enabled 1
}
virtualhost conflict_num {
    allowOverride 255
    rewrite {
        autoLoadHtaccess 1
    }
}
virtualhost conflict_on {
    allowOverride 255
    autoLoadHtaccess on
}
virtualhost clean_zero {
    allowOverride 255
    rewrite {
        autoLoadHtaccess 0
    }
}
virtualhost clean_omitted {
    allowOverride 255
}
virtualhost missing_ao {
    autoLoadHtaccess 0
}
"#,
        );
        let rep2 = audit_ols_config(&conf2.to_string_lossy(), &[]).unwrap();
        let ols003: Vec<&OlsFinding> = rep2
            .findings
            .iter()
            .filter(|f| f.rule_id == "LHT-OLS-003")
            .collect();
        assert_eq!(
            ols003.len(),
            3,
            "unexpected LHT-OLS-003 findings: {:?}",
            ols003
        );
        assert!(ols003.iter().any(|f| {
            f.evidence.contains("conflict_num")
                && f.message.contains("double-processing")
                && f.remediation.contains("autoLoadHtaccess 0")
                && f.line == 8
        }));
        assert!(ols003.iter().any(|f| {
            f.evidence.contains("conflict_on")
                && f.message.contains("double-processing")
                && f.line == 13
        }));
        assert!(ols003.iter().any(|f| {
            f.evidence.contains("missing_ao") && f.remediation.contains("allowOverride 255")
        }));
        assert!(!ols003.iter().any(|f| f.evidence.contains("clean_zero")));
        assert!(!ols003.iter().any(|f| f.evidence.contains("clean_omitted")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wordpress_rules_distinguish_info_vs_warning_and_qscache_exclusion() {
        let dir = make_temp_dir("wp_rules");
        let wp = dir.join("wp");
        fs::create_dir_all(wp.join("wp-content").join("uploads")).unwrap();
        write_file(&wp.join("wp-config.php"), "<?php // wp\n");

        let conf = dir.join("conf").join("httpd_config.conf");
        write_file(
            &conf,
            &format!(
                r#"
module litehttpd_htaccess {{
    ls_enabled 1
}}
module cache {{
    ls_enabled 1
    qsCache 1
}}
virtualhost wp {{
    docRoot {}
    allowOverride 255
    autoLoadHtaccess 0
}}
"#,
                wp.display()
            ),
        );

        // litehttpd_htaccess enabled -> LHT-WP-002 is Info, LHT-WP-001 is Warning.
        let rep = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-WP-001" && f.severity == OlsSeverity::Warning));
        assert!(rep
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-WP-002" && f.severity == OlsSeverity::Info));

        // Add uploads/.htaccess blocking PHP + root .htaccess excluding ?s=.
        write_file(
            &wp.join("wp-content").join("uploads").join(".htaccess"),
            "<FilesMatch \"\\.php$\">\nRequire all denied\n</FilesMatch>\n",
        );
        write_file(
            &wp.join(".htaccess"),
            "RewriteCond %{QUERY_STRING} (^|&)s= [NC]\nRewriteRule .* - [E=Cache-Control:no-cache]\n",
        );
        let rep2 = audit_ols_config(&conf.to_string_lossy(), &[]).unwrap();
        assert!(!rep2.findings.iter().any(|f| f.rule_id == "LHT-WP-001"));
        assert!(!rep2.findings.iter().any(|f| f.rule_id == "LHT-WP-002"));

        // Remove uploads/.htaccess and disable litehttpd_htaccess -> LHT-WP-002 becomes Warning.
        fs::remove_file(wp.join("wp-content").join("uploads").join(".htaccess")).unwrap();
        write_file(
            &conf,
            r#"
virtualhost wp {
    allowOverride 255
    autoLoadHtaccess 0
}
"#,
        );
        let rep3 = audit_ols_config(
            &conf.to_string_lossy(),
            &[wp.to_string_lossy().into_owned()],
        )
        .unwrap();
        assert!(rep3
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-WP-002" && f.severity == OlsSeverity::Warning));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_json_text_and_sarif_matching_contract() {
        let report = OlsAuditReport::from_findings(
            "/usr/local/lsws/conf/httpd_config.conf".to_string(),
            3,
            vec![
                OlsFinding {
                    rule_id: "LHT-OLS-001",
                    severity: OlsSeverity::Error,
                    file: "/usr/local/lsws/conf/httpd_config.conf".to_string(),
                    line: 42,
                    message: "starvation".to_string(),
                    evidence: "ev1".to_string(),
                    remediation: "fix1".to_string(),
                },
                OlsFinding {
                    rule_id: "LHT-OLS-002",
                    severity: OlsSeverity::Warning,
                    file: "/usr/local/lsws/conf/httpd_config.conf".to_string(),
                    line: 50,
                    message: "backlog".to_string(),
                    evidence: "ev2".to_string(),
                    remediation: "fix2".to_string(),
                },
                OlsFinding {
                    rule_id: "LHT-WP-002",
                    severity: OlsSeverity::Info,
                    file: "/var/www/wp/wp-content/uploads/.htaccess".to_string(),
                    line: 1,
                    message: "built-in guard".to_string(),
                    evidence: "ev3".to_string(),
                    remediation: "fix3".to_string(),
                },
                OlsFinding {
                    rule_id: "LHT-OLS-001",
                    severity: OlsSeverity::Uncertain,
                    file: "/usr/local/lsws/conf/httpd_config.conf".to_string(),
                    line: 60,
                    message: "implicit".to_string(),
                    evidence: "ev4".to_string(),
                    remediation: "fix4".to_string(),
                },
            ],
        );

        let j = format_ols_json(&report);
        assert!(j.contains("\"tool\":\"litehttpd-audit\""));
        assert!(j.contains("\"mode\":\"ols-config\""));
        assert!(j.contains(&format!("\"version\":\"{}\"", VERSION)));
        assert!(j.contains(
            "\"files_scanned\":3,\"errors\":1,\"warnings\":1,\"infos\":1,\"uncertain\":1"
        ));
        assert!(j.contains("\"severity\":\"error\""));
        assert!(j.contains("\"severity\":\"warning\""));
        assert!(j.contains("\"severity\":\"info\""));
        assert!(j.contains("\"severity\":\"uncertain\""));
        assert!(j.contains("\"evidence\":\"ev1\""));
        assert!(j.contains("\"remediation\":\"fix1\""));

        let t = format_ols_text(&report);
        assert!(t.contains("[ERROR]"));
        assert!(t.contains("[WARN]"));
        assert!(t.contains("[INFO]"));
        assert!(t.contains("[UNCERTAIN]"));
        assert!(t.contains("errors=1, warnings=1, infos=1, uncertain=1"));

        let s = format_ols_sarif(&report);
        assert!(s.contains("\"version\":\"2.1.0\""));
        assert!(s.contains("\"ruleId\":\"LHT-OLS-001\""));
        assert!(s.contains("\"level\":\"error\""));
        assert!(s.contains("\"level\":\"warning\""));
        assert!(s.contains("\"level\":\"note\""));
    }

    #[test]
    fn staged_config_with_server_root_override_resolves_and_confines_paths() {
        let fake_lsws = make_temp_dir("sr_override_lsws");
        let stage_dir = make_temp_dir("sr_override_stage");

        let demo_vh = fake_lsws.join("conf/vhosts/demo/vhconf.conf");
        let example_vh = fake_lsws.join("conf/vhosts/Example/vhconf.conf");
        let doc_demo = fake_lsws.join("sites/demo");
        let doc_example = fake_lsws.join("Example/html");
        fs::create_dir_all(&doc_demo).unwrap();
        fs::create_dir_all(&doc_example).unwrap();
        write_file(
            &demo_vh,
            &format!(
                "docRoot {}\nrewrite {{\n  enable 1\n  allowOverride 255\n  autoLoadHtaccess 0\n}}\n",
                doc_demo.display()
            ),
        );
        write_file(
            &example_vh,
            &format!(
                "docRoot {}\nrewrite {{\n  enable 1\n  allowOverride 255\n  autoLoadHtaccess 0\n}}\n",
                doc_example.display()
            ),
        );

        let staged_conf = stage_dir.join("httpd_config.conf");
        write_file(
            &staged_conf,
            r#"
module litehttpd_htaccess {
    ls_enabled 1
}
virtualhost demo {
    configFile $SERVER_ROOT/conf/vhosts/demo/vhconf.conf
}
virtualhost Example {
    configFile conf/vhosts/Example/vhconf.conf
}
"#,
        );
        let rep = audit_ols_config_with_server_root(
            &staged_conf.to_string_lossy(),
            &[],
            Some(&fake_lsws),
        )
        .unwrap();
        assert!(
            rep.summary.files_scanned >= 3,
            "expected >= 3 files, got {}: {:?}",
            rep.summary.files_scanned,
            rep.findings
        );
        assert_eq!(rep.summary.errors, 0, "findings: {:?}", rep.findings);

        // Sibling file in staging dir must NOT be includable.
        write_file(&stage_dir.join("secret.conf"), "httpdWorkers 1\n");
        let bad_stage_inc = stage_dir.join("bad_stage_inc.conf");
        write_file(&bad_stage_inc, "include secret.conf\n");
        let rep_missing_or_ok = audit_ols_config_with_server_root(
            &bad_stage_inc.to_string_lossy(),
            &[],
            Some(&fake_lsws),
        )
        .unwrap();
        assert!(
            rep_missing_or_ok
                .findings
                .iter()
                .any(|f| f.rule_id == "LHT-OLS-005" && f.evidence.contains("secret.conf")),
            "relative include must resolve against <server_root>/conf, not staging dir: {:?}",
            rep_missing_or_ok.findings
        );

        let bad_stage_abs = stage_dir.join("bad_stage_abs.conf");
        write_file(
            &bad_stage_abs,
            &format!("include {}\n", stage_dir.join("secret.conf").display()),
        );
        assert!(audit_ols_config_with_server_root(
            &bad_stage_abs.to_string_lossy(),
            &[],
            Some(&fake_lsws)
        )
        .is_err());

        // Escape attempts from staged config must still fail closed.
        let bad_passwd = stage_dir.join("bad_passwd.conf");
        write_file(
            &bad_passwd,
            "virtualhost esc {\n  configFile /etc/passwd\n}\n",
        );
        assert!(audit_ols_config_with_server_root(
            &bad_passwd.to_string_lossy(),
            &[],
            Some(&fake_lsws)
        )
        .is_err());

        let bad_rel_inc = stage_dir.join("bad_rel_inc.conf");
        write_file(&bad_rel_inc, "include ../../outside.conf\n");
        assert!(audit_ols_config_with_server_root(
            &bad_rel_inc.to_string_lossy(),
            &[],
            Some(&fake_lsws)
        )
        .is_err());

        // Invalid --server-root (missing or regular file) must fail closed.
        assert!(audit_ols_config_with_server_root(
            &staged_conf.to_string_lossy(),
            &[],
            Some(&fake_lsws.join("does_not_exist"))
        )
        .is_err());
        assert!(audit_ols_config_with_server_root(
            &staged_conf.to_string_lossy(),
            &[],
            Some(&staged_conf)
        )
        .is_err());

        let _ = fs::remove_dir_all(&fake_lsws);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[cfg(unix)]
    #[test]
    fn server_root_rejects_symlinked_conf_admin_and_intermediate_dirs() {
        let outside = make_temp_dir("sr_sym_outside");
        let sr = make_temp_dir("sr_sym_root");
        let stage_dir = make_temp_dir("sr_sym_stage");

        write_file(&outside.join("secret.conf"), "httpdWorkers 1\n");
        let staged_conf = stage_dir.join("httpd_config.conf");
        write_file(&staged_conf, "include secret.conf\n");

        // 1. Symlinked `<server-root>/conf -> outside` MUST be rejected fail-closed.
        std::os::unix::fs::symlink(&outside, sr.join("conf")).unwrap();
        let err = audit_ols_config_with_server_root(&staged_conf.to_string_lossy(), &[], Some(&sr))
            .unwrap_err();
        assert!(err.contains("symlink"), "expected symlink error: {}", err);

        // Also `check_no_symlinks_under` MUST reject a symlinked `base` itself.
        let base_err =
            check_no_symlinks_under(&sr.join("conf"), &sr.join("conf/secret.conf")).unwrap_err();
        assert!(
            base_err.contains("symlink"),
            "expected base symlink error: {}",
            base_err
        );

        // Also `open_regular_beneath` MUST reject a symlinked root itself.
        let open_root_err =
            open_regular_beneath(&sr.join("conf"), &sr.join("conf/secret.conf")).unwrap_err();
        assert!(
            open_root_err.contains("symlink"),
            "expected root symlink error: {}",
            open_root_err
        );
        fs::remove_file(sr.join("conf")).unwrap();

        // 2. Intermediate symlinked subdir `<server-root>/conf/vhosts/evil -> outside`
        //    MUST be rejected fail-closed via both audit_ols_config_with_server_root and open_regular_beneath.
        fs::create_dir_all(sr.join("conf/vhosts")).unwrap();
        std::os::unix::fs::symlink(&outside, sr.join("conf/vhosts/evil")).unwrap();

        let vh_inc_conf = stage_dir.join("evil_vh_inc.conf");
        write_file(&vh_inc_conf, "include vhosts/evil/secret.conf\n");
        let err2 =
            audit_ols_config_with_server_root(&vh_inc_conf.to_string_lossy(), &[], Some(&sr))
                .unwrap_err();
        assert!(
            err2.contains("symlink"),
            "expected intermediate symlink error: {}",
            err2
        );

        let err3 = open_regular_beneath(&sr.join("conf"), &sr.join("conf/vhosts/evil/secret.conf"))
            .unwrap_err();
        assert!(
            err3.contains("symlink"),
            "expected openat intermediate symlink error: {}",
            err3
        );

        // 3. Symlinked `<server-root>/admin` and `<server-root>/admin/conf` MUST be rejected fail-closed.
        let admin_link = sr.join("admin");
        std::os::unix::fs::symlink(&outside, &admin_link).unwrap();
        let err4 =
            audit_ols_config_with_server_root(&staged_conf.to_string_lossy(), &[], Some(&sr))
                .unwrap_err();
        assert!(
            err4.contains("symlink"),
            "expected admin symlink error: {}",
            err4
        );
        fs::remove_file(&admin_link).unwrap();

        fs::create_dir_all(&admin_link).unwrap();
        std::os::unix::fs::symlink(&outside, admin_link.join("conf")).unwrap();
        let err5 =
            audit_ols_config_with_server_root(&staged_conf.to_string_lossy(), &[], Some(&sr))
                .unwrap_err();
        assert!(
            err5.contains("symlink"),
            "expected admin/conf symlink error: {}",
            err5
        );

        // 4. `open_regular_beneath` rejects a leaf FIFO without blocking.
        let fifo = sr.join("conf/pipe.conf");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo should exist on unix");
        assert!(status.success());
        let fifo_err = open_regular_beneath(&sr.join("conf"), &fifo).unwrap_err();
        assert!(
            fifo_err.contains("not a regular file"),
            "expected FIFO error: {}",
            fifo_err
        );

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(&sr);
        let _ = fs::remove_dir_all(&stage_dir);
    }

    #[test]
    fn vhconf_entry_under_server_root_resolves_relative_include_next_to_vhconf() {
        let sr = make_temp_dir("sr_vhconf_local");
        let vh_dir = sr.join("conf/vhosts/demo");
        let vh_conf = vh_dir.join("vhconf.conf");
        write_file(
            &vh_dir.join("local.conf"),
            "extprocessor p1 { backlog 150 }\n",
        );
        write_file(&vh_conf, "include local.conf\n");

        let rep =
            audit_ols_config_with_server_root(&vh_conf.to_string_lossy(), &[], Some(&sr)).unwrap();
        assert!(
            rep.findings.iter().any(|f| f.rule_id == "LHT-OLS-002"),
            "expected relative include next to in-tree vhconf.conf to be loaded: {:?}",
            rep.findings
        );

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn rule_ols_006_compression_tiering_uses_ols_196_defaults() {
        let dir = make_temp_dir("ols006");

        // 1. Clean OLS 1.9.6 defaults (empty tuning + default vhost) -> ZERO LHT-OLS-006 findings.
        let clean = dir.join("conf").join("clean.conf");
        write_file(
            &clean,
            r#"
module litehttpd_htaccess {
    ls_enabled 1
}
tuning {
    compressibleTypes default
}
virtualhost app {
    allowOverride 255
}
"#,
        );
        let rep_clean = audit_ols_config(&clean.to_string_lossy(), &[]).unwrap();
        assert!(
            !rep_clean
                .findings
                .iter()
                .any(|f| f.rule_id == "LHT-OLS-006"),
            "unexpected LHT-OLS-006 on clean defaults: {:?}",
            rep_clean.findings
        );

        // 2. Dynamic gzip level > 4 + dynamic zstd non-zero level > 6 -> two Warnings.
        //    Also test that enableZstdCompress 0 suppresses the zstd Warning.
        let high_cpu = dir.join("conf").join("high_cpu.conf");
        write_file(
            &high_cpu,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
tuning {
    enableDynGzipCompress 1
    gzipCompressLevel 9
    enableZstdCompress 4
    zstdCompressLevel 9
}
virtualhost app { allowOverride 255 }
"#,
        );
        let rep_cpu = audit_ols_config(&high_cpu.to_string_lossy(), &[]).unwrap();
        let cpu006: Vec<&OlsFinding> = rep_cpu
            .findings
            .iter()
            .filter(|f| f.rule_id == "LHT-OLS-006")
            .collect();
        assert_eq!(cpu006.len(), 2, "findings: {:?}", cpu006);
        assert!(cpu006.iter().all(|f| f.severity == OlsSeverity::Warning));
        assert!(cpu006
            .iter()
            .any(|f| f.evidence.contains("gzipCompressLevel=9")));
        assert!(cpu006
            .iter()
            .any(|f| f.evidence.contains("zstdCompressLevel=9")));

        // Verify SARIF 2.1.0 includes LHT-OLS-006 with its explicit shortDescription.
        let sarif = format_ols_sarif(&rep_cpu);
        assert!(sarif.contains("\"ruleId\":\"LHT-OLS-006\""));
        assert!(
            sarif.contains("OpenLiteSpeed compression tiering or CPU-cost optimization finding")
        );

        // enableZstdCompress 0 + zstdCompressLevel 9 must NOT warn.
        let zstd_off = dir.join("conf").join("zstd_off.conf");
        write_file(
            &zstd_off,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
tuning {
    enableZstdCompress 0
    zstdCompressLevel 9
}
"#,
        );
        let rep_zoff = audit_ols_config(&zstd_off.to_string_lossy(), &[]).unwrap();
        assert!(
            !rep_zoff.findings.iter().any(|f| f.rule_id == "LHT-OLS-006"),
            "enableZstdCompress 0 should not warn: {:?}",
            rep_zoff.findings
        );

        // 3. Static pre-compression disabled -> Info.
        let no_static = dir.join("conf").join("no_static.conf");
        write_file(
            &no_static,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
enableGzipCompress 1
tuning {
    brStaticCompressLevel 0
    zstdStaticCompressLevel 0
    gzipAutoUpdateStatic 0
}
"#,
        );
        let rep_ns = audit_ols_config(&no_static.to_string_lossy(), &[]).unwrap();
        assert!(rep_ns.findings.iter().any(|f| {
            f.rule_id == "LHT-OLS-006"
                && f.severity == OlsSeverity::Info
                && f.message.contains("static pre-compression")
        }));

        // 4. Custom compressibleTypes omitting application/json & text/css -> Info;
        //    broad application/* or text/* + application/json -> clean.
        let bad_types = dir.join("conf").join("bad_types.conf");
        write_file(
            &bad_types,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
tuning {
    compressibleTypes text/html, text/plain
}
"#,
        );
        let rep_bt = audit_ols_config(&bad_types.to_string_lossy(), &[]).unwrap();
        assert!(rep_bt.findings.iter().any(|f| {
            f.rule_id == "LHT-OLS-006"
                && f.severity == OlsSeverity::Info
                && f.message.contains("application/json")
                && f.message.contains("text/css")
        }));

        let ok_types = dir.join("conf").join("ok_types.conf");
        write_file(
            &ok_types,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
tuning {
    compressibleTypes text/*, application/json
}
"#,
        );
        assert!(!audit_ols_config(&ok_types.to_string_lossy(), &[])
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-006"));

        let broad_app = dir.join("conf").join("broad_app.conf");
        write_file(
            &broad_app,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
tuning {
    compressibleTypes application/*, text/html
}
"#,
        );
        assert!(!audit_ols_config(&broad_app.to_string_lossy(), &[])
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-006"));

        let default_plus_json = dir.join("conf").join("default_plus_json.conf");
        write_file(
            &default_plus_json,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
tuning {
    compressibleTypes default, application/json
}
"#,
        );
        assert!(!audit_ols_config(&default_plus_json.to_string_lossy(), &[])
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-006"));

        let default_ws_json = dir.join("conf").join("default_ws_json.conf");
        write_file(
            &default_ws_json,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
tuning {
    compressibleTypes default application/json
}
"#,
        );
        assert!(!audit_ols_config(&default_ws_json.to_string_lossy(), &[])
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-006"));

        // 5. Non-_AdminVHost opting out with enableGzip 0 (and enableBr/enableZstd unset or 0) -> Info.
        let vh_off = dir.join("conf").join("vh_off.conf");
        write_file(
            &vh_off,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
virtualhost _AdminVHost {
    enableGzip 0
}
virtualhost optout_site {
    allowOverride 255
    enableGzip 0
    enableBr 0
}
virtualhost zstd_kept {
    allowOverride 255
    enableGzip 0
    enableZstd 4
}
"#,
        );
        let rep_vh = audit_ols_config(&vh_off.to_string_lossy(), &[]).unwrap();
        let vh006: Vec<&OlsFinding> = rep_vh
            .findings
            .iter()
            .filter(|f| f.rule_id == "LHT-OLS-006")
            .collect();
        assert_eq!(vh006.len(), 1, "findings: {:?}", vh006);
        assert_eq!(vh006[0].severity, OlsSeverity::Info);
        assert!(vh006[0].evidence.contains("virtualhost=optout_site"));

        // 6. Tuning block overrides root-level gzipCompressLevel.
        let ovr = dir.join("conf").join("ovr.conf");
        write_file(
            &ovr,
            r#"
module litehttpd_htaccess { ls_enabled 1 }
enableDynGzipCompress 1
gzipCompressLevel 9
tuning {
    gzipCompressLevel 3
}
"#,
        );
        assert!(!audit_ols_config(&ovr.to_string_lossy(), &[])
            .unwrap()
            .findings
            .iter()
            .any(|f| f.rule_id == "LHT-OLS-006"));

        let _ = fs::remove_dir_all(&dir);
    }
}
