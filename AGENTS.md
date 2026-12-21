# AGENTS.md — LiteHTTPD Engineering & Architecture Constitution

This document governs every human contributor and AI coding agent working in
this repository. Read and follow it **before** proposing a design or modifying
code.

---

## 1. Repository Architecture (Dual-Track Hybrid Model)

LiteHTTPD is an Apache `.htaccess` compatibility and native edge-defense module
for OpenLiteSpeed (OLS), combining C11 LSIAPI integration with pure-`std` Rust
security/tooling components:

- **`src/`, `include/` (C11)**: Thin LSIAPI hook dispatch (`mod_htaccess.c`),
  per-session lifecycle (`htaccess_req_ctx.c`), OLS ABI shim (`lsiapi_shim.c`),
  SHM v4 tables (`htaccess_shm.c`), and directive executors.
- **`rust/litehttpd-core/` (Rust `staticlib` -> `liblitehttpd_core.a`)**:
  Security-critical parsing and cryptographic logic statically linked directly
  into `litehttpd_htaccess.so` across `include/litehttpd_rs.h`.
- **`firewalld/` & `rust/litehttpd-audit/` (Rust binaries)**: Independent
  operational daemon (`litehttpd-firewalld`) and CLI tools (`litehttpd-audit`).
- **`admin/` (Go `1.27.5` pure-stdlib daemon + Svelte `5` / Vite `8` UI)**:
  Zero-PHP standalone HTTPS/UDS control panel (`litehttpd-admin`), packaged as
  an independent optional RPM/DEB package.
- **`patches/` (C++ patches against OLS 1.9.6)**: Minimal, zero-fuzz,
  zero-offset patches (`0001-lsiapi-phpconfig.patch`,
  `0002-lsiapi-rewrite.patch`, `0003-readapacheconf.patch`).
- **`packaging/`, `scripts/`, `.github/workflows/`**: Offline-safe RPM specs
  (EL8/EL9/EL10), release tarballs, and CI/E2E pipelines.

---

## 2. Mandatory Language Selection Gate (Rust vs. OLS-Native C/C++)

**Before implementing any new feature or refactoring an existing subsystem, you
MUST explicitly evaluate whether it belongs in Rust or OLS-native C/C++** and
record the rationale in the implementation plan or PR description.

| Criterion | Prefer Pure-`std` Rust (`litehttpd-core` / CLI) | Prefer OLS-Native C11 / C++ (`src/` / `patches/`) |
|---|---|---|
| **Primary responsibility** | Untrusted input parsing (`.htaccess`, HTTP bodies, JSON, Base64, cookies, `ap_expr`, ESI streams), crypto/HMAC/PoW, protocol state machines, standalone daemons & CLIs | LSIAPI hot-path hook dispatch, OLS `ls_shmhash` / `LSI_DATA_HTTP` memory ownership, thin POSIX/LSIAPI I/O wrappers, OLS server patches |
| **FFI boundary shape** | Coarse-grained calls (1 call per request/chunk/parse) with flat caller-owned buffers | Fine-grained per-header/per-token calls into `g_api->*` or OLS C++ structs |
| **Memory & panic risk** | High risk of buffer overflows, integer overflows, OOB reads, or parser crashes on attacker-controlled bytes | Simple bounded structs or direct OLS kernel/engine API bindings |
| **Compatibility / ABI** | Zero dependency on OLS internal C++ ABI; pure byte/buffer contract | Direct coupling to OLS 1.9.6 headers (`ls.h`) or `dlsym` native APIs |

### Mandatory FFI Boundary Rules (`include/litehttpd_rs.h`)
1. **Caller-owned buffers only**: Never pass heap ownership across the C/Rust
   allocator boundary unless both alloc and free are explicit paired FFI symbols.
2. **ABI verification**: Every shared `#[repr(C)]` struct and buffer cap MUST
   have compile-time `_Static_assert` checks (`sizeof`, `offsetof`, constants) on
   the C side.
3. **Panic containment**: Every `extern "C"` entry point MUST wrap its body in
   `std::panic::catch_unwind` and translate any panic into a fail-closed error
   code (never unwind across FFI into OLS).

---

## 3. Hard Rust Compatibility & Offline-Build Contract

Every crate under `rust/` and `firewalld/` MUST satisfy **all** of the following
rules without exception:

1. **Pure `std` only (zero external crates)**:
   - External crates (crates.io / git registries) are strictly forbidden across
     all crates in `rust/` and `firewalld/`.
   - Intra-workspace `path` dependencies (e.g., `litehttpd-audit` depending on
     `litehttpd-core = { path = "../litehttpd-core" }`) are permitted provided
     the entire dependency graph remains 100% pure `std`.
   - RPM and container builds execute `cargo build --release --offline` with no
     network access and no vendored crates.io cache.
2. **MSRV: Rust 1.75.0 (`edition = "2021"`)**:
   - Release `.so` builds run inside `ubuntu:22.04` (which ships `rustc 1.75.0` /
     `cargo 1.75.0`) as well as `almalinux:8/9/10`.
   - **Do NOT use post-1.75 `std` APIs** (e.g., `slice::as_chunks`,
     `Ipv6Addr::to_ipv4_mapped`, `is_multiple_of`, `Option::is_none_or`,
     `LazyLock`, `c""` literals, `let_chains`).
3. **`Cargo.lock` MUST remain `version = 3`**:
   - Newer local Cargo (1.83+) generates lockfile `version = 4`, which Ubuntu
     22.04 `cargo 1.75.0` rejects (`lock file version 4 requires
     -Znext-lockfile-bump`).
   - Always verify `grep -Fx 'version = 3' rust/Cargo.lock firewalld/Cargo.lock`
     before committing.
4. **Dual-end Clippy cleanliness (Rust 1.75 MSRV <-> latest stable 1.100+)**:
   - CI runs `cargo clippy --all-targets -- -D warnings` on GitHub Actions latest
     stable Rust.
   - When a newer Clippy lint suggests a post-1.75 API (such as
     `clippy::chunks_exact_to_as_chunks` or `clippy::manual_is_multiple_of`),
     either rewrite using a portable idiom (e.g., indexed loop) or guard with
     `#[allow(unknown_lints, clippy::<lint>)]` so both 1.75 and 1.100+ build
     cleanly with zero warnings.
5. **Release panic strategy (`unwind`, NEVER `abort` for `litehttpd-core`)**:
   - `rust/Cargo.toml` `[profile.release]` MUST NOT set `panic = "abort"`, so
     `catch_unwind()` in `litehttpd-core` remains active in Release builds and
     prevents a Rust panic from crashing an OLS worker process.
6. **EL8 GLIBC 2.28 ceiling & zero unexpected `DT_NEEDED`**:
   - Every binary and `litehttpd_htaccess.so` built on EL8 MUST have zero
     `GLIBC_2.29+` symbol versions (`readelf -V`) and link only base system
     libraries (`libpcre2-8`, `libcrypt`, `libgcc_s`, `libc`, `libm`,
     `libpthread`, `libdl`).
7. **Single source of truth for crate versions**:
   - CLI binaries MUST use `env!("CARGO_PKG_VERSION")` rather than hardcoding
     version literals in `.rs` files.

---

## 3.5. Hard Go (`admin/`) & Frontend (`admin/web/`) Contract

1. **Pure Go `1.27.5` stdlib only (`admin/go.mod` MUST have zero `require` lines)**:
   - Zero third-party Go modules so offline RPM/DEB builds succeed with
     `GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0`.
   - Import `_ "time/tzdata"` in `cmd/litehttpd-admin` for minimal containers.
   - Never invoke `sh -c` / shell interpolation; use fixed compile-time binary
     allowlists via `exec.CommandContext(ctx, absPath, fixedArgs...)`.
   - Keep `CGO_ENABLED=1 go test -race ./...` and `CGO_ENABLED=0 go build -tags release_webui`
     as separate verification steps (race detector requires CGO).
2. **Svelte 5 + Vite 8 UI source-only in Git**:
   - Never commit `admin/web/node_modules/`, `admin/web/dist/`,
     `admin/internal/webui/dist/`, `admin/bin/`, or runtime secrets (`*.token`,
     `*.key`, `*.pem`).
   - Release builds MUST compile with `-tags release_webui` and inject a
     SHA256-verified prebuilt UI tarball (rejecting placeholder UI at compile time).

---

## 4. C11, OLS & Security Engineering Rules

1. **Append-only directives**: New entries in `include/htaccess_directive.h`
   (`htaccess_directive_type_t`) MUST only be appended before `DIR_COUNT`, and
   `bash tests/check_consistency.sh` MUST report `0` gaps across parser,
   printer, executor, dirwalker, free, and generators.
2. **Fail-closed security gates**: Once a protection gate (ACL, Auth,
   BotChallenge, ALTCHA, RateLimit) triggers, internal/render/buffer/signature
   failures MUST fail closed (HTTP 403/500/503), NEVER returning `BC_OFF` or
   falling through to serve protected content.
3. **Single-threaded OLS worker discipline**:
   - Never block workers in unbounded retry loops on UDS (`firewalld`) or
     loopback sockets; deduplicate escalations with SHM `blocked_until`
     cooldowns.
   - Respect OLS `SO_REUSEPORT` multi-worker loopback behavior (e.g., staggered
     hedging + `SO_LINGER(1, 0)` RST cleanup for dynamic ESI on 2-worker hosts).
   - Avoid large stack frames (>8 KB) in hook handlers; use bounded heap buffers
     or static limits.
4. **OLS patch hygiene**: `patches/0001-0003` target pinned OLS 1.9.6 with zero
   fuzz and zero offset (`bash tests/check_patches.sh`). Keep patch surface
   minimal.
5. **Zero compiler warnings**: New C code must compile cleanly with
   `-std=gnu11 -Wall -Wextra -Wshadow -Wformat=2 -Werror` and match
   `.clang-format`.

---

## 5. Mandatory Verification Gates

Run the applicable gates before pushing or tagging:

```bash
# 1. Rust formatting, lint, tests, and lockfile v3 contract
cargo fmt --all --manifest-path rust/Cargo.toml --check
cargo fmt --manifest-path firewalld/Cargo.toml --check
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo clippy --manifest-path firewalld/Cargo.toml --all-targets -- -D warnings
cargo test --offline --manifest-path rust/Cargo.toml --workspace
cargo test --offline --manifest-path firewalld/Cargo.toml
grep -Fx 'version = 3' rust/Cargo.lock firewalld/Cargo.lock

# 2. C/C++ Debug + ASan/LSan/UBSan test suites
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure -j"$(nproc)"
cmake --build build-asan -j"$(nproc)"
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    ctest --test-dir build-asan --output-on-failure -j"$(nproc)"

# 3. Consistency, formatting, ShellCheck, release matrix & metadata
bash scripts/quality.sh blocking
bash tests/check_consistency.sh
bash scripts/check-release-metadata.sh --tag vX.Y.Z

# 4. GitHub Actions workflow YAML validation (catches column-0 heredoc bugs!)
python3 -c 'import glob, yaml; [yaml.safe_load(open(p)) for p in sorted(glob.glob(".github/workflows/*.yml"))]'

# 5. Go litehttpd-admin quality gate (stdlib guard, gofmt -s, vet, archcheck, golangci-lint, race + coverage >= 70%)
bash scripts/quality-go.sh blocking   # or: full (adds govulncheck + multi-arch static release builds)
```

When touching Rust crates, CMake, or RPM specs, also verify inside real
`ubuntu:22.04` (`rustc 1.75.0`) and `almalinux:8` (GLIBC 2.28 check) containers.
Never put column-0 heredocs (`<<EOF` ... `EOF`) inside YAML `run: |` blocks;
use indented `printf "%s\n"` lines instead.

---

## 6. Dual-Repository & Release Boundaries

- **`private` (`web-casa/litehttpd-private.git`)**: Authoritative development,
  CI, signing, and formal Release repository.
- **`public-repo/litehttpd` / `origin` (`web-casa/litehttpd.git`)**: Public
  open-source mirror.
  - NEVER push private git history directly to `origin`.
  - Always sync via `bash public-repo/sync.sh` and verify with
    `bash scripts/check-public-release-sync.sh --strict`.
  - Confirm no secrets or private-only artifacts (`.env`,
    `docs/rpm-build-lessons.md`, `target/`, `build/`, `node_modules/`, `dist/`,
    `out/`) enter `public-repo/litehttpd`.
- **RPM EVR monotonicity**: When releasing a new LiteHTTPD patch version on the
  same OLS version (e.g., `2.13.0` -> `2.13.1` on OLS `1.9.6`), bump
  `Release:` in `packaging/openlitespeed-litehttpd.spec` (`1.litehttpd` ->
  `2.litehttpd`) so `dnf upgrade` recognizes the update cleanly.

---

## 7. Mandatory Security Invariants & Pre-Release Adversarial Audit

Every change across C11, Rust, Go, packaging, systemd, and CI MUST preserve all
six security invariants, and every release MUST pass `bash scripts/security-guard.sh`
alongside an adversarial review:

1. **Fail-Closed**: Protection gates (ACL, Auth, Edge Auth, BotChallenge,
   ALTCHA, RateLimit, policy signature verification) MUST deny/error on internal,
   buffer, regex, or parse failure — never fall through to serve protected content.
2. **Multi-Tenant Isolation**: Per-request env vars, `SetEnvIf`, SHM keys, and
   LSCache keys MUST scope cleanly to the declaring vhost/doc_root/file; block
   internal env prefixes (`LITEHTTPD_`, `HTACCESS_`, `LITESPEED_`, `LSAPI_`,
   `LSCACHE_`, `VERIFIED_BOT*`, `BOT_SCORE*`) from `.htaccess` writes.
3. **Path / UDS Confinement**: File loads (`.htaccess`, `AuthUserFile`,
   `AuthGroupFile`, templates, ACME webroot) MUST reject symlinks/traversal and
   confine to authorized roots (`O_NOFOLLOW` + canonicalization); privileged UDS
   operations MUST verify `SO_PEERCRED`.
4. **Input / Memory Bounds**: Untrusted HTTP headers, bodies, query strings,
   cookies, `.htaccess` files, and `ap_expr` inputs MUST enforce hard size/depth/
   iteration limits with zero unbounded stack frames (>8 KB) or panic unwinds
   across FFI.
5. **Cache / Privacy Isolation**: Responses gated by dynamic auth, API keys,
   JWTs, bot verification, or per-client headers MUST emit anti-poisoning cache
   controls (`Cache-Control: private`/`no-store` or `X-LiteSpeed-Cache-Control: no-cache`
   + appropriate `Vary`) and never expose secrets on argv or in logs.
6. **Symlink / Privilege Safety**: Root maintainer scriptlets and daemons MUST
   drop privileges (`runuser -u lsadm`) when writing inside service-owned
   directories, use `umask 077` for secrets, pass `chown -h`, reject privileged
   worker groups (`GID == 0`, `wheel`, `sudo`, `docker`, etc.), preserve admin
   `/etc/tmpfiles.d/` overrides (`! -e && ! -L`), pin GPG keys by exact 40-char
   fingerprint, and keep CI workflows at `contents: read` least privilege.
