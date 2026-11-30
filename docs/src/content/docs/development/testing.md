---
title: Testing
description: Test infrastructure and how to run tests
---

## Test Suite Overview

| Suite | Count | Framework | Coverage |
|-------|-------|-----------|----------|
| C/C++ Unit, Property, Compat & Confconv | 1,296+ | GoogleTest / RapidCheck | Parser, executors, native rewrite `[QSD]`, dirwalker, SHM, security gates, confconv |
| Rust `litehttpd-core` | 44 | `cargo test --offline` | ALTCHA v1, ESI + chunked HTTP, `ap_expr`, crypto/Auth, BotChallenge, 6-module deterministic mutation fuzz |
| Rust `litehttpd-audit` | 11 | `cargo test --offline` | 116-directive coverage, `ap_expr` parity, `LHT-STRUCT-001`, `LHT-CFG-001`, `LHT-SEC-001`, SARIF 2.1.0 |
| Rust `litehttpd-firewalld` | 49 | `cargo test --offline` | CIDR canonical/overlap/protected guards, 3-state backend, persistence, `SO_PEERCRED` UDS ops, metrics |
| Cross-language Clang libFuzzer | 6 targets | libFuzzer + ASan/UBSan | `fuzz_parser`, `fuzz_cidr`, `fuzz_redirect`, `fuzz_rewrite_native`, `fuzz_header`, `fuzz_rust_ffi` |

## Running Tests

```bash
# C/C++ Debug & ASan/LSan/UBSan test suites
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure -j$(nproc)

# Pure-std Rust workspaces (offline-safe, Cargo.lock v3)
cargo test --offline --locked --manifest-path rust/Cargo.toml --workspace
cargo test --offline --locked --manifest-path firewalld/Cargo.toml

# Release zero-warning & stack-usage audit (all frames <= 8192 B)
cmake -B build-rel -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DLITEHTTPD_STACK_USAGE=ON
cmake --build build-rel -j$(nproc)
```

## Consistency Check

Validates all 116 directive types are implemented across parser, printer, executor, dirwalker, free, and generator:

```bash
bash tests/check_consistency.sh
```

## Fuzzing (Cross-Language libFuzzer + Rust Mutation Fuzz)

```bash
# Build and run all 6 Clang libFuzzer targets (C/C++ + Rust FFI)
cmake -B build-fuzz -G Ninja \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_TESTING=OFF -DBUILD_FUZZING=ON
cmake --build build-fuzz -j$(nproc)
ctest --test-dir build-fuzz --output-on-failure -V

# High-iteration pure-std Rust deterministic mutation fuzz (60,000 total iterations)
LHT_FUZZ_ITERS=10000 cargo test --offline --locked --release \
  --manifest-path rust/Cargo.toml --workspace fuzz_tests
```

Each libFuzzer target copies seeds into an isolated build work directory
(`build-fuzz/tests/fuzz/work-<target>`) so `tests/fuzz/corpus/` and
`tests/fuzz/seeds/` remain clean in git.

## End-to-End Tests

```bash
# Docker-based OLS directive tests
docker build -t ols-e2e -f tests/e2e/Dockerfile .
docker run -d --name ols-e2e -p 8088:8088 ols-e2e
bash tests/e2e/test_directives.sh

# Integration tests (WordPress, Laravel, Nextcloud, Drupal)
docker compose -f integration-tests/docker-compose.yml up -d --build
bash integration-tests/apps/wordpress/verify.sh
```

## CI Pipeline

- **PR gate** (`ci.yml`): build, 1,296+ C/C++ tests, Rust tests/Clippy/fmt, ASan/LSan/UBSan, blocking `fuzz-smoke` (6 Clang libFuzzer targets + 60k Rust mutation fuzz), Apache comparison, OLS container E2E (`E2E-1`–`E2E-12`)
- **Manual release gates**: runtime image builds, heavy apps-matrix, and DO VPS validation are explicit workflows only
- **Release** (`release.yml`): x86_64 EL8/EL9/EL10 & Ubuntu 22.04 builds, GLIBC 2.28 checks, RPM packaging, and release asset uploads
