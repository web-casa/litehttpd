---
title: 测试
description: 测试基础设施及如何运行测试
---

## 测试套件概览

| 套件 | 数量 | 框架 | 覆盖范围 |
|-------|-------|-----------|----------|
| 真 Apache 2.4 差分一致性测试 | 76 用例（70 `shared` + 6 `litehttpd_only`） | `tests/e2e/compare/conformance.py` | 真实 Apache 2.4 与 OLS 9 大指令家族并排差分对比（`COMPATIBILITY_SCOREBOARD.md`） |
| C/C++ 单元 / 属性 / 兼容 / Confconv / Explain 测试 | 1,390+ | GoogleTest / RapidCheck | 解析器、执行器、内置 Rewrite `[QSD]`、目录遍历器（`AllowOverrideList`）、SHM、安全门禁、confconv、`litehttpd-explain`、`.so` 导出基线门禁（`scripts/check-so-exports.sh`） |
| Rust `litehttpd-core` | 65 | `cargo test --offline`（含 `rustc 1.75.0` MSRV） | RFC 9421 爬虫验签、Ed25519 策略签名、`AIPolicy`、ALTCHA v1、ESI + Chunked HTTP、`ap_expr`、密码学/认证、BotChallenge、确定性变异模糊测试 |
| Rust `litehttpd-audit` | 16 | `cargo test --offline`（含 `rustc 1.75.0` MSRV） | 135 指令完整映射、`ap_expr` 对齐（含 `Require expr`）、`LHT-AI-001`/`LHT-BOT-001`/`LHT-STRUCT-001`/`LHT-CFG-001`/`LHT-SEC-001`/`LHT-OLS-001..006`、SARIF 2.1.0、`explain` 透传 |
| Rust `litehttpd-policy` | 4 | `cargo test --offline`（含 `rustc 1.75.0` MSRV） | Ed25519 `.htaccess` 签名/校验/Manifest 与 RFC 9421 爬虫信任包签名 |
| Rust `litehttpd-firewalld` | 52 | `cargo test --offline`（含 `rustc 1.75.0` MSRV） | CIDR 规范/非重叠/保护护栏、三态后端、持久化、容量上限、`SO_PEERCRED` UDS 运维、指标 |
| 跨语言 Clang libFuzzer | 9 个目标 | libFuzzer + ASan/UBSan | `fuzz_parser`、`fuzz_cidr`、`fuzz_redirect`、`fuzz_rewrite_native`、`fuzz_header`、`fuzz_rust_ffi`、`fuzz_policysig`、`fuzz_aipolicy`、`fuzz_webbotauth` |

## 运行测试

```bash
# C/C++ Debug 与 ASan/LSan/UBSan 套件
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure -j$(nproc)

# 纯 std Rust 工作区（离线安全，Cargo.lock v3）
cargo test --offline --locked --manifest-path rust/Cargo.toml --workspace
cargo test --offline --locked --manifest-path firewalld/Cargo.toml

# Release 零警告与栈帧审计（全仓 <= 8192 B）
cmake -B build-rel -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DLITEHTTPD_STACK_USAGE=ON
cmake --build build-rel -j$(nproc)
```

## 一致性检查

验证全部 135 种指令类型在解析器、打印器、执行器、目录遍历器、释放和生成器中均有实现：

```bash
bash tests/check_consistency.sh
```

## 离线策略模拟与 CI 断言（`litehttpd-explain`）

无需启动 OpenLiteSpeed 即可离线模拟 `.htaccess` 执行，并在 CI 中对状态码、响应头、重定向和重写结果做断言门禁：

```bash
litehttpd-explain --root /var/www/site --uri /api/orders --method POST \
  --expect-status 200 --expect-header "X-Frame-Options: SAMEORIGIN" --format json
```

## 模糊测试（跨语言 Clang libFuzzer + Rust 变异模糊）

```bash
# 构建并运行全部 6 个 Clang libFuzzer 目标（C/C++ + Rust FFI）
cmake -B build-fuzz -G Ninja \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DBUILD_TESTING=OFF -DBUILD_FUZZING=ON
cmake --build build-fuzz -j$(nproc)
ctest --test-dir build-fuzz --output-on-failure -V

# 高迭代纯 std Rust 确定性变异模糊（总计 60,000 次迭代）
LHT_FUZZ_ITERS=10000 cargo test --offline --locked --release \
  --manifest-path rust/Cargo.toml --workspace fuzz_tests
```

每个 libFuzzer 目标都会把语料复制到独立构建工作目录（`build-fuzz/tests/fuzz/work-<target>`），
确保 `tests/fuzz/corpus/` 与 `tests/fuzz/seeds/` 在 Git 工作区中始终保持干净。

## 端到端测试

```bash
# 基于 Docker 的 OLS 指令测试
docker build -t ols-e2e -f tests/e2e/Dockerfile .
docker run -d --name ols-e2e -p 8088:8088 ols-e2e
bash tests/e2e/test_directives.sh

# 集成测试（WordPress、Laravel、Nextcloud、Drupal）
docker compose -f integration-tests/docker-compose.yml up -d --build
bash integration-tests/apps/wordpress/verify.sh
```

## CI 流水线

- **PR 门禁** (`ci.yml`)：构建、1,313+ C/C++ 测试、Rust 测试/Clippy/fmt、ASan/LSan/UBSan、阻断式 `fuzz-smoke`（6 路 Clang libFuzzer + 6 万次 Rust 变异模糊）、阻断式真 Apache 2.4 差分一致性（`apache-comparison` + `COMPATIBILITY_SCOREBOARD.md` 同步校验）、OLS 容器 E2E（`E2E-1`–`E2E-13`）
- **手动发布门禁**：runtime image 构建、heavy apps-matrix 和 DO VPS 验证只通过显式 workflow 运行
- **发布** (`release.yml`)：x86_64 EL8/EL9/EL10 与 Ubuntu 22.04 构建、GLIBC 2.28 校验、RPM 打包与发布资产上传
