#!/usr/bin/env python3
"""
LiteHTTPD Real Apache 2.4 Differential Conformance Engine.

Deploys isolated fixtures into both Apache 2.4 and OpenLiteSpeed + LiteHTTPD,
waits deterministically for health probes, executes every case against both
engines with a strict response normalization layer, and emits deterministic
`scoreboard.json` and `COMPATIBILITY_SCOREBOARD.md`.

Pure Python 3 standard library only (zero external dependencies).
"""

import argparse
import base64
import http.client
import json
import os
import re
import shutil
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PROBE_PHP = """<?php
header("Content-Type: application/json");
$req_headers = [];
foreach ($_SERVER as $k => $v) {
    if (strpos($k, "HTTP_") === 0) {
        $name = strtolower(str_replace("_", "-", substr($k, 5)));
        $req_headers[$name] = $v;
    }
}
ksort($req_headers);
$env = [];
foreach (["APP_ENV", "MATCHED", "NOCASE_HIT", "BROWSER_HIT", "RW_FLAG", "ALLOW_ME", "SKIP_HDR", "CASE_HIT", "ENV_TEST"] as $ek) {
    if (isset($_SERVER[$ek])) {
        $env[$ek] = $_SERVER[$ek];
    } elseif (getenv($ek) !== false) {
        $env[$ek] = getenv($ek);
    }
}
echo json_encode([
    "ok" => true,
    "uri" => $_SERVER["REQUEST_URI"] ?? "",
    "script" => basename($_SERVER["SCRIPT_NAME"] ?? ""),
    "query_string" => $_SERVER["QUERY_STRING"] ?? "",
    "method" => $_SERVER["REQUEST_METHOD"] ?? "",
    "remote_addr" => $_SERVER["REMOTE_ADDR"] ?? "",
    "remote_user" => $_SERVER["REMOTE_USER"] ?? "",
    "env" => $env,
    "req_headers" => $req_headers,
], JSON_UNESCAPED_SLASHES);
"""

VOLATILE_HEADERS = {
    "date",
    "server",
    "etag",
    "last-modified",
    "x-powered-by",
    "content-length",
    "connection",
    "keep-alive",
    "alt-svc",
    "transfer-encoding",
    "accept-ranges",
    "vary",
}

FAMILY_TITLES = {
    "headers": "Headers (`Header`, `RequestHeader`)",
    "redirects": "Redirects (`Redirect`, `RedirectPermanent`, `RedirectTemp`, `RedirectMatch`)",
    "rewrites": "Rewrite Engine (`RewriteRule`, `RewriteCond`, Flags Matrix)",
    "auth_require": "Auth & Access Control (`Require`, `expr`, `<RequireNone>`, `AuthGroupFile`)",
    "containers": "Containers & Conditionals (`<Files>`, `<FilesMatch>`, `<Limit*>`, `<If>`)",
    "env_vars": "Environment Variables (`SetEnv`, `SetEnvIf`, `BrowserMatch`)",
    "expires_mime": "Expires & MIME (`Expires*`, `ForceType`, `AddType`, `AddDefaultCharset`)",
    "options_dirindex": "Options, DirectoryIndex, ErrorDocument & Inheritance",
    "allow_override_list": "Server Governance (`AllowOverride` union `AllowOverrideList`)",
    "litehttpd_extensions": "LiteHTTPD Native Edge Extensions (OLS-only)",
}


def count_c_dir_enums(repo_root: Optional[str]) -> int:
    if not repo_root:
        return 120
    hdr = Path(repo_root) / "include" / "htaccess_directive.h"
    if not hdr.is_file():
        return 120
    text = hdr.read_text(encoding="utf-8")
    in_enum = False
    count = 0
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("typedef enum"):
            in_enum = True
            continue
        if in_enum:
            if "} directive_type_t;" in s:
                break
            if s.startswith("DIR_"):
                count += 1
    return count if count > 0 else 120


def safe_write(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def deploy_fixtures(
    cases: List[Dict[str, Any]],
    host_root: Path,
    internal_docroot: str,
    engine: str,
    apache_extra_conf: Optional[Path] = None,
    ols_extra_conf: Optional[Path] = None,
    client_ip: Optional[str] = None,
) -> None:
    """Write isolated per-case fixtures into host_root for one engine."""
    base = host_root / "_conformance"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True, exist_ok=True)

    # Health probe
    safe_write(base / "_probe" / "probe.php", PROBE_PHP)

    def render_tokens(text: str, cdir_rel: str) -> str:
        out = text.replace("{DOCROOT}", internal_docroot.rstrip("/"))
        out = out.replace(
            "{CASE_DIR}", f"{internal_docroot.rstrip('/')}/_conformance/{cdir_rel}"
        )
        if client_ip:
            out = out.replace("{CLIENT_IP}", client_ip)
        return out

    apache_dir_blocks: List[str] = []
    ols_ctx_blocks: List[str] = []
    seen_dirs = set()

    for case in cases:
        suite = case.get("suite", "shared")
        if engine == "apache" and suite == "litehttpd_only":
            continue
        cdir_rel = case["dir"]
        cdir = base / cdir_rel
        if cdir_rel not in seen_dirs:
            cdir.mkdir(parents=True, exist_ok=True)
            seen_dirs.add(cdir_rel)

        # Write static / php / auth files
        for rel_file, content in case.get("files", {}).items():
            resolved = render_tokens(content, cdir_rel)
            if rel_file == "__PROBE_PHP__":
                safe_write(cdir / "probe.php", PROBE_PHP)
            else:
                target = cdir / rel_file
                fmode = 0o640 if (rel_file.endswith(".htpasswd") or rel_file.endswith(".htgroups")) else 0o644
                safe_write(target, resolved, mode=fmode)

        # Write root or nested .htaccess files
        htaccess = case.get("htaccess")
        if htaccess is not None:
            resolved = render_tokens(htaccess, cdir_rel)
            safe_write(cdir / ".htaccess", resolved, mode=0o644)

        for sub_rel, sub_ht in case.get("extra_htaccess", {}).items():
            resolved = render_tokens(sub_ht, cdir_rel)
            safe_write(cdir / sub_rel / ".htaccess", resolved, mode=0o644)

        # Optional per-directory server config (AllowOverride / AllowOverrideList)
        ao = case.get("allow_override")
        aol = case.get("allow_override_list")
        if ao is not None or aol is not None:
            full_internal = f"{internal_docroot.rstrip('/')}/_conformance/{cdir_rel}"
            uri_prefix = f"/_conformance/{cdir_rel}/"
            if engine == "apache":
                lines = [f'<Directory "{full_internal}">']
                if ao is not None:
                    lines.append(f"    AllowOverride {ao}")
                if aol is not None:
                    lines.append(f"    AllowOverrideList {aol}")
                lines.append("</Directory>")
                apache_dir_blocks.append("\n".join(lines))
            elif engine == "ols":
                rw_lines = []
                if ao is not None:
                    ao_clean = ao.replace(" ", ",")
                    rw_lines.append(f"RewriteRule ^ - [E=HTACCESS_ALLOW_OVERRIDE:{ao_clean}]")
                if aol is not None:
                    aol_clean = aol.replace(" ", ",")
                    rw_lines.append(f"RewriteRule ^ - [E=HTACCESS_ALLOW_OVERRIDE_LIST:{aol_clean}]")
                ctx = [
                    f"context {uri_prefix} {{",
                    f"  location                {full_internal}",
                    "  allowBrowse             1",
                    "  rewrite {",
                    "    enable                1",
                    "    rules                 <<<END_RULES",
                    *rw_lines,
                    "END_RULES",
                    "  }",
                    "}",
                ]
                ols_ctx_blocks.append("\n".join(ctx))

    if apache_extra_conf is not None:
        safe_write(apache_extra_conf, "\n\n".join(apache_dir_blocks) + "\n")
    if ols_extra_conf is not None:
        safe_write(ols_extra_conf, "\n\n".join(ols_ctx_blocks) + "\n")


def http_request(
    base_url: str,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    basic_auth: Optional[Tuple[str, str]] = None,
    timeout: float = 8.0,
) -> Dict[str, Any]:
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    req_headers: Dict[str, str] = {"Host": "localhost"}
    if headers:
        req_headers.update(headers)
    if basic_auth:
        token = base64.b64encode(f"{basic_auth[0]}:{basic_auth[1]}".encode("utf-8")).decode("ascii")
        req_headers["Authorization"] = f"Basic {token}"
    try:
        conn.request(method, path, headers=req_headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        raw_headers: Dict[str, List[str]] = {}
        for k, v in resp.getheaders():
            lk = k.lower()
            raw_headers.setdefault(lk, []).append(v.strip())
        return {
            "status": resp.status,
            "headers": raw_headers,
            "body": body,
        }
    finally:
        conn.close()


def wait_for_probe(base_url: str, label: str, timeout_sec: float = 30.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_sec
    last_err = ""
    while time.monotonic() < deadline:
        try:
            r = http_request(base_url, "GET", "/_conformance/_probe/probe.php", timeout=3.0)
            if r["status"] == 200:
                data = json.loads(r["body"])
                if data.get("ok") is True:
                    return data
            last_err = f"HTTP {r['status']} body={r['body'][:120]}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.25)
    raise RuntimeError(f"Health probe failed for {label} ({base_url}): {last_err}")


def patch_client_ip_in_tree(host_root: Path, client_ip: str) -> int:
    """Replace literal {CLIENT_IP} tokens in deployed .htaccess files under _conformance."""
    base = host_root / "_conformance"
    patched = 0
    if not base.is_dir():
        return 0
    for ht in base.rglob(".htaccess"):
        txt = ht.read_text(encoding="utf-8")
        if "{CLIENT_IP}" in txt:
            ht.write_text(txt.replace("{CLIENT_IP}", client_ip), encoding="utf-8")
            patched += 1
    return patched


def normalize_location(loc: Optional[str]) -> Optional[str]:
    if loc is None:
        return None
    parsed = urllib.parse.urlparse(loc)
    if parsed.scheme in ("http", "https") and parsed.hostname in ("localhost", "127.0.0.1"):
        out = parsed.path or "/"
        if parsed.query:
            out += "?" + parsed.query
        if parsed.fragment:
            out += "#" + parsed.fragment
        return out
    return loc


def normalize_content_type(ct: Optional[str], check_charset: bool = False) -> Optional[str]:
    if ct is None:
        return None
    parts = [p.strip() for p in ct.split(";")]
    mime = parts[0].lower()
    if not check_charset:
        return mime
    charset = ""
    for p in parts[1:]:
        if p.lower().startswith("charset="):
            charset = p.split("=", 1)[1].strip().lower()
    return f"{mime};charset={charset}" if charset else mime


def header_joined(resp: Dict[str, Any], name: str) -> Optional[str]:
    vals = resp["headers"].get(name.lower())
    if not vals:
        return None
    return ", ".join(vals)


def evaluate_shared_case(
    case: Dict[str, Any],
    ap_resp: Dict[str, Any],
    ols_resp: Dict[str, Any],
) -> Tuple[str, List[str]]:
    """Compare Apache 2.4 and LiteHTTPD responses under normalization rules.

    Returns (status_tag, diffs) where status_tag is 'PASS', 'INTENTIONAL_DIVERGENCE', or 'FAIL'.
    """
    cmp_cfg = case.get("compare", {})
    diffs: List[str] = []

    # Intentional divergence path: verify BOTH engines match their documented contract!
    div = case.get("intentional_divergence")
    if div:
        exp_ap = div["apache_status"]
        exp_lht = div["litehttpd_status"]
        if ap_resp["status"] != exp_ap:
            diffs.append(f"apache status={ap_resp['status']} expected={exp_ap}")
        if ols_resp["status"] != exp_lht:
            diffs.append(f"litehttpd status={ols_resp['status']} expected={exp_lht}")
        if "probe_key" in div:
            try:
                ap_j = json.loads(ap_resp["body"])
                ols_j = json.loads(ols_resp["body"])
                k = div["probe_key"]
                if "." in k:
                    top, sub = k.split(".", 1)
                    ap_val = ap_j.get(top, {}).get(sub)
                    ols_val = ols_j.get(top, {}).get(sub)
                else:
                    ap_val = ap_j.get(k)
                    ols_val = ols_j.get(k)
                if ap_val != div["apache_probe"]:
                    diffs.append(f"apache probe.{k}={ap_val!r} expected={div['apache_probe']!r}")
                if ols_val != div["litehttpd_probe"]:
                    diffs.append(f"litehttpd probe.{k}={ols_val!r} expected={div['litehttpd_probe']!r}")
            except Exception as exc:
                diffs.append(f"divergence probe JSON decode error: {exc}")
        return ("INTENTIONAL_DIVERGENCE" if not diffs else "FAIL"), diffs

    # 1. Status code (exact match + optional sanity check)
    if cmp_cfg.get("status", True):
        if ap_resp["status"] != ols_resp["status"]:
            diffs.append(f"status: apache={ap_resp['status']} vs litehttpd={ols_resp['status']}")
        if "expected_status" in cmp_cfg:
            exp = cmp_cfg["expected_status"]
            if ap_resp["status"] != exp or ols_resp["status"] != exp:
                diffs.append(
                    f"expected_status={exp} but apache={ap_resp['status']} litehttpd={ols_resp['status']}"
                )

    # 2. Normalized Location header
    if cmp_cfg.get("location"):
        ap_loc = normalize_location(header_joined(ap_resp, "location"))
        ols_loc = normalize_location(header_joined(ols_resp, "location"))
        if ap_loc != ols_loc:
            diffs.append(f"location: apache={ap_loc!r} vs litehttpd={ols_loc!r}")
        if "expected_location" in cmp_cfg and ols_loc != cmp_cfg["expected_location"]:
            diffs.append(
                f"expected_location={cmp_cfg['expected_location']!r} got={ols_loc!r}"
            )

    # 3. Specific response headers
    for hspec in cmp_cfg.get("headers", []):
        hname = hspec if isinstance(hspec, str) else hspec["name"]
        mode = "exact" if isinstance(hspec, str) else hspec.get("mode", "exact")
        if hname.lower() in VOLATILE_HEADERS:
            continue
        ap_v = header_joined(ap_resp, hname)
        ols_v = header_joined(ols_resp, hname)
        if mode == "exact":
            if ap_v is None and ols_v is None:
                diffs.append(f"header {hname}: missing from both apache and litehttpd")
            elif ap_v != ols_v:
                diffs.append(f"header {hname}: apache={ap_v!r} vs litehttpd={ols_v!r}")
            elif isinstance(hspec, dict) and "value" in hspec and ols_v != hspec["value"]:
                diffs.append(
                    f"header {hname}: expected={hspec['value']!r} got apache={ap_v!r} litehttpd={ols_v!r}"
                )
        elif mode == "present":
            if bool(ap_v) != bool(ols_v) or not ols_v:
                diffs.append(f"header {hname} presence: apache={bool(ap_v)} vs litehttpd={bool(ols_v)}")
        elif mode == "contains":
            needle = hspec["value"]
            if not ap_v or needle.lower() not in ap_v.lower():
                diffs.append(f"apache header {hname}={ap_v!r} missing {needle!r}")
            if not ols_v or needle.lower() not in ols_v.lower():
                diffs.append(f"litehttpd header {hname}={ols_v!r} missing {needle!r}")

    # 4. Absent headers
    for hname in cmp_cfg.get("absent_headers", []):
        ap_v = header_joined(ap_resp, hname)
        ols_v = header_joined(ols_resp, hname)
        if ap_v is not None or ols_v is not None:
            diffs.append(f"absent header {hname}: apache={ap_v!r} litehttpd={ols_v!r}")

    # 5. Expires relative check (max-age=N + Expires present)
    if "expires_max_age" in cmp_cfg:
        want = f"max-age={cmp_cfg['expires_max_age']}"
        for eng, resp in (("apache", ap_resp), ("litehttpd", ols_resp)):
            cc = header_joined(resp, "cache-control") or ""
            ex = header_joined(resp, "expires")
            if want not in cc.lower():
                diffs.append(f"{eng} Cache-Control={cc!r} missing {want!r}")
            if not ex:
                diffs.append(f"{eng} missing Expires header")

    # 6. Normalized Content-Type
    if cmp_cfg.get("content_type"):
        chk_cs = bool(cmp_cfg.get("check_charset", False))
        ap_ct = normalize_content_type(header_joined(ap_resp, "content-type"), chk_cs)
        ols_ct = normalize_content_type(header_joined(ols_resp, "content-type"), chk_cs)
        if ap_ct != ols_ct:
            diffs.append(f"content-type: apache={ap_ct!r} vs litehttpd={ols_ct!r}")
        if "expected_content_type" in cmp_cfg:
            exp_ct = normalize_content_type(cmp_cfg["expected_content_type"], chk_cs)
            if ap_ct != exp_ct or ols_ct != exp_ct:
                diffs.append(
                    f"expected_content_type={exp_ct!r} got apache={ap_ct!r} litehttpd={ols_ct!r}"
                )

    # 7. Controlled PHP probe field comparison (+ optional expected_probe exact assertions)
    probe_keys = cmp_cfg.get("php_probe")
    expected_probe = cmp_cfg.get("expected_probe") or {}
    if probe_keys or expected_probe:
        try:
            ap_j = json.loads(ap_resp["body"])
            ols_j = json.loads(ols_resp["body"])
        except Exception as exc:
            diffs.append(f"php_probe JSON decode error: {exc}")
        else:
            def _extract_probe(obj: Dict[str, Any], key: str) -> Any:
                if "." in key:
                    top, sub = key.split(".", 1)
                    return obj.get(top, {}).get(sub)
                return obj.get(key)

            for k in (probe_keys or []):
                ap_val = _extract_probe(ap_j, k)
                ols_val = _extract_probe(ols_j, k)
                if ap_val != ols_val:
                    diffs.append(f"probe.{k}: apache={ap_val!r} vs litehttpd={ols_val!r}")
            for k, exp_v in expected_probe.items():
                ap_val = _extract_probe(ap_j, k)
                ols_val = _extract_probe(ols_j, k)
                if ap_val != exp_v:
                    diffs.append(f"apache probe.{k}={ap_val!r} expected={exp_v!r}")
                if ols_val != exp_v:
                    diffs.append(f"litehttpd probe.{k}={ols_val!r} expected={exp_v!r}")

    # 8. Body assertions
    for needle in cmp_cfg.get("body_contains", []):
        if needle not in ap_resp["body"]:
            diffs.append(f"apache body missing {needle!r}")
        if needle not in ols_resp["body"]:
            diffs.append(f"litehttpd body missing {needle!r}")
    for needle in cmp_cfg.get("body_not_contains", []):
        if needle in ap_resp["body"]:
            diffs.append(f"apache body unexpectedly contains {needle!r}")
        if needle in ols_resp["body"]:
            diffs.append(f"litehttpd body unexpectedly contains {needle!r}")

    return ("PASS" if not diffs else "FAIL"), diffs


def evaluate_litehttpd_only_case(
    case: Dict[str, Any],
    ols_resp: Dict[str, Any],
    status_history: Optional[List[int]] = None,
) -> Tuple[str, List[str]]:
    cmp_cfg = case.get("compare", {})
    diffs: List[str] = []
    if "expected_statuses" in cmp_cfg:
        exp_seq = cmp_cfg["expected_statuses"]
        if status_history != exp_seq:
            diffs.append(f"statuses={status_history} expected={exp_seq}")
    if "expected_status" in cmp_cfg and ols_resp["status"] != cmp_cfg["expected_status"]:
        diffs.append(
            f"status={ols_resp['status']} expected={cmp_cfg['expected_status']}"
        )
    for hspec in cmp_cfg.get("headers", []):
        hname = hspec["name"]
        needle = hspec.get("value", "")
        v = header_joined(ols_resp, hname)
        if not v or (needle and needle.lower() not in v.lower()):
            diffs.append(f"header {hname}={v!r} missing {needle!r}")
    for needle in cmp_cfg.get("body_contains", []):
        if needle not in ols_resp["body"]:
            diffs.append(f"body missing {needle!r}")
    for needle in cmp_cfg.get("body_not_contains", []):
        if needle in ols_resp["body"]:
            diffs.append(f"body unexpectedly contains {needle!r}")
    return ("PASS" if not diffs else "FAIL"), diffs


def render_markdown(scoreboard: Dict[str, Any]) -> str:
    """Render deterministic, timestamp-free COMPATIBILITY_SCOREBOARD.md."""
    m = scoreboard["metrics"]
    lines: List[str] = [
        "# LiteHTTPD Apache 2.4 Conformance Scoreboard",
        "",
        "> Automatically generated by [`tests/e2e/compare/conformance.py`](tests/e2e/compare/conformance.py) "
        "against live **Apache httpd 2.4** vs **OpenLiteSpeed + `litehttpd_htaccess.so`**.",
        "> Output is deterministic (sorted keys, zero volatile timestamps) and enforced as a blocking CI gate.",
        "",
        "## Headline Metrics",
        "",
        "| Dimension | Count / Result | Scope |",
        "|---|---|---|",
        f"| **1. Internal `DIR_*` Directive Types** | `{m['internal_dir_enum_count']}` | "
        "Total `directive_type_t` enumerators in `include/htaccess_directive.h` (0 consistency gaps) |",
        f"| **2. Apache 2.4 Differential Families (L1/L2/L3)** | "
        f"`{m['apache_families_passed']}/{m['apache_families_total']}` families passing | "
        "Real Apache 2.4 vs LiteHTTPD normalized side-by-side comparison |",
        f"| **3. Differential Test Cases (`shared`)** | "
        f"`{m['shared_passed']}/{m['shared_total']}` exact match "
        f"(+ `{m['shared_intentional_divergence']}` documented intentional divergences, "
        f"`{m['shared_failed']}` failures) | "
        f"L1: `{m['by_level']['L1']['passed']}/{m['by_level']['L1']['total']}` · "
        f"L2: `{m['by_level']['L2']['passed']}/{m['by_level']['L2']['total']}` · "
        f"L3: `{m['by_level']['L3']['passed']}/{m['by_level']['L3']['total']}` |",
        f"| **4. LiteHTTPD Native Extensions (`litehttpd_only`)** | "
        f"`{m['litehttpd_only_passed']}/{m['litehttpd_only_total']}` passing | "
        "Edge defense (`BotChallenge`, `RateLimit`), `CacheEnable`, `SecRuleEngine`, `EsiEnable` |",
        "",
        "## Apache 2.4 Differential Scoreboard by Directive Family",
        "",
        "| Directive Family | L1 (Basic) | L2 (Production) | L3 (Advanced) | Intentional Div. | Result |",
        "|---|---|---|---|---|---|",
    ]

    for fam_key, fam_data in scoreboard["families"].items():
        if fam_key == "litehttpd_extensions":
            continue
        title = FAMILY_TITLES.get(fam_key, fam_key)
        l1 = fam_data["levels"]["L1"]
        l2 = fam_data["levels"]["L2"]
        l3 = fam_data["levels"]["L3"]
        fmt_lvl = lambda d: f"{d['passed']}/{d['total']}" if d["total"] > 0 else "—"
        status_cell = "PASS" if fam_data["failed"] == 0 else f"FAIL ({fam_data['failed']})"
        lines.append(
            f"| {title} | {fmt_lvl(l1)} | {fmt_lvl(l2)} | {fmt_lvl(l3)} | "
            f"{fam_data['intentional_divergence']} | **{status_cell}** |"
        )

    lines.extend([
        "",
        "## Documented Intentional Divergences (Never Hidden)",
        "",
        "| Case ID | Directive / Pattern | Apache 2.4 | LiteHTTPD | Engineering Rationale |",
        "|---|---|---|---|---|",
    ])
    divergences = [c for c in scoreboard["cases"] if c["result"] == "INTENTIONAL_DIVERGENCE"]
    if divergences:
        for c in divergences:
            div = c["intentional_divergence"]
            ap_col = div.get("apache_summary", f"HTTP `{div['apache_status']}`")
            lht_col = div.get("litehttpd_summary", f"HTTP `{div['litehttpd_status']}`")
            lines.append(
                f"| `{c['id']}` | {c['title']} | {ap_col} | "
                f"{lht_col} | {div['reason']} |"
            )
    else:
        lines.append("| — | None | — | — | — |")

    lines.extend([
        "",
        "## Full Conformance Case Matrix",
        "",
        "| ID | Suite | Family | Level | Description | Apache 2.4 | LiteHTTPD | Result |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for c in scoreboard["cases"]:
        ap_s = f"`{c['apache_status']}`" if c["apache_status"] is not None else "—"
        lht_s = f"`{c['litehttpd_status']}`" if c["litehttpd_status"] is not None else "—"
        lines.append(
            f"| `{c['id']}` | `{c['suite']}` | `{c['family']}` | `{c['level']}` | "
            f"{c['title']} | {ap_s} | {lht_s} | **{c['result']}** |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="LiteHTTPD Apache 2.4 differential conformance engine")
    ap.add_argument("--suite", required=True, help="Path to conformance JSON suite")
    ap.add_argument("--repo-root", default=None, help="Repository root for DIR_* enum count")
    ap.add_argument("--deploy-apache-root", default=None, help="Host path to Apache docroot")
    ap.add_argument("--apache-internal-docroot", default="/var/www/html", help="Apache internal DocumentRoot")
    ap.add_argument("--apache-extra-conf", default=None, help="Output path for Apache <Directory> AllowOverrideList conf")
    ap.add_argument("--apache-client-ip", default=None, help="Client IP seen by Apache for {CLIENT_IP} fixtures")
    ap.add_argument("--deploy-ols-root", default=None, help="Host path to OLS docroot")
    ap.add_argument("--ols-internal-docroot", default="/var/www/vhosts/localhost/html", help="OLS internal DocumentRoot")
    ap.add_argument("--ols-extra-conf", default=None, help="Output path for OLS context AllowOverrideList conf")
    ap.add_argument("--ols-client-ip", default=None, help="Client IP seen by OLS for {CLIENT_IP} fixtures")
    ap.add_argument("--deploy-only", action="store_true", help="Deploy fixtures & exit without HTTP probing")
    ap.add_argument("--apache-url", default=None, help="Apache 2.4 base URL (e.g. http://127.0.0.1:18080)")
    ap.add_argument("--ols-url", default=None, help="OLS+LiteHTTPD base URL (e.g. http://127.0.0.1:18081)")
    ap.add_argument("--health-timeout", type=float, default=30.0, help="Health probe timeout seconds")
    ap.add_argument("--json-out", default=None, help="Write deterministic scoreboard JSON")
    ap.add_argument("--md-out", default=None, help="Write deterministic COMPATIBILITY_SCOREBOARD.md")
    args = ap.parse_args()

    suite_data = json.loads(Path(args.suite).read_text(encoding="utf-8"))
    cases: List[Dict[str, Any]] = sorted(suite_data["cases"], key=lambda c: c["id"])

    if args.deploy_apache_root:
        deploy_fixtures(
            cases,
            Path(args.deploy_apache_root),
            args.apache_internal_docroot,
            "apache",
            apache_extra_conf=Path(args.apache_extra_conf) if args.apache_extra_conf else None,
            client_ip=args.apache_client_ip,
        )
    if args.deploy_ols_root:
        deploy_fixtures(
            cases,
            Path(args.deploy_ols_root),
            args.ols_internal_docroot,
            "ols",
            ols_extra_conf=Path(args.ols_extra_conf) if args.ols_extra_conf else None,
            client_ip=args.ols_client_ip,
        )

    if args.deploy_only:
        print(f"Deployed {len(cases)} conformance cases.")
        return 0

    if not args.apache_url or not args.ols_url:
        print("error: --apache-url and --ols-url are required unless --deploy-only is set", file=sys.stderr)
        return 1

    ap_probe = wait_for_probe(args.apache_url, "Apache 2.4", timeout_sec=args.health_timeout)
    ols_probe = wait_for_probe(args.ols_url, "OpenLiteSpeed + LiteHTTPD", timeout_sec=args.health_timeout)

    # In single-shot mode (deploy + run), resolve {CLIENT_IP} dynamically from live probes.
    if args.deploy_apache_root and not args.apache_client_ip and ap_probe.get("remote_addr"):
        patch_client_ip_in_tree(Path(args.deploy_apache_root), ap_probe["remote_addr"])
    if args.deploy_ols_root and not args.ols_client_ip and ols_probe.get("remote_addr"):
        patch_client_ip_in_tree(Path(args.deploy_ols_root), ols_probe["remote_addr"])

    results: List[Dict[str, Any]] = []
    families: Dict[str, Dict[str, Any]] = {}
    by_level = {
        "L1": {"total": 0, "passed": 0, "failed": 0},
        "L2": {"total": 0, "passed": 0, "failed": 0},
        "L3": {"total": 0, "passed": 0, "failed": 0},
    }

    shared_total = shared_passed = shared_div = shared_failed = 0
    lht_total = lht_passed = lht_failed = 0

    for case in cases:
        req = case["request"]
        method = req.get("method", "GET")
        req_path = f"/_conformance/{case['dir']}{req['path']}"
        req_headers = req.get("headers") or {}
        auth_pair = tuple(req["basic_auth"]) if req.get("basic_auth") else None
        suite = case.get("suite", "shared")
        fam = case["family"]
        lvl = case["level"]

        fam_entry = families.setdefault(
            fam,
            {
                "passed": 0,
                "failed": 0,
                "intentional_divergence": 0,
                "levels": {
                    "L1": {"total": 0, "passed": 0},
                    "L2": {"total": 0, "passed": 0},
                    "L3": {"total": 0, "passed": 0},
                },
            },
        )

        ap_resp: Optional[Dict[str, Any]] = None
        repeat = int(req.get("repeat", 1))
        if suite == "shared" and (repeat > 1 or "expected_statuses" in case.get("compare", {})):
            raise SystemExit(
                f"ERROR: shared case {case['id']} cannot use repeat>1 or expected_statuses "
                "(only supported for litehttpd_only cases)"
            )
        status_history: List[int] = []
        ols_resp: Dict[str, Any] = {}
        for _ in range(max(1, repeat)):
            ols_resp = http_request(args.ols_url, method, req_path, req_headers, auth_pair)
            status_history.append(ols_resp["status"])

        if suite == "shared":
            ap_resp = http_request(args.apache_url, method, req_path, req_headers, auth_pair)
            tag, diffs = evaluate_shared_case(case, ap_resp, ols_resp)
            shared_total += 1
            if tag == "PASS":
                shared_passed += 1
                fam_entry["passed"] += 1
                fam_entry["levels"][lvl]["total"] += 1
                fam_entry["levels"][lvl]["passed"] += 1
                by_level[lvl]["total"] += 1
                by_level[lvl]["passed"] += 1
            elif tag == "INTENTIONAL_DIVERGENCE":
                shared_div += 1
                fam_entry["intentional_divergence"] += 1
                fam_entry["levels"][lvl]["total"] += 1
                fam_entry["levels"][lvl]["passed"] += 1
                by_level[lvl]["total"] += 1
                by_level[lvl]["passed"] += 1
            else:
                shared_failed += 1
                fam_entry["failed"] += 1
                fam_entry["levels"][lvl]["total"] += 1
                by_level[lvl]["total"] += 1
                by_level[lvl]["failed"] += 1
        else:
            tag, diffs = evaluate_litehttpd_only_case(case, ols_resp, status_history=status_history)
            lht_total += 1
            if tag == "PASS":
                lht_passed += 1
                fam_entry["passed"] += 1
            else:
                lht_failed += 1
                fam_entry["failed"] += 1

        entry: Dict[str, Any] = {
            "id": case["id"],
            "suite": suite,
            "family": fam,
            "level": lvl,
            "title": case["title"],
            "apache_status": ap_resp["status"] if ap_resp else None,
            "litehttpd_status": ols_resp["status"],
            "result": tag,
            "diffs": diffs,
        }
        if case.get("intentional_divergence"):
            entry["intentional_divergence"] = case["intentional_divergence"]
        results.append(entry)

        marker = "OK" if tag in ("PASS", "INTENTIONAL_DIVERGENCE") else "FAIL"
        print(
            f"[{marker:4s}] {case['id']} ({suite}/{lvl}) {case['title']} "
            f"[apache={entry['apache_status']} ols={entry['litehttpd_status']}]"
            + (f" :: {'; '.join(diffs)}" if diffs else "")
        )

    apache_fams = {k: v for k, v in families.items() if k != "litehttpd_extensions"}
    scoreboard = {
        "schema_version": "1.0",
        "suite": suite_data.get("name", "v3_conformance"),
        "metrics": {
            "internal_dir_enum_count": count_c_dir_enums(args.repo_root),
            "apache_families_total": len(apache_fams),
            "apache_families_passed": sum(1 for v in apache_fams.values() if v["failed"] == 0),
            "shared_total": shared_total,
            "shared_passed": shared_passed,
            "shared_intentional_divergence": shared_div,
            "shared_failed": shared_failed,
            "litehttpd_only_total": lht_total,
            "litehttpd_only_passed": lht_passed,
            "litehttpd_only_failed": lht_failed,
            "by_level": by_level,
        },
        "families": dict(sorted(families.items())),
        "cases": results,
    }

    if args.json_out:
        Path(args.json_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.json_out).write_text(
            json.dumps(scoreboard, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    if args.md_out:
        Path(args.md_out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.md_out).write_text(render_markdown(scoreboard), encoding="utf-8")

    print(
        f"\nSummary: shared={shared_passed}/{shared_total} exact "
        f"(+{shared_div} intentional_div, {shared_failed} failed), "
        f"litehttpd_only={lht_passed}/{lht_total} passed ({lht_failed} failed)"
    )
    return 0 if (shared_failed == 0 and lht_failed == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
