#!/usr/bin/env python3
"""E2E helper: drive BotChallenge (builtin JS-PoW and Rust ALTCHA v1) gates.

Usage:
    python3 tests/e2e/bot_solver.py [--require-node] http://127.0.0.1:8080/bot/index.html
    python3 tests/e2e/bot_solver.py --xff [--require-node] http://127.0.0.1:8080/xff/index.html
    python3 tests/e2e/bot_solver.py --mode altcha --insecure https://127.0.0.1:8443/altcha/index.html
    python3 tests/e2e/bot_solver.py --mode altcha-bad --insecure https://127.0.0.1:8443/altcha/index.html
    python3 tests/e2e/bot_solver.py --mode altcha-replay --insecure https://127.0.0.1:8443/altcha/index.html
    python3 tests/e2e/bot_solver.py --mode altcha-http http://127.0.0.1:8080/altcha/index.html
"""
from __future__ import annotations

import base64
import hashlib
import html as html_lib
import http.cookiejar
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def _validate_http_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    _require(parsed.scheme in ("http", "https") and bool(parsed.netloc),
             f"invalid HTTP(S) URL: {url}")


def _ssl_ctx(insecure: bool):
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def fnv1a(s: str) -> int:
    h = 2166136261
    for ch in s.encode():
        h ^= ch
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def solve_py(salt: str, difficulty: int = 16) -> int:
    _require(1 <= difficulty <= 31, f"difficulty out of range: {difficulty}")
    n = 0
    shift = 32 - difficulty
    while True:
        if fnv1a(f"{salt}:{n}") >> shift == 0:
            return n
        n += 1


def solve_altcha_sha256(salt: str, challenge_hex: str, maxnumber: int) -> int:
    for n in range(0, maxnumber + 1):
        h = hashlib.sha256(f"{salt}{n}".encode("utf-8")).hexdigest()
        if h == challenge_hex:
            return n
    raise RuntimeError(f"ALTCHA solution not found within maxnumber={maxnumber}")


def solve_from_challenge_html(html: str, base_url: str,
                              require_node: bool = False) -> str:
    """Execute the served inline <script> inside an isolated Node.js vm context
    (preferred) or fall back to parsing SALT/DIFF and solving in Python.
    Returns the full answer URL."""
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S | re.I)
    script = next((s for s in scripts if "fnv" in s or "__lhc" in s),
                  scripts[0] if scripts else None)
    _require(script is not None, "challenge page missing inline <script>")
    _require("Math.imul" in script,
             "challenge JS missing Math.imul (IEEE-754 bug)")

    node = shutil.which("node")
    if require_node and not node:
        raise RuntimeError("--require-node specified but 'node' is not in PATH")
    if node:
        runner = (
            "const vm = require('vm');\n"
            "const fs = require('fs');\n"
            "const code = fs.readFileSync(0, 'utf8');\n"
            "let target = null;\n"
            "const sandbox = { location: { replace(u) { target = String(u); } } };\n"
            "vm.runInNewContext(code, sandbox, { timeout: 25000 });\n"
            "if (!target) process.exit(2);\n"
            "process.stdout.write(target);\n"
        )
        clean_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        proc = subprocess.run(
            [node, "-e", runner],
            input=script,
            capture_output=True,
            text=True,
            env=clean_env,
            timeout=30,
            check=True,
        )
        rel = proc.stdout.strip()
        _require("__lhc=" in rel, f"JS did not produce __lhc URL: {rel}")
        return urllib.parse.urljoin(base_url, rel)

    m_salt = re.search(r"SALT='([^']+)'", script)
    m_diff = re.search(r"DIFF=(\d+)", script)
    _require(bool(m_salt and m_diff),
             "could not parse SALT/DIFF from challenge page")
    nonce = solve_py(m_salt.group(1), int(m_diff.group(1)))
    sep = "&" if "?" in base_url else "?"
    return f"{base_url}{sep}__lhc={nonce}"


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    """Cookie-aware HTTP(S) client (browser stand-in)."""

    def __init__(self, insecure: bool = False, follow_redirects: bool = True):
        self.jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        ctx = _ssl_ctx(insecure)
        if ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        if not follow_redirects:
            handlers.append(NoRedirectHandler())
        self.opener = urllib.request.build_opener(*handlers)

    def open(self, url: str, headers: dict | None = None, data: bytes | None = None,
             method: str | None = None):
        _validate_http_url(url)
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        return self.opener.open(req, timeout=15)

    def cookie_value(self) -> str:
        for c in self.jar:
            if c.name == "lhttpd_bot":
                return c.value
        raise RuntimeError("no lhttpd_bot cookie in jar")


def plain_open(url: str, headers: dict | None = None, insecure: bool = False):
    _validate_http_url(url)
    req = urllib.request.Request(url)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    return urllib.request.urlopen(req, timeout=15, context=_ssl_ctx(insecure))


def xff_mode(base: str, require_node: bool = False, insecure: bool = False) -> int:
    def get(u: str, xff: str, cookie: str | None = None):
        hdr = {"X-Forwarded-For": xff}
        if cookie:
            hdr["Cookie"] = f"lhttpd_bot={cookie}"
        return plain_open(u, hdr, insecure=insecure)

    chal_html = get(base, "1.2.3.4, 203.0.113.5").read().decode()
    answer_url = solve_from_challenge_html(chal_html, base, require_node=require_node)

    c = Client(insecure=insecure)
    r302 = c.open(answer_url,
                  headers={"X-Forwarded-For": "1.2.3.4, 203.0.113.5"})
    _require("function fnv" not in r302.read().decode(), "answer did not pass")
    cookie = c.cookie_value()

    same = get(base, "203.0.113.99", cookie).read().decode()
    _require("function fnv" not in same and bool(same.strip()),
             "same-class replay failed")

    cross = get(base, "198.51.100.1", cookie).read().decode()
    _require("function fnv" in cross, "cross-class cookie was not re-challenged")
    print("bot_solver --xff: challenge -> real-JS PoW -> mint/replay/cross-class OK")
    return 0


def _altcha_extract_page_params(html: str) -> tuple[str, str]:
    m_target = re.search(r'<input[^>]+name="target"[^>]+value="([^"]*)"', html)
    m_sig = re.search(r'<input[^>]+name="target_sig"[^>]+value="([0-9a-f]{64})"', html)
    _require(bool(m_target and m_sig),
             "ALTCHA page missing target / target_sig hidden inputs")
    return html_lib.unescape(m_target.group(1)), m_sig.group(1)


def _altcha_same_path_url(base: str, action: str) -> str:
    p = urllib.parse.urlparse(base)
    return urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", f"__lha={action}", ""))


def altcha_fetch_and_solve(base: str, insecure: bool) -> tuple[dict, str, str, str]:
    """Fetch ALTCHA page + ?__lha=challenge JSON and return (payload_dict, payload_b64, target, target_sig)."""
    html = plain_open(base, {"User-Agent": "curl/8"}, insecure=insecure).read().decode()
    _require("__lha=challenge" in html and "__lha=verify" in html,
             "expected ALTCHA HTML page with same-path ?__lha endpoints")
    _require("cdn." not in html.lower() and "unpkg." not in html.lower(),
             "ALTCHA page must be zero-CDN")
    target, target_sig = _altcha_extract_page_params(html)

    chal_url = _altcha_same_path_url(base, "challenge")
    chal_raw = plain_open(chal_url, {"User-Agent": "curl/8", "Accept": "application/json"},
                          insecure=insecure).read().decode()
    chal = json.loads(chal_raw)
    _require(chal.get("algorithm") == "SHA-256", f"unexpected algorithm: {chal}")
    number = solve_altcha_sha256(chal["salt"], chal["challenge"], int(chal["maxnumber"]))
    payload_obj = {
        "algorithm": "SHA-256",
        "challenge": chal["challenge"],
        "number": number,
        "salt": chal["salt"],
        "signature": chal["signature"],
    }
    payload_b64 = base64.b64encode(
        json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return payload_obj, payload_b64, target, target_sig


def altcha_mode(base: str, mode: str, insecure: bool) -> int:
    if mode == "altcha-http":
        # Over plain HTTP, BotChallengeProvider altcha MUST fall back to builtin FNV-1a
        html = plain_open(base, {"User-Agent": "curl/8"}, insecure=insecure).read().decode()
        _require("function fnv" in html and "__lha=challenge" not in html,
                 "expected builtin fallback over plain HTTP")
        print("bot_solver --mode altcha-http: plain HTTP safely fell back to builtin PoW OK")
        return 0

    verify_url = _altcha_same_path_url(base, "verify")
    payload_obj, payload_b64, target, target_sig = altcha_fetch_and_solve(base, insecure)

    if mode == "altcha-bad":
        bad_obj = dict(payload_obj)
        bad_obj["number"] = int(payload_obj["number"]) + 1
        bad_b64 = base64.b64encode(
            json.dumps(bad_obj, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        body = urllib.parse.urlencode(
            {"payload": bad_b64, "target": target, "target_sig": target_sig}
        ).encode("utf-8")
        c = Client(insecure=insecure, follow_redirects=False)
        try:
            c.open(verify_url,
                   headers={"Content-Type": "application/x-www-form-urlencoded"},
                   data=body, method="POST")
            raise RuntimeError("expected 400/403 on bad ALTCHA solution")
        except urllib.error.HTTPError as e:
            _require(e.code in (400, 403), f"unexpected status on bad ALTCHA: {e.code}")

        # Also verify tampered HMAC signature is rejected
        bad_sig_obj = dict(payload_obj)
        orig_sig = str(payload_obj["signature"])
        bad_sig_obj["signature"] = orig_sig[:-1] + ("0" if orig_sig[-1] != "0" else "1")
        bad_sig_b64 = base64.b64encode(
            json.dumps(bad_sig_obj, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        sig_body = urllib.parse.urlencode(
            {"payload": bad_sig_b64, "target": target, "target_sig": target_sig}
        ).encode("utf-8")
        c_sig = Client(insecure=insecure, follow_redirects=False)
        try:
            c_sig.open(verify_url,
                       headers={"Content-Type": "application/x-www-form-urlencoded"},
                       data=sig_body, method="POST")
            raise RuntimeError("expected 400/403 on tampered ALTCHA signature")
        except urllib.error.HTTPError as e:
            _require(e.code in (400, 403), f"unexpected status on bad ALTCHA sig: {e.code}")
        print("bot_solver --mode altcha-bad: bad ALTCHA solution & tampered signature rejected OK")
        return 0

    # Valid verify submission (mirrors HTML form.submit() -> 302 Location: <target> + Set-Cookie)
    body = urllib.parse.urlencode(
        {"payload": payload_b64, "target": target, "target_sig": target_sig}
    ).encode("utf-8")
    c = Client(insecure=insecure, follow_redirects=False)
    try:
        resp = c.open(verify_url,
                      headers={"Content-Type": "application/x-www-form-urlencoded"},
                      data=body, method="POST")
        status = resp.status
    except urllib.error.HTTPError as e:
        if e.code == 302:
            status = 302
        else:
            raise
    _require(status in (204, 302), f"expected 204/302 on valid ALTCHA verify, got {status}")
    cookie = c.cookie_value()

    # Access protected URL with minted unified lhttpd_bot cookie
    protected = plain_open(base, {"Cookie": f"lhttpd_bot={cookie}"}, insecure=insecure).read().decode()
    _require("__lha=challenge" not in protected and "function fnv" not in protected and bool(protected.strip()),
             f"protected resource was not unlocked with ALTCHA cookie: {protected[:120]}")

    if mode == "altcha-replay":
        # Replaying the exact same verified payload MUST fail (400 or 403)
        c2 = Client(insecure=insecure, follow_redirects=False)
        try:
            c2.open(verify_url,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    data=body, method="POST")
            raise RuntimeError("replayed ALTCHA payload unexpectedly succeeded")
        except urllib.error.HTTPError as e:
            _require(e.code in (400, 403), f"expected 400/403 on replay, got {e.code}")
        print("bot_solver --mode altcha-replay: valid solve + replay rejected OK")
        return 0

    print("bot_solver --mode altcha: page -> challenge -> SHA-256 solve -> verify -> cookie pass OK")
    return 0


def main() -> int:
    raw_args = sys.argv[1:]
    xff = False
    require_node = False
    insecure = False
    mode = "builtin"
    positional = []
    i = 0
    while i < len(raw_args):
        a = raw_args[i]
        if a == "--xff":
            xff = True
        elif a == "--require-node":
            require_node = True
        elif a == "--insecure":
            insecure = True
        elif a == "--mode":
            i += 1
            _require(i < len(raw_args), "--mode requires a value")
            mode = raw_args[i]
        elif a.startswith("--mode="):
            mode = a.split("=", 1)[1]
        elif a.startswith("--"):
            print(f"unknown option: {a}", file=sys.stderr)
            return 2
        else:
            positional.append(a)
        i += 1

    base = (positional[0] if positional else "").rstrip("/")
    if not base:
        print("usage: bot_solver.py [--xff] [--require-node] [--insecure] [--mode builtin|altcha|altcha-bad|altcha-replay|altcha-http] URL",
              file=sys.stderr)
        return 2
    _validate_http_url(base)

    if mode.startswith("altcha"):
        return altcha_mode(base, mode, insecure=insecure)
    if xff:
        return xff_mode(base, require_node=require_node, insecure=insecure)

    chal_html = plain_open(base, insecure=insecure).read().decode()
    answer_url = solve_from_challenge_html(chal_html, base, require_node=require_node)

    c = Client(insecure=insecure)
    r = c.open(answer_url)
    body = r.read().decode()
    _require("function fnv" not in body and bool(body.strip()),
             "answer did not pass")
    _require("__lhc" not in r.url, f"landed on {r.url}")
    cookie = c.cookie_value()

    replay = plain_open(base, {"Cookie": f"lhttpd_bot={cookie}"}, insecure=insecure).read().decode()
    _require("function fnv" not in replay and bool(replay.strip()),
             "cookie replay failed")

    tampered = cookie[:-1] + ("0" if cookie[-1] != "0" else "1")
    rechallenge = plain_open(
        base, {"Cookie": f"lhttpd_bot={tampered}"}, insecure=insecure).read().decode()
    _require("function fnv" in rechallenge, "tampered cookie was not re-challenged")

    print("bot_solver: challenge -> real-JS PoW -> 302-clean-URL -> replay -> tamper OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
