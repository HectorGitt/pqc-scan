"""
HTTP Server for PQC // SCAN (Post-Quantum TLS Readiness Scanner).

Features:
- Multi-threaded HTTP server (`ThreadingHTTPServer`)
- 10-minute TTL LRU cache per domain (prevents target abuse & makes viral links instant)
- Per-IP sliding-window rate limiter on uncached live probes
- Persistent visitor & scan analytics (`telemetry.py`) + `/api/stats` & `/stats` view
- Firebase (`solidify`) + Google Analytics (`gtag.js` / Firebase Analytics) integration
- Server-side OpenGraph / Twitter `summary_large_image` meta injection on `/scan/<domain>`
- Dynamic 1200x630 PNG & SVG scorecards on `/og/<domain>.png` and `/og/<domain>.svg`
"""

from __future__ import annotations

import collections
import concurrent.futures
import html
import json
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from og_card import render_og_png, render_og_svg
from pqc_probe import ScanValidationError, normalize_domain, scan_domain_live
import telemetry

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATE_PATH = os.path.join(BASE_DIR, "static", "index.html")
FIREBASE_CONFIG_PATH = os.path.join(BASE_DIR, "firebase_config.json")

CACHE_TTL_SECONDS = 600  # 10 minutes
MAX_CACHE_ENTRIES = 2000
RATE_LIMIT_WINDOW_SEC = 60
RATE_LIMIT_MAX_LIVE_SCANS = 25

# The 8 Co-Signers of the Dec 3, 2026 Joint Statement + 4 flagship dev/fintech domains
JOINT_STATEMENT_COSIGNERS = [
    {"name": "Cloudflare", "domain": "cloudflare.com", "group": "cosigner"},
    {"name": "Google", "domain": "google.com", "group": "cosigner"},
    {"name": "Anthropic", "domain": "anthropic.com", "group": "cosigner"},
    {"name": "OpenAI", "domain": "openai.com", "group": "cosigner"},
    {"name": "Apple", "domain": "apple.com", "group": "cosigner"},
    {"name": "Microsoft", "domain": "microsoft.com", "group": "cosigner"},
    {"name": "Amazon", "domain": "amazon.com", "group": "cosigner"},
    {"name": "Oracle", "domain": "oracle.com", "group": "cosigner"},
    {"name": "Stripe", "domain": "stripe.com", "group": "popular"},
    {"name": "GitHub", "domain": "github.com", "group": "popular"},
    {"name": "Vercel", "domain": "vercel.com", "group": "popular"},
    {"name": "Signal", "domain": "signal.org", "group": "popular"},
]


def load_firebase_config() -> dict[str, str]:
    cfg: dict[str, str] = {}
    if os.path.exists(FIREBASE_CONFIG_PATH):
        try:
            with open(FIREBASE_CONFIG_PATH, "r", encoding="utf-8") as f:
                raw = json.load(f)
                if isinstance(raw, dict):
                    cfg = {k: str(v).strip() for k, v in raw.items() if v is not None}
        except Exception:
            pass

    # Allow environment variable overrides for Cloud Run / Firebase App Hosting
    env_map = {
        "apiKey": "FIREBASE_API_KEY",
        "authDomain": "FIREBASE_AUTH_DOMAIN",
        "projectId": "FIREBASE_PROJECT_ID",
        "storageBucket": "FIREBASE_STORAGE_BUCKET",
        "messagingSenderId": "FIREBASE_MESSAGING_SENDER_ID",
        "appId": "FIREBASE_APP_ID",
        "measurementId": "GA_MEASUREMENT_ID",
    }
    for key, env_name in env_map.items():
        val = os.environ.get(env_name, "").strip()
        if val:
            cfg[key] = val
    return cfg


class ScanCache:
    def __init__(self, ttl: int = CACHE_TTL_SECONDS, max_size: int = MAX_CACHE_ENTRIES) -> None:
        self._ttl = ttl
        self._max_size = max_size
        self._lock = threading.Lock()
        self._store: collections.OrderedDict[str, tuple[float, dict[str, Any]]] = collections.OrderedDict()

    def get(self, domain: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            item = self._store.get(domain)
            if not item:
                return None
            expires_at, data = item
            if now >= expires_at:
                del self._store[domain]
                return None
            self._store.move_to_end(domain)
            return data

    def set(self, domain: str, data: dict[str, Any]) -> None:
        now = time.monotonic()
        with self._lock:
            self._store[domain] = (now + self._ttl, data)
            self._store.move_to_end(domain)
            while len(self._store) > self._max_size:
                self._store.popitem(last=False)

    def size(self) -> int:
        with self._lock:
            return len(self._store)


class SlidingWindowRateLimiter:
    def __init__(self, window_sec: int, max_requests: int) -> None:
        self._window = window_sec
        self._max = max_requests
        self._lock = threading.Lock()
        self._hits: dict[str, collections.deque[float]] = {}

    def allow(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            dq = self._hits.get(client_ip)
            if dq is None:
                dq = collections.deque()
                self._hits[client_ip] = dq
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self._max:
                return False
            dq.append(now)
            return True


CACHE = ScanCache()
RATE_LIMITER = SlidingWindowRateLimiter(RATE_LIMIT_WINDOW_SEC, RATE_LIMIT_MAX_LIVE_SCANS)
INFLIGHT_LOCK = threading.Lock()
INFLIGHT_EVENTS: dict[str, threading.Event] = {}


def get_or_scan(raw_domain: str, client_ip: str, force_refresh: bool = False) -> tuple[dict[str, Any], bool]:
    """Return `(scan_result, from_cache)` with single-flight deduplication and rate limiting."""
    domain = normalize_domain(raw_domain)

    if not force_refresh:
        cached = CACHE.get(domain)
        if cached is not None:
            return cached, True

    wait_event: threading.Event | None = None
    with INFLIGHT_LOCK:
        if domain in INFLIGHT_EVENTS:
            wait_event = INFLIGHT_EVENTS[domain]
        else:
            if not client_ip.startswith("internal-") and client_ip != "startup-warmer":
                if not RATE_LIMITER.allow(client_ip):
                    raise PermissionError(
                        "Rate limit reached (25 live uncached scans/min). Please wait a few seconds."
                    )
            ev = threading.Event()
            INFLIGHT_EVENTS[domain] = ev

    if wait_event is not None:
        wait_event.wait(timeout=8.0)
        cached = CACHE.get(domain)
        if cached is not None:
            return cached, True

    try:
        result = scan_domain_live(domain)
        CACHE.set(domain, result)
        return result, False
    finally:
        with INFLIGHT_LOCK:
            done_ev = INFLIGHT_EVENTS.pop(domain, None)
            if done_ev:
                done_ev.set()


def _build_analytics_head(fb_cfg: dict[str, str]) -> str:
    measurement_id = fb_cfg.get("measurementId", "").strip()
    if not measurement_id:
        return ""
    mid_esc = html.escape(measurement_id)
    return (
        f'  <script async src="https://www.googletagmanager.com/gtag/js?id={mid_esc}"></script>\n'
        f"  <script>\n"
        f"    window.dataLayer = window.dataLayer || [];\n"
        f"    function gtag(){{dataLayer.push(arguments);}}\n"
        f"    gtag('js', new Date());\n"
        f"    gtag('config', '{mid_esc}', {{ anonymize_ip: true }});\n"
        f"  </script>\n"
    )


def _render_html_page(
    origin: str,
    initial_domain: str | None,
    scan: dict[str, Any] | None,
    open_stats: bool = False,
) -> bytes:
    with open(TEMPLATE_PATH, "r", encoding="utf-8") as f:
        tpl = f.read()

    fb_cfg = load_firebase_config()
    stats_summary = telemetry.get_telemetry_summary()

    if scan is not None:
        dom = html.escape(scan["domain"])
        grade = html.escape(scan["grade"])
        group = html.escape(scan["handshake"]["group"])
        codepoint = html.escape(scan["handshake"]["codepoint"])
        verdict = html.escape(scan["verdict"])
        title = f"{dom} scored {grade} — Post-Quantum TLS Readiness Audit"
        desc = f"{verdict}. Negotiated key exchange: {group} ({codepoint}) over {html.escape(scan['handshake']['tls_version'])}."
        og_img = f"{origin}/og/{dom}.png"
        canonical = f"{origin}/scan/{dom}"
        boot_payload: dict[str, Any] = {
            "cached": True,
            "scan": scan,
            "openStats": open_stats,
            "stats": stats_summary,
            "firebaseConfig": fb_cfg,
        }
    else:
        dom_hint = html.escape(initial_domain) if initial_domain else ""
        title = (
            "Usage & Analytics — PQC // SCAN"
            if open_stats
            else (
                f"Scanning {dom_hint} — PQC // SCAN"
                if dom_hint
                else "PQC // SCAN — Instant Post-Quantum TLS 1.3 (ML-KEM) Readiness Scanner"
            )
        )
        desc = (
            "Test whether any domain negotiates NIST FIPS 203 hybrid Post-Quantum Cryptography "
            "(X25519MLKEM768 / ML-KEM-1024) or remains exposed to Harvest-Now-Decrypt-Later."
        )
        og_img = f"{origin}/og/cloudflare.com.png"
        canonical = f"{origin}/scan/{dom_hint}" if dom_hint else f"{origin}/"
        boot_payload = {
            "initialDomain": initial_domain,
            "openStats": open_stats,
            "stats": stats_summary,
            "firebaseConfig": fb_cfg,
        }

    boot_json = json.dumps(boot_payload).replace("</", "<\\/")
    ga_head = _build_analytics_head(fb_cfg)

    meta_block = (
        f"<title>{title}</title>\n"
        f'  <meta name="description" content="{desc}">\n'
        f'  <link rel="canonical" href="{canonical}">\n'
        f'  <meta property="og:type" content="website">\n'
        f'  <meta property="og:title" content="{title}">\n'
        f'  <meta property="og:description" content="{desc}">\n'
        f'  <meta property="og:url" content="{canonical}">\n'
        f'  <meta property="og:image" content="{og_img}">\n'
        f'  <meta property="og:image:width" content="1200">\n'
        f'  <meta property="og:image:height" content="630">\n'
        f'  <meta name="twitter:card" content="summary_large_image">\n'
        f'  <meta name="twitter:title" content="{title}">\n'
        f'  <meta name="twitter:description" content="{desc}">\n'
        f'  <meta name="twitter:image" content="{og_img}">\n'
        f"{ga_head}"
        f"  <script>window.__PQC_BOOT__ = {boot_json};</script>"
    )
    rendered = tpl.replace("<!--__DYNAMIC_META__-->", meta_block, 1)
    return rendered.encode("utf-8")


class PQCRequestHandler(BaseHTTPRequestHandler):
    server_version = "PQCScan/1.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        sys.stderr.write(f"[{self.log_date_time_string()}] {fmt % args}\n")

    def _client_ip(self) -> str:
        xff = self.headers.get("X-Forwarded-For", "")
        if xff:
            return xff.split(",")[0].strip()
        return self.client_address[0]

    def _user_agent(self) -> str:
        return self.headers.get("User-Agent", "")

    def _origin(self) -> str:
        proto = self.headers.get("X-Forwarded-Proto", "http").split(",")[0].strip() or "http"
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or f"localhost:{self.server.server_port}"
        host = host.split(",")[0].strip()
        return f"{proto}://{host}"

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, content_type: str, body: bytes, cache_control: str = "no-cache") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/event":
            length = min(int(self.headers.get("Content-Length", "0") or 0), 4096)
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw_body.decode("utf-8", errors="replace"))
            except json.JSONDecodeError:
                data = {}
            ev_type = str(data.get("event") or "")
            domain = str(data.get("domain") or "")
            vid = str(data.get("vid") or "")
            telemetry.record_ui_event(self._client_ip(), self._user_agent(), ev_type, domain, vid)
            self._send_json(200, {"ok": True, "stats": telemetry.get_telemetry_summary()})
            return

        self._send_json(404, {"ok": False, "error": "Not found"})

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        client_ip = self._client_ip()
        ua = self._user_agent()

        if path in {"/favicon.svg", "/favicon.ico"}:
            favicon_svg = (
                b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
                b'<rect width="64" height="64" rx="16" fill="#09090b"/>'
                b'<rect x="3" y="3" width="58" height="58" rx="13" fill="none" stroke="#27272a" stroke-width="2"/>'
                b'<rect x="10" y="10" width="44" height="44" rx="10" fill="#fafafa"/>'
                b'<text x="32" y="40" text-anchor="middle" fill="#09090b" '
                b'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" '
                b'font-size="24" font-weight="800" letter-spacing="-1">PQ</text>'
                b'<circle cx="51" cy="13" r="5" fill="#10b981" stroke="#09090b" stroke-width="2"/>'
                b"</svg>"
            )
            self._send_bytes(200, "image/svg+xml; charset=utf-8", favicon_svg, "public, max-age=86400")
            return

        if path == "/healthz":
            self._send_json(
                200,
                {
                    "ok": True,
                    "openssl": ssl.OPENSSL_VERSION,
                    "cached_domains": CACHE.size(),
                },
            )
            return

        if path == "/api/stats":
            self._send_json(200, {"ok": True, "stats": telemetry.get_telemetry_summary()})
            return

        if path == "/api/scan":
            raw_dom = (qs.get("domain") or [""])[0]
            force = (qs.get("refresh") or ["0"])[0] == "1"
            vid = (qs.get("vid") or [""])[0]
            try:
                result, from_cache = get_or_scan(raw_dom, client_ip, force_refresh=force)
                telemetry.record_scan(client_ip, ua, result, client_vid=vid, is_internal_warmer=False)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "cached": from_cache,
                        "scan": result,
                        "stats": telemetry.get_telemetry_summary(),
                    },
                )
            except ScanValidationError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except PermissionError as exc:
                self._send_json(429, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(502, {"ok": False, "error": f"Probe error: {exc}"})
            return

        if path == "/api/cosigners":
            scan_missing = (qs.get("live") or ["1"])[0] == "1"

            def _fetch_entry(item: dict[str, str]) -> dict[str, Any]:
                dom = item["domain"]
                cached = CACHE.get(dom)
                if cached is None and scan_missing:
                    try:
                        cached, _ = get_or_scan(dom, "internal-cosigner-warmer", force_refresh=False)
                        telemetry.record_scan(
                            "internal-cosigner-warmer", ua, cached, is_internal_warmer=True
                        )
                    except Exception as exc:
                        return {**item, "ok": False, "error": str(exc)}
                if cached is not None:
                    return {
                        **item,
                        "ok": True,
                        "grade": cached["grade"],
                        "score": cached["score"],
                        "pqc_ready": cached["pqc_ready"],
                        "tls_group": cached["handshake"]["group"],
                        "codepoint": cached["handshake"]["codepoint"],
                        "supports_mlkem1024": cached["supports_mlkem1024"],
                        "edge_provider": cached["edge"]["provider"],
                        "total_ms": cached["handshake"]["total_ms"],
                    }
                return {**item, "ok": False, "pending": True}

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                entries = list(pool.map(_fetch_entry, JOINT_STATEMENT_COSIGNERS))

            self._send_json(
                200,
                {"ok": True, "entries": entries, "stats": telemetry.get_telemetry_summary()},
            )
            return

        if path.startswith("/og/") and (path.endswith(".png") or path.endswith(".svg")):
            ext = ".png" if path.endswith(".png") else ".svg"
            raw_dom = unquote(path[len("/og/") : -len(ext)])
            try:
                result, _ = get_or_scan(raw_dom, client_ip, force_refresh=False)
                if ext == ".png":
                    img_bytes = render_og_png(result)
                    self._send_bytes(200, "image/png", img_bytes, "public, max-age=300")
                else:
                    svg_bytes = render_og_svg(result)
                    self._send_bytes(200, "image/svg+xml; charset=utf-8", svg_bytes, "public, max-age=300")
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path in {"/", "/index.html", "/stats"}:
            telemetry.record_visit(client_ip, ua)
            open_stats = path == "/stats" or (qs.get("stats") or ["0"])[0] == "1"
            body = _render_html_page(self._origin(), None, None, open_stats=open_stats)
            self._send_bytes(200, "text/html; charset=utf-8", body)
            return

        if path.startswith("/scan/"):
            telemetry.record_visit(client_ip, ua)
            raw_dom = unquote(path[len("/scan/") :]).strip("/")
            try:
                norm_dom = normalize_domain(raw_dom)
                try:
                    scan_res, _ = get_or_scan(norm_dom, client_ip, force_refresh=False)
                    telemetry.record_scan(client_ip, ua, scan_res, is_internal_warmer=False)
                except Exception:
                    scan_res = None
                body = _render_html_page(self._origin(), norm_dom, scan_res)
                self._send_bytes(200, "text/html; charset=utf-8", body)
            except ScanValidationError:
                body = _render_html_page(self._origin(), raw_dom, None)
                self._send_bytes(200, "text/html; charset=utf-8", body)
            return

        self._send_json(404, {"ok": False, "error": "Not found"})


def warm_cosigners_background() -> None:
    def _worker() -> None:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = {
                pool.submit(get_or_scan, item["domain"], "startup-warmer", False): item["domain"]
                for item in JOINT_STATEMENT_COSIGNERS
            }
            for fut in concurrent.futures.as_completed(futures):
                try:
                    res, _ = fut.result()
                    telemetry.record_scan("startup-warmer", "warmer", res, is_internal_warmer=True)
                except Exception:
                    pass

    t = threading.Thread(target=_worker, daemon=True)
    t.start()


def main() -> None:
    telemetry.init_db()
    port = int(os.environ.get("PORT", "8080"))
    host = os.environ.get("HOST", "127.0.0.1")
    prewarm = os.environ.get("PREWARM_COSIGNERS", "1") == "1"

    httpd = ThreadingHTTPServer((host, port), PQCRequestHandler)
    print(f"PQC // SCAN running on http://{host}:{port} ({ssl.OPENSSL_VERSION})", flush=True)
    if prewarm:
        warm_cosigners_background()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
