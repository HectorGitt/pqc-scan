"""
Persistent Usage & Analytics Telemetry Store (SQLite WAL + Cloud Firestore Sync).

- Local fast path: SQLite WAL (`data/telemetry.sqlite3`) for 0ms reads.
- Cloud durability (`solidify-studio` Firestore `(default)` in `europe-west1`):
  Asynchronously syncs unique visitors, scan counts, share clicks, and domain audits
  to isolated `pqc_scan_*` Firestore collections via IAM token (Cloud Run metadata
  server in production, `gcloud auth print-access-token` locally), and hydrates
  historical counters on startup so stateless container restarts never lose counts.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import queue
import shutil
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
from typing import Any

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "telemetry.sqlite3")
FIREBASE_CONFIG_PATH = os.path.join(BASE_DIR, "firebase_config.json")

_DB_LOCK = threading.Lock()
_SALT = os.environ.get("TELEMETRY_HASH_SALT", "pqcscan-solidify-telemetry-v1")


def _get_project_id() -> str:
    env_pid = os.environ.get("FIREBASE_PROJECT_ID", "").strip()
    if env_pid:
        return env_pid
    if os.path.exists(FIREBASE_CONFIG_PATH):
        try:
            with open(FIREBASE_CONFIG_PATH, "r", encoding="utf-8") as f:
                return str(json.load(f).get("projectId") or "").strip()
        except Exception:
            pass
    return ""


# ---------------------------------------------------------------------------
# Lightweight IAM Token Provider + Background Cloud Firestore Sync
# ---------------------------------------------------------------------------

_TOKEN_LOCK = threading.Lock()
_CACHED_TOKEN: tuple[float, str] = (0.0, "")
_SYNC_QUEUE: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=2000)
_FIRESTORE_SYNC_ACTIVE = False
_BASELINE_OFFSETS = {
    "unique_users": 0,
    "total_scans": 0,
    "copy_link": 0,
    "copy_png": 0,
    "copy_snippet": 0,
}


def _fetch_iam_token() -> str:
    now = time.monotonic()
    with _TOKEN_LOCK:
        exp, tok = _CACHED_TOKEN
        if tok and now < exp:
            return tok

    token = ""
    # 1. Try Cloud Run / GCE Metadata server first (fast 0.4s timeout)
    try:
        req = urllib.request.Request(
            "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
            headers={"Metadata-Flavor": "Google"},
        )
        with urllib.request.urlopen(req, timeout=0.4) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            token = str(payload.get("access_token") or "").strip()
    except Exception:
        pass

    # 2. Fallback to local gcloud CLI credentials if available
    if not token:
        gcloud_candidates = [
            shutil.which("gcloud"),
            r"C:\Program Files (x86)\Google\Cloud SDK\google-cloud-sdk\bin\gcloud.cmd",
        ]
        for gc in gcloud_candidates:
            if gc and os.path.exists(gc):
                try:
                    out = subprocess.check_output(
                        [gc, "auth", "print-access-token"],
                        stderr=subprocess.DEVNULL,
                        text=True,
                        timeout=6,
                    )
                    token = out.strip()
                    if token:
                        break
                except Exception:
                    pass

    if token:
        with _TOKEN_LOCK:
            globals()["_CACHED_TOKEN"] = (time.monotonic() + 2400, token)
    return token


def _firestore_commit(project_id: str, writes: list[dict[str, Any]]) -> bool:
    token = _fetch_iam_token()
    if not token or not project_id:
        return False
    url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents:commit"
    body = json.dumps({"writes": writes}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-Goog-User-Project": project_id,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def _hydrate_from_firestore(project_id: str) -> None:
    """Read `pqc_scan_telemetry/global_stats` on startup so stateless Cloud Run keeps totals."""
    global _FIRESTORE_SYNC_ACTIVE
    token = _fetch_iam_token()
    if not token or not project_id:
        return
    url = f"https://firestore.googleapis.com/v1/projects/{project_id}/databases/(default)/documents/pqc_scan_telemetry/global_stats"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "X-Goog-User-Project": project_id},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            doc = json.loads(resp.read().decode("utf-8"))
            fields = doc.get("fields", {})
            _FIRESTORE_SYNC_ACTIVE = True

            def _int_field(name: str) -> int:
                return int((fields.get(name) or {}).get("integerValue") or 0)

            with _DB_LOCK:
                conn = _get_conn()
                try:
                    local_users = conn.execute("SELECT COUNT(*) FROM visitors").fetchone()[0]
                    local_scans = conn.execute(
                        "SELECT COUNT(*) FROM events WHERE event_type = 'scan'"
                    ).fetchone()[0]
                finally:
                    conn.close()

            _BASELINE_OFFSETS["unique_users"] = max(0, _int_field("unique_users") - local_users)
            _BASELINE_OFFSETS["total_scans"] = max(0, _int_field("total_scans") - local_scans)
            _BASELINE_OFFSETS["copy_link"] = max(0, _int_field("copy_link"))
            _BASELINE_OFFSETS["copy_png"] = max(0, _int_field("copy_png"))
            _BASELINE_OFFSETS["copy_snippet"] = max(0, _int_field("copy_snippet"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            # Collection doesn't exist yet; initialize global_stats doc
            ok = _firestore_commit(
                project_id,
                [
                    {
                        "transform": {
                            "document": f"projects/{project_id}/databases/(default)/documents/pqc_scan_telemetry/global_stats",
                            "fieldTransforms": [
                                {"fieldPath": "unique_users", "increment": {"integerValue": "0"}},
                                {"fieldPath": "total_scans", "increment": {"integerValue": "0"}},
                            ],
                        }
                    }
                ],
            )
            _FIRESTORE_SYNC_ACTIVE = ok
    except Exception:
        pass


def _sync_worker() -> None:
    global _FIRESTORE_SYNC_ACTIVE
    project_id = _get_project_id()
    if project_id:
        _hydrate_from_firestore(project_id)

    while True:
        item = _SYNC_QUEUE.get()
        if not project_id:
            project_id = _get_project_id()
        if not project_id:
            continue

        stats_doc = f"projects/{project_id}/databases/(default)/documents/pqc_scan_telemetry/global_stats"
        writes: list[dict[str, Any]] = []
        transforms: list[dict[str, Any]] = [
            {"fieldPath": "updated_at", "setToServerValue": "REQUEST_TIME"}
        ]

        kind = item.get("kind")
        if kind == "new_visitor":
            transforms.append({"fieldPath": "unique_users", "increment": {"integerValue": "1"}})
            vhash = item["vhash"]
            writes.append(
                {
                    "update": {
                        "name": f"projects/{project_id}/databases/(default)/documents/pqc_scan_visitors/{vhash}",
                        "fields": {
                            "first_seen": {"integerValue": str(int(time.time()))},
                        },
                    }
                }
            )
        elif kind == "scan":
            if item.get("new_visitor"):
                transforms.append({"fieldPath": "unique_users", "increment": {"integerValue": "1"}})
            transforms.append({"fieldPath": "total_scans", "increment": {"integerValue": "1"}})
            dom = item["domain"].replace("/", "_")
            writes.append(
                {
                    "update": {
                        "name": f"projects/{project_id}/databases/(default)/documents/pqc_scan_domains/{dom}",
                        "fields": {
                            "domain": {"stringValue": item["domain"]},
                            "grade": {"stringValue": item["grade"]},
                            "pqc_ready": {"booleanValue": bool(item["pqc_ready"])},
                            "tls_group": {"stringValue": item["tls_group"]},
                            "last_scanned_ts": {"integerValue": str(int(time.time()))},
                        },
                    }
                }
            )
        elif kind == "ui_event":
            ev = item["event_type"]
            if ev in {"copy_link", "copy_png", "copy_snippet"}:
                transforms.append({"fieldPath": ev, "increment": {"integerValue": "1"}})

        writes.append({"transform": {"document": stats_doc, "fieldTransforms": transforms}})
        if _firestore_commit(project_id, writes):
            _FIRESTORE_SYNC_ACTIVE = True


def _enqueue_sync(payload: dict[str, Any]) -> None:
    try:
        _SYNC_QUEUE.put_nowait(payload)
    except queue.Full:
        pass


# ---------------------------------------------------------------------------
# Local SQLite Store
# ---------------------------------------------------------------------------

def _get_conn() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


_WORKER_STARTED = False


def init_db() -> None:
    global _WORKER_STARTED
    with _DB_LOCK:
        conn = _get_conn()
        try:
            conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;

                CREATE TABLE IF NOT EXISTS visitors (
                    visitor_hash TEXT PRIMARY KEY,
                    first_seen_ts INTEGER NOT NULL,
                    last_seen_ts INTEGER NOT NULL,
                    visit_count INTEGER NOT NULL DEFAULT 1,
                    scan_count INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS domain_audits (
                    domain TEXT PRIMARY KEY,
                    grade TEXT NOT NULL,
                    pqc_ready INTEGER NOT NULL,
                    tls_group TEXT NOT NULL,
                    scan_count INTEGER NOT NULL DEFAULT 1,
                    last_scanned_ts INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    visitor_hash TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    domain TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
                CREATE INDEX IF NOT EXISTS idx_visitors_last_seen ON visitors(last_seen_ts);
                """
            )
            conn.commit()
        finally:
            conn.close()

    if not _WORKER_STARTED:
        _WORKER_STARTED = True
        t = threading.Thread(target=_sync_worker, daemon=True)
        t.start()


def fingerprint_visitor(client_ip: str, user_agent: str, client_vid: str = "") -> str:
    seed = client_vid.strip() if client_vid and len(client_vid.strip()) >= 8 else f"{client_ip}|{user_agent[:160]}"
    return hashlib.sha256(f"{_SALT}:{seed}".encode("utf-8")).hexdigest()[:24]


def record_visit(client_ip: str, user_agent: str, client_vid: str = "") -> str:
    ua_l = (user_agent or "").lower()
    if any(b in ua_l for b in ("twitterbot", "slackbot", "discordbot", "linkedinbot", "googlebot")):
        return "bot"

    vhash = fingerprint_visitor(client_ip, user_agent, client_vid)
    now = int(time.time())
    is_new = False
    with _DB_LOCK:
        conn = _get_conn()
        try:
            existing = conn.execute(
                "SELECT 1 FROM visitors WHERE visitor_hash = ?", (vhash,)
            ).fetchone()
            is_new = existing is None
            conn.execute(
                """
                INSERT INTO visitors (visitor_hash, first_seen_ts, last_seen_ts, visit_count, scan_count)
                VALUES (?, ?, ?, 1, 0)
                ON CONFLICT(visitor_hash) DO UPDATE SET
                    last_seen_ts = excluded.last_seen_ts,
                    visit_count = visitors.visit_count + 1
                """,
                (vhash, now, now),
            )
            conn.commit()
        finally:
            conn.close()

    if is_new:
        _enqueue_sync({"kind": "new_visitor", "vhash": vhash})
    return vhash


def record_scan(
    client_ip: str,
    user_agent: str,
    scan: dict[str, Any],
    *,
    client_vid: str = "",
    is_internal_warmer: bool = False,
) -> None:
    now = int(time.time())
    domain = scan["domain"]
    grade = scan["grade"]
    pqc_ready = 1 if scan["pqc_ready"] else 0
    tls_group = scan["handshake"]["group"]

    vhash = "system-warmer" if is_internal_warmer else fingerprint_visitor(client_ip, user_agent, client_vid)
    is_new_visitor = False

    with _DB_LOCK:
        conn = _get_conn()
        try:
            if not is_internal_warmer:
                existing = conn.execute(
                    "SELECT 1 FROM visitors WHERE visitor_hash = ?", (vhash,)
                ).fetchone()
                is_new_visitor = existing is None
                conn.execute(
                    """
                    INSERT INTO visitors (visitor_hash, first_seen_ts, last_seen_ts, visit_count, scan_count)
                    VALUES (?, ?, ?, 1, 1)
                    ON CONFLICT(visitor_hash) DO UPDATE SET
                        last_seen_ts = excluded.last_seen_ts,
                        scan_count = visitors.scan_count + 1
                    """,
                    (vhash, now, now),
                )
                conn.execute(
                    "INSERT INTO events (ts, visitor_hash, event_type, domain) VALUES (?, ?, 'scan', ?)",
                    (now, vhash, domain),
                )

            conn.execute(
                """
                INSERT INTO domain_audits (domain, grade, pqc_ready, tls_group, scan_count, last_scanned_ts)
                VALUES (?, ?, ?, ?, 1, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    grade = excluded.grade,
                    pqc_ready = excluded.pqc_ready,
                    tls_group = excluded.tls_group,
                    scan_count = domain_audits.scan_count + (CASE WHEN ? THEN 0 ELSE 1 END),
                    last_scanned_ts = excluded.last_scanned_ts
                """,
                (domain, grade, pqc_ready, tls_group, now, 1 if is_internal_warmer else 0),
            )
            conn.commit()
        finally:
            conn.close()

    if not is_internal_warmer:
        _enqueue_sync(
            {
                "kind": "scan",
                "new_visitor": is_new_visitor,
                "domain": domain,
                "grade": grade,
                "pqc_ready": bool(pqc_ready),
                "tls_group": tls_group,
            }
        )


def record_ui_event(
    client_ip: str,
    user_agent: str,
    event_type: str,
    domain: str = "",
    client_vid: str = "",
) -> None:
    allowed = {"page_view", "copy_link", "copy_png", "copy_snippet", "preview_og"}
    if event_type not in allowed:
        return
    if event_type == "page_view":
        record_visit(client_ip, user_agent, client_vid)
        return

    vhash = fingerprint_visitor(client_ip, user_agent, client_vid)
    now = int(time.time())
    with _DB_LOCK:
        conn = _get_conn()
        try:
            conn.execute(
                "INSERT INTO events (ts, visitor_hash, event_type, domain) VALUES (?, ?, ?, ?)",
                (now, vhash, event_type, (domain or "")[:253]),
            )
            conn.commit()
        finally:
            conn.close()

    _enqueue_sync({"kind": "ui_event", "event_type": event_type, "domain": domain})


def get_telemetry_summary() -> dict[str, Any]:
    now = int(time.time())
    day_ago = now - 86400
    five_min_ago = now - 300

    with _DB_LOCK:
        conn = _get_conn()
        try:
            total_users = conn.execute("SELECT COUNT(*) FROM visitors").fetchone()[0] + _BASELINE_OFFSETS["unique_users"]
            users_24h = conn.execute(
                "SELECT COUNT(*) FROM visitors WHERE last_seen_ts >= ?", (day_ago,)
            ).fetchone()[0]
            active_now = conn.execute(
                "SELECT COUNT(*) FROM visitors WHERE last_seen_ts >= ?", (five_min_ago,)
            ).fetchone()[0]

            user_scans = conn.execute(
                "SELECT COUNT(*) FROM events WHERE event_type = 'scan'"
            ).fetchone()[0] + _BASELINE_OFFSETS["total_scans"]
            scans_24h = conn.execute(
                "SELECT COUNT(*) FROM events WHERE event_type = 'scan' AND ts >= ?", (day_ago,)
            ).fetchone()[0]

            dom_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS unique_domains,
                    SUM(CASE WHEN pqc_ready = 1 THEN 1 ELSE 0 END) AS pqc_ready_domains,
                    SUM(CASE WHEN pqc_ready = 0 THEN 1 ELSE 0 END) AS vulnerable_domains
                FROM domain_audits
                """
            ).fetchone()

            unique_domains = int(dom_row["unique_domains"] or 0)
            pqc_ready_domains = int(dom_row["pqc_ready_domains"] or 0)
            vulnerable_domains = int(dom_row["vulnerable_domains"] or 0)
            pqc_rate_pct = (
                round((pqc_ready_domains / unique_domains) * 100, 1) if unique_domains > 0 else 0.0
            )

            share_row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN event_type = 'copy_link' THEN 1 ELSE 0 END) AS copy_links,
                    SUM(CASE WHEN event_type = 'copy_png' THEN 1 ELSE 0 END) AS copy_pngs,
                    SUM(CASE WHEN event_type = 'copy_snippet' THEN 1 ELSE 0 END) AS copy_snippets
                FROM events
                """
            ).fetchone()

            top_domains = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT domain, grade, pqc_ready, tls_group, scan_count, last_scanned_ts
                    FROM domain_audits
                    ORDER BY scan_count DESC, last_scanned_ts DESC
                    LIMIT 10
                    """
                ).fetchall()
            ]

            recent_scans = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT e.ts, e.domain, d.grade, d.tls_group, d.pqc_ready
                    FROM events e
                    LEFT JOIN domain_audits d ON d.domain = e.domain
                    WHERE e.event_type = 'scan' AND e.domain IS NOT NULL AND e.domain != ''
                    ORDER BY e.id DESC
                    LIMIT 8
                    """
                ).fetchall()
            ]

            return {
                "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "firestore_synced": _FIRESTORE_SYNC_ACTIVE,
                "unique_users": int(total_users),
                "users_24h": int(users_24h),
                "active_5m": int(active_now),
                "total_scans": int(user_scans),
                "scans_24h": int(scans_24h),
                "unique_domains": unique_domains,
                "pqc_ready_domains": pqc_ready_domains,
                "vulnerable_domains": vulnerable_domains,
                "pqc_rate_pct": pqc_rate_pct,
                "shares": {
                    "copy_link": int(share_row["copy_links"] or 0) + _BASELINE_OFFSETS["copy_link"],
                    "copy_png": int(share_row["copy_pngs"] or 0) + _BASELINE_OFFSETS["copy_png"],
                    "copy_snippet": int(share_row["copy_snippets"] or 0) + _BASELINE_OFFSETS["copy_snippet"],
                },
                "top_domains": top_domains,
                "recent_scans": recent_scans,
            }
        finally:
            conn.close()
