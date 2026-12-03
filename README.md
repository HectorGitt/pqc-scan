# pqc.scan — Post-Quantum TLS 1.3 Readiness Scanner

[![NIST FIPS 203](https://img.shields.io/badge/NIST-FIPS%20203%20(ML--KEM)-10b981?style=flat-square)](#how-it-works)
[![NSA CNSA 2.0](https://img.shields.io/badge/NSA-CNSA%202.0%20(ML--KEM--1024)-38bdf8?style=flat-square)](#grading--triage-methodology)
[![OpenSSL 3.5+](https://img.shields.io/badge/Engine-OpenSSL%203.5%2B-fafafa?style=flat-square)](#architecture)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20pip%20packages-a1a1aa?style=flat-square)](#quickstart)
[![License: MIT](https://img.shields.io/badge/License-MIT-71717a?style=flat-square)](./LICENSE)

**pqc.scan** is a fast, zero-dependency Post-Quantum Cryptography (PQC) TLS 1.3 scanner built directly on **OpenSSL 3.5+** (`libssl` / `libcrypto` `MemoryBIO`). It performs real wire-level TLS 1.3 handshakes to test whether any public domain negotiates **NIST FIPS 203 hybrid lattice key exchange (`X25519MLKEM768` / `0x11ec`)** and **NSA CNSA 2.0 (`ML-KEM-1024`)**, or remains exposed to **Harvest-Now, Decrypt-Later (HNDL)** packet capture over classical elliptic curves (`X25519` / `P-256`).

---

## Why This Exists

Following urgent U.S. government advisories (NSA, CISA, White House ONCD), eight major technology providers—**Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI, and Oracle**—issued a joint call urging immediate transition to NIST Post-Quantum Cryptography standards.

Even without a live real-time break of RSA or ECDHE today, **Harvest-Now, Decrypt-Later (HNDL)** makes classical ephemeral key exchange an immediate liability: passive adversaries recording raw TLS 1.3 `ClientHello`/`ServerHello` shares (`32 B` `X25519`) and encrypted `AES-256-GCM` sessions today can retroactively derive session keys once discrete-log cryptanalysis matures. Hybrid **`X25519MLKEM768` (`0x11ec`)** closes that window in a single `1-RTT` handshake by combining Curve25519 with Module-Lattice (`ML-KEM-768`) encapsulation via `HKDF`.

### Live Audit of the 8 Joint Statement Signatories

Tested directly with `python scan_cli.py`:

| Signatory / Benchmark | Domain | Grade | Negotiated Key Share | CNSA 2.0 (`ML-KEM-1024`) | Edge Termination |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **Google** | `google.com` | **A+** | `X25519MLKEM768` (`0x11ec`) | **Supported** | Google Front End (GFE) |
| **Oracle** | `oracle.com` | **A+** | `X25519MLKEM768` (`0x11ec`) | **Supported** | Direct / Custom Edge |
| **Cloudflare** | `cloudflare.com` | **A+** | `X25519MLKEM768` (`0x11ec`) | 768-bit only | Cloudflare |
| **Anthropic** | `anthropic.com` | **A+** | `X25519MLKEM768` (`0x11ec`) | 768-bit only | Cloudflare *(Edge-terminated)* |
| **OpenAI** | `openai.com` | **A+** | `X25519MLKEM768` (`0x11ec`) | 768-bit only | Cloudflare *(Edge-terminated)* |
| **Apple** | `apple.com` | **A+** | `X25519MLKEM768` (`0x11ec`) | 768-bit only | Apple Edge |
| **Microsoft** | `microsoft.com` | **A+** | `X25519MLKEM768` (`0x11ec`) | 768-bit only | Azure / Custom Edge |
| **Amazon** | `amazon.com` | **D** | **`x25519` (`0x001d` Classical)** | Not supported | **Amazon Edge (HNDL Exposed)** |
| **GitHub** *(Benchmark)* | `github.com` | **D** | **`x25519` (`0x001d` Classical)** | Not supported | **GitHub Direct (HNDL Exposed)** |
| **Stripe** *(Benchmark)* | `stripe.com` | **D** | **`x25519` (`0x001d` Classical)** | Not supported | **Nginx Direct (HNDL Exposed)** |

---

## Key Features

- **Real OpenSSL 3.5+ `MemoryBIO` Wire Probes (No CLI Subprocesses)** — Calls `libssl` and `libcrypto` directly via Python `ctypes` over non-blocking sockets with strict timeouts, capturing exact `ClientHello` / `ServerHello` byte counts, `1,216 B` lattice key-share composition, `HelloRetryRequest` (`2-RTT` vs `1-RTT`), and TCP/TLS handshake latency.
- **3 Concurrent Probes per Scan (~400ms–1.2s total)**:
  1. **Default Modern Browser / OpenSSL 3.5 Preference** (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `P-256`) + X.509 chain verification + HTTP `HEAD /` edge inspection.
  2. **Explicit NSA CNSA 2.0 Level-5 Probe** (`SecP384r1MLKEM1024:MLKEM1024`) to verify Category-5 256-bit post-quantum support.
  3. **Legacy Protocol Downgrade Probe** (`TLS 1.0` / `TLS 1.1`) to flag deprecated fallback listeners.
- **CDN Edge False-Positive Detection** — Identifies when PQC is terminated at a managed edge (`Cloudflare`, `AWS CloudFront`, `Google Front End`, `Fastly`, `Vercel`, `Azure Front Door`, `Akamai`) and explicitly warns engineers to verify edge-to-origin encryption separately.
- **Zero-Dependency `1200×630` PNG & SVG Social Scorecards** — Generates both crisp vector SVG (`/og/<domain>.svg`) and pure-Python `zlib` raster PNG (`/og/<domain>.png`) scorecards so X (`Twitterbot`), Slack, Discord, and LinkedIn unfurl rich `summary_large_image` cards without Pillow, Cairo, or headless browsers.
- **SSRF & Abuse Hardening** — Resolves A/AAAA records prior to socket connect, blocks all RFC 1918 private, loopback, link-local/metadata (`169.254.0.0/16`), and CGNAT (`100.64.0.0/10`) ranges (preventing DNS-rebinding SSRF), coalesces concurrent in-flight scans, caches per domain for 10 minutes, and rate-limits uncached scans per IP.
- **Drop-In Stack Remediation** — Generates ready-to-paste configs for **Nginx (`OpenSSL 3.5+`)**, **Caddy 2.9+ / Go 1.24+**, **Cloudflare API**, and **Docker (`debian:trixie-slim`)**.

---

## Architecture

```mermaid
flowchart LR
    Client["Browser / Social Bot"] --> Server["server.py (ThreadingHTTPServer)"]
    Server --> Cache["10m LRU Cache + Single-Flight Coalescer"]
    Cache -->|Uncached| DNS["DNS + Anti-SSRF IP Guard"]
    DNS --> P1["Probe 1: Default Hybrid ML-KEM + X.509 + HTTP HEAD"]
    DNS --> P2["Probe 2: CNSA 2.0 (ML-KEM-1024)"]
    DNS --> P3["Probe 3: Legacy TLS 1.0/1.1 Downgrade"]
    Server --> OG["og_card.py (1200x630 PNG + SVG)"]
    Server --> Tel["telemetry.py (SQLite WAL + Optional Firestore Sync)"]
```

---

## Grading & Triage Methodology

| Grade | Criteria | HNDL Posture |
| :---: | :--- | :--- |
| **A+** | `TLS 1.3` + Default NIST `ML-KEM` (`X25519MLKEM768` / `SecP256r1MLKEM768`) + (`AES-256` / `ChaCha20` **or** `ML-KEM-1024` support) + Valid X.509 + HSTS + Legacy TLS 1.0/1.1 disabled | **Quantum-Safe (Forward-Secret)** |
| **A** | `TLS 1.3` + Default NIST `ML-KEM` (`0x11ec` / `0x11eb`) + Valid X.509 + Legacy TLS 1.0/1.1 disabled (e.g. with `TLS_AES_128_GCM_SHA256`) | **Quantum-Safe (Forward-Secret)** |
| **B** | Server supports `ML-KEM` only when forced by client (prefers classical `X25519` first), or leaves deprecated TLS 1.0/1.1 enabled on fallback | **Partial — Enable `ServerPreference`** |
| **D** | Modern `TLS 1.3`, **but classical ECDHE only (`X25519` / `P-256`)** — zero `ML-KEM` support | **Exposed to Harvest-Now-Decrypt-Later** |
| **F** | Legacy `TLS 1.2` only, broken certificate trust chain, or weak cipher suite | **Critical Legacy Crypto** |

> **Why aren't domains penalized for classical ECDSA/RSA X.509 certificates today?**
> Digital signatures authenticate the live handshake—an eavesdropper cannot retroactively forge a past signature on recorded traffic. Ephemeral **Key Exchange (`ML-KEM`)** is the urgent Phase 1 migration to defeat passive HNDL capture; **FIPS 204 (`ML-DSA`)** leaf certificates follow browser and CA root rollouts in Phase 2.

---

## Quickstart

### Option 1: Docker (Recommended — Includes Python 3.14 + OpenSSL 3.5)

```bash
docker build -t pqc-scan .
docker run --rm -p 8080:8080 pqc-scan
```

Open **http://localhost:8080** (or visit **http://localhost:8080/scan/amazon.com**).

### Option 2: Local Python (Requires Python Linked Against OpenSSL >= 3.5.0)

Verify your Python interpreter's OpenSSL version first:

```bash
python -c "import ssl; print(ssl.OPENSSL_VERSION)"
# Must output OpenSSL 3.5.0 or newer
```

Start the web scanner:

```bash
python server.py
```

Or run the terminal CLI audit directly:

```bash
python scan_cli.py cloudflare.com google.com anthropic.com openai.com amazon.com stripe.com
```

---

## HTTP API Reference

| Endpoint | Method | Description |
| :--- | :---: | :--- |
| `/api/scan?domain=<host>&refresh=<0\|1>` | `GET` | Execute or fetch cached PQC TLS 1.3 audit JSON for `<host>`. |
| `/api/cosigners` | `GET` | Live audit summary for the 8 Joint Statement signatories + infrastructure benchmarks. |
| `/og/<domain>.png` | `GET` | Dynamic `1200×630` raster PNG scorecard for X / Slack / Discord / LinkedIn `og:image`. |
| `/og/<domain>.svg` | `GET` | High-DPI vector SVG scorecard for in-app previews and README badges. |
| `/scan/<domain>` | `GET` | Shareable report page with server-rendered OpenGraph & Twitter `summary_large_image` tags. |
| `/stats` & `/api/stats` | `GET` | Platform usage telemetry (unique visitors, scans, PQC adoption rate, top domains). |
| `/healthz` | `GET` | Liveness check returning active OpenSSL version and cache size. |

---

## Analytics & Optional Cloud Persistence

Out of the box, `telemetry.py` stores privacy-preserving visitor & scan statistics locally in SQLite WAL (`data/telemetry.sqlite3`, hashing visitor IDs without storing raw IPs).

To enable **Google Analytics (`GA4`)** and stateless container persistence via **Google Cloud Firestore**, populate `firebase_config.json` (or set `FIREBASE_PROJECT_ID` and `GA_MEASUREMENT_ID` environment variables).

### Deploy to Google Cloud Run

```bash
gcloud run deploy pqc-scan \
  --source . \
  --region europe-west1 \
  --allow-unauthenticated \
  --memory 512Mi \
  --max-instances 5
```

---

## Project Structure

```text
.
├── pqc_probe.py          # OpenSSL 3.5 MemoryBIO TLS 1.3 probe, X.509 parser & SSRF guardrails
├── server.py             # Multi-threaded HTTP server, LRU cache, rate limiter & SSR OG injection
├── og_card.py            # Zero-dependency 1200x630 PNG (zlib) & SVG scorecard generator
├── telemetry.py          # SQLite WAL + optional Cloud Firestore async usage telemetry
├── scan_cli.py           # Terminal CLI batch scanner
├── static/
│   └── index.html        # Full-width Obsidian UI, wire key-share visualizer & HNDL schematic
├── firebase_config.json  # Optional Firebase / GA4 web configuration
└── Dockerfile            # python:3.14-slim-trixie (OpenSSL 3.5) with build-time PQC smoke test
```

## License

Released under the [MIT License](./LICENSE).
