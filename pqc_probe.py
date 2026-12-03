"""
Post-Quantum Cryptography (PQC) TLS 1.3 Readiness Probe Engine.

Uses OpenSSL 3.5+ (libssl / libcrypto) via MemoryBIO over SSRF-hardened sockets
to perform real NIST FIPS 203 ML-KEM handshakes (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024, MLKEM1024) and capture wire-level ClientHello/ServerHello telemetry.
"""

from __future__ import annotations

import concurrent.futures
import ctypes
import datetime as dt
import ipaddress
import os
import re
import socket
import ssl
import struct
import threading
import time
from typing import Any
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# OpenSSL 3.5+ C bindings via Python's bundled libssl / libcrypto
# ---------------------------------------------------------------------------

def _load_openssl_libs() -> tuple[ctypes.CDLL, ctypes.CDLL]:
    dll_dir = os.path.dirname(ssl._ssl.__file__)
    candidates = [
        ("libcrypto-3.dll", "libssl-3.dll"),
        ("libcrypto-3-x64.dll", "libssl-3-x64.dll"),
        ("libcrypto.so.3", "libssl.so.3"),
        ("libcrypto.3.dylib", "libssl.3.dylib"),
    ]
    for crypto_name, ssl_name in candidates:
        crypto_path = os.path.join(dll_dir, crypto_name)
        ssl_path = os.path.join(dll_dir, ssl_name)
        if os.path.exists(crypto_path) and os.path.exists(ssl_path):
            return ctypes.CDLL(crypto_path), ctypes.CDLL(ssl_path)
    # Fallback to system loader on Linux/macOS containers
    return ctypes.CDLL("libcrypto.so.3"), ctypes.CDLL("libssl.so.3")


libcrypto, libssl = _load_openssl_libs()

# OpenSSL constants
SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
TLSEXT_NAMETYPE_host_name = 0
SSL_CTRL_SET_GROUPS_LIST = 92
SSL_CTRL_SET_MIN_PROTO_VERSION = 123
SSL_CTRL_SET_MAX_PROTO_VERSION = 124
SSL_CTRL_GET_NEGOTIATED_GROUP = 134

TLS1_VERSION = 0x0301
TLS1_1_VERSION = 0x0302
TLS1_2_VERSION = 0x0303
TLS1_3_VERSION = 0x0304

SSL_ERROR_NONE = 0
SSL_ERROR_SSL = 1
SSL_ERROR_WANT_READ = 2
SSL_ERROR_WANT_WRITE = 3
SSL_VERIFY_NONE = 0x00

# TLS 1.3 HelloRetryRequest magic random (SHA-256 of "HelloRetryRequest")
HRR_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
)

# Function signatures
libssl.TLS_client_method.argtypes = []
libssl.TLS_client_method.restype = ctypes.c_void_p

libssl.SSL_CTX_new.argtypes = [ctypes.c_void_p]
libssl.SSL_CTX_new.restype = ctypes.c_void_p

libssl.SSL_CTX_free.argtypes = [ctypes.c_void_p]
libssl.SSL_CTX_free.restype = None

libssl.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
libssl.SSL_CTX_ctrl.restype = ctypes.c_long

libssl.SSL_CTX_set_verify.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
libssl.SSL_CTX_set_verify.restype = None

libssl.SSL_CTX_set_default_verify_paths.argtypes = [ctypes.c_void_p]
libssl.SSL_CTX_set_default_verify_paths.restype = ctypes.c_int

libssl.SSL_CTX_get_cert_store.argtypes = [ctypes.c_void_p]
libssl.SSL_CTX_get_cert_store.restype = ctypes.c_void_p

libssl.SSL_new.argtypes = [ctypes.c_void_p]
libssl.SSL_new.restype = ctypes.c_void_p

libssl.SSL_free.argtypes = [ctypes.c_void_p]
libssl.SSL_free.restype = None

libssl.SSL_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
libssl.SSL_ctrl.restype = ctypes.c_long

libssl.SSL_set_bio.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
libssl.SSL_set_bio.restype = None

libssl.SSL_set_connect_state.argtypes = [ctypes.c_void_p]
libssl.SSL_set_connect_state.restype = None

libssl.SSL_do_handshake.argtypes = [ctypes.c_void_p]
libssl.SSL_do_handshake.restype = ctypes.c_int

libssl.SSL_get_error.argtypes = [ctypes.c_void_p, ctypes.c_int]
libssl.SSL_get_error.restype = ctypes.c_int

libssl.SSL_get0_group_name.argtypes = [ctypes.c_void_p]
libssl.SSL_get0_group_name.restype = ctypes.c_char_p

libssl.SSL_get_version.argtypes = [ctypes.c_void_p]
libssl.SSL_get_version.restype = ctypes.c_char_p

libssl.SSL_get_current_cipher.argtypes = [ctypes.c_void_p]
libssl.SSL_get_current_cipher.restype = ctypes.c_void_p

libssl.SSL_CIPHER_get_name.argtypes = [ctypes.c_void_p]
libssl.SSL_CIPHER_get_name.restype = ctypes.c_char_p

libssl.SSL_CIPHER_get_bits.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
libssl.SSL_CIPHER_get_bits.restype = ctypes.c_int

libssl.SSL_get1_peer_certificate.argtypes = [ctypes.c_void_p]
libssl.SSL_get1_peer_certificate.restype = ctypes.c_void_p

libssl.SSL_get_verify_result.argtypes = [ctypes.c_void_p]
libssl.SSL_get_verify_result.restype = ctypes.c_long

libssl.SSL_write.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
libssl.SSL_write.restype = ctypes.c_int

libssl.SSL_read.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
libssl.SSL_read.restype = ctypes.c_int

libssl.SSL_set_alpn_protos.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint]
libssl.SSL_set_alpn_protos.restype = ctypes.c_int

libcrypto.BIO_s_mem.argtypes = []
libcrypto.BIO_s_mem.restype = ctypes.c_void_p

libcrypto.BIO_new.argtypes = [ctypes.c_void_p]
libcrypto.BIO_new.restype = ctypes.c_void_p

libcrypto.BIO_read.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
libcrypto.BIO_read.restype = ctypes.c_int

libcrypto.BIO_write.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
libcrypto.BIO_write.restype = ctypes.c_int

libcrypto.d2i_X509.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_char_p),
    ctypes.c_long,
]
libcrypto.d2i_X509.restype = ctypes.c_void_p

libcrypto.X509_STORE_add_cert.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
libcrypto.X509_STORE_add_cert.restype = ctypes.c_int

libcrypto.X509_free.argtypes = [ctypes.c_void_p]
libcrypto.X509_free.restype = None

libcrypto.X509_get_signature_nid.argtypes = [ctypes.c_void_p]
libcrypto.X509_get_signature_nid.restype = ctypes.c_int

libcrypto.OBJ_nid2sn.argtypes = [ctypes.c_int]
libcrypto.OBJ_nid2sn.restype = ctypes.c_char_p

libcrypto.X509_get0_pubkey.argtypes = [ctypes.c_void_p]
libcrypto.X509_get0_pubkey.restype = ctypes.c_void_p

libcrypto.EVP_PKEY_get_bits.argtypes = [ctypes.c_void_p]
libcrypto.EVP_PKEY_get_bits.restype = ctypes.c_int

libcrypto.EVP_PKEY_get0_type_name.argtypes = [ctypes.c_void_p]
libcrypto.EVP_PKEY_get0_type_name.restype = ctypes.c_char_p

libcrypto.X509_get_issuer_name.argtypes = [ctypes.c_void_p]
libcrypto.X509_get_issuer_name.restype = ctypes.c_void_p

libcrypto.X509_NAME_oneline.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
libcrypto.X509_NAME_oneline.restype = ctypes.c_char_p

libcrypto.X509_get0_notAfter.argtypes = [ctypes.c_void_p]
libcrypto.X509_get0_notAfter.restype = ctypes.c_void_p


class _TM(ctypes.Structure):
    # Include glibc/BSD trailing fields (tm_gmtoff, tm_zone) + safety padding
    # so ASN1_TIME_to_tm never overflows on Linux x86_64 (56-byte struct tm).
    _fields_ = [
        ("tm_sec", ctypes.c_int),
        ("tm_min", ctypes.c_int),
        ("tm_hour", ctypes.c_int),
        ("tm_mday", ctypes.c_int),
        ("tm_mon", ctypes.c_int),
        ("tm_year", ctypes.c_int),
        ("tm_wday", ctypes.c_int),
        ("tm_yday", ctypes.c_int),
        ("tm_isdst", ctypes.c_int),
        ("tm_gmtoff", ctypes.c_long),
        ("tm_zone", ctypes.c_char_p),
        ("_pad", ctypes.c_byte * 32),
    ]


libcrypto.ASN1_TIME_to_tm.argtypes = [ctypes.c_void_p, ctypes.POINTER(_TM)]
libcrypto.ASN1_TIME_to_tm.restype = ctypes.c_int


def _load_system_trust_store(ctx: int) -> None:
    """Populate SSL_CTX trust store from default paths + Windows ROOT store."""
    libssl.SSL_CTX_set_default_verify_paths(ctx)
    if hasattr(ssl, "enum_certificates"):
        store = libssl.SSL_CTX_get_cert_store(ctx)
        if store:
            for store_name in ("ROOT", "CA"):
                try:
                    for cert_bytes, encoding, _trust in ssl.enum_certificates(store_name):
                        if encoding == "x509_asn":
                            buf = ctypes.create_string_buffer(cert_bytes)
                            ptr = ctypes.cast(buf, ctypes.c_char_p)
                            x509 = libcrypto.d2i_X509(None, ctypes.byref(ptr), len(cert_bytes))
                            if x509:
                                libcrypto.X509_STORE_add_cert(store, x509)
                                libcrypto.X509_free(x509)
                except OSError:
                    pass


# Known TLS NamedGroup metadata for clear UI display
PQC_GROUPS_METADATA: dict[str, dict[str, Any]] = {
    "X25519MLKEM768": {
        "codepoint": "0x11ec",
        "is_pqc": True,
        "is_hybrid": True,
        "nist_standard": "FIPS 203 (ML-KEM-768) + X25519",
        "cnsa_level": "NIST Category 3 (192-bit eq.)",
        "key_share_bytes": 1216,
    },
    "SecP256r1MLKEM768": {
        "codepoint": "0x11eb",
        "is_pqc": True,
        "is_hybrid": True,
        "nist_standard": "FIPS 203 (ML-KEM-768) + P-256",
        "cnsa_level": "NIST Category 3 (192-bit eq.)",
        "key_share_bytes": 1249,
    },
    "SecP384r1MLKEM1024": {
        "codepoint": "0x11ed",
        "is_pqc": True,
        "is_hybrid": True,
        "nist_standard": "FIPS 203 (ML-KEM-1024) + P-384",
        "cnsa_level": "NSA CNSA 2.0 / Category 5 (256-bit eq.)",
        "key_share_bytes": 1665,
    },
    "MLKEM1024": {
        "codepoint": "0x0202",
        "is_pqc": True,
        "is_hybrid": False,
        "nist_standard": "FIPS 203 Pure ML-KEM-1024",
        "cnsa_level": "NSA CNSA 2.0 / Category 5 (256-bit eq.)",
        "key_share_bytes": 1568,
    },
    "MLKEM768": {
        "codepoint": "0x0201",
        "is_pqc": True,
        "is_hybrid": False,
        "nist_standard": "FIPS 203 Pure ML-KEM-768",
        "cnsa_level": "NIST Category 3 (192-bit eq.)",
        "key_share_bytes": 1184,
    },
    "MLKEM512": {
        "codepoint": "0x0200",
        "is_pqc": True,
        "is_hybrid": False,
        "nist_standard": "FIPS 203 Pure ML-KEM-512",
        "cnsa_level": "NIST Category 1 (128-bit eq.)",
        "key_share_bytes": 800,
    },
    "X25519": {
        "codepoint": "0x001d",
        "is_pqc": False,
        "is_hybrid": False,
        "nist_standard": "Classical ECDHE (Curve25519)",
        "cnsa_level": "Shor-Vulnerable (HNDL Exposed)",
        "key_share_bytes": 32,
    },
    "x25519": {
        "codepoint": "0x001d",
        "is_pqc": False,
        "is_hybrid": False,
        "nist_standard": "Classical ECDHE (Curve25519)",
        "cnsa_level": "Shor-Vulnerable (HNDL Exposed)",
        "key_share_bytes": 32,
    },
    "P-256": {
        "codepoint": "0x0017",
        "is_pqc": False,
        "is_hybrid": False,
        "nist_standard": "Classical ECDHE (secp256r1)",
        "cnsa_level": "Shor-Vulnerable (HNDL Exposed)",
        "key_share_bytes": 65,
    },
    "prime256v1": {
        "codepoint": "0x0017",
        "is_pqc": False,
        "is_hybrid": False,
        "nist_standard": "Classical ECDHE (secp256r1)",
        "cnsa_level": "Shor-Vulnerable (HNDL Exposed)",
        "key_share_bytes": 65,
    },
    "P-384": {
        "codepoint": "0x0018",
        "is_pqc": False,
        "is_hybrid": False,
        "nist_standard": "Classical ECDHE (secp384r1)",
        "cnsa_level": "Shor-Vulnerable (HNDL Exposed)",
        "key_share_bytes": 97,
    },
    "secp384r1": {
        "codepoint": "0x0018",
        "is_pqc": False,
        "is_hybrid": False,
        "nist_standard": "Classical ECDHE (secp384r1)",
        "cnsa_level": "Shor-Vulnerable (HNDL Exposed)",
        "key_share_bytes": 97,
    },
}


# ---------------------------------------------------------------------------
# Domain Normalization & Strict SSRF Protection
# ---------------------------------------------------------------------------

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


class ScanValidationError(ValueError):
    """Raised when user input is invalid or targets a blocked private/internal IP."""


def normalize_domain(raw: str) -> str:
    """Extract and validate a public hostname from user input (domain or URL)."""
    text = (raw or "").strip().lower()
    if not text:
        raise ScanValidationError("Enter a domain name (e.g., cloudflare.com or stripe.com).")

    if "://" in text:
        parsed = urlparse(text)
        host = parsed.hostname or ""
    else:
        host = text.split("/")[0].split("?")[0].split("#")[0]
        if ":" in host:
            host = host.split(":")[0]

    host = host.strip().rstrip(".")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScanValidationError("Invalid internationalized domain name.") from exc

    if ascii_host in {"localhost", "broadcasthost"} or ascii_host.endswith(
        (".local", ".internal", ".localhost", ".arpa", ".lan", ".home")
    ):
        raise ScanValidationError("Internal or local hostnames cannot be scanned.")

    # Reject raw IP literals to enforce SNI domain scanning & avoid IP range scanning
    try:
        ipaddress.ip_address(ascii_host)
        raise ScanValidationError("Please enter a public domain name rather than an IP address.")
    except ValueError as exc:
        if isinstance(exc, ScanValidationError):
            raise

    if not _DOMAIN_RE.match(ascii_host):
        raise ScanValidationError(f"'{raw.strip()[:60]}' is not a valid public domain name.")

    return ascii_host


def _is_public_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    # Block Carrier-Grade NAT (100.64.0.0/10) and benchmarking (198.18.0.0/15)
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in ipaddress.ip_network("100.64.0.0/10") or ip in ipaddress.ip_network("198.18.0.0/15"):
            return False
    return True


def resolve_safe_ips(domain: str) -> list[tuple[int, str]]:
    """Resolve DNS records and ensure EVERY returned IP is globally routable."""
    try:
        infos = socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ScanValidationError(f"Could not resolve DNS for '{domain}'.") from exc

    seen: set[str] = set()
    public_targets: list[tuple[int, str]] = []
    for family, _socktype, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if ip_str in seen:
            continue
        seen.add(ip_str)
        if not _is_public_ip(ip_str):
            raise ScanValidationError("Domain resolves to a restricted non-public IP address.")
        public_targets.append((family, ip_str))

    if not public_targets:
        raise ScanValidationError(f"No public A/AAAA records found for '{domain}'.")

    # Prefer IPv4 first for consistent local/ISP reachability, fallback to IPv6
    public_targets.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    return public_targets


# ---------------------------------------------------------------------------
# Wire-Level TLS Record Inspector (for ClientHello / ServerHello telemetry)
# ---------------------------------------------------------------------------

def _inspect_tls_records(raw_bytes: bytes) -> dict[str, Any]:
    """Parse plaintext TLS record headers to detect ClientHello/ServerHello sizes & HRR."""
    info = {
        "handshake_bytes": len(raw_bytes),
        "first_record_bytes": 0,
        "hello_retry_request": False,
    }
    offset = 0
    while offset + 5 <= len(raw_bytes):
        content_type = raw_bytes[offset]
        rec_len = struct.unpack("!H", raw_bytes[offset + 3 : offset + 5])[0]
        if info["first_record_bytes"] == 0:
            info["first_record_bytes"] = rec_len + 5
        body = raw_bytes[offset + 5 : offset + 5 + rec_len]
        # ContentType 22 = Handshake, HandshakeType 2 = ServerHello
        if content_type == 22 and len(body) >= 38 and body[0] == 2:
            server_random = body[6:38]
            if server_random == HRR_RANDOM:
                info["hello_retry_request"] = True
        offset += 5 + rec_len
    return info


def _parse_x509_info(x509_ptr: int) -> dict[str, Any]:
    info: dict[str, Any] = {
        "sig_alg": "Unknown",
        "pubkey_type": "Unknown",
        "pubkey_bits": 0,
        "issuer": "Unknown",
        "days_remaining": None,
        "is_pqc_cert": False,
    }
    if not x509_ptr:
        return info

    sig_nid = libcrypto.X509_get_signature_nid(x509_ptr)
    sig_sn = libcrypto.OBJ_nid2sn(sig_nid)
    if sig_sn:
        info["sig_alg"] = sig_sn.decode("ascii", errors="replace")

    pubkey = libcrypto.X509_get0_pubkey(x509_ptr)
    if pubkey:
        info["pubkey_bits"] = int(libcrypto.EVP_PKEY_get_bits(pubkey))
        tname = libcrypto.EVP_PKEY_get0_type_name(pubkey)
        if tname:
            info["pubkey_type"] = tname.decode("ascii", errors="replace")

    upper_comb = f"{info['sig_alg']} {info['pubkey_type']}".upper()
    info["is_pqc_cert"] = any(k in upper_comb for k in ("ML-DSA", "MLDSA", "SLH-DSA", "DILITHIUM", "FALCON"))

    issuer_name = libcrypto.X509_get_issuer_name(x509_ptr)
    if issuer_name:
        buf = ctypes.create_string_buffer(512)
        line = libcrypto.X509_NAME_oneline(issuer_name, buf, 512)
        if line:
            oneline = line.decode("utf-8", errors="replace")
            org_match = re.search(r"/O=([^/]+)", oneline)
            cn_match = re.search(r"/CN=([^/]+)", oneline)
            if org_match and cn_match:
                info["issuer"] = f"{org_match.group(1)} ({cn_match.group(1)})"
            elif org_match or cn_match:
                info["issuer"] = (org_match or cn_match).group(1)
            else:
                info["issuer"] = oneline

    not_after = libcrypto.X509_get0_notAfter(x509_ptr)
    if not_after:
        tm_struct = _TM()
        if libcrypto.ASN1_TIME_to_tm(not_after, ctypes.byref(tm_struct)) == 1:
            try:
                exp = dt.datetime(
                    tm_struct.tm_year + 1900,
                    tm_struct.tm_mon + 1,
                    tm_struct.tm_mday,
                    tm_struct.tm_hour,
                    tm_struct.tm_min,
                    tm_struct.tm_sec,
                    tzinfo=dt.timezone.utc,
                )
                delta = exp - dt.datetime.now(dt.timezone.utc)
                info["days_remaining"] = max(0, delta.days)
            except ValueError:
                pass

    return info


# ---------------------------------------------------------------------------
# Shared SSL_CTX Initialization (Thread-Safe, Reused Trust Store)
# ---------------------------------------------------------------------------

_CTX_LOCK = threading.Lock()
_TRUSTED_BASE_CERTS: list[bytes] | None = None


def _get_windows_root_ders() -> list[bytes]:
    global _TRUSTED_BASE_CERTS
    with _CTX_LOCK:
        if _TRUSTED_BASE_CERTS is None:
            ders: list[bytes] = []
            if hasattr(ssl, "enum_certificates"):
                for store_name in ("ROOT", "CA"):
                    try:
                        for cert_bytes, encoding, _trust in ssl.enum_certificates(store_name):
                            if encoding == "x509_asn":
                                ders.append(cert_bytes)
                    except OSError:
                        pass
            _TRUSTED_BASE_CERTS = ders
        return _TRUSTED_BASE_CERTS


def _create_ssl_ctx(
    groups_list: str | None = None,
    min_version: int = TLS1_2_VERSION,
    max_version: int = TLS1_3_VERSION,
    load_trust: bool = False,
) -> int:
    method = libssl.TLS_client_method()
    ctx = libssl.SSL_CTX_new(method)
    if not ctx:
        raise RuntimeError("Failed to allocate OpenSSL SSL_CTX")

    libssl.SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, None)
    libssl.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, min_version, None)
    libssl.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, max_version, None)

    if groups_list:
        grp_bytes = groups_list.encode("ascii")
        if libssl.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, grp_bytes) != 1:
            libssl.SSL_CTX_free(ctx)
            raise RuntimeError(f"Failed to configure OpenSSL groups: {groups_list}")

    if load_trust:
        libssl.SSL_CTX_set_default_verify_paths(ctx)
        store = libssl.SSL_CTX_get_cert_store(ctx)
        if store:
            for der in _get_windows_root_ders():
                buf = ctypes.create_string_buffer(der)
                ptr = ctypes.cast(buf, ctypes.c_char_p)
                x509 = libcrypto.d2i_X509(None, ctypes.byref(ptr), len(der))
                if x509:
                    libcrypto.X509_STORE_add_cert(store, x509)
                    libcrypto.X509_free(x509)

    return ctx


def _drain_wbio(wbio: int) -> bytes:
    chunks: list[bytes] = []
    buf = ctypes.create_string_buffer(16384)
    while True:
        n = libcrypto.BIO_read(wbio, buf, 16384)
        if n <= 0:
            break
        chunks.append(buf.raw[:n])
    return b"".join(chunks)


def _single_tls_probe(
    domain: str,
    targets: list[tuple[int, str]],
    *,
    groups_list: str | None,
    min_version: int = TLS1_2_VERSION,
    max_version: int = TLS1_3_VERSION,
    send_http_head: bool = False,
    load_trust: bool = False,
    timeout: float = 4.0,
) -> dict[str, Any]:
    ctx = _create_ssl_ctx(
        groups_list=groups_list,
        min_version=min_version,
        max_version=max_version,
        load_trust=load_trust,
    )
    ssl_ptr = 0
    sock: socket.socket | None = None
    try:
        last_err: Exception | None = None
        connected_ip = ""
        t_start = time.perf_counter()

        for family, ip_str in targets[:2]:
            s = socket.socket(family, socket.SOCK_STREAM)
            s.settimeout(timeout)
            try:
                s.connect((ip_str, 443))
                sock = s
                connected_ip = ip_str
                break
            except OSError as exc:
                s.close()
                last_err = exc

        if sock is None:
            return {"ok": False, "error": f"TCP port 443 unreachable ({last_err})"}

        t_tcp = time.perf_counter()

        ssl_ptr = libssl.SSL_new(ctx)
        rbio = libcrypto.BIO_new(libcrypto.BIO_s_mem())
        wbio = libcrypto.BIO_new(libcrypto.BIO_s_mem())
        # SSL_set_bio transfers ownership of rbio & wbio to ssl_ptr
        libssl.SSL_set_bio(ssl_ptr, rbio, wbio)

        host_bytes = domain.encode("ascii")
        libssl.SSL_ctrl(
            ssl_ptr,
            SSL_CTRL_SET_TLSEXT_HOSTNAME,
            TLSEXT_NAMETYPE_host_name,
            host_bytes,
        )
        # Advertise HTTP/1.1 ALPN so servers execute normal HTTPS virtualhost routing
        alpn_wire = b"\x08http/1.1"
        libssl.SSL_set_alpn_protos(ssl_ptr, alpn_wire, len(alpn_wire))
        libssl.SSL_set_connect_state(ssl_ptr)

        sent_wire = bytearray()
        recv_wire = bytearray()
        deadline = time.perf_counter() + timeout

        while True:
            if time.perf_counter() > deadline:
                return {"ok": False, "error": "TLS handshake timed out"}

            ret = libssl.SSL_do_handshake(ssl_ptr)
            out_bytes = _drain_wbio(wbio)
            if out_bytes:
                sent_wire.extend(out_bytes)
                sock.sendall(out_bytes)

            if ret == 1:
                break

            err = libssl.SSL_get_error(ssl_ptr, ret)
            if err == SSL_ERROR_WANT_READ:
                incoming = sock.recv(16384)
                if not incoming:
                    return {"ok": False, "error": "Peer closed connection during handshake"}
                recv_wire.extend(incoming)
                libcrypto.BIO_write(rbio, incoming, len(incoming))
            elif err == SSL_ERROR_WANT_WRITE:
                continue
            else:
                return {"ok": False, "error": f"Handshake rejected (SSL error {err})"}

        t_tls = time.perf_counter()

        version_ptr = libssl.SSL_get_version(ssl_ptr)
        tls_version = version_ptr.decode("ascii", errors="replace") if version_ptr else "Unknown"

        group_ptr = libssl.SSL_get0_group_name(ssl_ptr)
        group_name = group_ptr.decode("ascii", errors="replace") if group_ptr else "Unknown"

        cipher_ptr = libssl.SSL_get_current_cipher(ssl_ptr)
        cipher_name = "Unknown"
        cipher_bits = 0
        if cipher_ptr:
            cname = libssl.SSL_CIPHER_get_name(cipher_ptr)
            if cname:
                cipher_name = cname.decode("ascii", errors="replace")
            alg_bits = ctypes.c_int(0)
            cipher_bits = int(libssl.SSL_CIPHER_get_bits(cipher_ptr, ctypes.byref(alg_bits)))

        cert_info: dict[str, Any] = {}
        cert_verified = False
        if load_trust:
            verify_res = libssl.SSL_get_verify_result(ssl_ptr)
            cert_verified = verify_res == 0
            x509 = libssl.SSL_get1_peer_certificate(ssl_ptr)
            if x509:
                cert_info = _parse_x509_info(x509)
                libcrypto.X509_free(x509)

        http_headers: dict[str, str] = {}
        http_status: int | None = None
        if send_http_head:
            req = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {domain}\r\n"
                f"User-Agent: QuantumReadyScanner/1.0 (+https://pqcscan.dev)\r\n"
                f"Accept: */*\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            libssl.SSL_write(ssl_ptr, req, len(req))
            out_bytes = _drain_wbio(wbio)
            if out_bytes:
                sock.sendall(out_bytes)

            resp_buf = bytearray()
            read_buf = ctypes.create_string_buffer(8192)
            sock.settimeout(2.0)
            for _ in range(8):
                n = libssl.SSL_read(ssl_ptr, read_buf, 8192)
                if n > 0:
                    resp_buf.extend(read_buf.raw[:n])
                    if b"\r\n\r\n" in resp_buf:
                        break
                else:
                    err = libssl.SSL_get_error(ssl_ptr, n)
                    if err == SSL_ERROR_WANT_READ:
                        try:
                            chunk = sock.recv(8192)
                        except OSError:
                            break
                        if not chunk:
                            break
                        libcrypto.BIO_write(rbio, chunk, len(chunk))
                    else:
                        break

            header_block = bytes(resp_buf).split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
            lines = header_block.split("\r\n")
            if lines and lines[0].startswith("HTTP/"):
                parts = lines[0].split(" ")
                if len(parts) >= 2 and parts[1].isdigit():
                    http_status = int(parts[1])
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        http_headers[k.strip().lower()] = v.strip()

        client_wire_info = _inspect_tls_records(bytes(sent_wire))
        server_wire_info = _inspect_tls_records(bytes(recv_wire))

        return {
            "ok": True,
            "ip": connected_ip,
            "tcp_ms": round((t_tcp - t_start) * 1000, 1),
            "tls_ms": round((t_tls - t_tcp) * 1000, 1),
            "total_ms": round((t_tls - t_start) * 1000, 1),
            "tls_version": tls_version,
            "group": group_name,
            "cipher": cipher_name,
            "cipher_bits": cipher_bits,
            "client_hello_bytes": client_wire_info["first_record_bytes"],
            "server_flight_bytes": server_wire_info["handshake_bytes"],
            "hello_retry_request": server_wire_info["hello_retry_request"],
            "cert_verified": cert_verified,
            "cert": cert_info,
            "http_status": http_status,
            "headers": http_headers,
        }
    finally:
        if ssl_ptr:
            libssl.SSL_free(ssl_ptr)
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        libssl.SSL_CTX_free(ctx)


# ---------------------------------------------------------------------------
# Edge Provider Detection, Grading Rubric & Remediation Snippets
# ---------------------------------------------------------------------------

def _detect_edge_provider(headers: dict[str, str], issuer: str) -> dict[str, Any]:
    server = headers.get("server", "").lower()
    via = headers.get("via", "").lower()
    issuer_l = issuer.lower()

    if "cf-ray" in headers or "cloudflare" in server or "cloudflare" in issuer_l:
        return {
            "is_cdn_edge": True,
            "provider": "Cloudflare",
            "note": "Edge TLS terminated by Cloudflare. Verify Cloudflare-to-Origin encryption is Strict TLS 1.3 and internal services are audited separately.",
        }
    if "x-amz-cf-id" in headers or "cloudfront" in via or "cloudfront" in server:
        return {
            "is_cdn_edge": True,
            "provider": "AWS CloudFront",
            "note": "Edge TLS terminated by AWS CloudFront. Origin connection between CloudFront and your backend may still use classical RSA/ECDHE.",
        }
    if "x-amz-rid" in headers or server == "server":
        return {
            "is_cdn_edge": False,
            "provider": "Amazon Edge",
            "note": "Direct Amazon retail/edge load balancer detected.",
        }
    if "x-azure-ref" in headers or "azure" in server:
        return {
            "is_cdn_edge": True,
            "provider": "Azure Front Door",
            "note": "Edge TLS terminated by Microsoft Azure Front Door.",
        }
    if "apple" in server or "apple" in issuer_l:
        return {
            "is_cdn_edge": False,
            "provider": "Apple Edge",
            "note": "Direct Apple edge infrastructure detected.",
        }
    if "x-vercel-id" in headers or "vercel" in server:
        return {
            "is_cdn_edge": True,
            "provider": "Vercel Edge",
            "note": "Edge TLS terminated at Vercel's edge network.",
        }
    if "x-served-by" in headers and ("fastly" in headers.get("x-Timer", "").lower() or "cache-" in headers.get("x-served-by", "").lower()):
        return {
            "is_cdn_edge": True,
            "provider": "Fastly CDN",
            "note": "Edge TLS terminated by Fastly CDN. Backend origin traffic should be verified independently.",
        }
    if server in {"gws", "esf", "sffe", "google frontend", "golfe2"} or "google trust services" in issuer_l:
        return {
            "is_cdn_edge": True,
            "provider": "Google Front End (GFE)",
            "note": "Edge TLS terminated by Google's global front-end load balancers.",
        }
    if "akamai" in server or "x-akamai-transformed" in headers:
        return {
            "is_cdn_edge": True,
            "provider": "Akamai Edge",
            "note": "Edge TLS terminated by Akamai. Origin leg requires separate PQC verification.",
        }
    if "nginx" in server:
        return {"is_cdn_edge": False, "provider": "Nginx (Direct / Reverse Proxy)", "note": "Direct Nginx server header detected."}
    if "caddy" in server:
        return {"is_cdn_edge": False, "provider": "Caddy", "note": "Direct Caddy web server detected."}
    if "apache" in server:
        return {"is_cdn_edge": False, "provider": "Apache httpd", "note": "Direct Apache server header detected."}

    return {
        "is_cdn_edge": False,
        "provider": headers.get("server") or "Direct / Custom Edge",
        "note": "No third-party CDN signature detected in response headers.",
    }


def _build_remediation_snippets(edge_provider: str, default_pqc: bool, supports_mlkem1024: bool) -> list[dict[str, str]]:
    snippets = [
        {
            "stack": "Nginx (OpenSSL 3.5+)",
            "title": "Enable NIST Hybrid ML-KEM + CNSA 2.0 Fallback in nginx.conf",
            "code": (
                "ssl_protocols TLSv1.3;\n"
                "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519:secp256r1;\n"
                "ssl_conf_command Options ServerPreference;"
            ),
        },
        {
            "stack": "Caddy 2.9+ / Go 1.24+",
            "title": "Zero-Config PQC in Caddyfile (Go 1.24+ enables X25519MLKEM768 automatically)",
            "code": (
                "example.com {\n"
                "    tls {\n"
                "        protocols tls1.3\n"
                "        curves x25519mlkem768 x25519 secp256r1\n"
                "    }\n"
                "}"
            ),
        },
        {
            "stack": "Cloudflare / AWS / GCP",
            "title": "Enable Post-Quantum Key Agreement on Managed Edge",
            "code": (
                "# Cloudflare API: enable PQ key agreement on zone + origin pulls\n"
                "curl -X PATCH https://api.cloudflare.com/client/v4/zones/$ZONE_ID/cache/origin_post_quantum_encryption \\\n"
                '  -H "Authorization: Bearer $CF_TOKEN" -H "Content-Type: application/json" \\\n'
                '  --data \'{"value":"preferred"}\''
            ),
        },
        {
            "stack": "Dockerfile (Runtime Upgrade)",
            "title": "Upgrade Base Container Image to OpenSSL 3.5+ (Debian Trixie / Alpine 3.22+)",
            "code": (
                "FROM debian:trixie-slim\n"
                "RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \\\n"
                "    && openssl version  # Verify OpenSSL >= 3.5.0 for native ML-KEM"
            ),
        },
    ]
    # Bubble the detected stack to tab #1 if matched
    prov_l = edge_provider.lower()
    if "caddy" in prov_l:
        snippets.insert(0, snippets.pop(1))
    elif any(k in prov_l for k in ("cloudflare", "cloudfront", "vercel", "fastly", "akamai")):
        snippets.insert(0, snippets.pop(2))
    return snippets


def scan_domain_live(raw_domain: str) -> dict[str, Any]:
    """Perform parallelized PQC TLS readiness probes and compute full scorecard."""
    domain = normalize_domain(raw_domain)
    targets = resolve_safe_ips(domain)

    # Run 3 probes concurrently so total wall-clock scan stays ~400ms - 1.5s
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        # 1. Default modern browser/OpenSSL 3.5 preference handshake + HTTP HEAD
        fut_default = pool.submit(
            _single_tls_probe,
            domain,
            targets,
            groups_list="X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:MLKEM1024:MLKEM768:X25519:P-256:P-384",
            min_version=TLS1_2_VERSION,
            max_version=TLS1_3_VERSION,
            send_http_head=True,
            load_trust=True,
            timeout=4.5,
        )
        # 2. NSA CNSA 2.0 Level-5 check (ML-KEM-1024 explicit capability probe)
        fut_cnsa1024 = pool.submit(
            _single_tls_probe,
            domain,
            targets,
            groups_list="SecP384r1MLKEM1024:MLKEM1024",
            min_version=TLS1_3_VERSION,
            max_version=TLS1_3_VERSION,
            send_http_head=False,
            load_trust=False,
            timeout=3.2,
        )
        # 3. Deprecated legacy TLS 1.0 / 1.1 acceptance check
        fut_legacy = pool.submit(
            _single_tls_probe,
            domain,
            targets,
            groups_list=None,
            min_version=TLS1_VERSION,
            max_version=TLS1_1_VERSION,
            send_http_head=False,
            load_trust=False,
            timeout=2.8,
        )

        primary = fut_default.result()
        cnsa1024 = fut_cnsa1024.result()
        legacy = fut_legacy.result()

    if not primary.get("ok"):
        raise ScanValidationError(f"TLS connection to '{domain}:443' failed: {primary.get('error')}")

    group_name = primary["group"]
    group_meta = PQC_GROUPS_METADATA.get(
        group_name,
        {
            "codepoint": "Custom",
            "is_pqc": "MLKEM" in group_name.upper() or "KYBER" in group_name.upper(),
            "is_hybrid": "MLKEM" in group_name.upper() and group_name.upper() != f"MLKEM{group_name[-3:]}",
            "nist_standard": group_name,
            "cnsa_level": "Unknown",
            "key_share_bytes": 0,
        },
    )

    default_is_pqc = bool(group_meta["is_pqc"])
    pqc_when_forced = default_is_pqc
    forced_pqc_group: str | None = group_name if default_is_pqc else None

    # If default picked classical (server preference put X25519 ahead of ML-KEM), test forced ML-KEM-768
    if not default_is_pqc and primary["tls_version"] == "TLSv1.3":
        forced_res = _single_tls_probe(
            domain,
            targets,
            groups_list="X25519MLKEM768:SecP256r1MLKEM768:MLKEM768",
            min_version=TLS1_3_VERSION,
            max_version=TLS1_3_VERSION,
            timeout=2.8,
        )
        if forced_res.get("ok"):
            pqc_when_forced = True
            forced_pqc_group = forced_res["group"]

    supports_mlkem1024 = bool(cnsa1024.get("ok"))
    mlkem1024_group = cnsa1024.get("group") if supports_mlkem1024 else None
    legacy_tls_enabled = bool(legacy.get("ok"))

    headers = primary.get("headers", {})
    cert = primary.get("cert", {})
    edge = _detect_edge_provider(headers, cert.get("issuer", ""))

    has_hsts = "strict-transport-security" in headers
    has_http3 = "h3" in headers.get("alt-svc", "")
    cipher_bits = int(primary.get("cipher_bits", 0))
    tls_13 = primary["tls_version"] == "TLSv1.3"
    cert_verified = bool(primary.get("cert_verified", False))

    # Compute transparent numerical score + letter grade (A+ to F)
    if not tls_13:
        score = 18
        grade = "F"
        verdict = "Legacy TLS Only — No Post-Quantum Support"
        hndl_status = "CRITICAL: Exposed to Harvest-Now-Decrypt-Later"
    elif default_is_pqc:
        score = 90
        if supports_mlkem1024 or cipher_bits >= 256:
            score += 5
        if has_hsts:
            score += 3
        if cert.get("is_pqc_cert"):
            score += 2
        if legacy_tls_enabled:
            score -= 14
        if not cert_verified:
            score -= 20

        if score >= 95 and not legacy_tls_enabled and cert_verified:
            grade = "A+"
            verdict = "Post-Quantum Ready (NIST ML-KEM Active)"
        elif score >= 85 and cert_verified:
            grade = "A"
            verdict = "Post-Quantum Ready (Hybrid ML-KEM Active)"
        else:
            grade = "B"
            verdict = "Hybrid ML-KEM Active (Legacy TLS Fallback Open)"
        hndl_status = "PROTECTED: Forward-Secret Against HNDL Capture"
    elif pqc_when_forced:
        score = 76 - (10 if legacy_tls_enabled else 0)
        grade = "B"
        verdict = f"Supports {forced_pqc_group}, Prefers Classical {group_name}"
        hndl_status = "PARTIAL: Enable ServerPreference for ML-KEM First"
    else:
        score = 42
        if cipher_bits >= 256:
            score += 3
        if has_hsts:
            score += 2
        if legacy_tls_enabled:
            score -= 15
        if not cert_verified:
            score -= 15
        grade = "D" if score >= 35 else "F"
        verdict = "Classical Key Exchange Only — HNDL Vulnerable"
        hndl_status = "VULNERABLE: Encrypted Traffic Can Be Harvested Today"

    score = max(5, min(100, score))

    return {
        "domain": domain,
        "scanned_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "ip": primary["ip"],
        "grade": grade,
        "score": score,
        "verdict": verdict,
        "hndl_status": hndl_status,
        "pqc_ready": default_is_pqc,
        "pqc_when_forced": pqc_when_forced,
        "forced_pqc_group": forced_pqc_group,
        "supports_mlkem1024": supports_mlkem1024,
        "mlkem1024_group": mlkem1024_group,
        "handshake": {
            "tls_version": primary["tls_version"],
            "legacy_tls_enabled": legacy_tls_enabled,
            "legacy_tls_version": legacy.get("tls_version") if legacy_tls_enabled else None,
            "group": group_name,
            "codepoint": group_meta["codepoint"],
            "nist_standard": group_meta["nist_standard"],
            "cnsa_level": group_meta["cnsa_level"],
            "is_hybrid": group_meta["is_hybrid"],
            "key_share_bytes": group_meta["key_share_bytes"],
            "cipher": primary["cipher"],
            "cipher_bits": cipher_bits,
            "symmetric_quantum_note": (
                "256-bit symmetric key (~128-bit Grover post-quantum security, CNSA 2.0 compliant)"
                if cipher_bits >= 256
                else "128-bit symmetric key (NIST acceptable today; CNSA 2.0 recommends AES-256-GCM)"
            ),
            "client_hello_bytes": primary["client_hello_bytes"],
            "server_flight_bytes": primary["server_flight_bytes"],
            "hello_retry_request": primary["hello_retry_request"],
            "tcp_ms": primary["tcp_ms"],
            "tls_ms": primary["tls_ms"],
            "total_ms": primary["total_ms"],
        },
        "certificate": {
            "verified": cert_verified,
            "issuer": cert.get("issuer", "Unknown"),
            "pubkey_type": cert.get("pubkey_type", "Unknown"),
            "pubkey_bits": cert.get("pubkey_bits", 0),
            "sig_alg": cert.get("sig_alg", "Unknown"),
            "days_remaining": cert.get("days_remaining"),
            "is_pqc_cert": cert.get("is_pqc_cert", False),
            "note": (
                "PQC Leaf Signature (ML-DSA)"
                if cert.get("is_pqc_cert")
                else "Classical PKI Auth (safe against passive HNDL; ML-DSA browser certs still rolling out)"
            ),
        },
        "edge": {
            **edge,
            "hsts": has_hsts,
            "http3_quic": has_http3,
        },
        "remediation": _build_remediation_snippets(
            edge["provider"], default_is_pqc, supports_mlkem1024
        ),
    }
