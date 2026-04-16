#!/usr/bin/env python3
"""
TrackerProxy MITM v4 - Multi-protocol proxy with Cloudflare bypass + interactive interception.

Features:
- SOCKS5 (TCP CONNECT + UDP ASSOCIATE) and HTTP CONNECT proxy
- MITM TLS on configured domains (dynamic certs signed by local CA)
- Outbound via curl_cffi (Chrome JA3 impersonation) -> Cloudflare bypass
- REST API on port 8082 for Burp-like interception (history, intercept, modify, replay)
- Works on Windows Python 3.12 ProactorEventLoop (ssl.wrap_socket in thread)
"""

import asyncio
import base64
import collections
import dataclasses
import json
import logging
import os
import random
import re
import socket
import ssl
import struct
import sys
import time
import fnmatch
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, parse_qs, unquote_to_bytes

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from curl_cffi import requests as cffi_requests


# ---------------------------------------------------------------------------
# Globals
# ---------------------------------------------------------------------------
CONFIG: dict = {}
CA_CERT: Optional[x509.Certificate] = None
CA_KEY = None
CERT_CACHE: dict[str, tuple[str, str]] = {}  # domain -> (cert_path, key_path)
ENGINE: "InterceptEngine" = None  # set in main()

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = SCRIPT_DIR / "proxy-config.json"
START_TIME = time.time()

# SOCKS5 constants
SOCKS5_VER = 0x05
SOCKS5_AUTH_NONE = 0x00
SOCKS5_CMD_CONNECT = 0x01
SOCKS5_CMD_UDP_ASSOCIATE = 0x03
SOCKS5_ATYP_IPV4 = 0x01
SOCKS5_ATYP_DOMAIN = 0x03
SOCKS5_ATYP_IPV6 = 0x04
SOCKS5_REP_OK = 0x00
SOCKS5_REP_FAIL = 0x01
SOCKS5_REP_CMD_NOT_SUPPORTED = 0x07

RELAY_BUF = 65536
MAX_BODY_STORE = 1024 * 1024  # 1MB max body stored in history

# Connection limits
MAX_CONCURRENT_CONNECTIONS = 600  # max simultaneous SOCKS5/HTTP sessions
CONN_SEMAPHORE: asyncio.Semaphore = None  # initialized in main()
ACTIVE_CONNECTIONS = 0  # counter for monitoring


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclasses.dataclass
class Exchange:
    id: int
    timestamp: float
    profile: str
    domain: str
    method: str
    url: str
    request_headers: dict
    request_body: bytes
    status: Optional[int] = None
    response_headers: Optional[dict] = None
    response_body: Optional[bytes] = None
    state: str = "pending"  # pending | intercepted | forwarded | dropped | completed | error
    error: Optional[str] = None
    duration_ms: Optional[float] = None
    modified: bool = False

    def to_summary(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "profile": self.profile,
            "domain": self.domain,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "state": self.state,
            "duration_ms": self.duration_ms,
            "request_size": len(self.request_body),
            "response_size": len(self.response_body) if self.response_body else 0,
            "modified": self.modified,
        }

    def to_detail(self) -> dict:
        d = self.to_summary()
        d["request_headers"] = self.request_headers
        d["request_body_b64"] = base64.b64encode(self.request_body).decode() if self.request_body else ""
        d["response_headers"] = self.response_headers
        rb = self.response_body or b""
        d["response_body_b64"] = base64.b64encode(rb).decode()
        # Try text decode
        try:
            d["response_body_text"] = rb.decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            d["response_body_text"] = None
        try:
            d["request_body_text"] = self.request_body.decode("utf-8") if self.request_body else ""
        except (UnicodeDecodeError, ValueError):
            d["request_body_text"] = None
        d["error"] = self.error
        return d


@dataclasses.dataclass
class MatchReplaceRule:
    id: int
    name: str
    enabled: bool = True
    domain_pattern: Optional[str] = None
    url_pattern: Optional[str] = None
    method_filter: Optional[str] = None
    replace_headers: Optional[dict] = None
    remove_headers: Optional[list] = None

    def to_dict(self) -> dict:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# InterceptEngine
# ---------------------------------------------------------------------------
class InterceptEngine:
    def __init__(self, max_history: int = 1000, intercept_timeout: int = 300):
        self._next_id = 1
        self.max_history = max_history
        self.intercept_timeout = intercept_timeout

        self.history: collections.OrderedDict[int, Exchange] = collections.OrderedDict()
        self.pending: dict[int, asyncio.Event] = {}
        self.pending_actions: dict[int, tuple[str, Optional[dict]]] = {}

        self.intercept_enabled = False
        self.intercept_filters: list[dict] = []

        self.rules: list[MatchReplaceRule] = []
        self._next_rule_id = 1

        self.stats = {"requests": 0, "intercepted": 0, "dropped": 0, "errors": 0, "completed": 0}

    def create_exchange(self, profile: str, domain: str, method: str, url: str,
                        headers: dict, body: bytes) -> Exchange:
        ex = Exchange(
            id=self._next_id,
            timestamp=time.time(),
            profile=profile,
            domain=domain,
            method=method,
            url=url,
            request_headers=dict(headers),
            request_body=body[:MAX_BODY_STORE] if body else b"",
        )
        self._next_id += 1
        self.history[ex.id] = ex
        self.stats["requests"] += 1
        # Trim history
        while len(self.history) > self.max_history:
            self.history.popitem(last=False)
        return ex

    def get_exchange(self, eid: int) -> Optional[Exchange]:
        return self.history.get(eid)

    def get_history(self, offset: int = 0, limit: int = 50,
                    domain: str = "", method: str = "") -> tuple[int, list[Exchange]]:
        items = list(self.history.values())
        if domain:
            items = [e for e in items if fnmatch.fnmatch(e.domain.lower(), domain.lower())]
        if method:
            items = [e for e in items if e.method.upper() == method.upper()]
        total = len(items)
        items = list(reversed(items))  # newest first
        items = items[offset:offset + limit]
        return total, items

    def get_pending(self) -> list[Exchange]:
        return [self.history[eid] for eid in self.pending if eid in self.history]

    def should_intercept(self, ex: Exchange) -> bool:
        if not self.intercept_enabled:
            return False
        if not self.intercept_filters:
            return True  # intercept everything if no filters
        for f in self.intercept_filters:
            match = True
            if "domain" in f and not fnmatch.fnmatch(ex.domain.lower(), f["domain"].lower()):
                match = False
            if "method" in f and ex.method.upper() != f["method"].upper():
                match = False
            if "url_contains" in f and f["url_contains"].lower() not in ex.url.lower():
                match = False
            if match:
                return True
        return False

    def apply_rules(self, ex: Exchange) -> None:
        for rule in self.rules:
            if not rule.enabled:
                continue
            if rule.domain_pattern and not fnmatch.fnmatch(ex.domain.lower(), rule.domain_pattern.lower()):
                continue
            if rule.method_filter and ex.method.upper() != rule.method_filter.upper():
                continue
            if rule.url_pattern:
                try:
                    if not re.search(rule.url_pattern, ex.url):
                        continue
                except re.error:
                    continue
            # Apply replacements
            if rule.replace_headers:
                for k, v in rule.replace_headers.items():
                    ex.request_headers[k] = v
                ex.modified = True
            if rule.remove_headers:
                for k in rule.remove_headers:
                    ex.request_headers.pop(k, None)
                    # Case-insensitive removal
                    to_del = [hk for hk in ex.request_headers if hk.lower() == k.lower()]
                    for hk in to_del:
                        del ex.request_headers[hk]
                ex.modified = True

    async def wait_for_action(self, eid: int) -> tuple[str, Optional[dict]]:
        event = asyncio.Event()
        self.pending[eid] = event
        self.stats["intercepted"] += 1
        try:
            await asyncio.wait_for(event.wait(), timeout=self.intercept_timeout)
        except asyncio.TimeoutError:
            pass  # auto-forward on timeout
        action, mods = self.pending_actions.pop(eid, ("forward", None))
        self.pending.pop(eid, None)
        return action, mods

    def set_action(self, eid: int, action: str, modifications: Optional[dict] = None):
        self.pending_actions[eid] = (action, modifications)
        event = self.pending.get(eid)
        if event:
            event.set()

    def add_rule(self, name: str, **kwargs) -> MatchReplaceRule:
        rule = MatchReplaceRule(id=self._next_rule_id, name=name, **kwargs)
        self._next_rule_id += 1
        self.rules.append(rule)
        return rule

    def remove_rule(self, rid: int) -> bool:
        for i, r in enumerate(self.rules):
            if r.id == rid:
                self.rules.pop(i)
                return True
        return False


# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
def setup_logging(log_dir: str) -> logging.Logger:
    os.makedirs(log_dir, exist_ok=True)
    logger = logging.getLogger("trackerproxy")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    fh = logging.FileHandler(os.path.join(log_dir, "proxy.log"), encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    logger.addHandler(ch)
    return logger


def get_profile_logger(profile_name: str, log_dir: str) -> logging.Logger:
    name = f"trackerproxy.{profile_name}"
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.setLevel(logging.DEBUG)
        fmt = logging.Formatter("%(asctime)s %(message)s")
        fh = logging.FileHandler(
            os.path.join(log_dir, f"{profile_name}.log"), encoding="utf-8"
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger


# ---------------------------------------------------------------------------
# Certificate generation
# ---------------------------------------------------------------------------
def load_ca(cert_path: str, key_path: str):
    global CA_CERT, CA_KEY
    with open(cert_path, "rb") as f:
        CA_CERT = x509.load_pem_x509_certificate(f.read())
    with open(key_path, "rb") as f:
        CA_KEY = serialization.load_pem_private_key(f.read(), password=None)


def generate_cert_for_domain(domain: str) -> tuple[str, str]:
    if domain in CERT_CACHE:
        return CERT_CACHE[domain]
    cache_dir = CONFIG.get("cert_cache_dir", str(SCRIPT_DIR / "certs" / "dynamic"))
    os.makedirs(cache_dir, exist_ok=True)
    cert_file = os.path.join(cache_dir, f"{domain}.pem")
    key_file = os.path.join(cache_dir, f"{domain}-key.pem")
    if os.path.exists(cert_file) and os.path.exists(key_file):
        with open(cert_file, "rb") as f:
            existing = x509.load_pem_x509_certificate(f.read())
        if existing.not_valid_after_utc > datetime.now(timezone.utc):
            CERT_CACHE[domain] = (cert_file, key_file)
            return cert_file, key_file
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, domain)]))
        .issuer_name(CA_CERT.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(domain)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    cert = builder.sign(CA_KEY, hashes.SHA256())
    with open(cert_file, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_file, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
    CERT_CACHE[domain] = (cert_file, key_file)
    return cert_file, key_file


def make_server_ssl_ctx(domain: str) -> ssl.SSLContext:
    cert_file, key_file = generate_cert_for_domain(domain)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# ---------------------------------------------------------------------------
# Domain matching
# ---------------------------------------------------------------------------
def match_rule(domain: str, rules: list[dict]) -> Optional[dict]:
    for rule in rules:
        pattern = rule["domain"]
        if fnmatch.fnmatch(domain.lower(), pattern.lower()):
            return rule
    return None


# ---------------------------------------------------------------------------
# curl_cffi outbound request
# ---------------------------------------------------------------------------
def cffi_request(
    method: str, url: str, headers: dict, body: Optional[bytes],
    impersonate: str = "chrome",
) -> tuple[int, dict, bytes]:
    skip = {
        "proxy-connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "te", "trailers", "transfer-encoding",
        "connection", "host",
    }
    clean = {k: v for k, v in headers.items() if k.lower() not in skip}
    resp = cffi_requests.request(
        method, url, headers=clean, data=body,
        impersonate=impersonate, allow_redirects=False, timeout=30, verify=True,
    )
    return resp.status_code, dict(resp.headers), resp.content


# ---------------------------------------------------------------------------
# HTTP parsing helpers
# ---------------------------------------------------------------------------
async def read_http_request(reader: asyncio.StreamReader) -> tuple[str, str, str, dict, bytes]:
    line = await asyncio.wait_for(reader.readline(), timeout=30)
    if not line:
        raise ConnectionError("Client closed connection")
    request_line = line.decode("latin-1").strip()
    parts = request_line.split(" ", 2)
    if len(parts) < 3:
        raise ValueError(f"Malformed request line: {request_line!r}")
    method, path, version = parts
    headers: dict[str, str] = {}
    while True:
        hline = await asyncio.wait_for(reader.readline(), timeout=30)
        if hline in (b"\r\n", b"\n", b""):
            break
        decoded = hline.decode("latin-1").strip()
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip()] = v.strip()
    body = b""
    cl = headers.get("Content-Length") or headers.get("content-length")
    if cl:
        body = await asyncio.wait_for(reader.readexactly(int(cl)), timeout=30)
    return method, path, version, headers, body


def build_http_response(status: int, headers: dict, body: bytes) -> bytes:
    reasons = {
        200: "OK", 301: "Moved Permanently", 302: "Found", 304: "Not Modified",
        400: "Bad Request", 403: "Forbidden", 404: "Not Found",
        500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable",
    }
    reason = reasons.get(status, "OK")
    skip = {"transfer-encoding", "connection", "keep-alive", "content-encoding"}
    lines = [f"HTTP/1.1 {status} {reason}"]
    has_cl = False
    for k, v in headers.items():
        if k.lower() in skip:
            continue
        if k.lower() == "content-length":
            has_cl = True
            lines.append(f"Content-Length: {len(body)}")
            continue
        lines.append(f"{k}: {v}")
    if not has_cl:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: close")
    lines.append("")
    lines.append("")
    return "\r\n".join(lines).encode("latin-1") + body


def build_json_response(status: int, data: dict) -> bytes:
    body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
    }
    return build_http_response(status, headers, body)


# ---------------------------------------------------------------------------
# TCP relay (tunnel mode)
# ---------------------------------------------------------------------------
async def relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        while True:
            data = await reader.read(RELAY_BUF)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


# Ports that are almost certainly UDP-only tracker services (BEP 15)
UDP_TRACKER_PORTS = {6969, 1337, 2710, 451, 1984, 5944, 8089, 3310}

# BEP 15 constants
BEP15_CONNECT_MAGIC = 0x41727101980
BEP15_ACTION_CONNECT = 0
BEP15_ACTION_ANNOUNCE = 1
BEP15_ACTION_SCRAPE = 2
BEP15_ACTION_ERROR = 3


async def udp_tracker_translate(
    client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter,
    remote_host: str, remote_port: int, logger: logging.Logger,
):
    """Translate HTTP tracker requests to UDP tracker protocol (BEP 15).

    libtorrent disables UDP tracker connections when a SOCKS5 proxy is set,
    and falls back to HTTP tracker protocol over TCP. This function:
    1. Reads the HTTP GET /announce request from the TCP stream
    2. Performs a UDP tracker connect + announce (BEP 15) to the tracker
    3. Returns the response as a bencoded HTTP tracker response
    """
    loop = asyncio.get_event_loop()

    tag = f"[HTTP2UDP:{remote_host}:{remote_port}]"

    # Resolve hostname (ASYNC to avoid blocking the event loop)
    try:
        socket.inet_aton(remote_host)
        target = (remote_host, remote_port)
    except OSError:
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(remote_host, remote_port, family=socket.AF_INET, type=socket.SOCK_DGRAM),
                timeout=5
            )
            target = (infos[0][4][0], remote_port)
        except (socket.gaierror, asyncio.TimeoutError, OSError) as e:
            logger.warning(f"{tag} DNS failed: {e}")
            try:
                client_writer.close()
            except Exception:
                pass
            return

    try:
        # Read HTTP request from TCP
        raw = await asyncio.wait_for(client_reader.read(4096), timeout=30)
        if not raw:
            return

        request_line = raw.split(b"\r\n")[0].decode("ascii", errors="replace")
        logger.debug(f"{tag} {request_line[:100]}")

        # Parse: GET /announce?info_hash=...&peer_id=...&port=...&... HTTP/1.1
        parts = request_line.split(" ")
        if len(parts) < 2 or not parts[1].startswith("/announce"):
            logger.warning(f"{tag} not an announce request: {request_line[:80]}")
            http_err = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
            client_writer.write(http_err)
            await client_writer.drain()
            return

        # Parse query string from raw bytes to handle binary info_hash correctly
        # parse_qs with strings corrupts binary data (UTF-8 decoding)
        raw_path = parts[1].encode("ascii")
        qmark = raw_path.find(b"?")
        raw_query = raw_path[qmark+1:] if qmark >= 0 else b""

        def get_raw_param(name_bytes):
            """Extract raw param value from query string bytes."""
            prefix = name_bytes + b"="
            for part in raw_query.split(b"&"):
                if part.startswith(prefix):
                    return unquote_to_bytes(part[len(prefix):])
            return None

        def get_int_param(name, default=0):
            val = get_raw_param(name.encode("ascii"))
            if val is None:
                return default
            try:
                return int(val)
            except (ValueError, TypeError):
                return default

        info_hash = get_raw_param(b"info_hash")
        peer_id = get_raw_param(b"peer_id")
        port = get_int_param("port", 6881)
        uploaded = get_int_param("uploaded")
        downloaded = get_int_param("downloaded")
        left = get_int_param("left")
        event_raw = get_raw_param(b"event")
        event_str = event_raw.decode("ascii", errors="replace") if event_raw else ""
        event_map = {"started": 2, "completed": 1, "stopped": 3}
        event = event_map.get(event_str, 0)
        numwant = get_int_param("numwant", 200)
        compact = get_int_param("compact", 1)

        if not info_hash or len(info_hash) != 20:
            logger.warning(f"{tag} bad info_hash (len={len(info_hash) if info_hash else 0})")
            http_err = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
            client_writer.write(http_err)
            await client_writer.drain()
            return

        if not peer_id or len(peer_id) != 20:
            peer_id = b"-qB5000-" + bytes(random.randint(0, 255) for _ in range(12))

        # UDP tracker protocol (BEP 15)
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(("0.0.0.0", 0))
        udp_sock.setblocking(False)

        try:
            # Step 1: Connect
            tid = random.randint(0, 0xFFFFFFFF)
            connect_req = struct.pack("!QII", BEP15_CONNECT_MAGIC, BEP15_ACTION_CONNECT, tid)
            await loop.sock_sendto(udp_sock, connect_req, target)

            try:
                resp, _ = await asyncio.wait_for(
                    loop.sock_recvfrom(udp_sock, 2048), timeout=4
                )
            except asyncio.TimeoutError:
                logger.warning(f"{tag} connect timeout from {target}")
                body = b"d14:failure reason30:UDP tracker connection timeoute"
                http_resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
                client_writer.write(http_resp)
                await client_writer.drain()
                return

            if len(resp) < 16:
                logger.warning(f"{tag} short connect response ({len(resp)}B)")
                return

            action, resp_tid, connection_id = struct.unpack("!IIQ", resp[:16])
            if action != BEP15_ACTION_CONNECT or resp_tid != tid:
                logger.warning(f"{tag} bad connect response: action={action} tid={resp_tid:#x} expected={tid:#x}")
                return

            logger.debug(f"{tag} connected, cid={connection_id:#x}")

            # Step 2: Announce
            tid2 = random.randint(0, 0xFFFFFFFF)
            key = random.randint(0, 0xFFFFFFFF)
            announce_req = struct.pack("!QII",
                connection_id, BEP15_ACTION_ANNOUNCE, tid2
            ) + info_hash + peer_id + struct.pack("!qqqIIIiH",
                downloaded,  # downloaded
                left,        # left
                uploaded,    # uploaded
                event,       # event
                0,           # IP (default)
                key,         # key
                numwant,     # num_want (-1 for default, but use numwant)
                port         # port
            )

            logger.debug(f"{tag} announce: {len(announce_req)}B hash={info_hash[:4].hex()}... pid={peer_id[:8]} dl={downloaded} left={left} ul={uploaded} ev={event} port={port} nw={numwant}")
            await loop.sock_sendto(udp_sock, announce_req, target)

            try:
                resp2, _ = await asyncio.wait_for(
                    loop.sock_recvfrom(udp_sock, 65536), timeout=4
                )
            except asyncio.TimeoutError:
                logger.warning(f"{tag} announce timeout from {target}")
                body = b"d14:failure reason28:UDP tracker announce timeoute"
                http_resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
                client_writer.write(http_resp)
                await client_writer.drain()
                return

            if len(resp2) < 20:
                logger.warning(f"{tag} short announce response ({len(resp2)}B)")
                return

            a_action, a_tid, interval, leechers, seeders = struct.unpack("!IIIII", resp2[:20])
            if a_action == BEP15_ACTION_ERROR:
                err_msg = resp2[8:].decode("utf-8", errors="replace")
                logger.warning(f"{tag} tracker error: {err_msg}")
                body = f"d14:failure reason{len(err_msg)}:{err_msg}e".encode()
                http_resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
                client_writer.write(http_resp)
                await client_writer.drain()
                return

            if a_action != BEP15_ACTION_ANNOUNCE or a_tid != tid2:
                logger.warning(f"{tag} bad announce response: action={a_action} tid={a_tid:#x}")
                return

            # Build peer list (compact binary: 6 bytes per peer)
            peers_data = resp2[20:]
            num_peers = len(peers_data) // 6

            logger.info(f"{tag} OK interval={interval} seeds={seeders} leech={leechers} peers={num_peers}")

            # Build bencoded HTTP tracker response
            if compact:
                body = (
                    f"d8:completei{seeders}e10:incompletei{leechers}e"
                    f"8:intervali{interval}e12:min intervali{interval // 2}e"
                    f"5:peers{len(peers_data)}:".encode()
                    + peers_data + b"e"
                )
            else:
                # Non-compact: list of dicts with ip/port
                peer_list = b"l"
                for i in range(0, len(peers_data), 6):
                    if i + 6 > len(peers_data):
                        break
                    ip = socket.inet_ntoa(peers_data[i:i+4])
                    p = struct.unpack("!H", peers_data[i+4:i+6])[0]
                    ip_enc = ip.encode()
                    peer_list += f"d2:ip{len(ip_enc)}:".encode() + ip_enc + f"4:porti{p}ee".encode()
                peer_list += b"e"
                body = (
                    f"d8:completei{seeders}e10:incompletei{leechers}e"
                    f"8:intervali{interval}e12:min intervali{interval // 2}e"
                    f"5:peers".encode() + peer_list + b"e"
                )

            http_resp = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode() + body

            client_writer.write(http_resp)
            await client_writer.drain()
            logger.debug(f"{tag} sent HTTP response {len(http_resp)}B to client")

        finally:
            udp_sock.close()

    except (ConnectionError, asyncio.TimeoutError, asyncio.CancelledError):
        pass
    except Exception as e:
        logger.warning(f"{tag} error: {type(e).__name__}: {e}", exc_info=True)
    finally:
        try:
            if not client_writer.is_closing():
                client_writer.close()
        except Exception:
            pass


async def tcp_tunnel(
    client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter,
    remote_host: str, remote_port: int, logger: logging.Logger,
):
    try:
        remote_reader, remote_writer = await asyncio.wait_for(
            asyncio.open_connection(remote_host, remote_port), timeout=10
        )
    except Exception as e:
        # TCP connect failed — try HTTP-to-UDP tracker translation as fallback
        logger.debug(f"TCP failed {remote_host}:{remote_port}: {e}, trying HTTP2UDP")
        await udp_tracker_translate(
            client_reader, client_writer, remote_host, remote_port, logger
        )
        return
    logger.debug(f"TUNNEL {remote_host}:{remote_port}")
    t1 = asyncio.create_task(relay(client_reader, remote_writer))
    t2 = asyncio.create_task(relay(remote_reader, client_writer))
    await asyncio.gather(t1, t2, return_exceptions=True)


# ---------------------------------------------------------------------------
# TLS upgrade (Windows-safe: ssl.wrap_socket in thread)
# ---------------------------------------------------------------------------
async def steal_socket(writer: asyncio.StreamWriter) -> socket.socket:
    """Detach the raw socket from an asyncio StreamWriter.

    In Python 3.12+, get_extra_info("socket") returns a TransportSocket
    wrapper (read-only, no fileno). We access the real socket via transport._sock.

    Key challenge: transport.close() calls socket.shutdown(SHUT_RDWR) which
    resets ALL fds. We swap the internal socket with a dummy before closing.

    IMPORTANT: The caller MUST call writer.transport.pause_reading() BEFORE
    sending any reply and calling this function. Otherwise, asyncio's transport
    will consume the TLS ClientHello into its internal buffer, and the
    ssl.wrap_socket() call will never see it (timeout).
    """
    transport = writer.transport
    # Access the real socket (not the TransportSocket wrapper)
    real_sock = transport._sock
    # Replace with a dummy so transport.close() doesn't touch our connection.
    # Connect dummy to a local ephemeral port so shutdown() won't raise
    # WinError 10057 in _call_connection_lost callback.
    dummy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        dummy.connect(("127.0.0.1", 0))
    except OSError:
        pass  # Can fail, that's OK — the error in _call_connection_lost is non-fatal
    transport._sock = dummy
    transport.close()
    # Use the original socket directly (no dup — avoids Windows CRT fd issues)
    real_sock.setblocking(True)
    return real_sock


def do_tls_handshake(raw_sock: socket.socket, domain: str) -> ssl.SSLSocket:
    """Blocking TLS handshake — call from a thread."""
    ssl_ctx = make_server_ssl_ctx(domain)
    raw_sock.settimeout(10)
    ssl_sock = ssl_ctx.wrap_socket(raw_sock, server_side=True)
    ssl_sock.settimeout(30)
    return ssl_sock


def read_http_request_blocking(ssl_sock: ssl.SSLSocket):
    """Read a full HTTP/1.x request from an SSL socket (blocking).
    Returns (method, path, version, headers, body) or None on EOF."""
    buf = b""
    while b"\r\n\r\n" not in buf and b"\n\n" not in buf:
        try:
            chunk = ssl_sock.recv(4096)
        except (socket.timeout, ssl.SSLError, OSError):
            return None
        if not chunk:
            return None
        buf += chunk

    if b"\r\n\r\n" in buf:
        header_part, body_start = buf.split(b"\r\n\r\n", 1)
        lines = header_part.decode("latin-1").split("\r\n")
    else:
        header_part, body_start = buf.split(b"\n\n", 1)
        lines = header_part.decode("latin-1").split("\n")

    request_line = lines[0].strip()
    parts = request_line.split(" ", 2)
    if len(parts) < 3:
        return None
    method, path, version = parts

    headers = {}
    for line in lines[1:]:
        line = line.strip()
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    # Read remaining body by Content-Length
    body = body_start
    cl = headers.get("Content-Length") or headers.get("content-length")
    if cl:
        need = int(cl) - len(body)
        while need > 0:
            try:
                chunk = ssl_sock.recv(min(need, 4096))
            except (socket.timeout, ssl.SSLError, OSError):
                break
            if not chunk:
                break
            body += chunk
            need -= len(chunk)

    return method, path, version, headers, body


def send_http_response_blocking(ssl_sock: ssl.SSLSocket, data: bytes):
    """Send raw HTTP response bytes over an SSL socket (blocking)."""
    ssl_sock.settimeout(30)
    total = 0
    while total < len(data):
        try:
            sent = ssl_sock.send(data[total:])
        except (socket.timeout, ssl.SSLError, OSError):
            break
        if sent == 0:
            break
        total += sent


# ---------------------------------------------------------------------------
# MITM TLS handler (with interception)
# ---------------------------------------------------------------------------
async def handle_mitm(
    raw_sock: socket.socket,
    domain: str, port: int, rule: dict, profile: dict,
    engine: InterceptEngine, logger: logging.Logger, profile_logger: logging.Logger,
):
    """MITM a TLS connection. TLS I/O is done in a thread (Windows-safe),
    while interception logic stays async."""
    impersonate = rule.get("impersonate", "chrome")
    extra_headers = rule.get("headers", {})
    should_log = rule.get("log", False)
    profile_name = profile.get("name", "unknown")
    loop = asyncio.get_event_loop()

    # TLS handshake in thread
    try:
        ssl_sock = await loop.run_in_executor(None, do_tls_handshake, raw_sock, domain)
    except Exception as e:
        logger.error(f"TLS handshake failed for {domain}: {e}")
        raw_sock.close()
        return

    base_url = f"https://{domain}" if port == 443 else f"https://{domain}:{port}"

    try:
        while True:
            # Read HTTP request in thread (blocking I/O on SSL socket)
            result = await loop.run_in_executor(
                None, read_http_request_blocking, ssl_sock
            )
            if result is None:
                break

            method, path, version, headers, body = result

            # Build target URL
            if path.startswith("http://") or path.startswith("https://"):
                url = path
            else:
                url = f"{base_url}{path}"

            # Apply extra headers from rule config
            for hk, hv in extra_headers.items():
                headers[hk] = hv

            # Create exchange in engine
            ex = engine.create_exchange(profile_name, domain, method, url, headers, body)

            if should_log:
                profile_logger.info(f"MITM [{ex.id}] {method} {url}")

            # Apply auto-rules (async-safe, runs on event loop)
            engine.apply_rules(ex)

            # Check interception (async — can await user action)
            if engine.should_intercept(ex):
                ex.state = "intercepted"
                logger.info(f"INTERCEPTED [{ex.id}] {method} {url} — waiting for action...")
                action, mods = await engine.wait_for_action(ex.id)
                if action == "drop":
                    ex.state = "dropped"
                    engine.stats["dropped"] += 1
                    err_resp = build_http_response(503, {}, b"Request dropped by operator")
                    await loop.run_in_executor(
                        None, send_http_response_blocking, ssl_sock, err_resp
                    )
                    if should_log:
                        profile_logger.info(f"  [{ex.id}] DROPPED")
                    continue
                if mods:
                    if "url" in mods:
                        ex.url = mods["url"]
                        ex.modified = True
                    if "headers" in mods:
                        ex.request_headers.update(mods["headers"])
                        ex.modified = True
                    if "body_b64" in mods:
                        ex.request_body = base64.b64decode(mods["body_b64"])
                        ex.modified = True

            # Forward via curl_cffi in thread
            ex.state = "forwarded"
            try:
                status, resp_headers, resp_body = await loop.run_in_executor(
                    None, cffi_request, ex.method, ex.url,
                    ex.request_headers, ex.request_body, impersonate,
                )
            except Exception as e:
                logger.error(f"MITM upstream error [{ex.id}] {ex.url}: {e}")
                ex.state = "error"
                ex.error = str(e)
                engine.stats["errors"] += 1
                err_resp = build_http_response(502, {}, b"Bad Gateway")
                await loop.run_in_executor(
                    None, send_http_response_blocking, ssl_sock, err_resp
                )
                continue

            ex.status = status
            ex.response_headers = resp_headers
            ex.response_body = resp_body[:MAX_BODY_STORE]
            ex.state = "completed"
            ex.duration_ms = (time.time() - ex.timestamp) * 1000
            engine.stats["completed"] += 1

            if should_log:
                profile_logger.info(f"  [{ex.id}] -> {status} {len(resp_body)}B ({ex.duration_ms:.0f}ms)")

            raw_resp = build_http_response(status, resp_headers, resp_body)
            await loop.run_in_executor(
                None, send_http_response_blocking, ssl_sock, raw_resp
            )
    except (ConnectionError, OSError) as e:
        logger.debug(f"MITM connection closed for {domain}: {e}")
    except Exception as e:
        logger.error(f"MITM unexpected error for {domain}: {type(e).__name__}: {e}")
    finally:
        try:
            ssl_sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Process intercepted request for MITM (used by both SOCKS5 and HTTP CONNECT)
# ---------------------------------------------------------------------------
async def process_mitm_request(
    ex: Exchange, engine: InterceptEngine, impersonate: str,
    logger: logging.Logger, profile_logger: logging.Logger, should_log: bool,
) -> tuple[int, dict, bytes]:
    """Process a single exchange through interception engine and curl_cffi.
    Returns (status, headers, body)."""
    loop = asyncio.get_event_loop()

    # Apply auto-rules
    engine.apply_rules(ex)

    # Check interception
    if engine.should_intercept(ex):
        ex.state = "intercepted"
        logger.info(f"INTERCEPTED [{ex.id}] {ex.method} {ex.url}")
        action, mods = await engine.wait_for_action(ex.id)
        if action == "drop":
            ex.state = "dropped"
            engine.stats["dropped"] += 1
            if should_log:
                profile_logger.info(f"  [{ex.id}] DROPPED")
            return 503, {}, b"Request dropped by operator"
        if mods:
            if "url" in mods:
                ex.url = mods["url"]
                ex.modified = True
            if "headers" in mods:
                ex.request_headers.update(mods["headers"])
                ex.modified = True
            if "body_b64" in mods:
                ex.request_body = base64.b64decode(mods["body_b64"])
                ex.modified = True

    # Forward
    ex.state = "forwarded"
    try:
        status, resp_headers, resp_body = await loop.run_in_executor(
            None, cffi_request, ex.method, ex.url,
            ex.request_headers, ex.request_body, impersonate,
        )
    except Exception as e:
        ex.state = "error"
        ex.error = str(e)
        engine.stats["errors"] += 1
        return 502, {}, b"Bad Gateway"

    ex.status = status
    ex.response_headers = resp_headers
    ex.response_body = resp_body[:MAX_BODY_STORE]
    ex.state = "completed"
    ex.duration_ms = (time.time() - ex.timestamp) * 1000
    engine.stats["completed"] += 1
    return status, resp_headers, resp_body


# ---------------------------------------------------------------------------
# SOCKS5 server
# ---------------------------------------------------------------------------
async def socks5_handler(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    profile: dict, engine: InterceptEngine,
    logger: logging.Logger, profile_logger: logging.Logger,
):
    peer = writer.get_extra_info("peername")
    logger.debug(f"SOCKS5 connection from {peer}")

    try:
        # Auth negotiation
        header = await asyncio.wait_for(reader.readexactly(2), timeout=10)
        ver, nmethods = struct.unpack("!BB", header)
        if ver != SOCKS5_VER:
            logger.debug(f"SOCKS5 bad version {ver} from {peer}, closing")
            writer.close()
            return
        await reader.readexactly(nmethods)
        writer.write(struct.pack("!BB", SOCKS5_VER, SOCKS5_AUTH_NONE))
        await writer.drain()

        # Request
        req_header = await asyncio.wait_for(reader.readexactly(4), timeout=10)
        ver, cmd, _, atyp = struct.unpack("!BBBB", req_header)

        if atyp == SOCKS5_ATYP_IPV4:
            raw = await reader.readexactly(4)
            dst_addr = socket.inet_ntoa(raw)
        elif atyp == SOCKS5_ATYP_DOMAIN:
            dlen = (await reader.readexactly(1))[0]
            dst_addr = (await reader.readexactly(dlen)).decode("ascii")
        elif atyp == SOCKS5_ATYP_IPV6:
            raw = await reader.readexactly(16)
            dst_addr = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            writer.write(struct.pack("!BBBBIH", SOCKS5_VER, SOCKS5_REP_FAIL, 0, SOCKS5_ATYP_IPV4, 0, 0))
            await writer.drain()
            writer.close()
            return

        dst_port = struct.unpack("!H", await reader.readexactly(2))[0]

        if cmd == SOCKS5_CMD_CONNECT:
            await socks5_handle_connect(
                reader, writer, dst_addr, dst_port, profile, engine, logger, profile_logger
            )
        elif cmd == SOCKS5_CMD_UDP_ASSOCIATE and profile.get("udp_enabled", False):
            await socks5_handle_udp_associate(
                reader, writer, dst_addr, dst_port, profile, logger, profile_logger
            )
        else:
            logger.debug(f"SOCKS5 unsupported cmd={cmd:#x} from {peer} to {dst_addr}:{dst_port}")
            writer.write(struct.pack("!BBBBIH", SOCKS5_VER, SOCKS5_REP_CMD_NOT_SUPPORTED, 0, SOCKS5_ATYP_IPV4, 0, 0))
            await writer.drain()
            writer.close()

    except (ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
        logger.debug(f"SOCKS5 session error from {peer}: {e}")
    except Exception as e:
        logger.error(f"SOCKS5 unexpected error from {peer}: {e}", exc_info=True)
    finally:
        try:
            if not writer.is_closing():
                writer.close()
        except Exception:
            pass


async def socks5_handle_connect(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    dst_addr: str, dst_port: int, profile: dict,
    engine: InterceptEngine, logger: logging.Logger, profile_logger: logging.Logger,
):
    rules = profile.get("rules", [])
    rule = match_rule(dst_addr, rules)

    will_mitm = rule and rule.get("mitm") and dst_port in (443, 8443)

    if will_mitm:
        # CRITICAL: Pause reading BEFORE sending SOCKS5 OK reply.
        # After the client receives our OK, it immediately sends a TLS ClientHello.
        # If the transport is still reading, asyncio buffers the ClientHello internally
        # and ssl.wrap_socket() never sees it (timeout). Pausing ensures the ClientHello
        # stays in the OS socket buffer where ssl.wrap_socket() can read it.
        writer.transport.pause_reading()

    # Send SOCKS5 success reply
    writer.write(struct.pack("!BBBBIH", SOCKS5_VER, SOCKS5_REP_OK, 0, SOCKS5_ATYP_IPV4, 0, 0))
    await writer.drain()

    if will_mitm:
        logger.info(f"SOCKS5 MITM -> {dst_addr}:{dst_port}")
        raw_sock = await steal_socket(writer)
        await handle_mitm(raw_sock, dst_addr, dst_port, rule, profile, engine, logger, profile_logger)
    elif dst_port in UDP_TRACKER_PORTS and profile.get("udp_enabled", False):
        logger.debug(f"SOCKS5 HTTP2UDP -> {dst_addr}:{dst_port}")
        await udp_tracker_translate(reader, writer, dst_addr, dst_port, logger)
    else:
        logger.debug(f"SOCKS5 TUNNEL -> {dst_addr}:{dst_port}")
        await tcp_tunnel(reader, writer, dst_addr, dst_port, logger)


async def socks5_handle_udp_associate(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    client_addr: str, client_port: int,
    profile: dict, logger: logging.Logger, profile_logger: logging.Logger,
):
    """SOCKS5 UDP ASSOCIATE: relay UDP between client and remote hosts.

    Uses raw sock_sendto/sock_recvfrom instead of DatagramProtocol to avoid
    potential ProactorEventLoop issues with datagram_received callbacks.
    """
    loop = asyncio.get_event_loop()
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("0.0.0.0", 0))
    udp_sock.setblocking(False)
    _, bind_port = udp_sock.getsockname()

    logger.info(f"SOCKS5 UDP ASSOCIATE relay on 0.0.0.0:{bind_port} (client requested {client_addr}:{client_port})")

    # Reply with 127.0.0.1 so the client (qBittorrent) sends to localhost
    reply_ip = socket.inet_aton("127.0.0.1")
    reply = struct.pack("!BBBB4sH", SOCKS5_VER, SOCKS5_REP_OK, 0, SOCKS5_ATYP_IPV4,
                        reply_ip, bind_port)
    writer.write(reply)
    await writer.drain()

    tag = f"[UDP:{bind_port}]"
    client_endpoint = None
    if client_port != 0:
        client_endpoint = (client_addr if client_addr != "0.0.0.0" else "127.0.0.1", client_port)
        logger.info(f"{tag} client_endpoint preset to {client_endpoint}")
    else:
        logger.info(f"{tag} waiting to learn client endpoint from first packet")

    shutdown = asyncio.Event()
    pkt_in = 0
    pkt_out = 0

    def parse_socks5_udp(data: bytes):
        """Parse SOCKS5 UDP header, return (target_addr, target_port, payload) or None."""
        if len(data) < 4:
            return None
        frag = data[2]
        if frag != 0:
            return None
        atyp = data[3]
        offset = 4
        if atyp == SOCKS5_ATYP_IPV4:
            if len(data) < offset + 6:
                return None
            dst_ip = socket.inet_ntoa(data[offset:offset+4])
            offset += 4
        elif atyp == SOCKS5_ATYP_DOMAIN:
            if len(data) < offset + 1:
                return None
            dlen = data[offset]
            offset += 1
            if len(data) < offset + dlen + 2:
                return None
            dst_ip = data[offset:offset+dlen].decode("ascii", errors="replace")
            offset += dlen
        elif atyp == SOCKS5_ATYP_IPV6:
            if len(data) < offset + 18:
                return None
            dst_ip = socket.inet_ntop(socket.AF_INET6, data[offset:offset+16])
            offset += 16
        else:
            return None
        dst_port = struct.unpack("!H", data[offset:offset+2])[0]
        offset += 2
        payload = data[offset:]
        return (dst_ip, dst_port, payload)

    # DNS cache for the relay (hostname -> IP)
    dns_cache: dict[str, Optional[str]] = {}

    async def resolve_dns(hostname: str) -> Optional[str]:
        """Async DNS resolution with cache. Returns IP string or None."""
        if hostname in dns_cache:
            return dns_cache[hostname]
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(hostname, None, family=socket.AF_INET, type=socket.SOCK_DGRAM),
                timeout=5
            )
            ip = infos[0][4][0] if infos else None
            dns_cache[hostname] = ip
            return ip
        except (socket.gaierror, asyncio.TimeoutError, OSError):
            dns_cache[hostname] = None
            logger.warning(f"{tag} DNS failed: {hostname}")
            return None

    async def do_send_to_remote(dst_ip: str, dst_port: int, payload: bytes):
        """Resolve DNS (if needed) and send to remote. Runs as independent task."""
        nonlocal pkt_out
        # Check if dst_ip is already an IP address
        try:
            socket.inet_aton(dst_ip)
            target = (dst_ip, dst_port)
        except OSError:
            # It's a hostname, resolve async
            resolved = await resolve_dns(dst_ip)
            if resolved is None:
                logger.warning(f"{tag} send skip {dst_ip}:{dst_port} (DNS failed)")
                return
            target = (resolved, dst_port)
        try:
            await loop.sock_sendto(udp_sock, payload, target)
            pkt_out += 1
            logger.debug(f"{tag} OUT {target} ({len(payload)}B)")
        except OSError as e:
            logger.warning(f"{tag} send error to {target}: {e}")

    async def recv_loop():
        """Continuously receive from the UDP socket and dispatch.

        CRITICAL: This loop NEVER blocks on DNS or sends. All outbound sends
        are dispatched as fire-and-forget tasks so recv stays responsive.
        """
        nonlocal client_endpoint, pkt_in
        send_tasks: set[asyncio.Task] = set()

        while not shutdown.is_set():
            try:
                data, addr = await asyncio.wait_for(
                    loop.sock_recvfrom(udp_sock, 65536), timeout=5
                )
            except asyncio.TimeoutError:
                continue
            except OSError as e:
                if shutdown.is_set():
                    break
                logger.warning(f"{tag} recv error: {e}")
                break

            pkt_in += 1

            # Learn client endpoint from first packet
            if client_endpoint is None:
                client_endpoint = addr
                logger.info(f"{tag} learned client endpoint: {addr}")

            if addr == client_endpoint:
                # Client -> Remote: parse SOCKS5 UDP and forward
                parsed = parse_socks5_udp(data)
                if parsed is None:
                    continue
                dst_ip, dst_port, payload = parsed
                # Fire-and-forget: DNS + send runs independently
                t = asyncio.create_task(do_send_to_remote(dst_ip, dst_port, payload))
                send_tasks.add(t)
                t.add_done_callback(send_tasks.discard)
            else:
                # Remote -> Client: wrap in SOCKS5 UDP header and send to client
                if client_endpoint is None:
                    continue
                try:
                    ip_packed = socket.inet_aton(addr[0])
                except OSError:
                    continue
                header = struct.pack("!HBB4sH", 0, 0, SOCKS5_ATYP_IPV4, ip_packed, addr[1])
                try:
                    await loop.sock_sendto(udp_sock, header + data, client_endpoint)
                    logger.debug(f"{tag} FWD {addr} -> client ({len(data)}B)")
                except OSError as e:
                    logger.warning(f"{tag} fwd error to client: {e}")

        # Cleanup pending send tasks
        for t in send_tasks:
            t.cancel()
        if send_tasks:
            await asyncio.gather(*send_tasks, return_exceptions=True)

    # Start recv loop as a background task
    recv_task = asyncio.create_task(recv_loop())

    # Wait for the TCP control connection to close (signals end of UDP ASSOCIATE)
    try:
        while True:
            data = await reader.read(1)
            if not data:
                break
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        shutdown.set()
        recv_task.cancel()
        try:
            await recv_task
        except asyncio.CancelledError:
            pass
        udp_sock.close()
        logger.info(f"{tag} relay closed (in={pkt_in} out={pkt_out})")


# ---------------------------------------------------------------------------
# HTTP CONNECT proxy server
# ---------------------------------------------------------------------------
async def http_proxy_handler(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    profile: dict, engine: InterceptEngine,
    logger: logging.Logger, profile_logger: logging.Logger,
):
    peer = writer.get_extra_info("peername")
    logger.debug(f"HTTP proxy connection from {peer}")

    try:
        line = await asyncio.wait_for(reader.readline(), timeout=30)
        if not line:
            writer.close()
            return
        request_line = line.decode("latin-1").strip()
        parts = request_line.split(" ", 2)
        if len(parts) < 2:
            writer.close()
            return
        method = parts[0].upper()

        headers: dict[str, str] = {}
        while True:
            hline = await asyncio.wait_for(reader.readline(), timeout=30)
            if hline in (b"\r\n", b"\n", b""):
                break
            decoded = hline.decode("latin-1").strip()
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip()] = v.strip()

        if method == "CONNECT":
            target = parts[1]
            if ":" in target:
                host, port_s = target.rsplit(":", 1)
                port = int(port_s)
            else:
                host = target
                port = 443
            await http_handle_connect(
                reader, writer, host, port, headers, profile, engine, logger, profile_logger
            )
        else:
            url = parts[1]
            body = b""
            cl = headers.get("Content-Length") or headers.get("content-length")
            if cl:
                body = await asyncio.wait_for(reader.readexactly(int(cl)), timeout=30)
            await http_handle_plain(
                reader, writer, method, url, headers, body, profile, engine, logger, profile_logger
            )

    except (ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
        logger.debug(f"HTTP proxy session error from {peer}: {e}")
    except Exception as e:
        logger.error(f"HTTP proxy unexpected error from {peer}: {e}", exc_info=True)
    finally:
        try:
            if not writer.is_closing():
                writer.close()
        except Exception:
            pass


async def http_handle_connect(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    host: str, port: int, headers: dict, profile: dict,
    engine: InterceptEngine, logger: logging.Logger, profile_logger: logging.Logger,
):
    rules = profile.get("rules", [])
    rule = match_rule(host, rules)

    if rule and rule.get("mitm") and port in (443, 8443):
        # Pause reading BEFORE sending 200 OK to prevent ClientHello buffering
        writer.transport.pause_reading()
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        logger.info(f"HTTP CONNECT MITM -> {host}:{port}")
        raw_sock = await steal_socket(writer)
        await handle_mitm(raw_sock, host, port, rule, profile, engine, logger, profile_logger)
    else:
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        logger.debug(f"HTTP CONNECT TUNNEL -> {host}:{port}")
        await tcp_tunnel(reader, writer, host, port, logger)


async def http_handle_plain(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    method: str, url: str, headers: dict, body: bytes,
    profile: dict, engine: InterceptEngine,
    logger: logging.Logger, profile_logger: logging.Logger,
):
    parsed = urlparse(url)
    domain = parsed.hostname or ""
    rules = profile.get("rules", [])
    rule = match_rule(domain, rules)
    profile_name = profile.get("name", "unknown")
    impersonate = "chrome"
    should_log = False

    if rule:
        impersonate = rule.get("impersonate", "chrome")
        for hk, hv in rule.get("headers", {}).items():
            headers[hk] = hv
        should_log = rule.get("log", False)

    ex = engine.create_exchange(profile_name, domain, method, url, headers, body)
    if should_log:
        profile_logger.info(f"HTTP [{ex.id}] {method} {url}")

    status, resp_headers, resp_body = await process_mitm_request(
        ex, engine, impersonate, logger, profile_logger, should_log
    )

    if should_log:
        profile_logger.info(f"  [{ex.id}] -> {status} {len(resp_body)}B")

    raw_resp = build_http_response(status, resp_headers, resp_body)
    writer.write(raw_resp)
    await writer.drain()


# ---------------------------------------------------------------------------
# REST API server (Burp-like interception control)
# ---------------------------------------------------------------------------
class ApiServer:
    def __init__(self, engine: InterceptEngine, host: str, port: int,
                 profiles: list[dict], logger: logging.Logger):
        self.engine = engine
        self.host = host
        self.port = port
        self.profiles = profiles
        self.logger = logger

    async def start(self) -> asyncio.Server:
        server = await asyncio.start_server(self.handle_connection, self.host, self.port)
        self.logger.info(f"API server listening on {self.host}:{self.port}")
        return server

    async def handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=10)
            if not line:
                writer.close()
                return
            request_line = line.decode("latin-1").strip()
            parts = request_line.split(" ", 2)
            if len(parts) < 2:
                writer.close()
                return
            method = parts[0].upper()
            path_full = parts[1]

            # Parse query string
            if "?" in path_full:
                path, qs = path_full.split("?", 1)
                params = {}
                for pair in qs.split("&"):
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        params[k] = v
                    else:
                        params[pair] = ""
            else:
                path = path_full
                params = {}

            # Read headers
            headers = {}
            while True:
                hline = await asyncio.wait_for(reader.readline(), timeout=10)
                if hline in (b"\r\n", b"\n", b""):
                    break
                decoded = hline.decode("latin-1").strip()
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    headers[k.strip()] = v.strip()

            # Read body
            body = b""
            cl = headers.get("Content-Length") or headers.get("content-length")
            if cl:
                body = await asyncio.wait_for(reader.readexactly(int(cl)), timeout=10)

            # Handle CORS preflight
            if method == "OPTIONS":
                resp = build_json_response(200, {"ok": True})
                writer.write(resp)
                await writer.drain()
                writer.close()
                return

            # Route
            resp_data = await self.route(method, path, params, body)
            writer.write(resp_data)
            await writer.drain()

        except (ConnectionError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        except Exception as e:
            self.logger.error(f"API error: {e}", exc_info=True)
            try:
                writer.write(build_json_response(500, {"error": str(e)}))
                await writer.drain()
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def route(self, method: str, path: str, params: dict, body: bytes) -> bytes:
        path = path.rstrip("/") or "/"

        # GET /api/status
        if method == "GET" and path == "/api/status":
            return await self.handle_status()

        # GET /api/history or /api/history/{id}
        if method == "GET" and path == "/api/history":
            return await self.handle_history(params)
        m = re.match(r"^/api/history/(\d+)$", path)
        if method == "GET" and m:
            return await self.handle_history_detail(int(m.group(1)))

        # GET /api/pending
        if method == "GET" and path == "/api/pending":
            return await self.handle_pending()

        # POST /api/forward/{id}
        m = re.match(r"^/api/forward/(\d+)$", path)
        if method == "POST" and m:
            return await self.handle_forward(int(m.group(1)), body)

        # POST /api/drop/{id}
        m = re.match(r"^/api/drop/(\d+)$", path)
        if method == "POST" and m:
            return await self.handle_drop(int(m.group(1)))

        # POST /api/intercept
        if method == "POST" and path == "/api/intercept":
            return await self.handle_intercept(body)
        if method == "GET" and path == "/api/intercept":
            return build_json_response(200, {
                "intercept_enabled": self.engine.intercept_enabled,
                "filters": self.engine.intercept_filters,
            })

        # POST /api/replay/{id}
        m = re.match(r"^/api/replay/(\d+)$", path)
        if method == "POST" and m:
            return await self.handle_replay(int(m.group(1)), body)

        # Rules
        if method == "GET" and path == "/api/rules":
            return await self.handle_rules_list()
        if method == "POST" and path == "/api/rules":
            return await self.handle_rules_add(body)
        m = re.match(r"^/api/rules/(\d+)$", path)
        if method == "DELETE" and m:
            return await self.handle_rules_delete(int(m.group(1)))

        return build_json_response(404, {"error": "Not found", "path": path})

    # --- Endpoint handlers ---

    async def handle_status(self) -> bytes:
        data = {
            "uptime_seconds": round(time.time() - START_TIME),
            "active_connections": ACTIVE_CONNECTIONS,
            "max_connections": MAX_CONCURRENT_CONNECTIONS,
            "profiles": [
                {"name": p["name"], "listen": p["listen"], "protocol": p["protocol"]}
                for p in self.profiles
            ],
            "stats": self.engine.stats,
            "intercept_enabled": self.engine.intercept_enabled,
            "intercept_filters": self.engine.intercept_filters,
            "rules_count": len(self.engine.rules),
            "history_size": len(self.engine.history),
            "pending_count": len(self.engine.pending),
        }
        return build_json_response(200, data)

    async def handle_history(self, params: dict) -> bytes:
        offset = int(params.get("offset", 0))
        limit = int(params.get("limit", 50))
        domain = params.get("domain", "")
        method = params.get("method", "")
        total, items = self.engine.get_history(offset, limit, domain, method)
        return build_json_response(200, {
            "total": total, "offset": offset, "limit": limit,
            "items": [e.to_summary() for e in items],
        })

    async def handle_history_detail(self, eid: int) -> bytes:
        ex = self.engine.get_exchange(eid)
        if not ex:
            return build_json_response(404, {"error": f"Exchange {eid} not found"})
        return build_json_response(200, ex.to_detail())

    async def handle_pending(self) -> bytes:
        items = self.engine.get_pending()
        now = time.time()
        return build_json_response(200, {
            "count": len(items),
            "items": [
                {**e.to_detail(), "waiting_seconds": round(now - e.timestamp, 1)}
                for e in items
            ],
        })

    async def handle_forward(self, eid: int, body: bytes) -> bytes:
        ex = self.engine.get_exchange(eid)
        if not ex:
            return build_json_response(404, {"error": f"Exchange {eid} not found"})
        if eid not in self.engine.pending:
            return build_json_response(400, {"error": f"Exchange {eid} is not pending"})
        mods = None
        if body:
            try:
                mods = json.loads(body)
            except json.JSONDecodeError:
                return build_json_response(400, {"error": "Invalid JSON"})
        self.engine.set_action(eid, "forward", mods)
        self.logger.info(f"API: forwarded [{eid}] (mods={bool(mods)})")
        return build_json_response(200, {"ok": True, "id": eid})

    async def handle_drop(self, eid: int) -> bytes:
        ex = self.engine.get_exchange(eid)
        if not ex:
            return build_json_response(404, {"error": f"Exchange {eid} not found"})
        if eid not in self.engine.pending:
            return build_json_response(400, {"error": f"Exchange {eid} is not pending"})
        self.engine.set_action(eid, "drop")
        self.logger.info(f"API: dropped [{eid}]")
        return build_json_response(200, {"ok": True, "id": eid})

    async def handle_intercept(self, body: bytes) -> bytes:
        try:
            data = json.loads(body) if body else {}
        except json.JSONDecodeError:
            return build_json_response(400, {"error": "Invalid JSON"})
        if "enabled" in data:
            self.engine.intercept_enabled = bool(data["enabled"])
        if "filters" in data:
            self.engine.intercept_filters = data["filters"]
        self.logger.info(
            f"API: intercept={'ON' if self.engine.intercept_enabled else 'OFF'} "
            f"filters={self.engine.intercept_filters}"
        )
        return build_json_response(200, {
            "ok": True,
            "intercept_enabled": self.engine.intercept_enabled,
            "filters": self.engine.intercept_filters,
        })

    async def handle_replay(self, eid: int, body: bytes) -> bytes:
        original = self.engine.get_exchange(eid)
        if not original:
            return build_json_response(404, {"error": f"Exchange {eid} not found"})

        # Create a copy with optional modifications
        url = original.url
        headers = dict(original.request_headers)
        req_body = original.request_body
        impersonate = "chrome"

        if body:
            try:
                mods = json.loads(body)
            except json.JSONDecodeError:
                return build_json_response(400, {"error": "Invalid JSON"})
            if "url" in mods:
                url = mods["url"]
            if "headers" in mods:
                headers.update(mods["headers"])
            if "body_b64" in mods:
                req_body = base64.b64decode(mods["body_b64"])
            if "impersonate" in mods:
                impersonate = mods["impersonate"]

        # Execute directly (not intercepted)
        loop = asyncio.get_event_loop()
        ex = self.engine.create_exchange(
            "replay", original.domain, original.method, url, headers, req_body
        )
        ex.state = "forwarded"

        try:
            status, resp_headers, resp_body = await loop.run_in_executor(
                None, cffi_request, original.method, url, headers, req_body, impersonate,
            )
            ex.status = status
            ex.response_headers = resp_headers
            ex.response_body = resp_body[:MAX_BODY_STORE]
            ex.state = "completed"
            ex.duration_ms = (time.time() - ex.timestamp) * 1000
            self.engine.stats["completed"] += 1
        except Exception as e:
            ex.state = "error"
            ex.error = str(e)
            self.engine.stats["errors"] += 1
            return build_json_response(502, {"error": str(e), "id": ex.id})

        self.logger.info(f"API: replayed [{eid}] -> new [{ex.id}] status={status}")
        return build_json_response(200, ex.to_detail())

    async def handle_rules_list(self) -> bytes:
        return build_json_response(200, {
            "rules": [r.to_dict() for r in self.engine.rules]
        })

    async def handle_rules_add(self, body: bytes) -> bytes:
        try:
            data = json.loads(body) if body else {}
        except json.JSONDecodeError:
            return build_json_response(400, {"error": "Invalid JSON"})
        name = data.get("name", "Unnamed rule")
        kwargs = {}
        for k in ("enabled", "domain_pattern", "url_pattern", "method_filter",
                   "replace_headers", "remove_headers"):
            if k in data:
                kwargs[k] = data[k]
        rule = self.engine.add_rule(name, **kwargs)
        self.logger.info(f"API: added rule [{rule.id}] {rule.name}")
        return build_json_response(200, {"ok": True, "rule": rule.to_dict()})

    async def handle_rules_delete(self, rid: int) -> bytes:
        if self.engine.remove_rule(rid):
            self.logger.info(f"API: deleted rule [{rid}]")
            return build_json_response(200, {"ok": True, "id": rid})
        return build_json_response(404, {"error": f"Rule {rid} not found"})


# ---------------------------------------------------------------------------
# Profile server launcher
# ---------------------------------------------------------------------------
async def guarded_handler(real_handler, reader, writer, logger):
    """Wrap a handler with connection semaphore and global exception catch."""
    global ACTIVE_CONNECTIONS
    peer = writer.get_extra_info("peername")

    # If too many connections, reject quickly
    if CONN_SEMAPHORE is not None and CONN_SEMAPHORE.locked():
        ACTIVE_CONNECTIONS_NOW = ACTIVE_CONNECTIONS
        if ACTIVE_CONNECTIONS_NOW % 50 == 0:
            logger.warning(f"Connection limit hit ({ACTIVE_CONNECTIONS_NOW} active), queuing {peer}")

    try:
        async with CONN_SEMAPHORE:
            ACTIVE_CONNECTIONS += 1
            try:
                await real_handler(reader, writer)
            except Exception as e:
                logger.error(f"Unhandled error in handler for {peer}: {type(e).__name__}: {e}")
            finally:
                ACTIVE_CONNECTIONS -= 1
    except Exception as e:
        # Absolute last resort - never let the server coroutine die
        logger.error(f"Guard fatal for {peer}: {type(e).__name__}: {e}")
        try:
            writer.close()
        except Exception:
            pass


async def start_profile(profile: dict, engine: InterceptEngine,
                        logger: logging.Logger, log_dir: str):
    listen = profile["listen"]
    host, port_s = listen.rsplit(":", 1)
    port = int(port_s)
    proto = profile["protocol"]
    name = profile["name"]
    profile_logger = get_profile_logger(name, log_dir)

    if proto == "socks5":
        real_handler = lambda r, w: socks5_handler(r, w, profile, engine, logger, profile_logger)
    elif proto == "http":
        real_handler = lambda r, w: http_proxy_handler(r, w, profile, engine, logger, profile_logger)
    else:
        logger.error(f"Unknown protocol {proto} for profile {name}")
        return None

    handler = lambda r, w: guarded_handler(real_handler, r, w, logger)
    server = await asyncio.start_server(handler, host, port, backlog=256)
    logger.info(f"Profile [{name}] listening on {host}:{port} ({proto})")
    return server


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
async def main():
    global CONFIG, ENGINE, START_TIME, CONN_SEMAPHORE
    START_TIME = time.time()

    config_path = DEFAULT_CONFIG
    if len(sys.argv) > 1:
        config_path = Path(sys.argv[1])

    with open(config_path, "r") as f:
        CONFIG = json.load(f)

    log_dir = CONFIG.get("log_dir", str(SCRIPT_DIR / "logs"))
    logger = setup_logging(log_dir)
    logger.info("TrackerProxy MITM v4 starting...")

    # Global exception handler for asyncio — prevents silent death
    def handle_exception(loop, context):
        exc = context.get("exception")
        msg = context.get("message", "")
        if exc:
            logger.error(f"Asyncio unhandled exception: {type(exc).__name__}: {exc} | {msg}")
        else:
            logger.error(f"Asyncio error: {msg}")

    loop = asyncio.get_event_loop()
    loop.set_exception_handler(handle_exception)

    # Initialize connection semaphore
    max_conn = CONFIG.get("max_concurrent_connections", MAX_CONCURRENT_CONNECTIONS)
    CONN_SEMAPHORE = asyncio.Semaphore(max_conn)
    logger.info(f"Max concurrent connections: {max_conn}")

    # Load CA
    try:
        load_ca(CONFIG["ca_cert"], CONFIG["ca_key"])
        logger.info(f"CA loaded: {CA_CERT.subject}")
    except Exception as e:
        logger.error(f"Failed to load CA: {e}")
        sys.exit(1)

    # Create InterceptEngine
    api_config = CONFIG.get("api", {})
    ENGINE = InterceptEngine(
        max_history=api_config.get("max_history", 1000),
        intercept_timeout=api_config.get("intercept_timeout", 300),
    )

    # Start proxy profiles
    servers = []
    profiles = CONFIG.get("profiles", [])
    for profile in profiles:
        srv = await start_profile(profile, ENGINE, logger, log_dir)
        if srv:
            servers.append(srv)

    if not servers:
        logger.error("No profiles started, exiting.")
        sys.exit(1)

    # Start API server
    api_listen = api_config.get("listen", "127.0.0.1:8082")
    api_host, api_port_s = api_listen.rsplit(":", 1)
    api = ApiServer(ENGINE, api_host, int(api_port_s), profiles, logger)
    api_server = await api.start()
    servers.append(api_server)

    logger.info(f"TrackerProxy MITM v4 running ({len(profiles)} profiles + API)")

    # Self-test: full connect+announce to verify UDP tracker protocol works
    async def udp_self_test():
        try:
            _loop = asyncio.get_event_loop()
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            test_sock.bind(("0.0.0.0", 0))
            test_sock.setblocking(False)
            test_target = ("93.158.213.92", 1337)  # tracker.opentrackr.org
            # Connect
            tid = random.randint(0, 0xFFFFFFFF)
            pkt = struct.pack("!QII", 0x41727101980, 0, tid)
            await _loop.sock_sendto(test_sock, pkt, test_target)
            resp, addr = await asyncio.wait_for(_loop.sock_recvfrom(test_sock, 2048), timeout=5)
            action, resp_tid, cid = struct.unpack("!IIQ", resp[:16])
            logger.info(f"UDP self-test connect: OK cid={cid:#x} match={resp_tid == tid}")
            # Announce with a fake info_hash
            tid2 = random.randint(0, 0xFFFFFFFF)
            fake_hash = bytes(range(20))
            fake_peer = b"-TP0001-" + bytes(range(12))
            announce = struct.pack("!QII", cid, 1, tid2) + fake_hash + fake_peer + struct.pack("!qqqIIIiH", 0, 1000, 0, 2, 0, random.randint(0,0xFFFFFFFF), 50, 6881)
            logger.info(f"UDP self-test announce: sending {len(announce)}B to {test_target}")
            await _loop.sock_sendto(test_sock, announce, test_target)
            resp2, addr2 = await asyncio.wait_for(_loop.sock_recvfrom(test_sock, 65536), timeout=5)
            a2, t2 = struct.unpack("!II", resp2[:8])
            logger.info(f"UDP self-test announce: action={a2} match={t2==tid2} {len(resp2)}B")
            test_sock.close()
        except asyncio.TimeoutError:
            logger.warning("UDP self-test: TIMEOUT")
            test_sock.close()
        except Exception as e:
            logger.warning(f"UDP self-test error: {e}")
            try: test_sock.close()
            except: pass

    asyncio.create_task(udp_self_test())

    try:
        await asyncio.gather(*(s.serve_forever() for s in servers))
    except asyncio.CancelledError:
        pass
    finally:
        for s in servers:
            s.close()
        logger.info("TrackerProxy MITM v4 stopped.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    except Exception as e:
        # Last resort: log to file even if logging is broken
        import traceback
        try:
            with open(os.path.join(os.path.dirname(__file__), "logs", "crash.log"), "a") as f:
                f.write(f"\n{'='*60}\n{datetime.now()}\n")
                traceback.print_exc(file=f)
        except Exception:
            traceback.print_exc()
