"""Callback-canary listener: run it on YOUR infrastructure, at the URL / DNS zone named in [canary.callback].

The decoy plants per-visitor callback values (BACKUP_SYNC_URL=<http_base>/<token>/..., S3_ENDPOINT=https://<token>.
<dns_zone>). If an intruder later uses them - downloads the "backup", points a tool at the "S3 endpoint" - the request
or the DNS lookup reaches this listener. It answers HTTP with 404 and DNS with NXDOMAIN, serves nothing, contacts
nobody, and records a `canary-callback` event (critical) naming the visitor that received the token and when, read
from the decoy's token store. Requests without a known token are ignored (internet noise is not an event).

The callback happens only because the intruder chose to use stolen data against an address you own: no code runs
on their machine and nothing is sent to them.
"""
from __future__ import annotations

import re
import socket
import socketserver
import struct
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .events import EventSink, clip
from .server import token_store
from .tokens import Tokens

TOKEN_RX = re.compile(r"cb[0-9a-f]{16}")


class Callbacks:
    def __init__(self, cfg: dict, key: bytes):
        self.cfg = cfg
        self.tokens = Tokens(key, store=token_store(cfg))
        self.sink = EventSink(cfg, cfg["decoy"]["sensor"])
        self.notice = cfg["notice"]["text"]
        self.zone = (cfg["canary"]["callback"].get("dns_zone") or "").lower().rstrip(".")
        self.seen: dict = {}
        self.lock = threading.Lock()
        self.last_reload = 0.0

    def _fresh(self):
        if time.monotonic() - self.last_reload > 5:
            self.tokens.reload()
            self.last_reload = time.monotonic()

    def match(self, *texts):
        self._fresh()
        for t in texts:
            for tok in TOKEN_RX.findall(str(t or "").lower()):
                rec = self.tokens.lookup(tok, "callback")
                if rec:
                    return tok, rec
        return None, None

    def hit(self, tok, rec, ip, port, channel, detail) -> bool:
        key = (tok, ip, channel)
        now = time.time()
        with self.lock:
            if now - self.seen.get(key, 0) < 600:
                return False
            self.seen[key] = now
            if len(self.seen) > 100000:
                self.seen.clear()
        try:
            t0 = datetime.strptime(rec["utc"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
            age = round(now - t0, 1)
        except (ValueError, KeyError):
            age = None
        self.sink.emit("canary-callback", "critical",
                       f"Callback canary used via {channel}: decoy data stolen by {rec['ip']} was used from {ip}",
                       ip, port, service=f"listener-{channel}",
                       detail={"channel": channel, "issued_to": rec["ip"], "issued_utc": rec["utc"],
                               "seconds_since_issue": age, "token_transfer": rec["ip"] != ip, **detail})
        return True


class _HTTP(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *_):
        pass

    def _any(self):
        cb: Callbacks = self.server.cb
        self.request.settimeout(10)
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 65536)
        except ValueError:
            n = 0
        body = self.rfile.read(n) if n > 0 else b""
        tok, rec = cb.match(self.path, self.headers.get("Host"), body.decode("latin-1", "replace"))
        if tok:
            cb.hit(tok, rec, self.client_address[0], self.client_address[1], "http",
                   {"method": clip(self.command, 10), "path": clip(self.path, 200), "ua": clip(self.headers.get("User-Agent"), 200)})
        self.send_response(404)
        self.send_header("X-Honeypot-Notice", cb.notice)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = do_OPTIONS = do_PATCH = _any


class HTTPListener(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, cb: Callbacks):
        self.cb = cb
        super().__init__(addr, _HTTP)

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)         # no reverse-DNS lookup of our own address
        self.server_name, self.server_port = self.server_address[:2]


def parse_qname(pkt: bytes) -> tuple:
    """-> (query id, qname, end offset of the question) or raises ValueError. Compression is not valid in questions."""
    if len(pkt) < 12:
        raise ValueError("short")
    qid, flags, qd = struct.unpack("!HHH", pkt[:6])
    if qd != 1 or flags & 0x8000:
        raise ValueError("not a single query")
    i, labels = 12, []
    while True:
        if i >= len(pkt):
            raise ValueError("truncated")
        n = pkt[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 or len(labels) > 40:
            raise ValueError("bad label")
        labels.append(pkt[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    if i + 4 > len(pkt):
        raise ValueError("truncated")
    return qid, ".".join(labels).lower(), i + 4


def dns_answer(pkt: bytes, qid: int, end: int, rcode: int) -> bytes:
    """Echo the question with QR=1, AA=1 and the given RCODE (3 = NXDOMAIN, 5 = REFUSED); no records."""
    rd = struct.unpack("!H", pkt[2:4])[0] & 0x0100
    return struct.pack("!HHHHHH", qid, 0x8000 | 0x0400 | rd | rcode, 1, 0, 0, 0) + pkt[12:end]


class DNSListener(threading.Thread):
    def __init__(self, addr, cb: Callbacks):
        super().__init__(daemon=True, name="adfhp-dns")
        self.cb = cb
        self.sock = socket.socket(socket.AF_INET6 if ":" in addr[0] else socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(addr)
        self.port = self.sock.getsockname()[1]

    def run(self):
        while True:
            try:
                pkt, addr = self.sock.recvfrom(1500)
            except OSError:
                return
            try:
                qid, qname, end = parse_qname(pkt)
            except ValueError:
                continue
            ours = self.cb.zone and (qname == self.cb.zone or qname.endswith("." + self.cb.zone))
            if ours:
                tok, rec = self.cb.match(qname)
                if tok:
                    # the source is the intruder's RESOLVER, not necessarily the intruder
                    self.cb.hit(tok, rec, addr[0], addr[1], "dns", {"qname": clip(qname, 200)})
            try:
                self.sock.sendto(dns_answer(pkt, qid, end, 3 if ours else 5), addr)
            except OSError:
                pass
