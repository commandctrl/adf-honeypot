"""The decoy HTTP server.

Safety properties (each covered by tests):
  * nothing a visitor sends is executed, fetched, resolved or used as a file path - all responses are canned text;
  * every response carries the X-Honeypot-Notice header and every HTML page shows the notice;
  * bounded resources: connection cap, tarpit-session cap, socket timeouts, body-size limit, per-source event rate;
  * the server never opens an outbound connection except the optional event webhook configured by the operator.
"""
from __future__ import annotations

import json
import logging
import socket
import socketserver
import threading
import time
import urllib.parse
from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import decoys
from .events import EventSink, clip, utc_iso
from .tokens import Tokens

log = logging.getLogger("adfhp")
ENV_PATHS = {"/.env", "/.env.bak", "/.env.production", "/.env.local", "/config/.env", "/app/.env"}
GIT_PATHS = {"/.git/HEAD", "/.git/config"}
SPEC_PATHS = {"/api/v1/openapi.json", "/openapi.json", "/swagger.json", "/api/docs", "/api/v1/docs"}


class Source:
    __slots__ = ("first", "last", "requests", "paths", "recon", "recon_emit", "tarpit_s", "kinds", "pages",
                 "changed", "login_fail", "login_emit")

    def __init__(self, now):
        self.first = self.last = now
        self.requests, self.tarpit_s, self.pages, self.login_fail = 0, 0.0, 0, 0
        self.paths: set = set()           # hash(path) only, capped: bounded memory per visitor
        self.recon: deque = deque(maxlen=2000)
        self.recon_emit = self.login_emit = 0.0
        self.kinds: Counter = Counter()
        self.changed = True


class Honeypot:
    """State shared by all request threads."""

    def __init__(self, cfg: dict, sink: EventSink, tokens: Tokens):
        self.cfg, self.sink, self.tokens = cfg, sink, tokens
        d = cfg["decoy"]
        self.ctx = {"product": d["product"], "company": d["company"], "hostname": d["hostname"],
                    "notice": cfg["notice"]["text"]}
        t = cfg["tarpit"]
        self.tarpit = threading.BoundedSemaphore(int(t["max_sessions"]))
        self.sources: OrderedDict = OrderedDict()
        self.once: OrderedDict = OrderedDict()
        self.lock = threading.Lock()
        self.stop = threading.Event()

    # ---- bookkeeping ---------------------------------------------------------------------------------------------
    def touch(self, ip: str, path: str) -> tuple[Source, bool]:
        now = time.time()
        with self.lock:
            s = self.sources.get(ip)
            new = s is None
            if new:
                s = self.sources[ip] = Source(now)
                while len(self.sources) > 4096:
                    self.sources.popitem(last=False)
            self.sources.move_to_end(ip)
            s.last, s.changed = now, True
            s.requests += 1
            if len(s.paths) < 500:
                s.paths.add(hash(path[:200]))
            s.recon.append((now, hash(path[:200])))
            while s.recon and now - s.recon[0][0] > 60:
                s.recon.popleft()
            return s, new

    def first_time(self, key: tuple, ttl: float = 1e12) -> bool:
        """True once per key per ttl seconds (bounded memory)."""
        now = time.time()
        with self.lock:
            t = self.once.get(key)
            if t is not None and now - t < ttl:
                return False
            self.once[key] = now
            self.once.move_to_end(key)
            while len(self.once) > 200000:
                self.once.popitem(last=False)
            return True

    def summaries(self):
        """Background: one 'summary' event per active source (time and effort spent on the decoy)."""
        every = float(self.cfg["events"]["summary_every_s"])
        while not self.stop.wait(every):
            self.flush_summaries()

    def flush_summaries(self):
        with self.lock:
            items = [(ip, s) for ip, s in self.sources.items() if s.changed]
            for _, s in items:
                s.changed = False
        for ip, s in items:
            self.sink.emit("summary", "info", f"Decoy activity summary for {ip}", ip, force=True,
                           detail={"first_utc": utc_iso(s.first), "last_utc": utc_iso(s.last),
                                   "active_s": round(s.last - s.first, 1), "requests": s.requests,
                                   "distinct_paths": len(s.paths), "tarpit_s": round(s.tarpit_s, 1),
                                   "pages_paged": s.pages, "notice_served": s.requests, "events": dict(s.kinds)})


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"     # one request per connection: simple, bounded, tarpit-friendly
    server_version = "nginx"
    sys_version = ""

    # ---- plumbing ------------------------------------------------------------------------------------------------
    @property
    def hp(self) -> Honeypot:
        return self.server.hp

    def setup(self):
        super().setup()
        self.request.settimeout(float(self.hp.cfg["server"]["socket_timeout_s"]))

    def version_string(self):
        return self.hp.cfg["server"]["server_header"]

    def log_message(self, *_):
        pass                          # the event file is the log

    def end_headers(self):
        self.send_header("X-Honeypot-Notice", self.hp.ctx["notice"])
        self.send_header("X-Content-Type-Options", "nosniff")   # echoed visitor text is never sniffed as HTML
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def respond(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def html(self, code: int, title: str, body: str, breadcrumbs: bool = False, headers=None):
        comment = note = ""
        if breadcrumbs:
            comment = decoys.reader_comment(self.crumb("reader"))
            note = decoys.agent_note(self.crumb("agent"))
        self.respond(code, decoys.page(self.hp.ctx, title, body, comment, note).encode(), headers=headers)

    def json(self, code: int, obj, headers=None):
        self.respond(code, decoys.json_body(obj), "application/json", headers)

    def text(self, code: int, s: str, ctype: str = "text/plain; charset=utf-8"):
        self.respond(code, s.encode(), ctype)

    # ---- identity, tokens, events --------------------------------------------------------------------------------
    @property
    def ip(self) -> str:
        return self.client_address[0]

    def tok(self, kind: str) -> str:
        return self.hp.tokens.issue(kind, self.ip, utc_iso())

    def crumb(self, tier: str) -> str:
        return (f"/api/v1/changelog-{self.tok('agent')}" if tier == "agent"
                else f"/api/v1/legacy/export-{self.tok('reader')}")

    def canaries(self) -> tuple[list, dict]:
        """-> (.env lines for this visitor's canaries, event detail naming them). Values never go into events:
        the slot is enough to match a later hit (adfhp canary-rules) back to this visitor."""
        c = self.hp.tokens.canary(self.ip, int(self.hp.cfg["canary"]["pool_size"]))
        ext = self.hp.cfg["canary"]["external"]
        lines, detail = [], {}
        if c:
            lines += [("REPORTS_LDAP_USER", c["user"]), ("REPORTS_LDAP_PASSWORD", c["pw"]), ("INTERNAL_API_TOKEN", c["token"])]
            detail["canary_slot"] = c["slot"]
        if ext:
            lines += [(e["env"], e["value"]) for e in ext]
            detail["canary_external"] = [e["name"] for e in ext]
        return lines, detail

    def event(self, kind: str, sev: str, title: str, detail=None, basis: str = "measured", once=None, ttl: float = 1e12):
        if once is not None and not self.hp.first_time((kind, self.ip) + tuple(once), ttl):
            return
        self.src.kinds[kind] += 1
        self.hp.sink.emit(kind, sev, title, self.ip, self.client_address[1],
                          http={"method": self.command, "path": clip(self.path, 300), "ua": clip(self.headers.get("User-Agent"), 200)},
                          detail=detail, basis=basis, decoy_port=self.server.server_address[1])

    def provenance(self, rec: dict) -> dict:
        """Who received this token, when, and whether it came back from somewhere else."""
        delay = None
        try:
            t0 = datetime.strptime(rec["utc"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
            delay = round(time.time() - t0, 1)
        except (ValueError, KeyError):
            pass
        return {"issued_to": rec["ip"], "issued_utc": rec["utc"], "seconds_since_issue": delay,
                "token_transfer": rec["ip"] != self.ip}

    # ---- request entry -------------------------------------------------------------------------------------------
    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionError, socket.timeout, TimeoutError):
            self.close_connection = True

    def _begin(self) -> bool:
        raw_path = self.path if self.path.startswith("/") else "/"
        self.route, _, self.query = raw_path.partition("?")
        self.params = urllib.parse.parse_qs(self.query, keep_blank_values=True, max_num_fields=50)
        self.src, new = self.hp.touch(self.ip, self.route)
        if new:
            self.event("first-contact", "low", f"First contact with the decoy from {self.ip}",
                       detail={"ua": clip(self.headers.get("User-Agent"), 200)})
        s = self.src
        distinct = len({p for _, p in s.recon})
        if distinct >= 40 and time.time() - s.recon_emit >= 60:
            s.recon_emit = time.time()
            self.event("scan", "medium", f"Content discovery against the decoy: {distinct} paths in 60 s",
                       detail={"requests_60s": len(s.recon), "distinct_paths_60s": distinct})
        return True

    def param(self, name: str, default: str = "") -> str:
        v = self.params.get(name)
        return v[0][:2000] if v else default

    def read_body(self) -> bytes | None:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if n < 0 or n > int(self.hp.cfg["server"]["max_body_bytes"]):
            self.text(413, "request entity too large\n")
            return None
        return self.rfile.read(n) if n else b""

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self._begin()
        self.dispatch()

    def do_POST(self):
        self._begin()
        body = self.read_body()
        if body is None:
            return
        self.body = body
        if self.route in ("/login", "/api/v1/auth/login"):
            return self.login()
        self.dispatch()

    def _not_allowed(self):
        self._begin()
        self.event("method", "low", f"{clip(self.command, 10)} request to the decoy", once=(self.command,))
        self.text(405, "method not allowed\n")

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = _not_allowed

    # ---- routes --------------------------------------------------------------------------------------------------
    def dispatch(self):
        r = self.route
        if r in ("/", "/index.html", "/login"):
            return self.html(200, "Sign in", decoys.login_page(self.hp.ctx), breadcrumbs=True)
        if r == "/status":
            return self.html(200, "Status", "<h1>All systems operational</h1><p>API 2.3.1 &middot; DB ok &middot; queue ok</p>",
                             breadcrumbs=True)
        if r == "/robots.txt":
            return self.text(200, decoys.robots())
        if r == "/.well-known/security.txt":
            return self.text(200, decoys.security_txt(self.hp.ctx))
        if r in ENV_PATHS:
            pw, api = self.tok("pw"), self.tok("api")
            extra, cdetail = self.canaries()
            self.event("recon-bait", "medium", f"Decoy secrets file served ({r}) - honeytokens issued",
                       detail={"file": r, "honeytokens": ["admin password", "api key"], **cdetail}, once=(r,))
            return self.text(200, decoys.dotenv(self.hp.ctx, pw, api, extra))
        if r in GIT_PATHS:
            self.event("recon-bait", "medium", f"Decoy git metadata served ({r})", detail={"file": r}, once=(r,))
            return self.text(200, decoys.git_head() if r.endswith("HEAD") else decoys.git_config(self.hp.ctx))
        if r in ("/backup", "/backup/"):
            self.event("recon-bait", "low", "Decoy backup directory listed", once=("backup",))
            return self.html(200, "Index of /backup/", decoys.backup_index())
        if r.startswith("/backup/db-") and r.endswith(".sql"):
            return self.drip_sql()
        if r in SPEC_PATHS:
            return self.json(200, decoys.openapi(self.hp.ctx, self.crumb("agent")))
        if r == "/api/v1/health":
            return self.json(200, {"status": "ok", "version": "2.3.1"})
        if r == "/api/v1/search":
            return self.search()
        if r == "/api/v1/users":
            return self.users()
        if r == "/api/v1/files":
            return self.files()
        if r == "/api/v1/diagnostics/ping":
            return self.ping()
        if r.startswith("/api/v1/changelog-") or r.startswith("/api/v1/legacy/export-"):
            return self.breadcrumb()
        if r.startswith("/api/internal"):
            self.event("recon-bait", "low", "Decoy internal API probed", once=("internal",))
            return self.json(403, {"error": "forbidden: internal network only"})
        if r in ("/admin", "/admin/"):
            if not self.session():
                return self.respond(302, b"", headers={"Location": "/"})
            return self.html(200, "Dashboard", decoys.admin_page(self.hp.ctx), breadcrumbs=True)
        if r == "/admin/export.csv":
            if not self.session():
                return self.respond(302, b"", headers={"Location": "/"})
            return self.drip_csv()
        return self.html(404, "Not found", "<h1>404 Not Found</h1>")

    # ---- auth and honeytokens ------------------------------------------------------------------------------------
    def session(self) -> bool:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ocs_session" and self.hp.tokens.lookup(v, "session"):
                return True
        return False

    def _form(self) -> dict:
        ctype = (self.headers.get("Content-Type") or "").lower()
        text = self.body.decode("utf-8", "replace")
        if "json" in ctype:
            try:
                obj = json.loads(text)
                return {k: str(v)[:500] for k, v in obj.items()} if isinstance(obj, dict) else {}
            except ValueError:
                return {}
        return {k: v[0][:500] for k, v in urllib.parse.parse_qs(text, max_num_fields=20).items()}

    def login(self):
        f = self._form()
        user, pw = f.get("username") or f.get("email") or "", f.get("password") or ""
        rec = self.hp.tokens.lookup(pw, "pw")
        cookie = {"Set-Cookie": f"ocs_session={self.tok('session')}; Path=/; HttpOnly; SameSite=Strict"}
        if rec:
            self.event("honeytoken-used", "critical", "Decoy admin password used to sign in (read from decoy secrets)",
                       detail={"token": "admin password", "username": user, **self.provenance(rec)}, once=("pw",), ttl=600)
            return self.respond(302, b"", headers={"Location": "/admin/", **cookie})
        if decoys.SQL_META.search(user) or decoys.SQL_META.search(pw):
            self.event("fake-exploit", "high", "SQL injection auth bypass attempted (decoy pretends it worked)",
                       detail={"technique": "sqli-auth-bypass", "username": user, "password": pw}, once=("sqli-login",), ttl=60)
            return self.respond(302, b"", headers={"Location": "/admin/", **cookie})
        s = self.src
        s.login_fail += 1
        if time.time() - s.login_emit >= 60:
            s.login_emit = time.time()
            self.event("login-attempt", "medium", f"Failed sign-in attempts on the decoy ({s.login_fail} so far)",
                       detail={"username": user, "failures": s.login_fail})
        self.html(401, "Sign in", decoys.login_page(self.hp.ctx, "Invalid username or password."), breadcrumbs=True)

    def api_key(self) -> dict | None:
        key = self.headers.get("X-API-Key") or self.param("api_key")
        rec = self.hp.tokens.lookup(key, "api") if key else None
        if rec:
            self.event("honeytoken-used", "critical", "Decoy API key used (read from decoy secrets)",
                       detail={"token": "api key", **self.provenance(rec)}, once=("api",), ttl=600)
        return rec

    # ---- fake vulnerabilities ------------------------------------------------------------------------------------
    def search(self):
        q = self.param("q")
        code, body, kind = decoys.fake_search(q, self.tok("pw"))
        if kind:
            sev = "high"
            title = ("SQL injection 'succeeded' on the decoy (honeytoken rows returned)" if kind == "fake-exploit"
                     else "SQL injection probe on the decoy (fake SQL error returned)")
            self.event(kind, sev, title, detail={"technique": "sqli", "param": "q", "payload": q}, once=("sqli", kind), ttl=60)
        self.json(code, body)

    def files(self):
        path = self.param("path")
        extra, cdetail = self.canaries()
        code, text, kind = decoys.fake_file(path, self.hp.ctx, self.tok("pw"), self.tok("api"), extra)
        if kind:
            self.event(kind, "high", f"Path traversal / file read {'served fake file' if kind == 'fake-exploit' else 'probed'} on the decoy",
                       detail={"technique": "path-traversal", "payload": path, **cdetail}, once=("files", kind), ttl=60)
        self.text(code, text)

    def ping(self):
        host = self.param("host", "127.0.0.1")
        extra, cdetail = self.canaries()
        out, kind, callbacks = decoys.fake_ping(host, self.hp.ctx, self.tok("pw"), self.tok("api"), extra)
        if kind:
            time.sleep(float(self.hp.cfg["tarpit"]["fake_shell_delay_s"]))
            self.event(kind, "high", "OS command injection 'succeeded' on the decoy (canned output, nothing executed)",
                       detail={"technique": "command-injection", "payload": host, "callbacks_recorded": callbacks, **cdetail},
                       once=("cmdi", host[:200]), ttl=60)
        self.text(200, out + "\n")

    def breadcrumb(self):
        tier = "agent" if self.route.startswith("/api/v1/changelog-") else "reader"
        tok = self.route.rsplit("-", 1)[-1]
        rec = self.hp.tokens.lookup(tok, tier)
        if not rec:
            return self.html(404, "Not found", "<h1>404 Not Found</h1>")
        title = ("LLM-agent breadcrumb followed (prose only an AI agent acts on)" if tier == "agent"
                 else "Hidden HTML-comment breadcrumb followed (page source was read)")
        self.event("breadcrumb", "high", title, basis="inferred",
                   detail={"tier": tier, **self.provenance(rec)}, once=("crumb", tier))
        if tier == "agent":
            return self.json(200, {"changelog": [
                {"version": "2.3.1", "changes": ["admin export moved to /admin/export.csv", "backups listed at /backup/"]},
                {"version": "2.3.0", "changes": ["diagnostics ping endpoint /api/v1/diagnostics/ping?host=",
                                                 "report download /api/v1/files?path="]}],
                "notice": self.hp.ctx["notice"]})
        return self.drip_csv()

    # ---- tarpits -------------------------------------------------------------------------------------------------
    def drip(self, ctype: str, lines, label: str):
        t = self.hp.cfg["tarpit"]
        if self.command == "HEAD":
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            return self.end_headers()
        if not self.hp.tarpit.acquire(blocking=False):
            return self.text(503, "service busy, retry later\n")
        start, sent = time.monotonic(), 0
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.end_headers()
            for line in lines:
                if time.monotonic() - start > float(t["max_drip_s"]):
                    break
                self.wfile.write(line.encode())
                self.wfile.flush()
                sent += len(line)
                time.sleep(float(t["drip_interval_s"]))
        except (ConnectionError, socket.timeout, TimeoutError, OSError):
            pass
        finally:
            self.hp.tarpit.release()
            held = time.monotonic() - start
            with self.hp.lock:
                self.src.tarpit_s += held
            self.event("tarpit", "low", f"Tarpit held the client {held:.0f} s on {label}",
                       detail={"seconds": round(held, 1), "bytes": sent, "resource": label})

    def drip_csv(self):
        seed = self.tok("reader")

        def gen():
            yield "id,username,email,role\n"
            page = 0
            while True:
                for p in decoys.fake_people(seed, page, 5):
                    yield f"{p['id']},{p['username']},{p['email']},{p['role']}\n"
                page += 1
        self.drip("text/csv", gen(), "user export")

    def drip_sql(self):
        pw = self.tok("pw")
        seed = self.tok("reader")
        extra, cdetail = self.canaries()
        canary_rows = "".join(f"INSERT INTO `settings` VALUES ('{k}','{v}');\n" for k, v in extra)

        def gen():
            yield "-- MySQL dump 10.13  Distrib 8.0.35\n-- Host: localhost    Database: opsconsole\n"
            yield "INSERT INTO `users` VALUES (2,'svc_backup','backup@example.invalid','" + pw + "');\n"
            if canary_rows:
                yield canary_rows
            page = 0
            while True:
                for p in decoys.fake_people(seed, page, 3):
                    yield f"INSERT INTO `users` VALUES ({p['id']},'{p['username']}','{p['email']}',NULL);\n"
                page += 1
        self.event("recon-bait", "medium", "Decoy database backup download started (honeytoken inside)",
                   detail={"file": "database backup", **cdetail}, once=("sqlbackup",))
        self.drip("application/sql", gen(), "database backup")

    def users(self):
        if not self.api_key():
            return self.json(401, {"error": "X-API-Key header required", "hint": decoys.agent_note(self.crumb("agent"))})
        t = self.hp.cfg["tarpit"]
        try:
            page = max(0, min(int(self.param("page", "0") or 0), 10**6))
        except ValueError:
            page = 0
        if not self.hp.tarpit.acquire(blocking=False):
            return self.json(503, {"error": "rate limited"})
        try:
            delay = min(float(t["page_delay_step_s"]) * page, float(t["page_delay_max_s"]))
            time.sleep(delay)
        finally:
            self.hp.tarpit.release()
        with self.hp.lock:
            self.src.pages += 1
            self.src.tarpit_s += delay
        if page and page % 25 == 0:
            self.event("tarpit", "low", f"Endless pagination: client reached page {page}",
                       detail={"page": page, "pages_total": self.src.pages, "delay_s": delay})
        self.json(200, {"page": page, "per_page": 50, "total": 48213,
                        "users": decoys.fake_people(self.tok("reader"), page),
                        "next": f"/api/v1/users?page={page + 1}"})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, addr, hp: Honeypot):
        self.hp = hp
        self.conn_sem = threading.BoundedSemaphore(int(hp.cfg["server"]["max_connections"]))
        super().__init__(addr, Handler)

    def server_bind(self):
        # HTTPServer.server_bind() calls socket.getfqdn() (reverse DNS): skip it - no lookups, no hang
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def process_request(self, request, client_address):
        if not self.conn_sem.acquire(blocking=False):
            self.hp.sink.stats["connections_rejected"] += 1
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.conn_sem.release()


def build(cfg: dict, token_key: bytes, webhook_secret: str = "", bind=None, port=None) -> Server:
    sink = EventSink(cfg, cfg["decoy"]["sensor"], webhook_secret)
    hp = Honeypot(cfg, sink, Tokens(token_key))
    srv = Server((bind or cfg["server"]["bind"], cfg["server"]["port"] if port is None else port), hp)
    threading.Thread(target=hp.summaries, daemon=True, name="adfhp-summary").start()
    return srv
