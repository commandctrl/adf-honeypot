"""Event output: adfhp.event/v1 JSON lines (ADF reads this file) and an optional HMAC-signed webhook.

Everything a visitor sends is attacker-controlled. It is stored only through clip() (bounded, no control/bidi
characters) and nothing in an event is ever fetched, resolved or executed - callback URLs are recorded as text.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import queue
import re
import threading
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone

from . import SCHEMA, USER_AGENT

log = logging.getLogger("adfhp")
SEVERITIES = ("info", "low", "medium", "high", "critical")
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩﻿]")


def utc_iso(t: float | None = None) -> str:
    dt = datetime.fromtimestamp(time.time() if t is None else t, timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def clip(value, n: int = 200) -> str:
    s = _UNSAFE.sub("?", "" if value is None else str(value))
    return s if len(s) <= n else s[: n - 1] + "…"


def clean(obj, depth: int = 0):
    """Bounded, JSON-safe copy of an event detail value."""
    if depth > 3:
        return None
    if isinstance(obj, (bool, int, float)) or obj is None:
        return obj
    if isinstance(obj, str):
        return clip(obj, 400)
    if isinstance(obj, (list, tuple)):
        return [clean(x, depth + 1) for x in list(obj)[:20]]
    if isinstance(obj, dict):
        return {clip(k, 40): clean(v, depth + 1) for k, v in list(obj.items())[:30]}
    return clip(obj, 100)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class EventSink:
    def __init__(self, cfg: dict, sensor: str, webhook_secret: str = ""):
        e = cfg["events"]
        self.sensor = sensor
        self.path = e["path"]
        self.max_bytes, self.keep = int(e["max_bytes"]), int(e["keep"])
        self.per_min = int(e["per_source_per_minute"])
        self.lock = threading.Lock()
        self.window: dict = defaultdict(lambda: [0.0, 0, 0])   # ip -> [window start, count, dropped]
        self.stats = defaultdict(int)
        d = os.path.dirname(self.path)
        if d:
            os.makedirs(d, exist_ok=True)
        self.url = e.get("webhook_url") or ""
        if self.url and not (self.url.startswith("https://") or (e.get("webhook_allow_http") and self.url.startswith("http://"))):
            raise ValueError("events.webhook_url must be https:// (or set webhook_allow_http for a loopback test)")
        self.secret = webhook_secret.encode()
        self.timeout = float(e["webhook_timeout_s"])
        self.q: queue.Queue = queue.Queue(maxsize=1000)
        if self.url:
            threading.Thread(target=self._sender, daemon=True, name="adfhp-webhook").start()

    # ---- emit ----------------------------------------------------------------------------------------------------
    def emit(self, kind: str, severity: str, title: str, src_ip: str, src_port=None, http=None, detail=None,
             basis: str = "measured", decoy_port=None, force: bool = False) -> dict | None:
        now = time.time()
        if not force and not self._allow(src_ip, now):
            return None
        ev = {"schema": SCHEMA, "utc": utc_iso(now), "sensor": self.sensor, "kind": clip(kind, 40),
              "severity": severity if severity in SEVERITIES else "medium", "basis": "inferred" if basis == "inferred" else "measured",
              "title": clip(title, 160), "src": {"ip": clip(src_ip, 45), "port": src_port if isinstance(src_port, int) else None},
              "decoy": {"port": decoy_port if isinstance(decoy_port, int) else None},
              "http": clean(http or {}), "detail": clean(detail or {})}
        line = json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self.lock:
            self._rotate_if_needed(len(line))
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(line)
            self.stats[kind] += 1
        if self.url:
            try:
                self.q.put_nowait(line.encode())
            except queue.Full:
                self.stats["webhook_dropped"] += 1
        return ev

    def _allow(self, ip: str, now: float) -> bool:
        with self.lock:
            w = self.window[ip]
            if now - w[0] >= 60:
                if w[2]:   # report what the cap swallowed in the last window
                    self.stats["rate_limited"] += w[2]
                w[0], w[1], w[2] = now, 0, 0
            if w[1] >= self.per_min:
                w[2] += 1
                return False
            w[1] += 1
            if len(self.window) > 100000:   # bound memory under a source-address flood
                self.window.clear()
            return True

    def _rotate_if_needed(self, incoming: int) -> None:
        try:
            size = os.path.getsize(self.path)
        except OSError:
            return
        if size + incoming <= self.max_bytes:
            return
        for i in range(self.keep - 1, 0, -1):
            src = f"{self.path}.{i}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i + 1}")
        os.replace(self.path, f"{self.path}.1")

    # ---- webhook -------------------------------------------------------------------------------------------------
    def _sender(self):
        opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
        while True:
            body = self.q.get()
            ts = str(int(time.time()))
            hdrs = {"Content-Type": "application/json", "User-Agent": USER_AGENT, "X-ADFHP-Timestamp": ts}
            if self.secret:
                hdrs["X-ADFHP-Signature"] = "sha256=" + hmac.new(self.secret, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            try:
                with opener.open(urllib.request.Request(self.url, data=body, headers=hdrs, method="POST"), timeout=self.timeout):
                    pass
                self.stats["webhook_sent"] += 1
            except Exception as e:  # noqa: BLE001 - never let delivery problems touch the decoy
                self.stats["webhook_failed"] += 1
                log.warning("webhook delivery failed: %s", type(e).__name__)
