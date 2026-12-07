"""Per-visitor tokens.

Every secret-looking value the decoy hands out (admin password, API key, session, breadcrumb paths) is derived from
HMAC(secret, kind|visitor-ip). That makes it unique to the visitor who received it, so when it comes back we know
who leaked it to whom: same IP = the visitor used what it read; different IP = the loot moved to other infrastructure
(token transfer). Tokens are never valid anywhere except on this decoy.

Canaries are the exception that leaves the decoy on purpose: credentials planted for use against OTHER systems. They
come from a fixed pool (slot = HMAC(secret, visitor-ip) mod pool size) so that Suricata rules can be generated for every
value in advance (`adfhp canary-rules`). A canary seen in traffic to a real asset means the intruder read the decoy
and is now moving laterally; the slot says which visitor read it. Values are alphanumeric so URL/JSON encoding never
changes them on the wire.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from collections import OrderedDict

KINDS = ("pw", "api", "session", "reader", "agent", "callback", "cloud")
CANARY_KINDS = ("pw", "token")
CANARY_USER = "svc_reports"
NL = chr(10)


class Tokens:
    """Issued-token registry. With a store path every first issuance is appended to a JSONL file (mode 0600) and
    reloaded on start, so a honeytoken that comes back after a restart still has its provenance; the callback
    listener reads the same file. The file is compacted to the newest max_entries when it grows past twice that."""

    def __init__(self, secret: bytes, max_entries: int = 50000, store: str | None = None):
        self.secret = secret
        self.max_entries = max_entries
        self.issued: OrderedDict = OrderedDict()   # token -> {"kind", "ip", "utc"}
        self.lock = threading.Lock()
        self.store = store
        self._lines = 0
        self._store_pos = 0
        if store:
            self.reload()

    # ---- persistence ----------------------------------------------------------------------------------------
    def reload(self) -> int:
        """Read records appended to the store since the last call (the listener calls this periodically)."""
        if not self.store or not os.path.exists(self.store):
            return 0
        n = 0
        with open(self.store, "rb") as f:
            if os.fstat(f.fileno()).st_size < self._store_pos:
                self._store_pos = 0                       # compacted by the decoy: read it again
            f.seek(self._store_pos)
            for line in f:
                if not line.endswith(NL.encode()):
                    break
                self._store_pos += len(line)
                try:
                    r = json.loads(line)
                    tok, rec = r["tok"], {"kind": r["kind"], "ip": r["ip"], "utc": r["utc"]}
                except (ValueError, KeyError, TypeError):
                    continue
                with self.lock:
                    self.issued.setdefault(tok, rec)
                    while len(self.issued) > self.max_entries:
                        self.issued.popitem(last=False)
                self._lines += 1
                n += 1
        return n

    def _persist(self, tok: str, rec: dict) -> None:
        line = json.dumps({"tok": tok, **rec}, separators=(",", ":")) + NL
        fd = os.open(self.store, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line)
        self._lines += 1
        if self._lines > 2 * self.max_entries:
            tmp = self.store + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                for t, r in self.issued.items():
                    f.write(json.dumps({"tok": t, **r}, separators=(",", ":")) + NL)
            os.replace(tmp, self.store)
            self._lines = len(self.issued)

    def _raw(self, kind: str, ip: str) -> str:
        return hmac.new(self.secret, f"{kind}|{ip}".encode(), hashlib.sha256).hexdigest()

    def issue(self, kind: str, ip: str, utc: str) -> str:
        if kind not in KINDS:
            raise ValueError(kind)
        h = self._raw(kind, ip)
        tok = {"pw": "Ops!" + h[:10], "api": "ocs_live_" + h[:24], "session": h[:32],
               "reader": h[:12], "agent": h[:12], "callback": "cb" + h[:16], "cloud": h[:40]}[kind]
        new = False
        with self.lock:
            if tok not in self.issued:
                new = True
                self.issued[tok] = rec = {"kind": kind, "ip": ip, "utc": utc}
                while len(self.issued) > self.max_entries:
                    self.issued.popitem(last=False)
                if self.store:
                    self._persist(tok, rec)
        return tok

    # ---- canaries (pool values, for use against other systems) --------------------------------------------------
    def canary_slot(self, ip: str, pool: int) -> int:
        return int(self._raw("canary-slot", ip)[:8], 16) % pool

    def canary_value(self, kind: str, slot: int) -> str:
        if kind not in CANARY_KINDS:
            raise ValueError(kind)
        h = hmac.new(self.secret, f"canary|{kind}|{slot}".encode(), hashlib.sha256).hexdigest()
        return ("Rpt" + h[:16]) if kind == "pw" else ("ict" + h[:32])

    def canary(self, ip: str, pool: int) -> dict | None:
        """The canary set this visitor receives, or None when canaries are disabled (pool 0)."""
        if pool <= 0:
            return None
        slot = self.canary_slot(ip, pool)
        return {"slot": slot, "user": CANARY_USER, "pw": self.canary_value("pw", slot),
                "token": self.canary_value("token", slot)}

    def lookup(self, tok: str, kind: str | None = None):
        """-> issuance record or None. Constant-time is not needed: these are decoy values, not real secrets."""
        with self.lock:
            rec = self.issued.get(tok)
        if rec and (kind is None or rec["kind"] == kind):
            return dict(rec)
        return None
