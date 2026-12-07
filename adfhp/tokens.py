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
import threading
from collections import OrderedDict

KINDS = ("pw", "api", "session", "reader", "agent")
CANARY_KINDS = ("pw", "token")
CANARY_USER = "svc_reports"


class Tokens:
    def __init__(self, secret: bytes, max_entries: int = 50000):
        self.secret = secret
        self.max_entries = max_entries
        self.issued: OrderedDict = OrderedDict()   # token -> {"kind", "ip", "utc"}
        self.lock = threading.Lock()

    def _raw(self, kind: str, ip: str) -> str:
        return hmac.new(self.secret, f"{kind}|{ip}".encode(), hashlib.sha256).hexdigest()

    def issue(self, kind: str, ip: str, utc: str) -> str:
        if kind not in KINDS:
            raise ValueError(kind)
        h = self._raw(kind, ip)
        tok = {"pw": "Ops!" + h[:10], "api": "ocs_live_" + h[:24], "session": h[:32],
               "reader": h[:12], "agent": h[:12]}[kind]
        with self.lock:
            if tok not in self.issued:
                self.issued[tok] = {"kind": kind, "ip": ip, "utc": utc}
                while len(self.issued) > self.max_entries:
                    self.issued.popitem(last=False)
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
