"""TOML config with defaults. Secrets come from the environment, never from the file:
  ADFHP_TOKEN_SECRET    key for per-visitor tokens (honeytokens, breadcrumbs). Unset = random per start (tokens then
                        stop matching after a restart, which loses token-transfer links across restarts).
  ADFHP_WEBHOOK_SECRET  optional HMAC key for the event webhook.
"""
from __future__ import annotations

import os
import re
import secrets
import tomllib

ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,60}$")

DEFAULT_NOTICE = ("NOTICE: this system is a monitored honeypot operated for security research and defence. "
                  "All activity is recorded and may be reported.")

DEFAULTS = {
    "server": {"bind": "127.0.0.1", "port": 8080, "max_connections": 64, "socket_timeout_s": 20.0,
               "max_body_bytes": 65536, "server_header": "nginx/1.18.0 (Ubuntu)"},
    "decoy": {"sensor": "decoy-1", "product": "OpsConsole", "company": "Example Corp", "hostname": "ops-console-01"},
    "notice": {"text": DEFAULT_NOTICE},
    "tarpit": {"max_sessions": 16, "drip_interval_s": 2.0, "max_drip_s": 300.0, "page_delay_step_s": 0.5,
               "page_delay_max_s": 8.0, "fake_shell_delay_s": 1.5},
    # canaries: decoy credentials meant to be caught when used against OTHER systems (see tokens.py, canary-rules)
    "canary": {"pool_size": 256, "external": []},
    "events": {"path": "/var/lib/adf-honeypot/events.jsonl", "max_bytes": 50 * 1024 * 1024, "keep": 3,
               "per_source_per_minute": 120, "summary_every_s": 300.0,
               "webhook_url": "", "webhook_allow_http": False, "webhook_timeout_s": 5.0},
}


class ConfigError(Exception):
    pass


def normalize(cfg: dict) -> dict:
    for section, values in DEFAULTS.items():
        merged = dict(values)
        merged.update(cfg.get(section, {}))
        cfg[section] = merged
    text = str(cfg["notice"].get("text") or "")
    # the honest notice is a design requirement, not an option: it can be reworded, not removed or hollowed out
    if "honeypot" not in text.lower() or len(text) < 40:
        raise ConfigError("[notice] text must say plainly that this is a honeypot (>= 40 chars, contains 'honeypot')")
    if "\n" in text or "\r" in text:
        raise ConfigError("[notice] text must be a single line (it is sent as an HTTP header)")
    port = cfg["server"]["port"]
    if not isinstance(port, int) or not 0 <= port <= 65535:
        raise ConfigError("[server] port must be 0-65535")
    pool = cfg["canary"]["pool_size"]
    if not isinstance(pool, int) or not 0 <= pool <= 4096:
        raise ConfigError("[canary] pool_size must be 0-4096 (0 disables canaries)")
    ext = cfg["canary"]["external"]
    if not isinstance(ext, list):
        raise ConfigError("[[canary.external]] must be a list of tables")
    for c in ext:
        # operator-supplied canaries (e.g. a canary-service AWS key): planted verbatim in the decoy's .env
        if not (isinstance(c, dict) and ENV_NAME.match(str(c.get("env", ""))) and isinstance(c.get("value"), str)
                and c["value"] and len(c["value"]) <= 500 and not set(c["value"]) & {"\n", "\r", "\x00"}):
            raise ConfigError("each [[canary.external]] needs env = \"NAME_LIKE_THIS\" and a one-line value (<= 500 chars)")
        c.setdefault("name", c["env"])
    return cfg


def load(path: str | None) -> dict:
    if not path:
        return normalize({})
    with open(path, "rb") as f:
        return normalize(tomllib.load(f))


def loads(text: str) -> dict:
    return normalize(tomllib.loads(text))


def token_secret(env=None) -> tuple[bytes, bool]:
    """-> (key, from_env). Without ADFHP_TOKEN_SECRET a random key is used for this process only."""
    env = os.environ if env is None else env
    s = env.get("ADFHP_TOKEN_SECRET", "")
    return (s.encode(), True) if s else (secrets.token_bytes(32), False)
