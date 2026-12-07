"""TOML config with defaults. Secrets come from the environment, never from the file:
  ADFHP_TOKEN_SECRET    key for per-visitor tokens (honeytokens, breadcrumbs). Unset = random per start (tokens then
                        stop matching after a restart, which loses token-transfer links across restarts).
  ADFHP_WEBHOOK_SECRET  optional HMAC key for the event webhook.
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import tomllib

ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{1,60}$")

DEFAULT_NOTICE = ("NOTICE: this system is a monitored honeypot operated for security research and defence. "
                  "All activity is recorded and may be reported.")

DEFAULTS = {
    # server_header "auto" picks a plausible banner per deployment (persona_seed); jitter_ms adds a random delay
    # [min, max] to every response; trusted_proxies: only for these peers is X-Forwarded-For believed
    "server": {"bind": "127.0.0.1", "port": 8080, "max_connections": 64, "socket_timeout_s": 20.0,
               "max_body_bytes": 65536, "server_header": "nginx/1.18.0 (Ubuntu)", "jitter_ms": [0, 0],
               "trusted_proxies": []},
    # persona_seed varies page skeleton (and server_header "auto") per deployment; default derives from sensor
    "decoy": {"sensor": "decoy-1", "product": "OpsConsole", "company": "Example Corp", "hostname": "ops-console-01",
              "persona_seed": None},
    # header = false drops only the X-Honeypot-Notice header; the page notice and security.txt always stay
    "notice": {"text": DEFAULT_NOTICE, "header": True},
    "tarpit": {"max_sessions": 16, "drip_interval_s": 2.0, "max_drip_s": 300.0, "page_delay_step_s": 0.5,
               "page_delay_max_s": 8.0, "fake_shell_delay_s": 1.5},
    # canaries: decoy credentials meant to be caught when used against OTHER systems (see tokens.py, canary-rules);
    # callback: per-visitor URL / hostname on the operator's own listener (`adfhp listener`)
    "canary": {"pool_size": 256, "external": [], "callback": {"http_base": "", "dns_zone": ""}},
    # ssh: a banner-only listener (no authentication, no shell): records the client's version string
    "ssh": {"port": 0, "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "max_sessions": 32},
    # token_store: issued honeytokens, reloaded on start ("" = tokens.jsonl next to the events file)
    "events": {"path": "/var/lib/adf-honeypot/events.jsonl", "max_bytes": 50 * 1024 * 1024, "keep": 3,
               "per_source_per_minute": 120, "summary_every_s": 300.0, "token_store": "",
               "webhook_url": "", "webhook_allow_http": False, "webhook_timeout_s": 5.0},
}
_ZONE = re.compile(r"^(?=.{1,200}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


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
    if not isinstance(cfg["notice"]["header"], bool):
        raise ConfigError("[notice] header must be true or false")
    j = cfg["server"]["jitter_ms"]
    if not (isinstance(j, list) and len(j) == 2 and all(isinstance(x, int) and 0 <= x <= 5000 for x in j) and j[0] <= j[1]):
        raise ConfigError("[server] jitter_ms must be [min, max] milliseconds, 0-5000")
    for net in cfg["server"]["trusted_proxies"]:
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError:
            raise ConfigError(f"[server] trusted_proxies: not a network: {net!r}") from None
    cb = {"http_base": "", "dns_zone": "", **(cfg["canary"].get("callback") or {})}
    cfg["canary"]["callback"] = cb
    if cb["http_base"] and not re.match(r"^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$", cb["http_base"]):
        raise ConfigError("[canary.callback] http_base must be an http(s) URL on YOUR listener, e.g. https://cb.example.org/c")
    if cb["dns_zone"] and not _ZONE.match(cb["dns_zone"].lower()):
        raise ConfigError("[canary.callback] dns_zone must be a DNS zone delegated to YOUR listener, e.g. cb.example.org")
    sp = cfg["ssh"]["port"]
    if not isinstance(sp, int) or not 0 <= sp <= 65535:
        raise ConfigError("[ssh] port must be 0-65535 (0 = off)")
    if not str(cfg["ssh"]["banner"]).startswith("SSH-2.0-") or len(cfg["ssh"]["banner"]) > 200:
        raise ConfigError("[ssh] banner must start with SSH-2.0- (RFC 4253)")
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
