"""`adfhp egress-check`: prove the decoy's network namespace can reach nothing.

The decoy itself never opens outbound connections (except an optional event webhook), but if the stdlib server ever
had a bug, isolation is what keeps a compromised decoy from becoming a foothold. Run this INSIDE the decoy's network
namespace (e.g. `docker compose exec decoy python -E -s -m adfhp egress-check --target 10.0.0.5:22`) after applying
deploy/egress-deny.sh. Exit 0 only if every target is blocked.

Default targets are your own environment, never third-party internet hosts: the default gateway (ports 22, 53, 80,
443), the cloud instance-metadata address, and a DNS lookup through the configured resolver. Add production hosts
the decoy must not reach with --target host:port.
"""
from __future__ import annotations

import socket
import struct


def default_gateway() -> str | None:
    try:
        with open("/proc/net/route", encoding="ascii") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) > 2 and parts[1] == "00000000" and int(parts[3], 16) & 2:
                    return socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
    except (OSError, ValueError):
        return None
    return None


def tcp_reachable(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def dns_works(name: str, timeout: float) -> bool:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        socket.getaddrinfo(name, 80)
        return True
    except OSError:
        return False
    finally:
        socket.setdefaulttimeout(old)


def check(targets=(), timeout: float = 3.0, defaults: bool = True, dns_name: str = "example.com") -> list:
    """-> [(description, reachable: bool)]"""
    plan = []
    if defaults:
        gw = default_gateway()
        if gw:
            plan += [(gw, p) for p in (22, 53, 80, 443)]
        plan.append(("169.254.169.254", 80))
    for t in targets:
        host, _, port = t.rpartition(":")
        plan.append((host.strip("[]"), int(port)))
    out = [(f"tcp {h}:{p}", tcp_reachable(h, p, timeout)) for h, p in plan]
    if defaults:
        out.append((f"dns {dns_name}", dns_works(dns_name, timeout)))
    return out
