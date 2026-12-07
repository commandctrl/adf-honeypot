"""Extra decoy listeners beside the web decoy.

SSHBanner: a banner-only SSH listener. It sends an OpenSSH identification string, reads the client's own
identification line (RFC 4253: "SSH-2.0-<software>", e.g. libssh2, paramiko, OpenSSH, Go) and closes. There is no key
exchange, no authentication and no shell; nothing the client sends is interpreted beyond recording that one line.
"""
from __future__ import annotations

import socket
import threading

from .events import clip


class SSHBanner(threading.Thread):
    def __init__(self, cfg: dict, sink, bind: str):
        super().__init__(daemon=True, name="adfhp-ssh")
        s = cfg["ssh"]
        self.sink, self.banner = sink, str(s["banner"]).strip() + "\r\n"
        self.slots = threading.BoundedSemaphore(int(s["max_sessions"]))
        self.timeout = float(cfg["server"]["socket_timeout_s"])
        self.seen: dict = {}
        self.sock = socket.socket(socket.AF_INET6 if ":" in bind else socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind, int(s["port"])))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.stopped = False

    def stop(self):
        self.stopped = True
        try:
            self.sock.close()
        except OSError:
            pass

    def run(self):
        while not self.stopped:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                return
            if not self.slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._session, args=(conn, addr), daemon=True).start()

    def _session(self, conn, addr):
        client = ""
        try:
            conn.settimeout(min(self.timeout, 10.0))
            conn.sendall(self.banner.encode())
            data = b""
            while b"\n" not in data and len(data) < 255:
                chunk = conn.recv(255 - len(data))
                if not chunk:
                    break
                data += chunk
            client = data.split(b"\n", 1)[0].rstrip(b"\r").decode("latin-1", "replace")
        except OSError:
            pass
        finally:
            conn.close()
            self.slots.release()
        ip = addr[0]
        first = ip not in self.seen
        self.seen[ip] = self.seen.get(ip, 0) + 1
        if len(self.seen) > 50000:
            self.seen.clear()
        if first or client:
            self.sink.emit("ssh-banner", "low", f"SSH client identified itself to the decoy: {clip(client, 60) or '(nothing)'}",
                           ip, addr[1], detail={"client_version": clip(client, 255), "connections": self.seen.get(ip, 1)},
                           decoy_port=self.port, service="ssh")
