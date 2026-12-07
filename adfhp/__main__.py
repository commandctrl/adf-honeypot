"""adf-honeypot command line.

  adfhp run          [-c CONFIG] [--bind ADDR] [--port N]   serve the decoy (foreground; SIGTERM stops it)
  adfhp check-config [-c CONFIG]                            validate and print the effective config (no secrets)
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sys
import threading

from . import __version__
from .config import ConfigError, load, token_secret
from .server import build


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="adfhp", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "check-config"):
        p = sub.add_parser(name)
        p.add_argument("-c", "--config")
        if name == "run":
            p.add_argument("--bind")
            p.add_argument("--port", type=int)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, stream=sys.stderr, format="%(levelname)s adfhp: %(message)s")
    try:
        cfg = load(args.config)
    except (ConfigError, OSError, ValueError) as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    key, from_env = token_secret()
    if args.cmd == "check-config":
        print(json.dumps({"version": __version__, **{k: v for k, v in cfg.items()},
                          "token_secret": "set" if from_env else "unset (random per start)",
                          "webhook_secret": "set" if os.environ.get("ADFHP_WEBHOOK_SECRET") else "unset"}, indent=1))
        return 0
    srv = build(cfg, key, os.environ.get("ADFHP_WEBHOOK_SECRET", ""), args.bind, args.port)
    if not from_env:
        logging.warning("ADFHP_TOKEN_SECRET unset: tokens are random for this run (no token links across restarts)")
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown, daemon=True).start())
    host, port = srv.server_address[:2]
    logging.info("decoy '%s' listening on %s:%s, events -> %s", cfg["decoy"]["sensor"], host, port, cfg["events"]["path"])
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.hp.stop.set()
        srv.hp.flush_summaries()
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
