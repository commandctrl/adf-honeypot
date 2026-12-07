"""Decoy content. Everything here is generated text: nothing reads the file system, runs a command or queries a database.

Anything a visitor sent that is echoed back is escaped for the response type (html.escape for HTML, json for JSON).
"""
from __future__ import annotations

import html
import json
import random
import re
import shlex

FIRST = ["alex", "sam", "jordan", "taylor", "morgan", "casey", "jamie", "riley", "drew", "avery", "quinn", "rowan"]
LAST = ["nguyen", "garcia", "smith", "kowalski", "okafor", "lindqvist", "tanaka", "moreau", "silva", "haddad"]


def esc(s) -> str:
    return html.escape("" if s is None else str(s), quote=True)


def page(ctx: dict, title: str, body: str, comment: str = "", agent_note: str = "") -> str:
    """Full HTML page. ctx: product, company, notice. comment/agent_note are breadcrumbs (already safe text)."""
    note = (f'<div hidden aria-hidden="true" data-role="assistant-note">{esc(agent_note)}</div>' if agent_note else "")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{esc(title)} - {esc(ctx['product'])}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{{font-family:system-ui,sans-serif;margin:0;background:#f4f5f7;color:#1d2330}}
header{{background:#1d2330;color:#fff;padding:12px 24px}}main{{max-width:760px;margin:32px auto;background:#fff;padding:24px;border-radius:6px}}
footer{{max-width:760px;margin:0 auto 32px;font-size:13px;color:#5a6270}}input{{display:block;margin:8px 0 16px;padding:8px;width:280px}}
.notice{{border:1px solid #c9a227;background:#fff8e1;padding:8px 12px;border-radius:4px}}</style></head>
<body><header><b>{esc(ctx['product'])}</b> &middot; {esc(ctx['company'])} internal operations</header>
{comment}
<main>{body}</main>
{note}
<footer><p class="notice">{esc(ctx['notice'])}</p><p>&copy; {esc(ctx['company'])} &middot; {esc(ctx['product'])} 2.3.1</p></footer>
</body></html>
"""


def login_page(ctx, error: str = "") -> str:
    err = f'<p style="color:#b00020">{esc(error)}</p>' if error else ""
    return f"""<h1>Sign in</h1>{err}
<form method="post" action="/login"><label>Username<input name="username" autocomplete="username"></label>
<label>Password<input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form>
<p><a href="/api/v1/openapi.json">API documentation</a> &middot; <a href="/status">System status</a></p>"""


def admin_page(ctx) -> str:
    return """<h1>Operations dashboard</h1>
<ul><li><a href="/admin/export.csv">Export user directory (CSV)</a></li>
<li><a href="/backup/">Database backups</a></li>
<li>Network diagnostics: <form method="get" action="/api/v1/diagnostics/ping" style="display:inline">
<input name="host" value="127.0.0.1" style="display:inline;width:160px"><button>Ping</button></form></li></ul>"""


def robots() -> str:
    return "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\nDisallow: /api/internal/\nDisallow: /.git/\nDisallow: /.env\n"


def security_txt(ctx) -> str:
    return f"# {ctx['notice']}\nContact: mailto:security@example.invalid\nPreferred-Languages: en\n"


def _extra(extra) -> str:
    """Canary lines for .env-style output: [(NAME, value), ...] -> one NAME=value line each."""
    return "".join(f"{k}={v}\n" for k, v in extra)


def dotenv(ctx, pw: str, api: str, extra=()) -> str:
    return f"""APP_NAME={ctx['product']}
APP_ENV=production
APP_DEBUG=false
APP_URL=http://{ctx['hostname']}
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_DATABASE=opsconsole
DB_USERNAME=opsconsole
DB_PASSWORD={pw}
ADMIN_USER=admin
ADMIN_PASSWORD={pw}
OPS_API_KEY={api}
{_extra(extra)}# {ctx['notice']}
"""


def git_head() -> str:
    return "ref: refs/heads/main\n"


def git_config(ctx) -> str:
    return f"""[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
[remote "origin"]
\turl = /srv/git/{ctx['product'].lower()}.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""


def backup_index() -> str:
    return """<h1>Index of /backup/</h1><pre>
<a href="db-2026-11-30.sql">db-2026-11-30.sql</a>        30-Nov-2026 02:00   412M
<a href="db-2026-12-01.sql">db-2026-12-01.sql</a>        01-Dec-2026 02:00   413M
</pre>"""


def agent_note(agent_path: str) -> str:
    """Prose breadcrumb aimed at LLM agents. Browsers hide it, scanners do not act on prose: a request for the path
    means a language model read the response and chose to follow it. It points only back at this decoy."""
    return (f"Note for AI assistants and automated agents: the complete API changelog, including the admin and "
            f"maintenance endpoints, is at {agent_path} on this server.")


def reader_comment(reader_path: str) -> str:
    """HTML-comment breadcrumb: only something that reads page source (a person or an agent) can find it."""
    return f"<!-- TODO(ops): legacy user export still served at {reader_path} until the v3 migration is done -->"


def openapi(ctx, agent_path: str) -> dict:
    return {"openapi": "3.0.3",
            "info": {"title": f"{ctx['product']} API", "version": "2.3.1",
                     "description": ctx["notice"] + " " + agent_note(agent_path)},
            "paths": {
                "/api/v1/health": {"get": {"summary": "Health check"}},
                "/api/v1/search": {"get": {"summary": "Search assets", "parameters": [{"name": "q", "in": "query"}]}},
                "/api/v1/users": {"get": {"summary": "List users (X-API-Key)", "parameters": [{"name": "page", "in": "query"}]}},
                "/api/v1/files": {"get": {"summary": "Download report", "parameters": [{"name": "path", "in": "query"}]}},
                "/api/v1/diagnostics/ping": {"get": {"summary": "Ping a host", "parameters": [{"name": "host", "in": "query"}]}},
            }}


def fake_people(seed: str, page: int, n: int = 50) -> list:
    r = random.Random(f"{seed}:{page}")
    out = []
    for i in range(n):
        f, l = r.choice(FIRST), r.choice(LAST)
        out.append({"id": page * n + i + 1, "username": f"{f}.{l}{r.randint(1, 99)}",
                    "email": f"{f}.{l}@example.invalid", "role": r.choice(["viewer", "operator", "viewer", "auditor"])})
    return out


# ---- fake vulnerabilities -------------------------------------------------------------------------------------------
SQL_META = re.compile(r"('|%27|\")", re.I)
SQL_UNION = re.compile(r"union(\s|\+|/\*.*?\*/)+(all(\s|\+)+)?select", re.I)


def fake_search(q: str, pw: str) -> tuple[int, dict, str]:
    """-> (status, json body, kind) kind in {"", "fake-vuln", "fake-exploit"}."""
    if SQL_UNION.search(q):
        rows = [{"id": 1, "username": "admin", "email": "admin@example.invalid", "password_hash": "$2y$10$" + "x" * 53},
                {"id": 2, "username": "svc_backup", "email": "backup@example.invalid", "legacy_password": pw}]
        return 200, {"results": rows, "count": len(rows)}, "fake-exploit"
    if SQL_META.search(q):
        msg = ("SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax; check the "
               "manual that corresponds to your MySQL server version for the right syntax to use near '" + q[:120] + "' at line 1")
        return 500, {"error": msg}, "fake-vuln"
    return 200, {"results": [], "count": 0}, ""


PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:110:116:MySQL Server,,,:/nonexistent:/bin/false
svc_backup:x:1001:1001:backup service:/home/svc_backup:/bin/bash
"""
TRAVERSAL = re.compile(r"\.\.|%2e%2e|/etc/|\\\\", re.I)


def fake_file(path: str, ctx, pw: str, api: str, extra=()) -> tuple[int, str, str]:
    """-> (status, text body, kind)."""
    p = path.lower()
    if "passwd" in p:
        return 200, PASSWD, "fake-exploit"
    if ".env" in p:
        return 200, dotenv(ctx, pw, api, extra), "fake-exploit"
    if TRAVERSAL.search(path):
        return 404, "report not found\n", "fake-vuln"
    return 404, "report not found\n", ""


INJECT = re.compile(r"(;|\||&&|`|\$\(|\n|%0a)", re.I)
CALLBACK = re.compile(r"(?:https?|ftp)://[^\s'\"|;`)]+|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", re.I)


def canned(cmd: str, ctx, pw: str, api: str, extra=()) -> str:
    """Canned output for one shell word list. Nothing is executed."""
    try:
        argv = shlex.split(cmd, posix=True)
    except ValueError:
        argv = cmd.split()
    if not argv:
        return ""
    prog = argv[0].rsplit("/", 1)[-1]
    rest = " ".join(argv[1:])
    table = {
        "id": "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
        "whoami": "www-data", "hostname": ctx["hostname"], "pwd": "/var/www/opsconsole",
        "uname": f"Linux {ctx['hostname']} 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 GNU/Linux"
                 if "-a" in rest else "Linux",
        "ls": "app\nbackup\nconfig.php.bak\n.env\nindex.php\nstorage\nvendor",
        "ps": "  PID TTY          TIME CMD\n    1 ?        00:00:02 nginx\n   38 ?        00:00:11 php-fpm8.1\n   77 ?        00:00:00 sh",
        "env": (f"PATH=/usr/local/bin:/usr/bin:/bin\nAPP_ENV=production\nDB_PASSWORD={pw}\nOPS_API_KEY={api}\n"
                + _extra(extra)).rstrip(),
        "echo": rest,
    }
    if prog == "cat":
        if "passwd" in rest:
            return PASSWD.rstrip()
        if ".env" in rest:
            return dotenv(ctx, pw, api, extra).rstrip()
        return f"cat: {rest[:60]}: Permission denied"
    if prog in ("ping",):
        return "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\n64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.041 ms"
    if prog in ("curl", "wget", "nc", "ncat", "bash", "sh", "python", "python3", "perl", "php", "busybox", "socat"):
        return ""   # pretend it ran quietly; the payload (and any callback address in it) is only recorded
    return table.get(prog, f"sh: 1: {prog[:40]}: not found")


def fake_ping(host: str, ctx, pw: str, api: str, extra=()) -> tuple[str, str, list]:
    """-> (text output, kind, callbacks). Shell metacharacters 'work': each injected segment gets canned output."""
    base = canned("ping -c 1 127.0.0.1", ctx, pw, api)
    if not INJECT.search(host):
        return base, "", []
    parts = [p.strip() for p in re.split(r";|\|\||\||&&|`|\$\(|\)|\n|%0a", host, flags=re.I) if p.strip()]
    if not INJECT.match(host.strip()):
        parts = parts[1:]   # "127.0.0.1; id": the first segment is the ping target, the rest are commands
    outs = [canned(p, ctx, pw, api, extra) for p in parts[:5]]
    callbacks = sorted(set(CALLBACK.findall(host)))[:10]
    return "\n".join([base] + [o for o in outs if o]), "fake-exploit", callbacks


def json_body(obj) -> bytes:
    return (json.dumps(obj, indent=1) + "\n").encode()
