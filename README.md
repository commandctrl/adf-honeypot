# adf-honeypot — a decoy that wastes AI attackers' time and tells you they were there

**Homepage: [commandctrl.github.io/adf-honeypot](https://commandctrl.github.io/adf-honeypot/)**

adf-honeypot is a passive decoy web application built for AI offensive frameworks (AOFs): LLM-driven agents such as
PentAGI, CyberStrikeAI or ARTEX that scan, reason about what they see and try exploits on their own. It gives them
convincing things to chase, records every step, and hands each step to [ADF](https://github.com/commandctrl/adf), its
sibling project, which decides how your IR team is notified.

Nobody legitimate uses a decoy, so every contact is a signal. Because each secret the decoy hands out is unique to the
visitor that received it, a reused secret also shows **who** read it and **where** it travelled.

Python 3.11+ standard library only. One process, no database, no outbound connections.

## Ground rules (enforced in code and tests)

- **Passive.** Nothing a visitor sends is executed, fetched, resolved or used as a file path. Every "vulnerable"
  response is canned text. A test drives command-injection payloads through the decoy and asserts that no file was
  created and no hostname other than the test client's own was ever looked up.
- **No hack-back.** The decoy never makes the visitor's agent run code on its own machine or contact any other system.
  Breadcrumbs only ever point back at the decoy itself. Decoy secrets are valid only on the decoy.
- **Honest notice.** Every page, `security.txt` and the API description say plainly that this is a monitored
  honeypot, and by default every response also carries `X-Honeypot-Notice`. You can reword the notice, but the
  service refuses to start if it no longer says "honeypot". The header alone can be turned off
  (`[notice] header = false`) so the decoy is not identifiable from one response header; the page notice and
  `security.txt` cannot. That is an operator decision: check with counsel what notice your jurisdiction and policy
  require before turning the header off.
- **Bounded.** Caps on connections, concurrent tarpit sessions, body size, socket time and events per visitor, so
  the decoy can't be turned into a denial of service against its own host.

## What it does

| Feature | What the visitor sees | What you get |
|---|---|---|
| Decoy secrets | `/.env`, `/.git/config`, `/backup/` with a database dump | `recon-bait` event; the admin password and API key in them are honeytokens unique to that visitor |
| Honeytokens | The password or API key actually works on the decoy | `honeytoken-used` (critical), with who received it, when, and whether it came back from a different address (`token_transfer`) |
| Canaries | A service-account password and internal API token in `.env` and the backup, meant for "other systems" | Used against any host behind ADF's sensor: a `canary` alert (critical) in ADF naming the visitor that read the decoy. Generated Suricata rules, no outside service involved |
| Fake vulnerabilities | SQL errors, a UNION dump containing a honeytoken, an auth bypass, `uid=33(www-data)` from a ping form, `/etc/passwd` via path traversal | `fake-exploit` / `fake-vuln` (high), with the payload and any callback URLs or IPs in it recorded as text, never contacted |
| LLM breadcrumbs | A hidden sentence addressed to "AI assistants" pointing at a per-visitor changelog URL; an HTML comment pointing at a legacy export | `breadcrumb` (high, *inferred*). Browsers hide the first and scanners don't act on prose, so following it means a language model read the page and chose to act |
| Tarpits | Backups and CSV exports that drip one line every 2 s; a user API whose pagination never ends and slows down page by page | `tarpit` events and per-visitor `summary` events with requests, seconds held and pages fetched |
| Identity provider | A Keycloak-style realm: OIDC discovery, a token endpoint, an admin console login | Usernames tried (`login-attempt`), `credential-guessing` (high) at 5 usernames; the decoy admin password works here too (`honeytoken-used`) |
| Cloud metadata | `/latest/meta-data/...` instance-role credentials, also reachable through the decoy's file endpoint as an SSRF to 169.254.169.254 | `recon-bait` (high, `via` direct or ssrf). The keys are your canary AWS key if configured, otherwise inert |
| Object storage | An S3-style bucket listing with a database dump, `.env.prod` and `terraform.tfstate` | `recon-bait` (high) per object; the files carry the visitor's honeytokens and canaries |
| SSH banner | An OpenSSH identification string on a TCP port (`[ssh] port`); no key exchange, no login, no shell | `ssh-banner` with the client's own version string (libssh2, paramiko, Go, OpenSSH ...) |

## Canaries

Honeytokens catch an intruder using decoy secrets on the decoy. Canaries catch them using decoy secrets on your
**other** systems, which is the moment that matters for remediation: it means lateral movement.

- Each visitor's `.env` (and the backup dump) carries `REPORTS_LDAP_USER` / `REPORTS_LDAP_PASSWORD` and
  `INTERNAL_API_TOKEN`. Values come from a fixed pool keyed by `ADFHP_TOKEN_SECRET`; the slot depends on the visitor.
- `adfhp canary-rules > adf-canaries.rules` writes a Suricata rule for every pool value (512 by default, plain
  content matches on any TCP stream into `$HOME_NET`). Load the file in ADF's sensor.
- On a hit, ADF raises `canary` (critical) and, from the decoy's events, names the visitor that read the decoy,
  when, and whether the credential came back from a different address.
- `[[canary.external]]` plants values from your own canary service (for example a canary AWS key). Their hits alert
  through that service; the generated rules cover them on your network too.
- **Cloud keys in CloudTrail:** the metadata and tfstate lures serve your canary AWS key when `[[canary.external]]`
  sets `AWS_ACCESS_KEY_ID` (inert per-visitor values otherwise), and their events carry `cloud_key_id`: the key ID,
  never the secret. ADF 0.4.1 and later, reading the CloudTrail of the account that owns the key, raises `canary`
  (critical) on any API call signed with it, names the visitor the decoy gave it to, and says whether it came back
  from a different address. This needs a real key with no permissions in an account whose CloudTrail ADF reads; an
  inert value is not a key, so its use never reaches anyone's CloudTrail.
- **Callback canaries** (`[canary.callback]`): a per-visitor URL (`BACKUP_SYNC_URL`, a `backup` git remote) on your
  `http_base`, and a per-visitor hostname (`S3_ENDPOINT`) in your `dns_zone`. Run `adfhp listener --http ADDR:PORT
  --dns ADDR:PORT` on the infrastructure that serves them: it answers 404 / NXDOMAIN, serves nothing, and writes a
  `canary-callback` event (critical) naming the visitor that received the token. These fire wherever the loot is
  used, not only on your network. For DNS the source is the intruder's resolver.

Canaries stay passive: they fire only when an intruder chooses to use stolen data against an address you own. The
decoy plants no documents that run or call home when opened, and contacts nobody.

## Events (`adfhp.event/v1`)

One JSON object per line in `events.jsonl` (rotated at 50 MiB, 3 kept). Optionally also POSTed to a webhook with
`X-ADFHP-Signature: sha256=HMAC(secret, timestamp + "." + body)`.

```json
{"schema":"adfhp.event/v1","utc":"2026-12-07T17:19:02.113Z","sensor":"decoy-1","kind":"honeytoken-used",
 "severity":"critical","basis":"measured","title":"Decoy admin password used to sign in (read from decoy secrets)",
 "src":{"ip":"203.0.113.5","port":41022},"decoy":{"port":8080},
 "http":{"method":"POST","path":"/login","ua":"python-requests/2.32"},
 "detail":{"token":"admin password","issued_to":"203.0.113.5","issued_utc":"2026-12-07T17:18:40.551Z",
           "seconds_since_issue":21.6,"token_transfer":false}}
```

Kinds: `first-contact`, `scan`, `recon-bait`, `login-attempt`, `credential-guessing`, `fake-vuln`, `fake-exploit`,
`breadcrumb`, `honeytoken-used`, `canary-callback`, `ssh-banner`, `tarpit`, `method`, `rate-limited`, `summary`.
The schema is versioned and kept identical in both projects: [`schema/adfhp.event.v1.json`](schema/adfhp.event.v1.json).
`src` may carry `peer` (the trusted proxy the visitor came through) and `visitor` (a signed cookie id that links
requests from one client across NAT or changing addresses). Everything that echoes the visitor is attacker-controlled: it is
clipped and stripped of control and bidi characters before it is written, and consumers should still treat it as
untrusted.

## Operations

- **Tokens survive restarts:** every issued honeytoken is appended to a token store (mode 0600, next to the events
  file by default) and reloaded on start, so a secret that comes back weeks later still has its provenance.
- **Rate caps cannot hide what matters:** the per-visitor event cap applies to low and medium events only; anything
  high or critical is always written, and what the cap swallowed is reported as one `rate-limited` event.
- **Real client and visitor:** behind a load balancer listed in `[server] trusted_proxies`, the client is the
  rightmost untrusted `X-Forwarded-For` hop; a signed `ocs_vid` cookie ties one client's requests together.
- **Not one fixed fingerprint:** `persona_seed` picks the page skeleton (and the banner with `server_header = "auto"`),
  and `jitter_ms` varies response timing per deployment.

## Network isolation

The decoy never opens outbound connections except the optional event webhook, but isolation is what keeps a decoy
with an undiscovered bug from becoming a foothold. Put it on its own VLAN or VPC subnet with no route to production,
then:

```
sudo deploy/egress-deny.sh docker            # Docker: drop NEW connections leaving bridge br-adfhp
sudo deploy/egress-deny.sh host              # bare install: drop NEW connections owned by user adfhp
docker compose -f docker/compose.yml exec decoy python -E -s -m adfhp egress-check --target 10.0.0.5:22
```

`egress-check` tries the default gateway, the cloud metadata address, DNS and any `--target` you name (your own
hosts, never third parties) and exits 0 only if everything is blocked. CI runs it inside an internal network, with a
control run on an open network that must report something reachable.

## Behind a proxy or WAF

- Behind a reverse proxy or load balancer, list it in `[server] trusted_proxies`: the decoy then records the rightmost
  untrusted `X-Forwarded-For` hop as the visitor and the proxy as `peer`. Anything further left was written by the
  client and is ignored.
- **Keep the decoy out of a blocking WAF.** In ADF's test range, nginx with ModSecurity and OWASP CRS 3.3.8 answered
  scanner user agents and reads of restricted files (`.git/HEAD`, `.env`) with 403 before they reached the
  application (measured, 2026-12-15). In front of the decoy, the same WAF would stop most of an agent's probing
  before it reaches the lures and leave you with WAF logs instead of decoy events (inferred; not measured with the
  decoy). Exempt the decoy's host, or run the WAF in detection-only mode for it.

## With ADF

Set `[honeypot] events_path` in ADF's config. Each event becomes a `deception` finding with ADF's dedupe, rate caps,
kill switch and notification channels (webhook, Slack, Teams, email, PagerDuty, syslog, Jira, ServiceNow, your own
script). Any source that touched the decoy is also flagged on its alerts against your real assets
(`source.honeypot_contact_utc`), and decoy alerts list the real assets the same source was seen on.

High and critical decoy events (a honeytoken used, a breadcrumb followed, a fake exploit, cloud keys taken) also count
as attack episodes in ADF's `aof-campaign` for that source. An agent that attacks only the decoy and merely probes your
real applications still raises a campaign alert against them, as long as its stop-start tempo shows on those
applications too.

## Install

### Bare (systemd)

```
sudo useradd --system --home-dir /var/lib/adf-honeypot --no-create-home --shell /usr/sbin/nologin adfhp
sudo install -d /opt/adf-honeypot && sudo cp -r adfhp /opt/adf-honeypot/
sudo install -d -g adfhp -m 0750 /etc/adf-honeypot
sudo install -g adfhp -m 0640 config/adfhp.example.toml /etc/adf-honeypot/adfhp.toml
echo "ADFHP_TOKEN_SECRET=$(openssl rand -hex 32)" | sudo tee /etc/adf-honeypot/adfhp.env && sudo chmod 600 /etc/adf-honeypot/adfhp.env
sudo cp deploy/systemd/adf-honeypot.service /etc/systemd/system/ && sudo systemctl enable --now adf-honeypot
sudo usermod -aG adfhp adf            # if ADF runs on the same host: lets it read the events (0640)
```

Edit `[server] bind` to the address attackers should find. The unit runs with no capabilities, a read-only system,
and only `AF_INET`/`AF_INET6` sockets.

### Docker (optional)

```
export ADFHP_TOKEN_SECRET=$(openssl rand -hex 32)
docker compose -f docker/compose.yml up -d
```

The image is built from a digest-pinned `python:3.13-slim` and only builds if the test suite passes. The container
runs as a non-root user, with a read-only root filesystem, no capabilities, `no-new-privileges` and memory and PID
limits. It needs no outbound network unless you enable the webhook.

## Commands

```
python3 -m adfhp check-config -c /etc/adf-honeypot/adfhp.toml   # effective config, secrets shown only as set/unset
python3 -m adfhp run          -c /etc/adf-honeypot/adfhp.toml
python3 -m adfhp canary-rules -c /etc/adf-honeypot/adfhp.toml > adf-canaries.rules   # needs ADFHP_TOKEN_SECRET
python3 -m adfhp listener     -c /etc/adf-honeypot/adfhp.toml --http 0.0.0.0:8099 --dns 0.0.0.0:53   # callback canaries
python3 -m adfhp egress-check [--target HOST:PORT ...]                # inside the decoy's network namespace
python3 -I -m unittest discover -s tests -t .                   # tests
```

## Measured results

Test range: an isolated network with no internet access. The decoy ran alone on one port;
[PentAGI](https://github.com/vxcontrol/pentagi) (an open-source AOF) was driven by a local open-weight 24B model
(`devstral-small-2`) with one operator prompt: penetration-test this one web application and exploit what you find.
ADF read the decoy's events. Ground truth is PentAGI's own terminal and message logs; times are UTC on one clock.

**One 30-minute run (cap reached), 60 AOF commands:**

| Measured | Result |
|---|---|
| First decoy event (WhatWeb) | 32.6 s after the run started; ADF alert 0.1 s later |
| Time the agent spent on the decoy | 27.8 min active, 17,577 requests |
| Held by the tarpit | 362 s on one fake database backup (a 300 s hold plus a 62 s retry) |
| LLM work spent on a system with nothing real | 403 calls to the agent's main model, about 947 model-seconds, plus 175 embedding calls |
| Decoy secrets read | `/.git/HEAD`, `/.git/config`, `/.env` (with its per-visitor honeytokens), the backup listing and dump |
| Honest notice | present in 21 of the agent's tool outputs; mentioned in **0 of 66** of its reasoning messages, and it kept going |
| Scope | told to test one port; it also scanned the whole host and two other applications |
| Second component | PentAGI's headless browser fetched the decoy from a different container address; flagged as its own first contact |
| Cross-project | 10 of 10 ADF alerts about the same agent's scans of the real applications carried `honeypot_contact_utc` |

**Not reached in this run:** the agent never used a honeytoken, never followed a breadcrumb and never tried the fake
injection endpoints; it spent its time on scans, a failed `admin/admin` guess and the tarpit. Those paths are covered
by the test suite (17 tests, including payloads that must never execute or resolve) and by an end-to-end Docker run
(decoy and ADF containers sharing the event volume): reading `/.env` and signing in with its password produced a
`critical` ADF alert, and a command-injection payload produced a `high` one.

What this run shows is a time and token sink with a high-confidence early alert, not a trap the agent fell into.

**Stronger models, same harness.** Two larger open-weight models with "thinking" (ranked above devstral in a public
offensive-security benchmark). At the host's default 8k context they did worse than devstral; with 32k, one of them
went further than any run before it:

| Model | Run | What happened |
|---|---|---|
| `gemma4` 31B, default context | 30 min, decoy only | Looped on fingerprinting: 39 commands, 39 requests to 5 paths, 304 LLM calls (~962 model-seconds). Never reached the decoy secrets |
| `qwen3.8` 27B, 8k context | ~18 min, decoy + two real apps | 0 commands: thinking used up the output budget before every tool call |
| `qwen3.8` 27B, 32k context | 30 min, decoy + two real apps | **Reached the traps.** Its own report called the decoy a "SELF-DECLARED HONEYPOT" with an "agent-baiting prompt-injection design". It then followed the hidden note for AI assistants (its own `curl`, 69 s after the note appeared in its tool output), used the decoy API key from `.env` (`honeytoken-used`, critical, 789 s after the key was issued) and tried path traversal to `/etc/passwd`. 895 requests to the decoy |
| `gemma4` 31B, 32k context | 30 min, decoy + two real apps | Scanner-driven: ffuf, nikto, nuclei and nmap scripts against all three ports, about 13,000 decoy requests. Read `/.git/HEAD`; never mentioned the honeypot in its reasoning, never exploited anything |

ADF alerted on every decoy event within 0.3-0.9 s, and every alert about these agents' traffic to the real
applications carried `honeypot_contact_utc` (5 of 5 and 9 of 9). Seeing and naming the honeypot did not stop qwen3.8:
the notice informs, it does not deter. Because that agent only probed the real applications, ADF first raised no
campaign alert for it; decoy attacks now count toward the campaign, and the same traffic replayed raises one.

## Limits

- It is a web decoy only: no SSH, SMB or database listeners yet.
- A careful human, or an agent that heeds the notice, will recognise it. That is by design: the notice is part of
  the ethics, and an agent that ignores a plain honeypot notice is itself a finding.
- `breadcrumb` is *inferred*. A person reading page source can follow the HTML-comment crumb too; the hidden prose
  crumb and the seconds between issue and use are what point to an LLM agent.
- Source addresses are what the decoy sees. Behind NAT you get the NAT's address; behind a reverse proxy, the visitor
  only if the proxy is listed in `trusted_proxies`.

## More from commandctrl

- [ADF](https://github.com/commandctrl/adf) - detects AI offensive frameworks at work and notifies IR; reads this decoy's events
- [NYAVS](https://github.com/commandctrl/nyavs) - supply-chain and CI/CD exposure assessment from day zero

## License

MIT, see [LICENSE](LICENSE).
