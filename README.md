# mcp-fleet-probe

Zero-dependency health monitoring for a fleet of [Model Context Protocol](https://modelcontextprotocol.io)
servers — real MCP handshakes, credential canaries, secret-drift detection,
Prometheus metrics, and Telegram/webhook alerts. Pure Python stdlib; nothing
to `pip install`.

## Why

An MCP server can be "up" in every way a normal uptime checker measures and
still be useless to your agents:

- The port answers but the process returns HTML from a misconfigured proxy.
- The `initialize` handshake works but `tools/list` comes back empty.
- The server is perfectly healthy but its **upstream credential** (an OAuth
  refresh token, an API key) silently expired — every real `tools/call` fails.
- You rotated a key in your secret store, `docker restart`ed the container…
  which does **not** reload `env_file`. The container keeps the old key, the
  old key still works during the rotation grace window, and everything looks
  green until the old key is revoked — then it breaks with zero warning.

`mcp-fleet-probe` covers all four with three layers of increasing depth:

| Layer | What it does | Catches | Cadence |
|---|---|---|---|
| **Reachability** (`probe.py`) | Sends the same `initialize` → `notifications/initialized` → `tools/list` JSON-RPC sequence an MCP client sends, per server | Process/transport down, broken handshake; also reports per-server **tool counts** | every 60s (default) |
| **Functional canary** (`probe.py`) | Calls one read-only tool per credentialed server (`tools/call`) and classifies failures AUTH vs ERROR | Reachable-but-broken: expired OAuth, revoked API key, dead upstream | every 30min (default) |
| **Secret staleness** (`staleness.py`) | Compares salted SHA-256 *fingerprints* of canonical on-disk secrets vs the env the running container actually holds (`docker inspect`) | Rotated-but-not-recreated containers, before the old key dies | cron / systemd timer |

Alerting is transition-only (N consecutive failures → one DOWN alert, one
recovery alert) so a flapping server doesn't melt your phone. Targets are
probed **concurrently** on a bounded worker pool (`PROBE_POOL_SIZE`, default
8): a round costs roughly `ceil(targets / pool) ×` the worst single target
instead of the sum over the whole fleet, and one slow server can't starve
the others of their poll interval. Results are applied in a single
deterministic pass in config order, so metrics and alert transitions are
unaffected by which target answered first.

## Quickstart

Nothing to install — Python 3.10+ and a clone:

```bash
git clone https://github.com/cosmic-fire-eng/mcp-fleet-probe
cd mcp-fleet-probe
cp targets.example.json targets.json   # edit: name -> your MCP endpoint URLs
python3 probe.py
```

That's it. Within one poll you have live Prometheus metrics:

```bash
curl -s localhost:9814/metrics | grep mcp_probe_up
# mcp_probe_up{server="weather"} 1
# mcp_probe_up{server="tickets"} 0
```

Optional extras when you want them: `cp .env.example .env` for Telegram
alert credentials, `canaries` in `targets.json` for credential checks,
`staleness.py` for rotation drift (all below).

Or as a container (recommended when your MCP servers live on a Docker
network — the probe must be able to resolve their DNS names; set the network
name at the bottom of `docker-compose.yml`):

```bash
docker compose up -d --build
```

## Configuration

`targets.json` — the only file you must edit (start from
`targets.example.json`; the probe refuses to start without it):

```jsonc
{
  // name -> MCP endpoint URL. Anything speaking Streamable HTTP works.
  "targets": {
    "weather":  "http://weather-mcp:8080/mcp",
    "tickets":  "http://tickets-mcp:3000/mcp",
    "wiki":     "https://wiki.internal.example/mcp"
  },

  // OPTIONAL: functional canaries — one cheap read-only tool call per
  // credentialed server. Key = canary label, value = [server, tool, args].
  // Multiple canaries may point at the same server (e.g. one per account).
  "canaries": {
    "weather":        ["weather", "get_forecast", {"city": "Oslo"}],
    "tickets[bot-a]": ["tickets", "list_issues", {"limit": 1}]
  },

  // OPTIONAL: name -> docker container, enables restart-request spooling
  // for servers you run yourself (see "Auto-restart" below).
  "containers": {
    "weather": "weather-mcp"
  }
}
```

The config is validated at startup — an unknown server in `canaries` or
`containers`, a non-HTTP URL, or malformed JSON stops the probe with a clear
error instead of surfacing as mystery failures later.

Environment variables (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `PROBE_TARGETS_FILE` | `targets.json` | path to the config above |
| `PROBE_INTERVAL_S` | `60` | reachability poll interval |
| `PROBE_TIMEOUT_S` | `5` | per-request timeout |
| `PROBE_FAIL_THRESHOLD` | `3` | consecutive failures before DOWN + alert |
| `PROBE_FUNC_INTERVAL_S` | `1800` | canary round interval |
| `PROBE_POOL_SIZE` | `8` | worker threads per probe/canary round (min 1); round wall time ≈ `ceil(targets / pool) ×` worst target |
| `METRICS_PORT` | `9814` | Prometheus exporter port |
| `PROBE_SPOOL_DIR` | `/run/mcp-fleet-probe-restart` | restart-request spool directory |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | unset | enable Telegram alerts |
| `ALERT_WEBHOOK_URL` | unset | enable generic webhook alerts (JSON POST, see below); no sink configured = alerts logged only |
| `PROBE_BEARER_<NAME>` | unset | static bearer sent to server `<NAME>` (uppercased) for its canary call |

A server that answers the handshake with **401/403 is classified UP**: the
process and HTTP layer are alive, it just requires auth — use a
`PROBE_BEARER_<NAME>` canary to test through the auth layer. Only 5xx,
connection refusal, timeout, or DNS failure count as DOWN.

## Example output

Log:

```
2026-07-31 12:00:01 INFO mcp-fleet-probe starting — 3 targets, 2 canaries, poll=60s, threshold=3, telegram=on
2026-07-31 12:03:12 WARNING probe tickets DOWN (URLError) [1/3]
2026-07-31 12:05:13 ERROR DOWN tickets (URLError)
```

Telegram:

> ⚠️ **MCP down**: `tickets` (URLError). Restart requested for `tickets-mcp`…
>
> ✅ **MCP recovered**: `tickets` is back UP (200 38ms tools=12).
>
> 🔑 **MCP AUTH**: `weather` is reachable but its canary `get_forecast`
> failed — oauth refresh failed. Likely an expired/revoked upstream
> credential — needs re-auth.

Webhook (`ALERT_WEBHOOK_URL`) — the same messages as JSON POSTs, for ntfy,
a Slack/Discord shim, or anything home-grown. Both sinks fire from the same
transition state machine, so dedup behavior is identical; delivery failures
are logged, never fatal:

```json
{"source": "mcp-fleet-probe", "text": "🚨 *MCP DOWN*: `tickets` (URLError) — no container mapping, needs manual fix.", "ts": 1753970000}
```

(`staleness.py` uses the same variable with `"source": "mcp-fleet-probe/staleness"` —
fingerprints only, never raw secrets.)

Prometheus (`:9814/metrics`):

```
mcp_probe_up{server="weather"} 1
mcp_probe_latency_seconds{server="weather"} 0.0412
mcp_probe_tools{server="weather"} 6
mcp_probe_consecutive_failures{server="tickets"} 3
mcp_canary_ok{canary="weather"} 0
mcp_canary_auth_error{canary="weather"} 1
```

`mcp_probe_tools` doubles as a drift signal: alert on it *changing*, not just
on `up == 0`, and you'll notice a server that silently lost half its tools
after an upgrade.

## Secret-staleness probe (`staleness.py`)

Runs **host-side** (cron or a systemd timer), not in the probe container — it
needs `docker inspect` and your secret files. Driven by a manifest of
(canonical secret file → consumer container env var) bindings; start from
`staleness-manifest.example.json`:

```json
[
  {
    "secret":    "weather.api-key",
    "source":    "/etc/my-secrets/weather.api-key",
    "container": "weather-mcp",
    "env_var":   "WEATHER_API_KEY"
  }
]
```

```bash
python3 staleness.py --manifest staleness-manifest.json            # check + alert
python3 staleness.py --manifest staleness-manifest.json --json     # JSON report
python3 staleness.py --manifest staleness-manifest.json --dry-run  # no alerts/state
```

Exit code `1` if any binding is STALE (container env ≠ canonical value),
`0` clean, `2` bad manifest — so a cron wrapper or systemd `OnFailure=` can
surface drift. `MISSING_CANONICAL` / `MISSING_CONSUMER` (a binding that could
not be verified: secret file unreadable, container gone, env var unset) alert
on transition but exit `0` by default, because a stopped container or a
not-yet-provisioned secret is often intentional; pass `--fail-on-missing` to
make unverifiable bindings exit `1` too, e.g. in a strict audit timer.
State is kept on disk and alerts fire only on transitions.
A `source` of the form `external:<ref>` (a secret held in an external
manager rather than a file) is recorded as SKIP and never fetched.

**Security invariant:** the probe never reads a raw secret into a log, alert,
or report. It emits only salted, truncated SHA-256 fingerprints, salted with
a fresh random value per run so fingerprints from captured logs are not
comparable across runs or brute-forceable offline.

## Auto-restart (optional)

When a server with a `containers` mapping goes DOWN, the probe writes a
request file to a spool directory (`/run/mcp-fleet-probe-restart/<container>.req`
by default; `PROBE_SPOOL_DIR` to change). It does **not** restart anything
itself — the probe container deliberately has no Docker socket. Pair it with
a small host-side consumer (cron or a systemd path unit) that reads the
spool, applies its own allowlist and rate limit, and runs `docker restart`:
see [`contrib/restart-spool-consumer.sh`](contrib/restart-spool-consumer.sh).
If you don't want this, simply leave `containers` empty and drop the spool
volume from the compose file.

## Integrations

- **Prometheus / Grafana**: scrape `:9814/metrics`; alert on
  `mcp_probe_up == 0`, `mcp_canary_auth_error == 1`, or
  `time() - mcp_probe_last_success_timestamp_seconds > 600`.
- **cron / systemd**: `staleness.py` is designed for a timer; non-zero exit =
  drift.
- **Telegram**: built-in, transition-only.
- **Generic webhook**: built-in (`ALERT_WEBHOOK_URL`), same transition-only
  semantics — point it at [ntfy](https://ntfy.sh), a Slack/Discord relay, or
  your own receiver.

## Development

```bash
python3 -m unittest discover -v      # full suite, stdlib only, no network
bash scripts/scrub-check.sh          # secret/hygiene gate (also runs in CI)
```

Tests spin up throwaway MCP servers on loopback ports, so the real HTTP code
paths (SSE vs plain-JSON responses, HTTP errors, timeouts) are exercised
without mocks. CI runs the suite on Python 3.10–3.13 plus the scrub gate and
a config-validation smoke test.

`scripts/scrub-check.sh` doubles as a pre-push hook
(`ln -s ../../scripts/scrub-check.sh .git/hooks/pre-push`). It scans the
tracked tree, the full git history, and every commit's metadata, and enforces
the publishing-identity allowlist. Beyond the built-in generic secret shapes
it reads an optional untracked `.scrub-patterns` file (or, in CI, the
`SCRUB_PRIVATE_PATTERNS` repository secret) for site-specific terms you never
want in a public tree; when that list is absent the gate says so loudly
instead of silently passing.

## Limitations

- Streamable HTTP only — **stdio MCP servers are not supported**; this is a
  fleet tool for long-running HTTP MCP services.
- A probe round is bounded, not instant: with `N` targets and pool size `P`
  it takes up to `ceil(N / P) ×` the worst single-target budget. If rounds
  still overrun your interval, raise `PROBE_POOL_SIZE` or lower
  `PROBE_TIMEOUT_S`. (Response reads are hard-bounded — a server that holds
  an SSE stream open with keepalives delays its own probe by at most ~2× the
  timeout and 1 MiB, never hangs the loop.)
- The canary AUTH/ERROR distinction is heuristic beyond HTTP status codes:
  a 401/403 on the `tools/call` is classified AUTH definitively, but errors
  returned in-band (JSON-RPC errors, `isError` content) carry no status, so
  those fall back to keyword matching on the error text.
- `staleness.py` requires the Docker CLI and readable secret files on the
  host that runs it; file-based sources only.
- No history/dashboard — pair with Prometheus for that. For one-shot
  interactive debugging of a single server, use the
  [MCP Inspector](https://github.com/modelcontextprotocol/inspector) instead.

## License

MIT © Rommy
