#!/usr/bin/env python3
"""mcp-fleet-probe — health monitor for a fleet of Streamable-HTTP MCP servers.

Every PROBE_INTERVAL_S (default 60s) the probe POSTs a real MCP `initialize`
JSON-RPC handshake to each configured server's /mcp endpoint — the same call
an MCP client makes — then follows up with `notifications/initialized` +
`tools/list` on the returned session to capture per-server tool counts, and
classifies each server UP or DOWN. Targets are probed CONCURRENTLY on a
bounded worker pool (PROBE_POOL_SIZE, default 8), so one slow or timing-out
server delays the round by its own budget, not the whole fleet's; results are
then applied in a single deterministic pass in config order, so metrics and
alerts are unaffected by completion order. State-machine alerting: after
PROBE_FAIL_THRESHOLD consecutive failures a server transitions to DOWN and
fires an alert (Telegram and/or a generic webhook); a matching alert fires on
recovery. Transition-only alerting prevents alert fatigue from transient
blips.

On a slower cadence (PROBE_FUNC_INTERVAL_S, default 30 min) it runs functional
canaries: one read-only `tools/call` per credentialed server that actually
exercises the upstream API, so a server that is *reachable* but whose backend
credential is broken/expired is caught. Failures are classified AUTH vs ERROR
— by HTTP status where one exists (401/403), by keyword otherwise.

A Prometheus exporter serves `:9814/metrics` (see README for the metric set).

Configuration lives in a JSON file (default ./targets.json, override with
PROBE_TARGETS_FILE) — see targets.example.json. Targets are typically
docker-DNS names on a shared compose network, which is why the probe usually
runs as a container on that same network.
"""
from __future__ import annotations

import http.client
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("mcp-fleet-probe")

POLL_INTERVAL_S = int(os.environ.get("PROBE_INTERVAL_S", "60"))
TIMEOUT_S = float(os.environ.get("PROBE_TIMEOUT_S", "5"))
FAIL_THRESHOLD = int(os.environ.get("PROBE_FAIL_THRESHOLD", "3"))
FUNC_INTERVAL_S = int(os.environ.get("PROBE_FUNC_INTERVAL_S", "1800"))
# Worker pool for a probe round. Round wall time is ~ceil(targets / pool) x
# the worst single-target budget instead of the sum over all targets.
POOL_SIZE = max(1, int(os.environ.get("PROBE_POOL_SIZE", "8")))
CONFIG_FILE = os.environ.get("PROBE_TARGETS_FILE", "targets.json")
# Restart-request spool: when a server with a "containers" mapping goes DOWN,
# a <container>.req file is written here. The probe never restarts anything
# itself (it deliberately has no Docker socket) — pair with a host-side
# consumer that applies its own allowlist + rate limit; see
# contrib/restart-spool-consumer.sh.
SPOOL_DIR = os.environ.get("PROBE_SPOOL_DIR", "/run/mcp-fleet-probe-restart")
TG_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TG_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

# Keywords that mark a canary failure as credential-shaped (AUTH) rather than
# a generic upstream error (ERROR).
_AUTH_KW = ("oauth", "invalid_grant", "unauthorized", "refresh failed",
            "invalid credentials", "auth:", "revoked")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

class ConfigError(Exception):
    """Raised when the targets file is missing or malformed."""


# Docker's own container-name alphabet: /[a-zA-Z0-9][a-zA-Z0-9_.-]+/.
# Enforcing it here also guarantees a name can never smuggle a path separator
# or dot-segment into the restart-spool filename ("../../etc/cron.d/x"), even
# though the config is operator-trusted — defense in depth.
_CONTAINER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")


def _safe_container_name(name: str) -> bool:
    # No '/', '\' or leading '.' can match, so the spooled "<name>.req" can
    # never resolve outside the spool directory.
    return bool(_CONTAINER_NAME_RE.match(name))


@dataclass
class FleetConfig:
    # name -> /mcp endpoint URL
    targets: dict[str, str]
    # canary label -> (server name, tool name, arguments)
    canaries: dict[str, tuple[str, str, dict]] = field(default_factory=dict)
    # server name -> docker container name (enables restart-request spooling)
    containers: dict[str, str] = field(default_factory=dict)


def load_config(path: str) -> FleetConfig:
    """Load and validate the fleet config. Fails fast with a clear message —
    a bad config should stop the probe at startup, not surface as mystery
    UNREACHABLEs at 3am."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except FileNotFoundError:
        raise ConfigError(
            f"config file not found: {path!r} — copy targets.example.json to "
            f"targets.json (or point PROBE_TARGETS_FILE at your config) and "
            f"list your MCP servers there") from None
    except json.JSONDecodeError as e:
        raise ConfigError(f"config file {path!r} is not valid JSON: {e}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: top level must be a JSON object")

    targets = raw.get("targets")
    if not isinstance(targets, dict) or not targets:
        raise ConfigError(f'{path}: "targets" must be a non-empty object of '
                          f'name -> MCP endpoint URL')
    for name, url in targets.items():
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            raise ConfigError(f'{path}: target "{name}" URL must be an '
                              f'http(s) URL, got {url!r}')

    canaries: dict[str, tuple[str, str, dict]] = {}
    raw_canaries = raw.get("canaries") or {}
    if not isinstance(raw_canaries, dict):
        raise ConfigError(f'{path}: "canaries" must be an object')
    for label, spec in raw_canaries.items():
        if (not isinstance(spec, list) or len(spec) not in (2, 3)
                or not all(isinstance(s, str) for s in spec[:2])):
            raise ConfigError(f'{path}: canary "{label}" must be '
                              f'["server", "tool"] or ["server", "tool", {{args}}]')
        server, tool = spec[0], spec[1]
        args = spec[2] if len(spec) == 3 else {}
        if server not in targets:
            raise ConfigError(f'{path}: canary "{label}" references unknown '
                              f'server "{server}" (not in "targets")')
        if not isinstance(args, dict):
            raise ConfigError(f'{path}: canary "{label}" args must be an object')
        canaries[label] = (server, tool, args)

    containers = raw.get("containers") or {}
    if not isinstance(containers, dict) or not all(
            isinstance(k, str) and isinstance(v, str)
            for k, v in containers.items()):
        raise ConfigError(f'{path}: "containers" must be an object of '
                          f'server name -> docker container name')
    for name, cont in containers.items():
        if name not in targets:
            raise ConfigError(f'{path}: containers entry "{name}" is not in "targets"')
        if not _safe_container_name(cont):
            raise ConfigError(
                f'{path}: container name {cont!r} for "{name}" is not a valid '
                f'docker container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*) — it is '
                f'also used as the restart-spool filename and must not '
                f'contain path separators')

    return FleetConfig(targets=dict(targets), canaries=canaries,
                       containers=dict(containers))


# ---------------------------------------------------------------------------
# MCP JSON-RPC plumbing
# ---------------------------------------------------------------------------

def _parse_rpc_body(raw: bytes) -> dict | None:
    """Parse a JSON-RPC response that may be plain JSON or an SSE stream.
    Streamable-HTTP servers are allowed to answer either way."""
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            return json.loads(text)
        except ValueError:
            return None
    for line in text.splitlines():
        if line.startswith("data:"):
            try:
                return json.loads(line[5:].strip())
            except ValueError:
                continue
    return None


# Response bodies larger than this are cut off — an initialize / tools/list /
# tools/call reply is nowhere near it, and an endless stream must not be
# allowed to buffer forever.
_MAX_BODY_BYTES = 1 << 20  # 1 MiB


def _read_bounded(resp, budget_s: float, max_bytes: int = _MAX_BODY_BYTES) -> bytes:
    """Read an HTTP response body under a hard wall-clock budget.

    A Streamable-HTTP server may answer over an SSE stream that it holds open
    with keepalives — spec-legal. A plain ``resp.read()`` then blocks until an
    EOF that never comes, because each keepalive resets the socket timeout;
    probing runs on a bounded worker pool, so a handful of such servers would
    wedge every worker and stall monitoring for the whole fleet. So: read in
    small chunks against a monotonic deadline,
    and return early as soon as the buffer already parses as a complete
    JSON-RPC message. On deadline (or the size cap) return whatever arrived —
    the caller treats an unparseable body as "no data", never as a hang.
    """
    deadline = time.monotonic() + budget_s
    buf = bytearray()
    while time.monotonic() < deadline and len(buf) < max_bytes:
        try:
            chunk = resp.read1(8192)
        except (OSError, http.client.HTTPException, ValueError):
            break  # per-chunk socket timeout, torn connection, closed stream
        if not chunk:
            break  # true EOF
        buf += chunk
        if _parse_rpc_body(bytes(buf)) is not None:
            break  # complete JSON-RPC message — no need to wait for more
    return bytes(buf)


def _rpc(url: str, payload: dict, session: str | None = None,
         timeout: float | None = None):
    """POST a JSON-RPC message. Return (http_status, parsed_body_or_None,
    session_id_header_or_None). Raises like urlopen on transport errors.
    The body read is bounded (see _read_bounded) so a held-open SSE response
    can delay this call by at most ~2x timeout, never hang it."""
    if timeout is None:
        timeout = TIMEOUT_S
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    if session:
        headers["Mcp-Session-Id"] = session
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        sid = r.headers.get("Mcp-Session-Id")
        return r.status, _parse_rpc_body(_read_bounded(r, timeout)), sid


def probe_one(url: str, timeout: float | None = None) -> tuple[str, str, float | None, int | None]:
    """Return (status, detail, latency_s, tool_count). status in {UP, DOWN}.

    Beyond the `initialize` liveness handshake, follow up with
    `notifications/initialized` + `tools/list` on the same session so the
    exporter can publish per-server tool counts. tools/list failure does NOT
    flip a server DOWN (some auth-gated MCPs 401 the unauthenticated
    handshake yet are alive) — it just leaves tool_count at None.
    """
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "mcp-fleet-probe", "version": "0.1"}}}
    t0 = time.monotonic()
    try:
        status, _body, sid = _rpc(url, init, timeout=timeout)
        lat = time.monotonic() - t0
        ms = int(lat * 1000)
    except urllib.error.HTTPError as e:
        # The server RESPONDED, so the process + HTTP layer are alive. 401/403
        # just mean it's a bearer-auth MCP and we probed unauthenticated —
        # still UP at the readiness layer. Only 5xx means the server itself is
        # broken. (Authenticated checks are the functional-canary layer.)
        lat = time.monotonic() - t0
        return (("DOWN", f"http {e.code}", None, None) if e.code >= 500
                else ("UP", f"http {e.code}", lat, None))
    except Exception as e:  # connection refused / timeout / DNS
        return ("DOWN", f"{type(e).__name__}", None, None)

    # tools/list on the initialized session (best-effort)
    tool_count = None
    try:
        _rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"},
             session=sid, timeout=timeout)
    except Exception:
        pass  # some servers reject bare notifications; tools/list may still work
    try:
        _s, body, _ = _rpc(url, {"jsonrpc": "2.0", "id": 2,
                                 "method": "tools/list"}, session=sid,
                           timeout=timeout)
        if body and isinstance(body.get("result"), dict):
            tools = body["result"].get("tools")
            if isinstance(tools, list):
                tool_count = len(tools)
    except Exception:
        pass
    return ("UP", f"200 {ms}ms tools={tool_count}", lat, tool_count)


def func_check(url: str, name: str, tool: str, args: dict) -> tuple[bool, str, str]:
    """Call a read-only canary tool. Return (ok, kind, detail) — kind in
    OK / AUTH / ERROR / UNREACHABLE. Detects errors returned as JSON-RPC
    errors, isError results, OR plain error text in the content (how most
    MCPs surface upstream failures, e.g. an OAuth-refresh error string).

    AUTH classification, strongest signal first: an HTTP 401/403 on the call
    itself is definitively auth-shaped (no guessing); for errors delivered
    in-band (JSON-RPC error / isError content) there is no reliable status,
    so the _AUTH_KW keyword heuristic is the documented fallback."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": tool, "arguments": args}}).encode()
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream"}
    # MCPs that enforce a static inbound bearer get it from env:
    # PROBE_BEARER_<NAME> (server name uppercased). Absent = probe bare.
    bearer = os.environ.get(f"PROBE_BEARER_{name.upper()}", "").strip()
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            # Servers may answer tools/call as plain JSON or as an SSE stream —
            # both are spec-legal; parse either. Bounded read: a stream held
            # open with keepalives must not hang the canary pass.
            res = _parse_rpc_body(_read_bounded(r, 15))
    except urllib.error.HTTPError as e:
        # The server RESPONDED — that is not "unreachable", and the HTTP
        # status is a stronger auth signal than any keyword: 401/403 means
        # the call was rejected at the auth layer (expired/missing bearer).
        return (False, "AUTH" if e.code in (401, 403) else "ERROR",
                f"http {e.code}")
    except Exception as e:
        return (False, "UNREACHABLE", type(e).__name__)
    if not res:
        return (False, "ERROR", "no-data")
    if "error" in res:
        msg = str(res["error"].get("message", ""))
        return (False, "AUTH" if any(k in msg.lower() for k in _AUTH_KW) else "ERROR", msg[:140])
    result = res.get("result", {}) or {}
    txt = "".join(c.get("text", "") for c in result.get("content", [])
                  if c.get("type") == "text")
    low = txt.lower()
    # Only an actual error indicator (isError flag, or an "error" key in the
    # returned content) counts as failure — the auth keywords then just refine
    # AUTH vs ERROR. (Avoids false positives like "nextPageToken" in a healthy
    # list response.)
    if result.get("isError") or '"error"' in txt:
        return (False, "AUTH" if any(k in low for k in _AUTH_KW) else "ERROR", txt[:140])
    return (True, "OK", txt[:60])


# ---------------------------------------------------------------------------
# Concurrent rounds
# ---------------------------------------------------------------------------
#
# Probing used to be sequential, so round wall time was the SUM of every
# target's budget — a large fleet x a high timeout could overrun the poll
# interval. A round now fans out over a bounded ThreadPoolExecutor and is
# ~ceil(N / pool) x the worst single target instead. Two invariants:
#
#   * Results come back in CONFIG ORDER (executor.map preserves input order)
#     no matter what order targets finish in — metrics and logs stay
#     deterministic.
#   * Workers only PROBE. All state (fail counters, down flags, alert
#     dedup, _SERVER_STATE) is applied afterwards by the caller in a single
#     serial pass, so concurrency can never reorder transitions or race the
#     state machine.
#
# Pool shutdown waits for stragglers, which is safe because probe_one /
# func_check are themselves hard-bounded (per-request timeouts + the bounded
# body read) — no worker can hang a round, only spend its own budget.

def _run_bounded_pool(items: list, fn, pool_size: int) -> list:
    """Run fn over items on a pool of at most pool_size workers; return the
    results in input order regardless of completion order."""
    workers = max(1, min(pool_size, len(items)))
    if workers == 1:  # nothing to overlap — skip the executor entirely
        return [fn(it) for it in items]
    with ThreadPoolExecutor(max_workers=workers,
                            thread_name_prefix="probe") as ex:
        return list(ex.map(fn, items))


def probe_round(targets: dict[str, str], timeout: float | None = None,
                pool_size: int | None = None) -> list[tuple[str, tuple]]:
    """Probe every target concurrently. Returns [(name, probe_one result)]
    in config (insertion) order."""
    names = list(targets)
    results = _run_bounded_pool(
        names, lambda n: probe_one(targets[n], timeout=timeout),
        POOL_SIZE if pool_size is None else pool_size)
    return list(zip(names, results))


def canary_round(canaries: dict[str, tuple[str, str, dict]],
                 targets: dict[str, str],
                 pool_size: int | None = None) -> list[tuple[str, tuple]]:
    """Run every functional canary concurrently. Returns
    [(label, func_check outcome)] in config order."""
    labels = list(canaries)

    def one(label: str) -> tuple:
        server, tool, args = canaries[label]
        return func_check(targets[server], server, tool, args)

    results = _run_bounded_pool(
        labels, one, POOL_SIZE if pool_size is None else pool_size)
    return list(zip(labels, results))


# ---------------------------------------------------------------------------
# Prometheus exporter
# ---------------------------------------------------------------------------
METRICS_PORT = int(os.environ.get("METRICS_PORT", "9814"))
_METRICS_LOCK = threading.Lock()
# server -> {up, latency, tools, last_success, fails}
_SERVER_STATE: dict[str, dict] = {}
# canary -> {ok, kind, last_success}
_CANARY_STATE: dict[str, dict] = {}


def _esc(label: str) -> str:
    """Escape a Prometheus label value (backslash, quote, newline)."""
    return label.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _render_metrics() -> str:
    lines = [
        "# HELP mcp_probe_up MCP server answered the initialize handshake (1=up).",
        "# TYPE mcp_probe_up gauge",
        "# HELP mcp_probe_latency_seconds Latency of the last successful initialize handshake.",
        "# TYPE mcp_probe_latency_seconds gauge",
        "# HELP mcp_probe_tools Number of tools reported by tools/list (absent if the probe could not list).",
        "# TYPE mcp_probe_tools gauge",
        "# HELP mcp_probe_last_success_timestamp_seconds Unix time of the last successful probe.",
        "# TYPE mcp_probe_last_success_timestamp_seconds gauge",
        "# HELP mcp_probe_consecutive_failures Consecutive failed probes (alert threshold is PROBE_FAIL_THRESHOLD).",
        "# TYPE mcp_probe_consecutive_failures gauge",
        "# HELP mcp_canary_ok Functional canary tool call succeeded (1=ok). Auth/cred breakage shows here first.",
        "# TYPE mcp_canary_ok gauge",
        "# HELP mcp_canary_auth_error Canary failed with an auth-shaped error (expired/revoked credential).",
        "# TYPE mcp_canary_auth_error gauge",
        "# HELP mcp_canary_last_success_timestamp_seconds Unix time of the last canary success.",
        "# TYPE mcp_canary_last_success_timestamp_seconds gauge",
    ]
    with _METRICS_LOCK:
        for name, s in sorted(_SERVER_STATE.items()):
            n = _esc(name)
            lines.append(f'mcp_probe_up{{server="{n}"}} {s["up"]}')
            lines.append(f'mcp_probe_consecutive_failures{{server="{n}"}} {s["fails"]}')
            if s.get("latency") is not None:
                lines.append(f'mcp_probe_latency_seconds{{server="{n}"}} {s["latency"]:.4f}')
            if s.get("tools") is not None:
                lines.append(f'mcp_probe_tools{{server="{n}"}} {s["tools"]}')
            if s.get("last_success"):
                lines.append(f'mcp_probe_last_success_timestamp_seconds{{server="{n}"}} {s["last_success"]:.0f}')
        for name, s in sorted(_CANARY_STATE.items()):
            n = _esc(name)
            lines.append(f'mcp_canary_ok{{canary="{n}"}} {s["ok"]}')
            lines.append(f'mcp_canary_auth_error{{canary="{n}"}} {1 if s.get("kind") == "AUTH" else 0}')
            if s.get("last_success"):
                lines.append(f'mcp_canary_last_success_timestamp_seconds{{canary="{n}"}} {s["last_success"]:.0f}')
    return "\n".join(lines) + "\n"


class _MetricsHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path != "/metrics":
            self.send_response(404); self.end_headers(); return
        body = _render_metrics().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):  # quiet the per-scrape access log
        pass


def start_metrics_server(port: int | None = None) -> ThreadingHTTPServer:
    # Threading: one stalled/slow scraper (or a stray connection that never
    # sends a request line) must not block every other scrape — a plain
    # single-threaded HTTPServer serializes on exactly that.
    srv = ThreadingHTTPServer(("0.0.0.0", METRICS_PORT if port is None else port),
                              _MetricsHandler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True,
                     name="metrics").start()
    log.info("metrics exporter listening on :%d/metrics", srv.server_address[1])
    return srv


# ---------------------------------------------------------------------------
# Alerting
# ---------------------------------------------------------------------------
# Two push sinks, same messages: Telegram (TELEGRAM_BOT_TOKEN + CHAT_ID) and
# a generic webhook (ALERT_WEBHOOK_URL — a JSON POST, for ntfy/Slack-shim/
# home-grown receivers). WHETHER an alert fires is decided entirely by the
# transition state machines (reachability_tick / canary_tick) BEFORE the
# sink layer is invoked, so every sink shares identical dedup semantics.

WEBHOOK_URL = os.environ.get("ALERT_WEBHOOK_URL", "").strip()


def webhook_alert(text: str, url: str | None = None) -> None:
    """POST the alert as JSON to the configured webhook:
    {"source": "mcp-fleet-probe", "text": ..., "ts": <unix seconds>}.
    Delivery failure is logged, never raised — alerting must not take the
    probe loop down."""
    url = WEBHOOK_URL if url is None else url
    if not url:
        return
    payload = {"source": "mcp-fleet-probe", "text": text, "ts": int(time.time())}
    try:
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:
        log.error("webhook alert failed (%s): %s", type(e).__name__, e)


def send_alert(text: str) -> None:
    """Fan one alert out to every configured sink (the default `alert=`
    for the tick functions). No sink configured => log-only, loudly."""
    tg = bool(TG_BOT_TOKEN and TG_CHAT_ID)
    if not tg and not WEBHOOK_URL:
        log.warning("[alert suppressed — no alert sink configured] %s", text)
        return
    if tg:
        tg_alert(text)
    if WEBHOOK_URL:
        webhook_alert(text)


def tg_alert(text: str) -> None:
    if not (TG_BOT_TOKEN and TG_CHAT_ID):
        log.warning("[alert suppressed — no Telegram creds] %s", text)
        return
    url = f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage"
    # Try Markdown first; arbitrary error detail can break Markdown parsing
    # (Telegram 400) — fall back to plain text so the alert always gets through.
    for payload in ({"chat_id": TG_CHAT_ID, "text": text, "parse_mode": "Markdown"},
                    {"chat_id": TG_CHAT_ID, "text": text}):
        try:
            req = urllib.request.Request(
                url, data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10)
            return
        except Exception as e:
            last = e
    log.error("telegram send failed (both modes): %s", last)


# ---------------------------------------------------------------------------
# State machine (split out from the main loop so it is unit-testable)
# ---------------------------------------------------------------------------

def reachability_tick(name: str, result: tuple, fails: dict, down: dict,
                      containers: dict, spool_dir: str = SPOOL_DIR,
                      alert=send_alert, threshold: int = FAIL_THRESHOLD) -> list[str]:
    """Process one probe result: update metrics + fail counters, emit
    transition alerts, and spool a restart request when a containerised
    server crosses the DOWN threshold. Returns the alerts emitted."""
    status, detail, latency, tools = result
    sent: list[str] = []

    def _alert(msg: str) -> None:
        alert(msg)
        sent.append(msg)

    with _METRICS_LOCK:
        st = _SERVER_STATE.setdefault(name, {"fails": 0, "up": 0})
        st["up"] = 1 if status == "UP" else 0
        if status == "UP":
            st["last_success"] = time.time()
            if latency is not None:
                st["latency"] = latency
            if tools is not None:
                st["tools"] = tools
        st["fails"] = 0 if status == "UP" else fails[name] + 1

    if status == "UP":
        if down[name]:
            _alert(f"✅ *MCP recovered*: `{name}` is back UP ({detail}).")
            log.info("RECOVERED %s (%s)", name, detail)
        fails[name] = 0
        down[name] = False
        return sent

    fails[name] += 1
    log.warning("probe %s %s (%s) [%d/%d]", name, status, detail,
                fails[name], threshold)
    if fails[name] >= threshold and not down[name]:
        down[name] = True
        log.error("DOWN %s (%s)", name, detail)
        if name in containers:  # request auto-restart via the spool
            try:
                # Belt-and-braces re-check (load_config already validates):
                # the container name becomes a filename, so it must never be
                # able to escape the spool directory.
                if not _safe_container_name(containers[name]):
                    raise ValueError(
                        f"unsafe container name {containers[name]!r}")
                os.makedirs(spool_dir, exist_ok=True)
                with open(os.path.join(spool_dir, f"{containers[name]}.req"), "w") as f:
                    f.write(name)
                _alert(f"⚠️ *MCP down*: `{name}` ({detail}). "
                       f"Restart requested for `{containers[name]}`…")
                log.info("restart requested for %s", containers[name])
            except Exception as e:
                _alert(f"🚨 *MCP DOWN*: `{name}` ({detail}); "
                       f"restart request FAILED: {e}")
        else:
            _alert(f"🚨 *MCP DOWN*: `{name}` ({detail}) — no container "
                   f"mapping, needs manual fix.")
    return sent


def canary_tick(cname: str, tool: str, outcome: tuple, func_down: dict,
                alert=send_alert) -> list[str]:
    """Process one canary outcome: update metrics, emit transition alerts.
    Returns the alerts emitted."""
    ok, kind, detail = outcome
    sent: list[str] = []

    def _alert(msg: str) -> None:
        alert(msg)
        sent.append(msg)

    with _METRICS_LOCK:
        cs = _CANARY_STATE.setdefault(cname, {})
        cs["ok"] = 1 if ok else 0
        cs["kind"] = kind
        if ok:
            cs["last_success"] = time.time()

    if ok:
        if func_down[cname]:
            _alert(f"✅ *MCP functional recovery*: `{cname}` canary OK again.")
            log.info("FUNC-RECOVERED %s", cname)
        func_down[cname] = False
    else:
        log.error("FUNC %s %s: %s", cname, kind, detail)
        if not func_down[cname]:
            func_down[cname] = True
            icon = "🔑" if kind == "AUTH" else "⚠️"
            extra = (" Likely an expired/revoked upstream credential "
                     "— needs re-auth." if kind == "AUTH" else "")
            how = ("could not be reached for" if kind == "UNREACHABLE"
                   else "is reachable but failed")
            _alert(f"{icon} *MCP {kind}*: `{cname}` {how} "
                   f"its canary `{tool}` — {detail}.{extra}")
    return sent


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def main() -> None:
    try:
        cfg = load_config(CONFIG_FILE)
    except ConfigError as e:
        log.error("%s", e)
        raise SystemExit(2)
    log.info("mcp-fleet-probe starting — %d targets, %d canaries, poll=%ds, "
             "pool=%d, threshold=%d, telegram=%s, webhook=%s",
             len(cfg.targets), len(cfg.canaries),
             POLL_INTERVAL_S, POOL_SIZE, FAIL_THRESHOLD,
             "on" if (TG_BOT_TOKEN and TG_CHAT_ID) else "OFF",
             "on" if WEBHOOK_URL else "OFF")
    # per-server: consecutive fails, and current alerted-DOWN state
    fails = {n: 0 for n in cfg.targets}
    down = {n: False for n in cfg.targets}
    func_down = {n: False for n in cfg.canaries}
    last_func = 0.0
    start_metrics_server()
    while True:
        # Fan the probes out concurrently, then apply ALL state/alert logic
        # serially in config order — deterministic regardless of which
        # target answered first.
        for name, result in probe_round(cfg.targets):
            reachability_tick(name, result, fails, down, cfg.containers)

        # functional canary round (slower cadence; runs on the first loop)
        if time.monotonic() - last_func >= FUNC_INTERVAL_S:
            last_func = time.monotonic()
            for cname, outcome in canary_round(cfg.canaries, cfg.targets):
                canary_tick(cname, cfg.canaries[cname][1], outcome, func_down)
        time.sleep(POLL_INTERVAL_S)


if __name__ == "__main__":
    main()
