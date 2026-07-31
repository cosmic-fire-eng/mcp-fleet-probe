#!/usr/bin/env python3
"""Secret-staleness probe — the third layer of mcp-fleet-probe.

WHAT GAP THIS FILLS
-------------------
`probe.py` already does two layers:
  * reachability — does <server>/mcp answer the `initialize` handshake?
  * functional canary — does a read-only tool call actually reach the
    upstream API, catching a credential that is *already broken at call time*?

Neither catches **silent key staleness / env drift**: a secret is rotated in
the canonical store (e.g. `/etc/my-secrets/<name>`), but a long-running
consumer container still holds the OLD value in its loaded env — because
`docker restart` does NOT reload `env_file`; only `up -d --force-recreate`
does. While the rotation grace window is open the OLD key is usually still
valid, so the functional canary PASSES and the drift is invisible. When the
old key is finally revoked the consumer breaks with zero prior warning.

This probe is a drift detector. For each declared (canonical-secret ->
consumer container env-var) binding it compares a FINGERPRINT of the value the
running container currently holds against the FINGERPRINT of the canonical
value on disk. Mismatch => STALE: the consumer is running an out-of-date
secret and needs `docker compose up -d --force-recreate` before the old key
dies.

SECURITY INVARIANT
------------------
This probe NEVER reads, logs, or transmits a raw secret value. It only ever
emits a salted, truncated SHA-256 fingerprint. A fingerprint cannot be
reversed to the secret and (with the per-run salt) cannot be brute-forced
offline across the small space of likely API keys from log capture alone.
Alerts (Telegram and/or webhook) and the JSON report carry fingerprints only.

WHERE THIS RUNS
---------------
Host-side (cron or a systemd .timer), NOT inside the probe container. Reading
another container's loaded env (`docker inspect`) and the host secret files
both need host privileges that the probe container deliberately does not have
— the same reason container restarts are delegated to a host-side spool
consumer (contrib/restart-spool-consumer.sh) rather than done in-container.
The pure comparison logic lives here and is unit-tested with injected readers
(no docker / no real secrets).

USAGE
-----
  python3 staleness.py --manifest staleness-manifest.json            # tick + alert
  python3 staleness.py --manifest staleness-manifest.json --json     # JSON report
  python3 staleness.py --manifest staleness-manifest.json --dry-run  # no alert, no state write

Exit codes: 1 if any binding is STALE, 2 on a bad manifest, else 0.
MISSING_CANONICAL / MISSING_CONSUMER exit 0 by default (they alert on
transition, but a stopped container / not-yet-provisioned secret is often
intentional); pass --fail-on-missing to make them exit 1 too.

Manifest schema (staleness-manifest.example.json): a list of bindings
  {
    "secret":    "weather.api-key",             # logical name (for reports)
    "source":    "/etc/my-secrets/weather.api-key",
    "container": "weather-mcp",
    "env_var":   "WEATHER_API_KEY"
  }
`source` may also be "external:<ref>" for secrets held in an external manager
— currently SKIPPED (no fetch is performed; a read-only export path is a
follow-on).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import secrets as _secrets
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, asdict

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("secret-staleness")

# State file: per-binding last status + dedup, so we only alert on transitions.
STATE_FILE = os.environ.get("STALENESS_STATE_FILE",
                            "/var/lib/mcp-fleet-probe/staleness-state.json")
TG_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TG_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "").strip()

# Status constants.
IN_SYNC = "IN_SYNC"            # consumer value fingerprint == canonical
STALE = "STALE"               # consumer holds a DIFFERENT value than canonical (drift!)
MISSING_CANONICAL = "MISSING_CANONICAL"  # source secret not found on disk
MISSING_CONSUMER = "MISSING_CONSUMER"    # container missing, or env_var unset in it
SKIP = "SKIP"                 # unsupported source (e.g. external:) — not evaluated

FP_SENTINEL_EMPTY = "<empty>"


def fingerprint(value: str | None, salt: str) -> str:
    """Salted, truncated SHA-256 fingerprint of a secret value.

    Trailing whitespace/newlines are stripped first: secret files are almost
    always written with a trailing '\\n' while a container env var holds the
    bare value, and we must not flag that purely-cosmetic difference as
    drift. Empty/None -> a distinct sentinel so an unset value never collides
    with a real one.
    """
    if value is None:
        return FP_SENTINEL_EMPTY
    v = value.strip()
    if v == "":
        return FP_SENTINEL_EMPTY
    return hashlib.sha256((salt + "\x00" + v).encode("utf-8")).hexdigest()[:16]


# ---- value readers (injectable for tests; never return values to callers that log) ----

def read_canonical(source: str) -> str | None:
    """Read the canonical secret value. Returns None if unreadable/unsupported.

    Only on-disk file sources are supported here. 'external:<ref>' is
    intentionally not fetched and yields None -> SKIP.
    """
    if source.startswith("external:"):
        return None
    try:
        with open(source, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except (FileNotFoundError, IsADirectoryError, PermissionError, OSError):
        return None


def _docker_inspect_env(container: str) -> list[str] | None:
    """Return the container's loaded env as ["VAR=value", ...], or None if the
    container does not exist / docker is unavailable. Pure-shell injection point
    is `inspect_fn` in evaluate(); this is the production default.
    """
    try:
        out = subprocess.run(
            ["docker", "inspect", "--format", "{{json .Config.Env}}", container],
            capture_output=True, text=True, timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    if out.returncode != 0:
        return None
    try:
        return json.loads(out.stdout.strip())
    except (json.JSONDecodeError, ValueError):
        return None


def read_consumer_env(container: str, env_var: str, inspect_fn=_docker_inspect_env) -> tuple[bool, str | None]:
    """Return (container_found, value). container_found=False => container
    missing/unavailable. value=None with container_found=True => env_var unset.
    """
    env = inspect_fn(container)
    if env is None:
        return (False, None)
    prefix = env_var + "="
    for entry in env:
        if entry.startswith(prefix):
            return (True, entry[len(prefix):])
    return (True, None)


# ---- core comparison ----

@dataclass
class Finding:
    secret: str
    container: str
    env_var: str
    status: str
    canonical_fp: str   # fingerprint only — never the value
    consumer_fp: str
    detail: str = ""


def evaluate(
    manifest: list[dict],
    salt: str | None = None,
    canonical_reader=None,
    consumer_reader=None,
) -> list[Finding]:
    """Evaluate every binding. Pure given the injected readers — no globals,
    no network. `salt` defaults to a fresh per-run random salt so fingerprints
    are not comparable across runs in captured logs. Readers default to the
    module-level functions resolved at call time (so they remain monkeypatchable).
    """
    salt = salt if salt is not None else _secrets.token_hex(8)
    canonical_reader = canonical_reader or read_canonical
    consumer_reader = consumer_reader or read_consumer_env
    findings: list[Finding] = []
    for b in manifest:
        secret = b["secret"]
        source = b["source"]
        container = b["container"]
        env_var = b["env_var"]

        if source.startswith("external:"):
            findings.append(Finding(secret, container, env_var, SKIP,
                                    "", "", "external source not evaluated"))
            continue

        canon = canonical_reader(source)
        if canon is None or canon.strip() == "":
            findings.append(Finding(secret, container, env_var, MISSING_CANONICAL,
                                    "", "", f"canonical unreadable/empty: {source}"))
            continue
        canon_fp = fingerprint(canon, salt)

        found, cval = consumer_reader(container, env_var)
        if not found:
            findings.append(Finding(secret, container, env_var, MISSING_CONSUMER,
                                    canon_fp, "", f"container not found: {container}"))
            continue
        if cval is None or cval.strip() == "":
            findings.append(Finding(secret, container, env_var, MISSING_CONSUMER,
                                    canon_fp, FP_SENTINEL_EMPTY,
                                    f"{env_var} unset in {container}"))
            continue
        cons_fp = fingerprint(cval, salt)

        status = IN_SYNC if cons_fp == canon_fp else STALE
        findings.append(Finding(secret, container, env_var, status, canon_fp, cons_fp,
                                "" if status == IN_SYNC else "consumer value differs from canonical (rotation drift)"))
    return findings


# ---- alerting + state (mirrors probe.py's transition-only model) ----
# Same two sinks as probe.py: Telegram and a generic JSON webhook
# (ALERT_WEBHOOK_URL). Whether an alert fires is decided by reconcile()'s
# transition diff before the sink layer runs, so both sinks share the same
# dedup semantics — and both carry fingerprints only, never raw secrets.

WEBHOOK_URL = os.environ.get("ALERT_WEBHOOK_URL", "").strip()


def webhook_alert(text: str, url: str | None = None) -> None:
    """POST {"source": "mcp-fleet-probe/staleness", "text": ..., "ts": ...}
    to the configured webhook. Failures are logged, never raised."""
    url = WEBHOOK_URL if url is None else url
    if not url:
        return
    payload = {"source": "mcp-fleet-probe/staleness", "text": text,
               "ts": int(time.time())}
    try:
        req = urllib.request.Request(
            url, data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
    except Exception as e:  # noqa: BLE001
        log.error("webhook alert failed (%s): %s", type(e).__name__, e)


def send_alert(text: str) -> None:
    """Fan one alert out to every configured sink; log-only if none is."""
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
    for payload in ({"chat_id": TG_CHAT_ID, "text": text, "parse_mode": "Markdown"},
                    {"chat_id": TG_CHAT_ID, "text": text}):
        try:
            req = urllib.request.Request(
                url, data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10)
            return
        except Exception as e:  # noqa: BLE001
            last = e
    log.error("telegram send failed (both modes): %s", last)


def _binding_key(f: Finding) -> str:
    return f"{f.secret}|{f.container}|{f.env_var}"


def load_state(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}


def save_state(path: str, state: dict) -> None:
    state_dir = os.path.dirname(path)
    if state_dir:  # bare filename => current directory, nothing to create
        os.makedirs(state_dir, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


def reconcile(findings: list[Finding], state: dict) -> list[str]:
    """Diff findings against prior state; return the alert lines to send and
    mutate `state` in place. Only STALE (drift) and MISSING_* transitions alert;
    IN_SYNC clears prior alerts and fires a recovery line.
    """
    alerts: list[str] = []
    for f in findings:
        k = _binding_key(f)
        prev = state.get(k, IN_SYNC)
        if f.status in (STALE, MISSING_CONSUMER, MISSING_CANONICAL):
            if prev != f.status:
                if f.status == STALE:
                    alerts.append(
                        f"🔑 *Secret drift*: `{f.container}` is running a STALE value "
                        f"for `{f.secret}` (env `{f.env_var}`). Canonical fp "
                        f"`{f.canonical_fp}` ≠ consumer fp `{f.consumer_fp}`. The secret "
                        f"was rotated but the container was only `restart`ed, not "
                        f"`up -d --force-recreate`d. Recreate it before the old key is revoked.")
                elif f.status == MISSING_CONSUMER:
                    alerts.append(f"⚠️ *Secret check*: `{f.secret}` — {f.detail}.")
                else:
                    alerts.append(f"⚠️ *Secret check*: `{f.secret}` — {f.detail}.")
            state[k] = f.status
        elif f.status == IN_SYNC:
            if prev in (STALE, MISSING_CONSUMER, MISSING_CANONICAL):
                alerts.append(f"✅ *Secret drift cleared*: `{f.container}` now in sync "
                              f"for `{f.secret}`.")
            state[k] = IN_SYNC
        else:  # SKIP — don't track
            pass
    return alerts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="secret-staleness probe — detects containers running a "
                    "rotated-away (stale) secret value")
    ap.add_argument("--manifest", required=True, help="path to bindings manifest JSON")
    ap.add_argument("--json", action="store_true", help="print JSON report to stdout")
    ap.add_argument("--dry-run", action="store_true", help="no alerts, no state write")
    ap.add_argument("--fail-on-missing", action="store_true",
                    help="also exit 1 on MISSING_CANONICAL / MISSING_CONSUMER "
                         "(a binding that could not be verified). Default is "
                         "exit 0 for those: a stopped container or a not-yet-"
                         "provisioned secret file is often intentional, and "
                         "they already alert on transition.")
    ap.add_argument("--state-file", default=STATE_FILE)
    args = ap.parse_args(argv)

    try:
        with open(args.manifest, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (FileNotFoundError, json.JSONDecodeError, OSError) as e:
        log.error("cannot load manifest %s: %s", args.manifest, e)
        return 2
    if not isinstance(manifest, list):
        log.error("manifest must be a JSON list of bindings")
        return 2

    findings = evaluate(manifest)
    n_stale = sum(1 for f in findings if f.status == STALE)
    n_missing = sum(1 for f in findings
                    if f.status in (MISSING_CANONICAL, MISSING_CONSUMER))
    log.info("evaluated %d bindings — %d STALE, %d MISSING, %d in-sync",
             len(findings), n_stale, n_missing,
             sum(1 for f in findings if f.status == IN_SYNC))

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))

    if not args.dry_run:
        state = load_state(args.state_file)
        alerts = reconcile(findings, state)
        for line in alerts:
            log.info("ALERT %s", line.replace("*", "").replace("`", ""))
            send_alert(line)
        save_state(args.state_file, state)

    # Non-zero exit if any drift (and, opted-in, any unverifiable binding),
    # so a systemd/cron wrapper can surface it.
    if n_stale or (args.fail_on_missing and n_missing):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
