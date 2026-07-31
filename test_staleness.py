#!/usr/bin/env python3
"""Unit tests for the secret-staleness probe. Stdlib unittest only; no
docker, no real secrets — value readers are injected. The webhook-sink tests
use a loopback HTTP receiver (no external network)."""
import http.server
import json
import os
import tempfile
import threading
import unittest

import staleness as S


def _consumer(values: dict):
    """Build an injectable consumer reader from {container: {VAR: value|None}}.
    A container absent from the dict => not found."""
    def reader(container, env_var):
        if container not in values:
            return (False, None)
        envs = values[container]
        if env_var not in envs:
            return (True, None)
        return (True, envs[env_var])
    return reader


def _canon(values: dict):
    """Injectable canonical reader from {source: value|None}."""
    def reader(source):
        return values.get(source)
    return reader


class TestFingerprint(unittest.TestCase):
    def test_trailing_newline_ignored(self):
        # secret files carry a trailing newline; container env does not.
        self.assertEqual(S.fingerprint("abc123\n", "salt"),
                         S.fingerprint("abc123", "salt"))

    def test_surrounding_whitespace_ignored(self):
        self.assertEqual(S.fingerprint("  k  ", "s"), S.fingerprint("k", "s"))

    def test_empty_and_none_are_sentinel(self):
        self.assertEqual(S.fingerprint("", "s"), S.FP_SENTINEL_EMPTY)
        self.assertEqual(S.fingerprint(None, "s"), S.FP_SENTINEL_EMPTY)
        self.assertEqual(S.fingerprint("   \n", "s"), S.FP_SENTINEL_EMPTY)

    def test_different_values_differ(self):
        self.assertNotEqual(S.fingerprint("k1", "s"), S.fingerprint("k2", "s"))

    def test_salt_changes_fingerprint(self):
        # Same value, different salt -> different fp (defeats offline guessing).
        self.assertNotEqual(S.fingerprint("k", "s1"), S.fingerprint("k", "s2"))

    def test_fingerprint_never_contains_value(self):
        fp = S.fingerprint("super-secret-key", "salt")
        self.assertNotIn("super-secret-key", fp)
        self.assertEqual(len(fp), 16)


class TestEvaluate(unittest.TestCase):
    SALT = "fixedsalt"

    def _eval(self, manifest, canon, cons):
        return S.evaluate(manifest, salt=self.SALT,
                          canonical_reader=_canon(canon),
                          consumer_reader=_consumer(cons))

    def test_in_sync(self):
        m = [{"secret": "example", "source": "/s/example", "container": "example-mcp", "env_var": "EXAMPLE"}]
        f = self._eval(m, {"/s/example": "KEY1\n"}, {"example-mcp": {"EXAMPLE": "KEY1"}})[0]
        self.assertEqual(f.status, S.IN_SYNC)
        self.assertEqual(f.canonical_fp, f.consumer_fp)

    def test_stale_drift_detected(self):
        # Canonical rotated to KEY2 but the container still runs KEY1.
        m = [{"secret": "example", "source": "/s/example", "container": "example-mcp", "env_var": "EXAMPLE"}]
        f = self._eval(m, {"/s/example": "KEY2\n"}, {"example-mcp": {"EXAMPLE": "KEY1"}})[0]
        self.assertEqual(f.status, S.STALE)
        self.assertNotEqual(f.canonical_fp, f.consumer_fp)

    def test_missing_canonical(self):
        m = [{"secret": "x", "source": "/s/x", "container": "c", "env_var": "V"}]
        f = self._eval(m, {"/s/x": None}, {"c": {"V": "v"}})[0]
        self.assertEqual(f.status, S.MISSING_CANONICAL)

    def test_missing_canonical_empty_file(self):
        m = [{"secret": "x", "source": "/s/x", "container": "c", "env_var": "V"}]
        f = self._eval(m, {"/s/x": "\n"}, {"c": {"V": "v"}})[0]
        self.assertEqual(f.status, S.MISSING_CANONICAL)

    def test_missing_consumer_container(self):
        m = [{"secret": "x", "source": "/s/x", "container": "gone", "env_var": "V"}]
        f = self._eval(m, {"/s/x": "v"}, {})[0]
        self.assertEqual(f.status, S.MISSING_CONSUMER)

    def test_missing_consumer_env_unset(self):
        m = [{"secret": "x", "source": "/s/x", "container": "c", "env_var": "V"}]
        f = self._eval(m, {"/s/x": "v"}, {"c": {"OTHER": "z"}})[0]
        self.assertEqual(f.status, S.MISSING_CONSUMER)

    def test_external_source_skipped(self):
        m = [{"secret": "x", "source": "external:item", "container": "c", "env_var": "V"}]
        f = self._eval(m, {}, {"c": {"V": "v"}})[0]
        self.assertEqual(f.status, S.SKIP)

    def test_no_raw_secret_in_finding(self):
        m = [{"secret": "example", "source": "/s/example", "container": "example-mcp", "env_var": "EXAMPLE"}]
        f = self._eval(m, {"/s/example": "ROTATED"}, {"example-mcp": {"EXAMPLE": "ORIGINAL"}})[0]
        blob = json.dumps(f.__dict__)
        self.assertNotIn("ROTATED", blob)
        self.assertNotIn("ORIGINAL", blob)


class TestReconcile(unittest.TestCase):
    def _f(self, status, **kw):
        d = dict(secret="example", container="example-mcp", env_var="EXAMPLE",
                 status=status, canonical_fp="aa", consumer_fp="bb", detail="")
        d.update(kw)
        return S.Finding(**d)

    def test_alert_on_first_stale_only(self):
        state = {}
        a1 = S.reconcile([self._f(S.STALE)], state)
        self.assertEqual(len(a1), 1)
        self.assertIn("Secret drift", a1[0])
        # Second tick still STALE -> no repeat alert (dedup).
        a2 = S.reconcile([self._f(S.STALE)], state)
        self.assertEqual(a2, [])

    def test_recovery_alert(self):
        state = {}
        S.reconcile([self._f(S.STALE)], state)
        a = S.reconcile([self._f(S.IN_SYNC)], state)
        self.assertEqual(len(a), 1)
        self.assertIn("cleared", a[0])

    def test_in_sync_no_alert_when_clean(self):
        self.assertEqual(S.reconcile([self._f(S.IN_SYNC)], {}), [])

    def test_skip_not_tracked(self):
        state = {}
        S.reconcile([self._f(S.SKIP)], state)
        self.assertEqual(state, {})


class TestStateRoundTrip(unittest.TestCase):
    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "sub", "state.json")
            S.save_state(p, {"k": S.STALE})
            self.assertEqual(S.load_state(p), {"k": S.STALE})

    def test_load_missing_returns_empty(self):
        self.assertEqual(S.load_state("/nonexistent/x.json"), {})


class TestMainExitCode(unittest.TestCase):
    def test_dryrun_drift_exit_1(self):
        with tempfile.TemporaryDirectory() as d:
            mpath = os.path.join(d, "m.json")
            spath = os.path.join(d, "example")
            with open(spath, "w") as fh:
                fh.write("ROTATED\n")
            with open(mpath, "w") as fh:
                json.dump([{"secret": "example", "source": spath,
                            "container": "example-mcp", "env_var": "EXAMPLE"}], fh)
            # Inject a consumer that holds the OLD value via monkeypatch.
            orig = S.read_consumer_env
            S.read_consumer_env = lambda c, v, inspect_fn=None: (True, "OLD")
            try:
                rc = S.main(["--manifest", mpath, "--dry-run"])
            finally:
                S.read_consumer_env = orig
            self.assertEqual(rc, 1)

    def test_bad_manifest_exit_2(self):
        rc = S.main(["--manifest", "/nonexistent/none.json", "--dry-run"])
        self.assertEqual(rc, 2)

    def _missing_manifest(self, d):
        """Manifest whose canonical secret file does not exist on disk."""
        mpath = os.path.join(d, "m.json")
        with open(mpath, "w") as fh:
            json.dump([{"secret": "example",
                        "source": os.path.join(d, "no-such-secret"),
                        "container": "example-mcp", "env_var": "EXAMPLE"}], fh)
        return mpath

    def test_missing_exits_0_by_default(self):
        with tempfile.TemporaryDirectory() as d:
            rc = S.main(["--manifest", self._missing_manifest(d), "--dry-run"])
            self.assertEqual(rc, 0)

    def test_fail_on_missing_exits_1(self):
        with tempfile.TemporaryDirectory() as d:
            rc = S.main(["--manifest", self._missing_manifest(d),
                         "--dry-run", "--fail-on-missing"])
            self.assertEqual(rc, 1)


class TestWebhookSink(unittest.TestCase):
    """The generic webhook shares reconcile()'s transition dedup and the
    fingerprint-only invariant — proven with a real loopback receiver and
    two real main() runs against the same state file."""

    def _webhook_server(self):
        posts = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length", 0))
                posts.append(json.loads(self.rfile.read(n)))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *_):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return posts, f"http://127.0.0.1:{srv.server_address[1]}/hook"

    def test_stale_alert_hits_webhook_once_and_dedups_via_state(self):
        posts, url = self._webhook_server()
        with tempfile.TemporaryDirectory() as d:
            mpath = os.path.join(d, "m.json")
            spath = os.path.join(d, "sec")
            state = os.path.join(d, "state.json")
            with open(spath, "w") as fh:
                fh.write("ROTATED\n")
            with open(mpath, "w") as fh:
                json.dump([{"secret": "example", "source": spath,
                            "container": "example-mcp",
                            "env_var": "EXAMPLE"}], fh)
            saved = (S.read_consumer_env, S.WEBHOOK_URL,
                     S.TG_BOT_TOKEN, S.TG_CHAT_ID)
            S.read_consumer_env = lambda c, v, inspect_fn=None: (True, "OLDKEY")
            S.WEBHOOK_URL = url
            S.TG_BOT_TOKEN = S.TG_CHAT_ID = ""
            try:
                rc1 = S.main(["--manifest", mpath, "--state-file", state])
                rc2 = S.main(["--manifest", mpath, "--state-file", state])
            finally:
                (S.read_consumer_env, S.WEBHOOK_URL,
                 S.TG_BOT_TOKEN, S.TG_CHAT_ID) = saved
        self.assertEqual((rc1, rc2), (1, 1))   # drift still exits 1 both runs
        self.assertEqual(len(posts), 1)        # but alerts only on transition
        self.assertEqual(posts[0]["source"], "mcp-fleet-probe/staleness")
        self.assertIn("STALE", posts[0]["text"])
        # Security invariant holds on the webhook path too: fingerprints only.
        self.assertNotIn("ROTATED", posts[0]["text"])
        self.assertNotIn("OLDKEY", posts[0]["text"])

    def test_webhook_failure_is_swallowed(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        S.webhook_alert("x", url=f"http://127.0.0.1:{port}/hook")  # no raise


if __name__ == "__main__":
    unittest.main(verbosity=2)
