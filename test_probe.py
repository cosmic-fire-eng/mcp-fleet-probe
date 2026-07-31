#!/usr/bin/env python3
"""Unit tests for probe.py. Stdlib unittest only — canned MCP servers are
spun up on 127.0.0.1 ephemeral ports with http.server, so the real urllib
code path (including SSE vs plain-JSON parsing, HTTP errors, and timeouts)
is exercised without any network access beyond loopback."""
import http.server
import json
import os
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

import probe as P


# ---------------------------------------------------------------------------
# Canned MCP server helpers
# ---------------------------------------------------------------------------

def _serve(reply_fn):
    """Start a loopback HTTP server. reply_fn(rpc_dict, handler) must return
    (status_code, content_type, body_bytes) or None if it handled the
    response itself. Returns (server, url). server.requests collects
    (rpc_dict, headers_dict) per request."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length)
            try:
                rpc = json.loads(raw)
            except ValueError:
                rpc = {}
            self.server.requests.append((rpc, dict(self.headers)))
            out = reply_fn(rpc, self)
            if out is None:
                return
            code, ctype, body = out
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            if code == 200 and rpc.get("method") == "initialize":
                self.send_header("Mcp-Session-Id", "sess-1")
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass  # client gave up (timeout test) — irrelevant to the server

        def handle(self):
            try:
                super().handle()
            except BrokenPipeError:
                pass

        def log_message(self, *_):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    srv.requests = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/mcp"


def _json_rpc(result) -> tuple:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}).encode()
    return (200, "application/json", body)


def _sse_rpc(payload: dict) -> tuple:
    body = (b"event: message\ndata: " + json.dumps(payload).encode() + b"\n\n")
    return (200, "text/event-stream", body)


def _healthy_server(tool_count=3, sse=False):
    """A well-behaved MCP server: initialize, notifications, tools/list."""
    tools = [{"name": f"tool_{i}"} for i in range(tool_count)]

    def reply(rpc, _handler):
        method = rpc.get("method")
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {}}
        elif method == "notifications/initialized":
            return (202, "application/json", b"")
        elif method == "tools/list":
            result = {"tools": tools}
        else:
            result = {}
        payload = {"jsonrpc": "2.0", "id": rpc.get("id"), "result": result}
        if sse:
            return _sse_rpc(payload)
        return (200, "application/json", json.dumps(payload).encode())

    return _serve(reply)


class _ServerMixin(unittest.TestCase):
    def setUp(self):
        self._servers = []

    def tearDown(self):
        for srv in self._servers:
            srv.shutdown()
            srv.server_close()

    def serve(self, reply_fn):
        srv, url = _serve(reply_fn)
        self._servers.append(srv)
        return srv, url


# ---------------------------------------------------------------------------
# _parse_rpc_body
# ---------------------------------------------------------------------------

class TestParseRpcBody(unittest.TestCase):
    def test_plain_json(self):
        self.assertEqual(P._parse_rpc_body(b'{"id": 1}'), {"id": 1})

    def test_sse(self):
        raw = b'event: message\ndata: {"id": 2}\n\n'
        self.assertEqual(P._parse_rpc_body(raw), {"id": 2})

    def test_sse_skips_bad_data_lines(self):
        raw = b'data: not-json\ndata: {"ok": true}\n'
        self.assertEqual(P._parse_rpc_body(raw), {"ok": True})

    def test_empty(self):
        self.assertIsNone(P._parse_rpc_body(b""))
        self.assertIsNone(P._parse_rpc_body(b"   \n"))

    def test_garbage(self):
        self.assertIsNone(P._parse_rpc_body(b"<html>proxy error</html>"))
        self.assertIsNone(P._parse_rpc_body(b"{not json"))


# ---------------------------------------------------------------------------
# probe_one (reachability + tool counting)
# ---------------------------------------------------------------------------

class TestProbeOne(_ServerMixin):
    def test_up_json_with_tool_count(self):
        srv, url = _healthy_server(tool_count=3, sse=False)
        self._servers.append(srv)
        status, detail, latency, tools = P.probe_one(url)
        self.assertEqual(status, "UP")
        self.assertEqual(tools, 3)
        self.assertIsNotNone(latency)

    def test_up_sse_with_tool_count(self):
        srv, url = _healthy_server(tool_count=2, sse=True)
        self._servers.append(srv)
        status, _detail, _lat, tools = P.probe_one(url)
        self.assertEqual(status, "UP")
        self.assertEqual(tools, 2)

    def test_auth_gated_401_is_up(self):
        def reply(_rpc, _h):
            return (401, "application/json", b'{"error": "unauthorized"}')
        _srv, url = self.serve(reply)
        status, detail, latency, tools = P.probe_one(url)
        self.assertEqual(status, "UP")
        self.assertEqual(detail, "http 401")
        self.assertIsNone(tools)

    def test_5xx_is_down(self):
        def reply(_rpc, _h):
            return (503, "text/plain", b"upstream sad")
        _srv, url = self.serve(reply)
        status, detail, latency, tools = P.probe_one(url)
        self.assertEqual(status, "DOWN")
        self.assertEqual(detail, "http 503")
        self.assertIsNone(latency)

    def test_connection_refused_is_down(self):
        # Grab a free port, then close it so nothing listens there.
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        status, detail, _lat, _tools = P.probe_one(f"http://127.0.0.1:{port}/mcp")
        self.assertEqual(status, "DOWN")

    def test_timeout_is_down(self):
        def reply(_rpc, _h):
            time.sleep(1.0)
            return _json_rpc({})
        _srv, url = self.serve(reply)
        status, detail, _lat, _tools = P.probe_one(url, timeout=0.2)
        self.assertEqual(status, "DOWN")

    def test_tools_list_failure_leaves_count_none(self):
        def reply(rpc, _h):
            if rpc.get("method") == "initialize":
                return _json_rpc({"protocolVersion": "2025-06-18"})
            return (500, "text/plain", b"nope")
        _srv, url = self.serve(reply)
        status, _detail, _lat, tools = P.probe_one(url)
        self.assertEqual(status, "UP")   # tools/list failure must not flip DOWN
        self.assertIsNone(tools)


# ---------------------------------------------------------------------------
# The held-open-SSE hang: one server streaming keepalives forever must not
# stall the (sequential) probe loop
# ---------------------------------------------------------------------------

def _sse_keepalive_hang_reply(_rpc, handler):
    """Spec-legal pathological server: 200 + text/event-stream, then keepalive
    comments forever — never a data event, never EOF. Each write resets the
    client's socket timeout, which is exactly what made a plain .read() hang
    indefinitely. The loop ends when the client hangs up (or after a hard cap
    so the test can never wedge the suite)."""
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.end_headers()
    hard_cap = time.monotonic() + 30
    try:
        while time.monotonic() < hard_cap and not getattr(handler.server, "stop", False):
            handler.wfile.write(b": keepalive\n\n")
            handler.wfile.flush()
            time.sleep(0.05)
    except (BrokenPipeError, ConnectionResetError):
        pass  # client gave up — that is the fix working
    return None


class TestSseHangDoesNotBlock(_ServerMixin):
    def test_probe_one_returns_despite_held_open_sse(self):
        """Regression: r.read() on a kept-alive SSE stream never hit EOF or a
        socket timeout, so probe_one hung forever and one bad server froze
        monitoring for the whole fleet. With the bounded read, probe_one must
        return well within a few timeout budgets."""
        srv, url = self.serve(_sse_keepalive_hang_reply)
        t0 = time.monotonic()
        status, _detail, _lat, tools = P.probe_one(url, timeout=1.0)
        elapsed = time.monotonic() - t0
        srv.stop = True
        # 3 sequential RPCs (initialize / initialized / tools/list), each
        # bounded by ~2x the 1s timeout — anywhere near the old behavior
        # (infinite) blows straight through this bound.
        self.assertLess(elapsed, 10.0)
        # The server DID respond 200 — it is reachable, just useless for
        # tool counting.
        self.assertEqual(status, "UP")
        self.assertIsNone(tools)

    def test_func_check_returns_despite_held_open_sse(self):
        srv, url = self.serve(_sse_keepalive_hang_reply)
        t0 = time.monotonic()
        ok, kind, detail = P.func_check(url, "hangsrv", "some_tool", {})
        elapsed = time.monotonic() - t0
        srv.stop = True
        self.assertLess(elapsed, 25.0)  # single RPC, 15s budget
        self.assertFalse(ok)
        self.assertEqual(kind, "ERROR")
        self.assertEqual(detail, "no-data")

    def test_read_bounded_caps_a_flooding_stream(self):
        """A server that floods garbage SSE data as fast as it can attacks
        memory rather than time: the read must stop at the byte cap, well
        before the time budget."""
        def flood(_rpc, handler):
            handler.send_response(200)
            handler.send_header("Content-Type", "text/event-stream")
            handler.end_headers()
            chunk = b"data: " + b"A" * 8190 + b"\n"   # never parses as JSON
            hard_cap = time.monotonic() + 30
            try:
                while (time.monotonic() < hard_cap
                       and not getattr(handler.server, "stop", False)):
                    handler.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return None

        srv, url = self.serve(flood)
        req = urllib.request.Request(
            url, data=b"{}", method="POST",
            headers={"Content-Type": "application/json"})
        t0 = time.monotonic()
        with urllib.request.urlopen(req, timeout=10) as r:
            buf = P._read_bounded(r, 10)
        elapsed = time.monotonic() - t0
        srv.stop = True
        # Cap is checked between chunks, so allow one chunk of overshoot.
        self.assertLessEqual(len(buf), P._MAX_BODY_BYTES + 8192)
        self.assertLess(elapsed, 8.0)   # size cap fires long before the budget

    def test_read_bounded_stops_early_on_complete_message(self):
        """The bounded read must not wait out its full budget once a complete
        JSON-RPC message has arrived (normal servers stay fast)."""
        srv, url = _healthy_server(tool_count=1, sse=True)
        self._servers.append(srv)
        t0 = time.monotonic()
        status, _detail, _lat, tools = P.probe_one(url, timeout=5.0)
        elapsed = time.monotonic() - t0
        self.assertEqual(status, "UP")
        self.assertEqual(tools, 1)
        self.assertLess(elapsed, 3.0)   # nowhere near 3 x 5s budgets


# ---------------------------------------------------------------------------
# func_check (canaries) — including the SSE-vs-plain-JSON regression
# ---------------------------------------------------------------------------

def _canary_result(text, is_error=False):
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


class TestFuncCheck(_ServerMixin):
    def test_plain_json_success_regression(self):
        """Regression: canaries used to parse only SSE responses, so a server
        answering tools/call with plain application/json false-failed with
        ERROR no-data."""
        def reply(_rpc, _h):
            return _json_rpc(_canary_result("3 items found"))
        _srv, url = self.serve(reply)
        ok, kind, detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertTrue(ok)
        self.assertEqual(kind, "OK")

    def test_sse_success(self):
        def reply(rpc, _h):
            return _sse_rpc({"jsonrpc": "2.0", "id": rpc.get("id"),
                             "result": _canary_result("sunny")})
        _srv, url = self.serve(reply)
        ok, kind, _detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertTrue(ok)
        self.assertEqual(kind, "OK")

    def test_rpc_error_auth_classified(self):
        def reply(rpc, _h):
            body = json.dumps({"jsonrpc": "2.0", "id": rpc.get("id"),
                               "error": {"code": -32000,
                                         "message": "oauth invalid_grant: token revoked"}}).encode()
            return (200, "application/json", body)
        _srv, url = self.serve(reply)
        ok, kind, detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "AUTH")
        self.assertIn("invalid_grant", detail)

    def test_rpc_error_generic_classified(self):
        def reply(rpc, _h):
            body = json.dumps({"jsonrpc": "2.0", "id": rpc.get("id"),
                               "error": {"code": -32000,
                                         "message": "upstream exploded"}}).encode()
            return (200, "application/json", body)
        _srv, url = self.serve(reply)
        ok, kind, _detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "ERROR")

    def test_is_error_content_auth(self):
        def reply(_rpc, _h):
            return _json_rpc(_canary_result("auth: refresh failed", is_error=True))
        _srv, url = self.serve(reply)
        ok, kind, _detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "AUTH")

    def test_is_error_content_generic(self):
        def reply(_rpc, _h):
            return _json_rpc(_canary_result("something broke", is_error=True))
        _srv, url = self.serve(reply)
        ok, kind, _detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "ERROR")

    def test_healthy_text_with_token_word_not_flagged(self):
        # "nextPageToken" style content must not be mistaken for an error.
        def reply(_rpc, _h):
            return _json_rpc(_canary_result('{"items": [], "nextPageToken": "abc"}'))
        _srv, url = self.serve(reply)
        ok, kind, _detail = P.func_check(url, "tickets", "list_issues", {})
        self.assertTrue(ok)

    def test_unreachable(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        ok, kind, _detail = P.func_check(f"http://127.0.0.1:{port}/mcp",
                                         "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "UNREACHABLE")

    def test_empty_body_is_error(self):
        def reply(_rpc, _h):
            return (200, "application/json", b"")
        _srv, url = self.serve(reply)
        ok, kind, detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "ERROR")
        self.assertEqual(detail, "no-data")

    def test_bearer_header_sent_from_env(self):
        def reply(_rpc, _h):
            return _json_rpc(_canary_result("ok"))
        srv, url = self.serve(reply)
        os.environ["PROBE_BEARER_WEATHER"] = "s3cret-bearer"
        try:
            P.func_check(url, "weather", "get_forecast", {})
        finally:
            del os.environ["PROBE_BEARER_WEATHER"]
        _rpc, headers = srv.requests[0]
        self.assertEqual(headers.get("Authorization"), "Bearer s3cret-bearer")

    def test_no_bearer_header_by_default(self):
        def reply(_rpc, _h):
            return _json_rpc(_canary_result("ok"))
        srv, url = self.serve(reply)
        P.func_check(url, "weather", "get_forecast", {})
        _rpc, headers = srv.requests[0]
        self.assertNotIn("Authorization", headers)

    def test_http_401_is_auth_by_status(self):
        """HTTP status beats keyword sniffing: a 401 on tools/call is
        auth-shaped even though no auth keyword appears anywhere."""
        def reply(_rpc, _h):
            return (401, "text/plain", b"nope")
        _srv, url = self.serve(reply)
        ok, kind, detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "AUTH")
        self.assertEqual(detail, "http 401")

    def test_http_403_is_auth_by_status(self):
        def reply(_rpc, _h):
            return (403, "text/plain", b"forbidden")
        _srv, url = self.serve(reply)
        ok, kind, detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "AUTH")
        self.assertEqual(detail, "http 403")

    def test_http_500_is_error_not_unreachable(self):
        """A 5xx means the server answered — that is a server error, not
        unreachability (previously misclassified UNREACHABLE)."""
        def reply(_rpc, _h):
            return (500, "text/plain", b"boom")
        _srv, url = self.serve(reply)
        ok, kind, detail = P.func_check(url, "weather", "get_forecast", {})
        self.assertFalse(ok)
        self.assertEqual(kind, "ERROR")
        self.assertEqual(detail, "http 500")


# ---------------------------------------------------------------------------
# Concurrent probe rounds (probe_round / canary_round)
# ---------------------------------------------------------------------------

def _stall_reply(delay_s):
    """Server that sleeps past the client's timeout before answering —
    from the probe's side this target simply times out (DOWN)."""
    def reply(_rpc, _handler):
        time.sleep(delay_s)
        return _json_rpc({})
    return reply


def _delayed_healthy_server(delay_s, tool_count=1):
    """Healthy MCP server whose initialize reply is delayed by delay_s
    (still within the probe timeout); follow-up RPCs answer immediately."""
    def reply(rpc, _handler):
        method = rpc.get("method")
        if method == "initialize":
            time.sleep(delay_s)
            result = {"protocolVersion": "2025-06-18", "capabilities": {}}
        elif method == "notifications/initialized":
            return (202, "application/json", b"")
        elif method == "tools/list":
            result = {"tools": [{"name": f"t{i}"} for i in range(tool_count)]}
        else:
            result = {}
        return (200, "application/json",
                json.dumps({"jsonrpc": "2.0", "id": rpc.get("id"),
                            "result": result}).encode())
    return _serve(reply)


def _tracking_server(delay_s=0.3):
    """Threaded server that records the PEAK number of concurrently in-flight
    requests. Answers 503 so probe_one stops after a single RPC per target.
    Returns (server, url, state) with state["peak"] maintained under a lock."""
    lock = threading.Lock()
    state = {"cur": 0, "peak": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            with lock:
                state["cur"] += 1
                state["peak"] = max(state["peak"], state["cur"])
            try:
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                time.sleep(delay_s)  # force overlap so the peak is meaningful
                body = b"busy"
                self.send_response(503)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            finally:
                with lock:
                    state["cur"] -= 1

        def log_message(self, *_):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/mcp", state


class TestConcurrentProbeRound(_ServerMixin):
    def test_slow_target_does_not_delay_the_round(self):
        """The core of the concurrency fix: with sequential probing a round's
        wall time was the SUM of per-target budgets, so these four targets
        (three stalling into their 1s timeout, one fast) would cost >= 3s.
        Concurrently the round must take ~one timeout budget (the max)."""
        targets = {}
        for i in range(3):
            _srv, url = self.serve(_stall_reply(2.0))
            targets[f"slow{i}"] = url
        fsrv, furl = _healthy_server(tool_count=2)
        self._servers.append(fsrv)
        targets["fast"] = furl
        t0 = time.monotonic()
        out = P.probe_round(targets, timeout=1.0, pool_size=4)
        elapsed = time.monotonic() - t0
        # Serial floor is 3 x 1.0s of timeouts; concurrent is ~max, i.e. one
        # 1.0s budget + overhead. 2.5s cleanly separates the two behaviors.
        self.assertLess(elapsed, 2.5)
        statuses = dict((n, r[0]) for n, r in out)
        self.assertEqual(statuses, {"slow0": "DOWN", "slow1": "DOWN",
                                    "slow2": "DOWN", "fast": "UP"})

    def test_pool_is_bounded(self):
        """8 targets against a peak-concurrency-tracking server with
        pool_size=3: the server must never observe more than 3 in-flight
        requests (and must observe overlap, proving real concurrency)."""
        srv, url, state = _tracking_server(delay_s=0.3)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        targets = {f"t{i}": url for i in range(8)}
        out = P.probe_round(targets, timeout=5.0, pool_size=3)
        self.assertEqual(len(out), 8)
        self.assertLessEqual(state["peak"], 3)
        self.assertGreaterEqual(state["peak"], 2)

    def test_results_in_config_order_despite_completion_order(self):
        """The first-listed target completes LAST; results must still come
        back in config order — not completion order, not alphabetical."""
        ssrv, surl = _delayed_healthy_server(0.7)
        fsrv, furl = _healthy_server(tool_count=1)
        self._servers += [ssrv, fsrv]
        targets = {"zeta-slow": surl, "alpha-fast": furl}
        out = P.probe_round(targets, timeout=5.0, pool_size=2)
        self.assertEqual([n for n, _ in out], ["zeta-slow", "alpha-fast"])
        self.assertTrue(all(r[0] == "UP" for _, r in out))

    def test_metrics_ordering_deterministic_under_concurrency(self):
        """Two rounds whose targets complete in opposite orders must render
        the /metrics server lines in the identical stable order."""
        def run_round(delays):
            with P._METRICS_LOCK:
                P._SERVER_STATE.clear()
            targets = {}
            for name, d in delays:
                srv, url = _delayed_healthy_server(d)
                self._servers.append(srv)
                targets[name] = url
            fails = {n: 0 for n in targets}
            down = {n: False for n in targets}
            for name, result in P.probe_round(targets, timeout=5.0,
                                              pool_size=4):
                P.reachability_tick(name, result, fails, down, {},
                                    alert=lambda _m: None, threshold=3)
            rendered = P._render_metrics()
            return [ln.split('server="')[1].split('"')[0]
                    for ln in rendered.splitlines()
                    if ln.startswith("mcp_probe_up{")]

        order1 = run_round([("bravo", 0.5), ("alpha", 0.0), ("charlie", 0.25)])
        order2 = run_round([("bravo", 0.0), ("alpha", 0.5), ("charlie", 0.0)])
        self.assertEqual(order1, order2)
        self.assertEqual(order1, ["alpha", "bravo", "charlie"])

    def test_pool_size_one_is_serial_but_correct(self):
        srv, url = _healthy_server(tool_count=2)
        self._servers.append(srv)
        out = P.probe_round({"a": url, "b": url}, timeout=5.0, pool_size=1)
        self.assertEqual([n for n, _ in out], ["a", "b"])
        self.assertTrue(all(r[0] == "UP" for _, r in out))

    def test_canary_round_config_order_and_results(self):
        _oksrv, okurl = self.serve(
            lambda _rpc, _h: _json_rpc(_canary_result("fine")))

        def slow_ok(_rpc, _h):
            time.sleep(0.4)
            return _json_rpc(_canary_result("slow but fine"))
        _ssrv, slowurl = self.serve(slow_ok)
        targets = {"slowsrv": slowurl, "oksrv": okurl}
        canaries = {"z-slow": ("slowsrv", "toolA", {}),
                    "a-fast": ("oksrv", "toolB", {})}
        out = P.canary_round(canaries, targets, pool_size=2)
        self.assertEqual([c for c, _ in out], ["z-slow", "a-fast"])
        self.assertTrue(all(o[0] for _, o in out))


# ---------------------------------------------------------------------------
# load_config
# ---------------------------------------------------------------------------

class TestLoadConfig(unittest.TestCase):
    def _write(self, obj) -> str:
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as fh:
            if isinstance(obj, str):
                fh.write(obj)
            else:
                json.dump(obj, fh)
        self.addCleanup(os.unlink, path)
        return path

    def test_valid_full_config(self):
        path = self._write({
            "targets": {"weather": "http://weather-mcp:8080/mcp"},
            "canaries": {"weather": ["weather", "get_forecast", {"city": "Oslo"}]},
            "containers": {"weather": "weather-mcp"},
        })
        cfg = P.load_config(path)
        self.assertEqual(cfg.targets["weather"], "http://weather-mcp:8080/mcp")
        self.assertEqual(cfg.canaries["weather"],
                         ("weather", "get_forecast", {"city": "Oslo"}))
        self.assertEqual(cfg.containers["weather"], "weather-mcp")

    def test_canary_args_optional(self):
        path = self._write({
            "targets": {"w": "http://w:1/mcp"},
            "canaries": {"w": ["w", "ping"]},
        })
        cfg = P.load_config(path)
        self.assertEqual(cfg.canaries["w"], ("w", "ping", {}))

    def test_targets_only_is_valid(self):
        path = self._write({"targets": {"w": "https://w.example/mcp"}})
        cfg = P.load_config(path)
        self.assertEqual(cfg.canaries, {})
        self.assertEqual(cfg.containers, {})

    def test_missing_file(self):
        with self.assertRaises(P.ConfigError):
            P.load_config("/nonexistent/targets.json")

    def test_invalid_json(self):
        path = self._write("{not json")
        with self.assertRaises(P.ConfigError):
            P.load_config(path)

    def test_empty_targets_rejected(self):
        path = self._write({"targets": {}})
        with self.assertRaises(P.ConfigError):
            P.load_config(path)

    def test_non_http_url_rejected(self):
        path = self._write({"targets": {"w": "ftp://w/mcp"}})
        with self.assertRaises(P.ConfigError):
            P.load_config(path)

    def test_canary_unknown_server_rejected(self):
        path = self._write({"targets": {"w": "http://w:1/mcp"},
                            "canaries": {"x": ["ghost", "ping"]}})
        with self.assertRaises(P.ConfigError):
            P.load_config(path)

    def test_container_not_a_target_rejected(self):
        path = self._write({"targets": {"w": "http://w:1/mcp"},
                            "containers": {"ghost": "ghost-mcp"}})
        with self.assertRaises(P.ConfigError):
            P.load_config(path)

    def test_malformed_canary_rejected(self):
        path = self._write({"targets": {"w": "http://w:1/mcp"},
                            "canaries": {"w": "not-a-list"}})
        with self.assertRaises(P.ConfigError):
            P.load_config(path)

    def test_container_name_path_tricks_rejected(self):
        # The container name becomes the restart-spool filename; anything that
        # could traverse out of the spool dir must be rejected at load time,
        # even though the config is operator-trusted (defense in depth).
        for evil in ("../../etc/cron.d/evil", "a/b", "/etc/passwd",
                     "..", ".hidden", "", "back\\slash", "-leading-dash"):
            path = self._write({"targets": {"w": "http://w:1/mcp"},
                                "containers": {"w": evil}})
            with self.assertRaises(P.ConfigError, msg=f"accepted {evil!r}"):
                P.load_config(path)

    def test_normal_docker_container_names_accepted(self):
        for ok in ("weather-mcp", "stack_web.1", "a", "A1-b_c.d"):
            path = self._write({"targets": {"w": "http://w:1/mcp"},
                                "containers": {"w": ok}})
            self.assertEqual(P.load_config(path).containers["w"], ok)


# ---------------------------------------------------------------------------
# State machine: reachability_tick / canary_tick (alert emission)
# ---------------------------------------------------------------------------

UP_RESULT = ("UP", "200 12ms tools=3", 0.012, 3)
DOWN_RESULT = ("DOWN", "URLError", None, None)


class TestReachabilityTick(unittest.TestCase):
    def setUp(self):
        P._SERVER_STATE.clear()
        self.alerts = []
        self.spool = tempfile.mkdtemp()
        self.fails = {"weather": 0}
        self.down = {"weather": False}

    def _tick(self, result, containers=None):
        return P.reachability_tick(
            "weather", result, self.fails, self.down,
            containers if containers is not None else {},
            spool_dir=self.spool, alert=self.alerts.append, threshold=3)

    def test_no_alert_below_threshold(self):
        self._tick(DOWN_RESULT)
        self._tick(DOWN_RESULT)
        self.assertEqual(self.alerts, [])
        self.assertEqual(self.fails["weather"], 2)
        self.assertFalse(self.down["weather"])

    def test_down_alert_at_threshold_no_container(self):
        for _ in range(3):
            self._tick(DOWN_RESULT)
        self.assertTrue(self.down["weather"])
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("MCP DOWN", self.alerts[0])
        self.assertIn("manual fix", self.alerts[0])

    def test_down_alert_writes_spool_request(self):
        for _ in range(3):
            self._tick(DOWN_RESULT, containers={"weather": "weather-mcp"})
        req = os.path.join(self.spool, "weather-mcp.req")
        self.assertTrue(os.path.exists(req))
        with open(req) as fh:
            self.assertEqual(fh.read(), "weather")
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("Restart requested", self.alerts[0])

    def test_hostile_container_name_never_escapes_spool(self):
        # Belt-and-braces at the write site: even if a hostile name slipped
        # past config validation, no file may be created outside the spool dir
        # — the DOWN alert degrades to "restart request FAILED" instead.
        escape_target = os.path.join(os.path.dirname(self.spool), "escape.req")
        for _ in range(3):
            self._tick(DOWN_RESULT, containers={"weather": "../escape"})
        self.assertFalse(os.path.exists(escape_target))
        self.assertEqual(os.listdir(self.spool), [])
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("FAILED", self.alerts[0])

    def test_no_repeat_alert_while_down(self):
        for _ in range(5):
            self._tick(DOWN_RESULT)
        self.assertEqual(len(self.alerts), 1)

    def test_recovery_alert(self):
        for _ in range(3):
            self._tick(DOWN_RESULT)
        self._tick(UP_RESULT)
        self.assertEqual(len(self.alerts), 2)
        self.assertIn("recovered", self.alerts[1])
        self.assertFalse(self.down["weather"])
        self.assertEqual(self.fails["weather"], 0)

    def test_up_when_healthy_is_silent(self):
        self._tick(UP_RESULT)
        self._tick(UP_RESULT)
        self.assertEqual(self.alerts, [])

    def test_metrics_state_updated(self):
        self._tick(UP_RESULT)
        st = P._SERVER_STATE["weather"]
        self.assertEqual(st["up"], 1)
        self.assertEqual(st["tools"], 3)
        self._tick(DOWN_RESULT)
        st = P._SERVER_STATE["weather"]
        self.assertEqual(st["up"], 0)
        self.assertEqual(st["fails"], 1)


class TestCanaryTick(unittest.TestCase):
    def setUp(self):
        P._CANARY_STATE.clear()
        self.alerts = []
        self.func_down = {"weather": False}

    def _tick(self, outcome):
        return P.canary_tick("weather", "get_forecast", outcome,
                             self.func_down, alert=self.alerts.append)

    def test_auth_failure_alerts_once(self):
        self._tick((False, "AUTH", "oauth refresh failed"))
        self._tick((False, "AUTH", "oauth refresh failed"))
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("AUTH", self.alerts[0])
        self.assertIn("re-auth", self.alerts[0])
        self.assertTrue(self.func_down["weather"])

    def test_error_failure_alert_text(self):
        self._tick((False, "ERROR", "boom"))
        self.assertEqual(len(self.alerts), 1)
        self.assertIn("ERROR", self.alerts[0])
        self.assertNotIn("re-auth", self.alerts[0])

    def test_recovery_alert(self):
        self._tick((False, "ERROR", "boom"))
        self._tick((True, "OK", "fine"))
        self.assertEqual(len(self.alerts), 2)
        self.assertIn("recovery", self.alerts[1])
        self.assertFalse(self.func_down["weather"])

    def test_ok_when_healthy_is_silent(self):
        self._tick((True, "OK", "fine"))
        self.assertEqual(self.alerts, [])

    def test_metrics_state_updated(self):
        self._tick((False, "AUTH", "oauth refresh failed"))
        cs = P._CANARY_STATE["weather"]
        self.assertEqual(cs["ok"], 0)
        self.assertEqual(cs["kind"], "AUTH")
        self._tick((True, "OK", "fine"))
        cs = P._CANARY_STATE["weather"]
        self.assertEqual(cs["ok"], 1)
        self.assertIn("last_success", cs)


# ---------------------------------------------------------------------------
# Prometheus rendering
# ---------------------------------------------------------------------------

class TestRenderMetrics(unittest.TestCase):
    def setUp(self):
        P._SERVER_STATE.clear()
        P._CANARY_STATE.clear()

    def test_render(self):
        P._SERVER_STATE["weather"] = {"up": 1, "fails": 0, "latency": 0.0412,
                                      "tools": 6, "last_success": 1750000000.0}
        P._SERVER_STATE["tickets"] = {"up": 0, "fails": 3}
        P._CANARY_STATE["weather"] = {"ok": 0, "kind": "AUTH",
                                      "last_success": 1750000000.0}
        out = P._render_metrics()
        self.assertIn('mcp_probe_up{server="weather"} 1', out)
        self.assertIn('mcp_probe_latency_seconds{server="weather"} 0.0412', out)
        self.assertIn('mcp_probe_tools{server="weather"} 6', out)
        self.assertIn('mcp_probe_up{server="tickets"} 0', out)
        self.assertIn('mcp_probe_consecutive_failures{server="tickets"} 3', out)
        self.assertIn('mcp_canary_ok{canary="weather"} 0', out)
        self.assertIn('mcp_canary_auth_error{canary="weather"} 1', out)
        self.assertIn('mcp_probe_last_success_timestamp_seconds{server="weather"} 1750000000', out)

    def test_label_values_escaped(self):
        P._SERVER_STATE['we"ird\\name'] = {"up": 1, "fails": 0}
        out = P._render_metrics()
        self.assertIn('mcp_probe_up{server="we\\"ird\\\\name"} 1', out)


class TestMetricsServer(unittest.TestCase):
    def setUp(self):
        P._SERVER_STATE.clear()
        P._CANARY_STATE.clear()

    def test_slow_scraper_does_not_block_others(self):
        """Regression for the single-threaded exporter: a connection that
        never sends its request line (slowloris-style, or just a wedged
        scraper) used to occupy the sole handler thread, so every later
        scrape timed out. With ThreadingHTTPServer other scrapes proceed."""
        P._SERVER_STATE["weather"] = {"up": 1, "fails": 0}
        srv = P.start_metrics_server(port=0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]

        stalled = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(stalled.close)   # opens, then sends nothing
        time.sleep(0.1)                  # let the server accept it

        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/metrics", timeout=3) as r:
            body = r.read().decode()
        self.assertEqual(r.status, 200)
        self.assertIn('mcp_probe_up{server="weather"} 1', body)

    def test_non_metrics_path_404(self):
        srv = P.start_metrics_server(port=0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        port = srv.server_address[1]
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/other", timeout=3)
        self.assertEqual(ctx.exception.code, 404)


# ---------------------------------------------------------------------------
# Webhook alert sink — a real loopback receiver, shared transition dedup
# ---------------------------------------------------------------------------

def _ok_json(_rpc, _h):
    return (200, "application/json", b"{}")


class TestWebhookAlert(_ServerMixin):
    def _patch_sinks(self, webhook_url):
        """Point the webhook at `webhook_url` and disable Telegram for the
        duration of the test (restored afterwards)."""
        saved = (P.WEBHOOK_URL, P.TG_BOT_TOKEN, P.TG_CHAT_ID)

        def restore():
            P.WEBHOOK_URL, P.TG_BOT_TOKEN, P.TG_CHAT_ID = saved
        self.addCleanup(restore)
        P.WEBHOOK_URL = webhook_url
        P.TG_BOT_TOKEN = P.TG_CHAT_ID = ""

    def test_webhook_posts_json_payload(self):
        srv, url = self.serve(_ok_json)
        P.webhook_alert("🚨 test alert", url=url)
        (payload, headers), = srv.requests
        self.assertEqual(payload["source"], "mcp-fleet-probe")
        self.assertEqual(payload["text"], "🚨 test alert")
        self.assertIsInstance(payload["ts"], int)
        self.assertEqual(headers.get("Content-Type"), "application/json")

    def test_webhook_delivery_failure_is_swallowed(self):
        # Alerting must never take the probe loop down.
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        P.webhook_alert("x", url=f"http://127.0.0.1:{port}/hook")  # no raise

    def test_send_alert_uses_configured_webhook(self):
        srv, url = self.serve(_ok_json)
        self._patch_sinks(url)
        P.send_alert("hello")
        self.assertEqual(len(srv.requests), 1)
        self.assertEqual(srv.requests[0][0]["text"], "hello")

    def test_no_sink_configured_logs_suppressed(self):
        self._patch_sinks("")
        with self.assertLogs(P.log, level="WARNING") as cm:
            P.send_alert("nobody home")
        self.assertTrue(any("suppressed" in m for m in cm.output))

    def test_webhook_shares_transition_dedup(self):
        """The webhook goes through the SAME transition state machine as
        Telegram: five consecutive DOWN results (threshold 3) produce exactly
        ONE webhook POST, and the recovery exactly one more."""
        srv, url = self.serve(_ok_json)
        self._patch_sinks(url)
        with P._METRICS_LOCK:
            P._SERVER_STATE.clear()
        fails = {"weather": 0}
        down = {"weather": False}
        for _ in range(5):
            P.reachability_tick("weather", DOWN_RESULT, fails, down, {},
                                threshold=3)
        self.assertEqual(len(srv.requests), 1)
        P.reachability_tick("weather", UP_RESULT, fails, down, {}, threshold=3)
        self.assertEqual(len(srv.requests), 2)
        self.assertIn("MCP DOWN", srv.requests[0][0]["text"])
        self.assertIn("recovered", srv.requests[1][0]["text"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
