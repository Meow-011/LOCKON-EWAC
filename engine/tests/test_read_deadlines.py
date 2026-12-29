"""A service that answers one byte at a time cannot hold a worker indefinitely.

    python engine/tests/test_read_deadlines.py

Why this exists.

The banner reads (`lan_probe._recv_all`, the Redis INFO read) and the web
exposure body read were bounded per receive by the socket timeout, and in bytes,
but not in total time. A server sending one byte every two seconds -- inside
every per-receive timeout -- held the worker for 8,192 receives: over four hours,
for one port of one host.

Each read now has an overall deadline. These run a trickling server on
127.0.0.1 and check the read gives up on time with what it had. A web
exposure request also has one deadline from connecting to its last byte, so
headers sent a byte at a time are cut too.

UPDATE NOW's requests to the NVD had the same per-receive timeout and no total,
and read an answer of any size into memory. Each now has a deadline over the
whole request and a size cap; the tests below hold both against servers on
127.0.0.1, over plain HTTP, so nothing in the product's certificate checks is
loosened for them. From v2.1.3 an answer cut off before its end says so, and
after how many bytes, rather than failing to parse.
"""
import json
import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cve_feed  # noqa: E402
from scanner import lan_probe, web_exposure  # noqa: E402


def _trickle_server(prefix=b"", interval=0.2, total=4000):
    """Accept one connection, send `prefix`, then one byte per `interval`. Returns (port, stop)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5)
    stopped = threading.Event()

    def serve():
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        try:
            conn.settimeout(1)
            try:
                conn.recv(4096)     # whatever request was sent, if any
            except OSError:
                pass
            conn.sendall(prefix)
            for _ in range(total):
                if stopped.wait(interval):
                    break
                conn.sendall(b"x")
        except OSError:
            pass
        finally:
            conn.close()

    threading.Thread(target=serve, daemon=True).start()

    def stop():
        stopped.set()
        listener.close()

    return listener.getsockname()[1], stop


def _connected(port, timeout=1.0):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(b"hello\r\n")
    return s


def test_a_trickled_banner_read_stops_at_its_deadline():
    port, stop = _trickle_server()
    s = _connected(port)
    try:
        started = time.monotonic()
        data = lan_probe._recv_all(s, deadline_s=1.0)
        took = time.monotonic() - started
    finally:
        s.close()
        stop()
    assert took < 2.5, f"read for {took:.1f}s against a 1s deadline"
    assert 0 < len(data) < 50, data   # what had arrived, not nothing


def test_a_trickled_http_head_stops_at_its_deadline():
    # The HTTP head is read until its blank line now, so a server that never
    # sends one must still be cut off at the deadline it had before.
    port, stop = _trickle_server(prefix=b"HTTP/1.1 200 OK\r\n")
    s = _connected(port)
    try:
        started = time.monotonic()
        data = lan_probe._recv_http_head(s, deadline_s=1.0)
        took = time.monotonic() - started
    finally:
        s.close()
        stop()
    assert took < 2.5, f"read for {took:.1f}s against a 1s deadline"
    assert data.startswith(b"HTTP/1.1 200 OK\r\n") and len(data) < 50, data


def test_an_http_head_read_stops_at_its_blank_line_and_at_its_limit():
    port, stop = _trickle_server(prefix=b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n", interval=5)
    s = _connected(port)
    try:
        started = time.monotonic()
        data = lan_probe._recv_http_head(s, deadline_s=4.0)
        took = time.monotonic() - started
    finally:
        s.close()
        stop()
    assert data == b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n", data
    assert took < 2.0, f"waited {took:.1f}s past a complete head"
    port, stop = _trickle_server(prefix=b"HTTP/1.1 200 OK\r\n" + b"X: " + b"y" * 3000, interval=5)
    s = _connected(port)
    try:
        data = lan_probe._recv_http_head(s, deadline_s=4.0)
    finally:
        s.close()
        stop()
    assert len(data) == 2048, len(data)


def test_a_trickled_redis_reply_stops_at_its_deadline():
    port, stop = _trickle_server()
    s = _connected(port)
    try:
        started = time.monotonic()
        line = lan_probe._redis_version_line(s, deadline_s=1.0)
        took = time.monotonic() - started
    finally:
        s.close()
        stop()
    assert took < 2.5, f"read for {took:.1f}s against a 1s deadline"
    assert line == ""


def test_the_socket_timeout_is_left_as_it_was():
    port, stop = _trickle_server()
    s = _connected(port, timeout=0.7)
    try:
        lan_probe._recv_all(s, deadline_s=0.3)
        assert s.gettimeout() == 0.7, s.gettimeout()
    finally:
        s.close()
        stop()


def test_a_trickled_web_body_stops_at_its_deadline():
    head = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
            b"Content-Length: 4000\r\n\r\n")
    port, stop = _trickle_server(prefix=head)
    try:
        started = time.monotonic()
        with web_exposure._open(f"http://127.0.0.1:{port}/", 1, None) as response:
            body = web_exposure._read_body(response, deadline_s=1.0)
        took = time.monotonic() - started
    finally:
        stop()
    assert took < 2.5, f"read for {took:.1f}s against a 1s deadline"
    assert 0 < len(body) < 50, body


def test_a_web_request_whose_headers_trickle_stops_at_its_deadline():
    """
    The body read had a deadline and the headers did not. A server that sent its
    status line and then a header one byte at a time held the request as long as
    it liked, because every receive arrived inside the socket timeout.
    """
    port, stop = _trickle_server(prefix=b"HTTP/1.1 200 OK\r\nX-Slow: ")
    saved = getattr(web_exposure, "REQUEST_DEADLINE_S", None)
    web_exposure.REQUEST_DEADLINE_S = 1.0
    out = {}

    def fetch():
        started = time.monotonic()
        try:
            web_exposure._fetch(f"http://127.0.0.1:{port}/", None)
            out["error"] = None
        except Exception as e:
            out["error"] = e
        out["took"] = time.monotonic() - started

    worker = threading.Thread(target=fetch, daemon=True)
    try:
        worker.start()
        worker.join(4)
    finally:
        web_exposure.REQUEST_DEADLINE_S = saved
        stop()
    assert not worker.is_alive(), "the request was still reading its headers after 4 s"
    assert out["took"] < 2.5 and isinstance(out["error"], TimeoutError), out


def test_the_default_deadlines_are_seconds_not_hours():
    assert 0 < lan_probe.RECV_DEADLINE_S <= 10
    assert 0 < web_exposure.READ_DEADLINE_S <= 10
    assert web_exposure.READ_DEADLINE_S < web_exposure.REQUEST_DEADLINE_S <= 15


# ── UPDATE NOW: one request to the NVD ─────────────────────────────────────

def _nvd_get(port, **bounds):
    """`cve_feed._get_json` against the server on `port`: (result or error, seconds taken)."""
    started = time.monotonic()
    try:
        got = cve_feed._get_json(f"http://127.0.0.1:{port}/rest/json/cves/2.0", {"User-Agent": "test"},
                                 **bounds)
    except Exception as e:  # noqa: BLE001 -- the error is what is checked
        got = e
    return got, time.monotonic() - started


PAGE = json.dumps({"totalResults": 0, "vulnerabilities": []}).encode()


def test_an_nvd_answer_is_read_whole_with_or_without_a_length():
    sized = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(PAGE), PAGE)
    chunked = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"%x\r\n%s\r\n0\r\n\r\n" % (len(PAGE), PAGE))
    for answer in (sized, chunked):
        port, stop = _trickle_server(prefix=answer, total=0)
        try:
            got, _ = _nvd_get(port)
        finally:
            stop()
        assert got == {"totalResults": 0, "vulnerabilities": []}, got


def test_an_nvd_answer_that_trickles_stops_at_the_deadline():
    head = b"HTTP/1.1 200 OK\r\nContent-Length: 4000\r\n\r\n"
    port, stop = _trickle_server(prefix=head)
    try:
        got, took = _nvd_get(port, deadline_s=1.0, wait_s=5)
    finally:
        stop()
    assert isinstance(got, TimeoutError), got
    assert took < 2.5, f"read for {took:.1f}s against a 1s deadline"


def test_an_nvd_answer_whose_headers_trickle_stops_at_the_deadline():
    # Every receive arrives inside the 5 s wait, so only a total deadline ends it.
    port, stop = _trickle_server(prefix=b"HTTP/1.1 200 OK\r\nX-Slow: ")
    try:
        got, took = _nvd_get(port, deadline_s=1.0, wait_s=5)
    finally:
        stop()
    assert isinstance(got, TimeoutError), got
    assert took < 2.5, f"waited {took:.1f}s against a 1s deadline"


def test_a_silent_nvd_server_is_left_at_the_deadline_not_the_socket_timeout():
    port, stop = _trickle_server(interval=30, total=1)
    try:
        got, took = _nvd_get(port, deadline_s=1.0, wait_s=20)
    finally:
        stop()
    assert isinstance(got, TimeoutError) and "1.0 seconds" in str(got), got
    assert took < 2.5, f"waited {took:.1f}s against a 1s deadline"


def test_an_nvd_answer_over_the_size_cap_is_refused():
    body = b"[" + b"0," * 4000 + b"0]"
    declared = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body)
    undeclared = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + body
    for answer, said in ((declared, f"would be {len(body):,} bytes"),
                         (undeclared, "passed the 1,024-byte limit")):
        port, stop = _trickle_server(prefix=answer, total=0)
        try:
            got, _ = _nvd_get(port, max_bytes=1024)
        finally:
            stop()
        assert isinstance(got, RuntimeError) and said in str(got), got
    # The same answer under the cap is read.
    port, stop = _trickle_server(prefix=undeclared, total=0)
    try:
        got, _ = _nvd_get(port, max_bytes=len(body))
    finally:
        stop()
    assert isinstance(got, list) and len(got) == 4001, type(got)


#: A page with one made-up record, long enough to be cut in the middle of a string.
_RECORD_PAGE = json.dumps({"totalResults": 1, "vulnerabilities": [{"cve": {
    "id": "CVE-2099-0001", "descriptions": [{"lang": "en", "value": "A made-up flaw. " + "x" * 2000}]}}]}).encode()


def _cut_answers():
    """The page cut off halfway, in each shape: past a Content-Length, inside a
    chunk, and before the chunk that ends the answer. With what each must say."""
    half = _RECORD_PAGE[: len(_RECORD_PAGE) // 2]
    return half, (
        (b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(_RECORD_PAGE), half),
         f"the answer was cut off after {len(half):,} of {len(_RECORD_PAGE):,} bytes"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s" % (len(_RECORD_PAGE), half),
         f"the answer was cut off after {len(half):,} bytes"),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n" % (len(half), half),
         f"the answer was cut off after {len(half):,} bytes"),
    )


def test_an_nvd_answer_cut_off_says_so_and_after_how_much():
    """
    Finding 3 of the review of v2.1.2. A body that stops short of its
    Content-Length ends with an empty read, as a whole one does, and went to
    the JSON parser: the operator read "Unterminated string starting at: line
    1 column 227 (char 226)" for a dropped connection. A chunked one read
    "IncompleteRead(0 bytes read)".
    """
    _, answers = _cut_answers()
    for answer, said in answers:
        port, stop = _trickle_server(prefix=answer, total=0)
        try:
            got, took = _nvd_get(port, deadline_s=5, wait_s=2)
        finally:
            stop()
        assert isinstance(got, ConnectionError) and str(got) == said, (said, got)
        assert took < 4, f"took {took:.1f}s"


def test_a_cut_off_update_says_so_and_leaves_the_data_in_force_as_it_was():
    """Through UPDATE NOW's own call: what the operator reads, and the snapshot
    in force, byte for byte, with nothing left beside it."""
    import tempfile
    _, answers = _cut_answers()
    answer, said = answers[0]
    old = json.dumps({"schema": cve_feed.SNAPSHOT_SCHEMA, "generated_at": "2026-11-01T00:00:00+00:00",
                      "source": "made-up old snapshot", "entry_count": 1, "matrix": {"openssh": {"8.6": [
                          {"cve": "CVE-2099-0002", "severity": "HIGH", "description": "made up",
                           "fixed_in": "9.9"}]}}}).encode()
    port, stop = _trickle_server(prefix=answer, total=0)
    saved = (cve_feed._data_dir, cve_feed._NVD_BASE, cve_feed._snapshot_cache)
    with tempfile.TemporaryDirectory() as d:
        try:
            cve_feed._data_dir = lambda: d
            cve_feed._NVD_BASE = f"http://127.0.0.1:{port}/rest/json/cves/2.0"
            cve_feed._snapshot_cache = None
            with open(cve_feed.snapshot_path(), "wb") as f:
                f.write(old)
            try:
                cve_feed.fetch_from_nvd(products=["openssh"], api_key="loopback-test")
                got = None
            except RuntimeError as e:
                got = e
        finally:
            stop()
            cve_feed._data_dir, cve_feed._NVD_BASE, cve_feed._snapshot_cache = saved
        with open(os.path.join(d, "cve_snapshot.json"), "rb") as f:
            assert f.read() == old, "the snapshot in force was changed"
        assert os.listdir(d) == ["cve_snapshot.json"], os.listdir(d)
    assert str(got) == f"NVD request failed for 'openbsd:openssh': {said}", got


def test_the_nvd_request_is_urlopens_own_so_certificates_are_checked_as_before():
    """No context, no verification switch: the request's TLS is urlopen's default."""
    import urllib.request
    seen = {}

    class Answer:
        headers = {"Content-Length": str(len(PAGE))}

        def __init__(self):
            self._left = PAGE

        def read1(self, n):
            out, self._left = self._left[:n], self._left[n:]
            return out

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, *args, **kwargs):
        seen.update(url=req.full_url, headers=dict(req.header_items()), args=args, kwargs=kwargs)
        return Answer()

    real = urllib.request.urlopen
    urllib.request.urlopen = fake_urlopen
    try:
        assert cve_feed._get_json("https://nvd.example/x", {"User-Agent": "t"}, wait_s=7) == json.loads(PAGE)
    finally:
        urllib.request.urlopen = real
    assert seen["args"] == () and seen["kwargs"] == {"timeout": 7}, seen


def test_update_now_sends_every_request_through_the_bounded_one():
    calls = []
    real = cve_feed._get_json
    cve_feed._get_json = lambda url, headers, **kw: calls.append((url, headers)) or {
        "totalResults": 0, "vulnerabilities": []}
    try:
        try:
            cve_feed.fetch_from_nvd(products=["openssh"])
        except RuntimeError as e:
            assert "no version-pinned entries" in str(e), e   # nothing came back, by design here
    finally:
        cve_feed._get_json = real
    assert len(calls) == 1, calls
    url, headers = calls[0]
    assert url.startswith(cve_feed._NVD_BASE + "?") and "openssh" in url, url
    assert headers.get("User-Agent", "").startswith("LOCKON-EWAC/"), headers


def test_the_nvd_bounds_are_minutes_and_megabytes():
    assert cve_feed._REQUEST_WAIT_S < cve_feed._REQUEST_DEADLINE_S <= 600
    assert 16 * 1024 * 1024 <= cve_feed._MAX_RESPONSE_BYTES <= 256 * 1024 * 1024


def _main():
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = []
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except AssertionError as e:
            failed.append(name)
            print(f"  FAIL  {name}: {e or 'assertion failed'}")
        except Exception as e:
            failed.append(name)
            print(f"  ERROR {name}: {type(e).__name__}: {e}")
    print(f"\n{len(tests) - len(failed)}/{len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(_main())
