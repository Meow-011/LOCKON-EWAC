"""What `scan_port` actually collects from a service, through a real socket.

    python engine/tests/test_service_banners.py

Why this exists.

The version parser was tested on banners the scanner never collected. `scan_port`
read a greeting only on 21, 22, 23, 25, 110, 143 and 1433, so MySQL, Redis and
Elasticsearch -- all of which have advisories in the CVE table -- came back with
an empty banner, `_parse_service_version` returned (None, None), and its MySQL
branch was unreachable. SMTP returned a product with no version, so Exim and
Sendmail could never match an advisory either. The parser test passed
throughout, with "5.7.33-log" as its MySQL input: a string nothing produced.

So these run the collection path end to end. A fake service listens on an
ephemeral port on 127.0.0.1 and speaks what the real one speaks; `scan_port` is
pointed at the service's well-known port, and the connection is redirected to the
fake one, so the code under test chooses its probe exactly as it would on a LAN.
"""
import os
import socket
import sys
import threading
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import lan_probe  # noqa: E402
from scanner.lan import LANScanner  # noqa: E402


def _serve(handler):
    """Listen on 127.0.0.1; run `handler(conn)` for each connection. Returns (port, stop)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(5)
    received = []

    def loop():
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                conn.settimeout(3)
                handler(conn, received)
            except OSError:
                pass
            finally:
                conn.close()

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1], listener.close, received


def _redirecting_socket_module(real_port_for):
    """A stand-in for `lan_probe.socket` that dials the fake service instead."""
    class _Socket(socket.socket):
        def connect_ex(self, addr):
            return super().connect_ex((addr[0], real_port_for.get(addr[1], addr[1])))

        def connect(self, addr):
            return super().connect((addr[0], real_port_for.get(addr[1], addr[1])))

    shim = types.SimpleNamespace(**{k: getattr(socket, k) for k in dir(socket) if not k.startswith("__")})
    shim.socket = _Socket
    return shim


def _probe(service_port, handler, connect_timeout=2):
    """Run `scan_port` against `service_port`, served by `handler`. Returns the entry and what was sent."""
    fake_port, stop, received = _serve(handler)
    original = lan_probe.socket
    lan_probe.socket = _redirecting_socket_module({service_port: fake_port})
    try:
        scanner = LANScanner(None)
        scanner.timeout = connect_timeout
        out = []
        scanner.scan_port("127.0.0.1", service_port, out, threading.Lock())
    finally:
        lan_probe.socket = original
        stop()
    assert len(out) == 1, out
    return out[0], received


def _read_request(conn, received, until=b"\r\n"):
    data = b""
    while until not in data:
        chunk = conn.recv(1024)
        if not chunk:
            break
        data += chunk
    received.append(data)
    return data


# -- Services that speak first -------------------------------------------------

def test_a_greeting_slower_than_the_connect_timeout_is_still_read():
    """
    The 0.5 s connect timeout bounded the banner read too, so an FTP daemon that
    looks the caller up before greeting came back with no banner and no CVE.
    """
    import time

    def slow_greeting(c, r):
        time.sleep(1.2)
        c.sendall(b"220 (vsFTPd 2.3.4)\r\n")

    entry, _ = _probe(21, slow_greeting, connect_timeout=0.5)
    assert "vsFTPd 2.3.4" in entry["banner"], entry


def _mysql_greeting(version):
    payload = b"\x0a" + version.encode() + b"\x00" + b"\x08\x00\x00\x00" + b"abcdefgh\x00" + b"\xff\xf7"
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


def test_a_mysql_greeting_yields_its_version():
    entry, received = _probe(3306, lambda c, r: c.sendall(_mysql_greeting("5.5.20-log")))
    assert entry["banner"] == "5.5.20-log", entry
    assert (entry.get("service_name"), entry.get("service_version")) == ("MySQL", "5.5.20"), entry
    assert "CVE-2012-2122" in [c["cve"] for c in entry.get("cves", [])], entry
    assert received == [], "nothing is sent to a service that greets"


def test_mariadb_is_not_read_as_mysql_5_5_5():
    # MariaDB prefixes "5.5.5-" for old clients. Read as MySQL 5.5.5, it fell
    # below the 5.5.24 fix for CVE-2012-2122 and would have been accused of it.
    entry, _ = _probe(3306, lambda c, r: c.sendall(_mysql_greeting("5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1")))
    assert (entry.get("service_name"), entry.get("service_version")) == ("MariaDB", "10.6.12"), entry
    assert not entry.get("cves"), entry


def test_a_mysql_refusal_packet_is_not_a_version():
    def refuse(c, r):
        msg = b"\xff\x6a\x04Host '10.0.0.9' is not allowed to connect to this MySQL server"
        c.sendall(len(msg).to_bytes(3, "little") + b"\x00" + msg)
    entry, _ = _probe(3306, refuse)
    assert entry.get("service_version") is None, entry


def test_an_exim_greeting_yields_its_version():
    entry, _ = _probe(25, lambda c, r: c.sendall(
        b"220 mx.example.lan ESMTP Exim 4.94.2 Tue, 08 Dec 2026 10:00:00 +0000\r\n"))
    assert (entry.get("service_name"), entry.get("service_version")) == ("Exim", "4.94.2"), entry


def test_a_postfix_greeting_without_a_version_is_named_only():
    entry, _ = _probe(25, lambda c, r: c.sendall(b"220 mail.example.lan ESMTP Postfix (Ubuntu)\r\n"))
    assert entry.get("service_name") == "Postfix" and entry.get("service_version") is None, entry


# -- Services that answer one read-only request ----------------------------------

def test_redis_reports_its_version_to_info_server():
    def redis(c, r):
        _read_request(c, r)
        body = b"# Server\r\nredis_version:5.0.7\r\nredis_mode:standalone\r\n"
        c.sendall(b"$" + str(len(body)).encode() + b"\r\n" + body + b"\r\n")
    entry, received = _probe(6379, redis)
    assert received == [b"INFO server\r\n"], received
    assert (entry.get("service_name"), entry.get("service_version")) == ("Redis", "5.0.7"), entry
    assert "CVE-2022-0543" in [c["cve"] for c in entry.get("cves", [])], entry


def test_a_redis_that_wants_a_password_gives_no_version():
    def redis(c, r):
        _read_request(c, r)
        c.sendall(b"-NOAUTH Authentication required.\r\n")
    entry, _ = _probe(6379, redis)
    assert entry.get("service_version") is None, entry


_ES_BODY = (b'{\n  "name" : "node-1",\n  "cluster_name" : "logs",\n'
            b'  "version" : {\n    "number" : "1.4.2",\n    "lucene_version" : "4.10.2"\n  },\n'
            b'  "tagline" : "You Know, for Search"\n}\n')


def _http(body, status=b"200 OK"):
    def handler(c, r):
        _read_request(c, r, until=b"\r\n\r\n")
        head = (b"HTTP/1.0 " + status + b"\r\nContent-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n")
        # Header and body in separate segments, as a real server may send them.
        c.sendall(head)
        threading.Event().wait(0.05)
        c.sendall(body)
    return handler


def test_elasticsearch_reports_its_version_on_get_root():
    entry, received = _probe(9200, _http(_ES_BODY))
    assert received and received[0].startswith(b"GET / HTTP/1.0\r\n"), received
    assert (entry.get("service_name"), entry.get("service_version")) == ("Elasticsearch", "1.4.2"), entry
    assert "CVE-2015-1427" in [c["cve"] for c in entry.get("cves", [])], entry


def test_opensearch_is_not_reported_as_elasticsearch():
    body = (b'{"name":"n","version":{"distribution":"opensearch","number":"1.4.0"},'
            b'"tagline":"The OpenSearch Project: https://opensearch.org/"}')
    entry, _ = _probe(9200, _http(body))
    assert entry.get("service_name") == "OpenSearch", entry
    assert not entry.get("cves"), entry


def test_an_elasticsearch_that_wants_credentials_gives_no_version():
    entry, _ = _probe(9200, _http(b'{"error":{"type":"security_exception"},"status":401}',
                                  status=b"401 Unauthorized"))
    assert entry.get("service_version") is None, entry


def test_every_product_in_the_server_header_is_looked_up():
    """The version parser stops at the first product, so the OpenSSL token in
    this header was never looked up and Heartbleed went unreported."""
    def handler(c, r):
        _read_request(c, r, until=b"\r\n\r\n")
        c.sendall(b"HTTP/1.0 200 OK\r\nServer: Apache/2.2.22 (Ubuntu) OpenSSL/1.0.1f\r\n"
                  b"Content-Length: 0\r\n\r\n")
    entry, _ = _probe(80, handler)
    assert (entry.get("service_name"), entry.get("service_version")) == ("Apache", "2.2.22"), entry
    hits = {c["cve"]: c for c in entry.get("cves", [])}
    assert "CVE-2014-0160" in hits, entry
    assert hits["CVE-2014-0160"]["matched_product"] == "OpenSSL 1.0.1f"


def test_a_status_line_sent_before_the_headers_still_yields_the_server():
    """The read was one `recv(2048)`, which returns what the first segment held.
    A server that wrote its status line and then its headers came back as
    "HTTP/1.1 200 OK" alone: no Server header, no product, none of its CVEs."""
    def handler(c, r):
        _read_request(c, r, until=b"\r\n\r\n")
        c.sendall(b"HTTP/1.1 200 OK\r\n")
        threading.Event().wait(0.2)
        c.sendall(b"Server: Apache/2.4.49 (Unix)\r\nContent-Length: 0\r\n\r\n")
    entry, _ = _probe(80, handler)
    assert (entry.get("service_name"), entry.get("service_version")) == ("Apache", "2.4.49"), entry
    assert "CVE-2021-41773" in [c["cve"] for c in entry.get("cves", [])], entry


def _answering(*parts, pause=0.15, hold=0.0):
    """A handler that reads the request, then writes `parts` one segment at a time."""
    def handler(c, r):
        _read_request(c, r, until=b"\r\n\r\n")
        for i, part in enumerate(parts):
            if i:
                threading.Event().wait(pause)
            c.sendall(part)
        if hold:
            c.settimeout(hold)
            try:
                c.recv(1)       # until the client leaves, or `hold` passes
            except OSError:
                pass
    return handler


def _cves(entry):
    return [c["cve"] for c in entry.get("cves", [])]


def test_the_server_header_is_the_header_of_that_name():
    """"Server:" was looked for anywhere in the answer, so a proxy's
    X-Backend-Server, or a page that prints the words, gave the host an Apache
    it does not run and that Apache's CVEs."""
    entry, _ = _probe(80, _answering(
        b"HTTP/1.1 200 OK\r\nX-Backend-Server: Apache/2.4.49\r\nServer: nginx/1.28.0\r\n\r\n<title>x</title>"))
    assert entry["server_header"] == "nginx/1.28.0", entry
    assert (entry["service_name"], entry["service_version"]) == ("nginx", "1.28.0"), entry
    assert "CVE-2021-41773" not in _cves(entry), entry

    entry, _ = _probe(80, _answering(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<title>Status</title><pre>\r\n"
        b"Server: Apache/2.4.49\r\n</pre>"))
    assert "server_header" not in entry and not _cves(entry) and entry["banner"] == "Status", entry

    # An empty one is empty, not the next header.
    entry, _ = _probe(80, _answering(
        b"HTTP/1.1 200 OK\r\nServer: \r\nContent-Type: text/html\r\n\r\n<title>Printer</title>"))
    assert "server_header" not in entry and entry["banner"] == "Printer", entry


def test_a_server_header_in_any_case_or_with_bare_line_feeds_is_read():
    from scanner.lan_probe import http_server_header as header
    assert header("HTTP/1.1 200 OK\r\nserver:Apache/2.4.49\r\n\r\n") == "Apache/2.4.49"
    assert header("HTTP/1.0 200 OK\nServer: Boa/0.94\n\n<p>\nServer: x/1\n") == "Boa/0.94"
    # A version cut in two by the read limit is not a version.
    assert header("HTTP/1.1 200 OK\r\nServer: Apache/2.4.4") == ""
    # An answer with no headers is a page.
    assert header("<html>\r\nServer: Apache/2.4.49\r\n") == ""
    # SSDP answers and announces in the same form.
    assert header("HTTP/1.1 200 OK\r\nX-Server: a/1\r\nSERVER: Linux UPnP/1.0\r\n\r\n") == "Linux UPnP/1.0"
    assert header("NOTIFY * HTTP/1.1\r\nSERVER: Linux UPnP/1.0\r\n\r\n") == "Linux UPnP/1.0"


def test_an_ssdp_answer_gives_its_own_server_header():
    """The SSDP listener had the same pattern. Its sockets are replaced: nothing is sent."""
    from scanner import lan_discovery
    done = threading.Event()

    class _Sock:
        def __init__(self, *a):
            self.asked = None

        def settimeout(self, s):
            pass

        def setsockopt(self, *a):
            pass

        def sendto(self, data, addr):
            self.asked = addr

        def recvfrom(self, n):
            if self.asked and self.asked[1] == 1900 and not done.is_set():
                done.set()
                return (b"HTTP/1.1 200 OK\r\nX-User-Server: Roku/9\r\nST: ssdp:all\r\n"
                        b"Server: Linux/5.4 UPnP/1.0 Made-Up/1.0\r\n\r\n"), ("192.0.2.7", 1900)
            threading.Event().wait(0.02)
            raise socket.timeout()

        def close(self):
            pass

    original = lan_discovery.socket
    shim = types.SimpleNamespace(**{k: getattr(socket, k) for k in dir(socket) if not k.startswith("__")})
    shim.socket = _Sock
    lan_discovery.socket = shim
    scanner = LANScanner(None)
    scanner.scanning = True
    try:
        scanner.start_advanced_intel("192.0.2")
        assert done.wait(3), "the SSDP listener never asked"
        for _ in range(100):
            if scanner.advanced_intel:
                break
            threading.Event().wait(0.02)
    finally:
        scanner.scanning = False
        scanner.stop_advanced_intel()
        threading.Event().wait(0.1)
        lan_discovery.socket = original
    assert scanner.advanced_intel == {"192.0.2.7": {"ssdp": "Linux/5.4 UPnP/1.0 Made-Up/1.0"}}, scanner.advanced_intel


def test_a_title_sent_after_the_headers_is_read():
    """The read stopped at the blank line, so a camera that writes its headers
    and its page apart was "HTTP/1.1 200 OK", and its host had no name."""
    entry, _ = _probe(80, _answering(b"HTTP/1.1 200 OK\r\nServer: a\r\n\r\n",
                                     b"<html><head>", b"<title>Cam 01</title></head>", hold=4))
    assert entry["banner"] == "Cam 01" and entry["server_header"] == "a", entry


def test_no_title_is_waited_for_once_none_can_come():
    """What a sweep pays for the title: nothing on an answer that has none to
    send, and at most TITLE_READ_S on one that is left hanging."""
    import time
    html = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
    page = b"<html><body>no title</body></html>"
    finished = {
        "length 0": [html + b"Content-Length: 0\r\n\r\n"],
        "the whole body": [html + b"Content-Length: %d\r\n\r\n" % len(page) + page],
        "past the head": [html + b"\r\n<html><head></head>"],
        "last chunk": [html + b"Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"],
        "not a page": [b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"],
        "compressed": [html + b"Content-Encoding: gzip\r\n\r\n"],
        "no body": [b"HTTP/1.1 304 Not Modified\r\n\r\n"],
    }
    for name, parts in finished.items():
        started = time.monotonic()
        entry, _ = _probe(80, _answering(*parts, hold=4))
        took = time.monotonic() - started
        assert took < 0.7, f"{name}: waited {took:.2f}s"
        assert entry["banner"].startswith("HTTP/1.1 "), (name, entry)
    # Left hanging, and trickled: the bound holds.
    for parts in ([html + b"\r\n"], [html + b"\r\n"] + [b"x"] * 30):
        started = time.monotonic()
        _probe(80, _answering(*parts, hold=4))
        took = time.monotonic() - started
        assert took < lan_probe.TITLE_READ_S + 0.7, f"waited {took:.2f}s"
    # And the byte limit is the head's.
    assert len(_page_read(html + b"\r\n" + b"y" * 9000)) == 2048


def _page_read(answer):
    a, b = socket.socketpair()
    try:
        a.sendall(answer)
        return lan_probe._recv_http_page(b, 2.0)
    finally:
        a.close()
        b.close()


# -- FTP release letters --------------------------------------------------------------

def test_a_proftpd_release_letter_is_kept_and_the_advisory_it_fixed_is_not_reported():
    """"220 ProFTPD 1.3.5e Server" was read as 1.3.5, so a host four releases
    past the fix was reported HIGH for the 1.3.5 mod_copy flaw (CVE-2015-3306,
    fixed in 1.3.5a)."""
    greeting = b"220 ProFTPD %s Server (ProFTPD Default Installation) [192.0.2.10]\r\n"
    entry, _ = _probe(21, lambda c, r: c.sendall(greeting % b"1.3.5e"))
    assert (entry.get("service_name"), entry.get("service_version")) == ("ProFTPD", "1.3.5e"), entry
    assert "CVE-2015-3306" not in [c["cve"] for c in entry.get("cves", [])], entry
    entry, _ = _probe(21, lambda c, r: c.sendall(greeting % b"1.3.5"))
    assert entry.get("service_version") == "1.3.5", entry
    assert "CVE-2015-3306" in [c["cve"] for c in entry.get("cves", [])], entry


def test_an_ftp_version_keeps_a_release_letter_or_candidate_and_nothing_more():
    parse = LANScanner(None)._parse_service_version
    assert parse(21, "220 ProFTPD 1.3.5rc3 Server (Debian)") == ("ProFTPD", "1.3.5rc3")
    assert parse(21, "220 ProFTPD 1.3.6 Server ready.") == ("ProFTPD", "1.3.6")
    assert parse(21, "220 (vsFTPd 3.0.3)") == ("vsFTPd", "3.0.3")
    assert parse(21, "220-FileZilla Server 0.9.60 beta") == ("FileZilla Server", "0.9.60")


# -- Host names ------------------------------------------------------------------------

def test_reverse_dns_asks_the_resolver_once():
    """A `socket.getfqdn` fallback repeated the `gethostbyaddr` lookup, so an
    address with no PTR record -- most of a LAN -- waited for the resolver to
    fail twice, on every live host."""
    calls = []

    def no_name(ip):
        calls.append(ip)
        raise socket.herror(1, "Unknown host")

    shim = types.SimpleNamespace(**{k: getattr(socket, k) for k in dir(socket) if not k.startswith("__")})
    shim.gethostbyaddr = no_name
    shim.getfqdn = lambda name="": calls.append(name) or name
    original = lan_probe.socket
    lan_probe.socket = shim
    try:
        assert LANScanner(None)._reverse_dns("192.0.2.10") is None
        assert calls == ["192.0.2.10"], calls
        shim.gethostbyaddr = lambda ip: calls.append(ip) or ("nas.example.test", [], [ip])
        assert LANScanner(None)._reverse_dns("192.0.2.11") == "nas.example.test"
    finally:
        lan_probe.socket = original
    assert calls == ["192.0.2.10", "192.0.2.11"], calls


# -- Distribution builds, through the collection path ------------------------------

def test_a_distribution_ssh_build_is_qualified_in_the_port_entry():
    from scanner.cve_db import lookup_cves
    if not lookup_cves("OpenSSH", "8.2p1"):
        return  # nothing keyed to 8.2 in force; the matcher tests cover the rule
    entry, _ = _probe(22, lambda c, r: c.sendall(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n"))
    assert entry.get("service_version") == "8.2p1", entry
    assert entry.get("cves"), entry
    assert all(c.get("possibly_backported") for c in entry["cves"]), entry["cves"]


# -- SNMP on UDP 161 -------------------------------------------------------------
#
# The probe used to send an SNMPv1 GET once per community in a list of six, which
# is guessing a password on the device. Since v2.0.7 it sends one SNMPv3
# engine-discovery request, which carries no credential. An agent that speaks v3
# answers it; one that speaks only v1/v2c does not, and is not detected.

def _tlv(tag, value):
    return bytes([tag, len(value)]) + value


#: The start of an SNMPv3 message: SEQUENCE, then msgVersion INTEGER 3.
_V3_HEADER = b"\x02\x01\x03"


def _snmp_agent(speaks_v3, community=b"public"):
    """
    A UDP agent on 127.0.0.1. With `speaks_v3`, it answers any v3 message with a
    Report; otherwise it answers only a v1 GET carrying `community`, as a
    v1/v2c-only device does. Every datagram it receives is recorded.
    """
    agent = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    agent.bind(("127.0.0.1", 0))
    received = []

    def loop():
        while True:
            try:
                data, addr = agent.recvfrom(4096)
            except OSError:
                return
            received.append(data)
            if speaks_v3 and data[2:5] == _V3_HEADER:
                report = _tlv(0xa8, b"\x02\x02\x37\xf0\x02\x01\x00\x02\x01\x00\x30\x00")
                agent.sendto(_tlv(0x30, _V3_HEADER + report), addr)
            elif not speaks_v3 and _tlv(0x04, community) in data:
                agent.sendto(_tlv(0x30, b"\x02\x01\x00" + _tlv(0x04, community)), addr)

    threading.Thread(target=loop, daemon=True).start()
    return agent.getsockname()[1], agent.close, received


def _udp_probe_161(speaks_v3, community=b"public"):
    port, stop, received = _snmp_agent(speaks_v3, community)

    class _Socket(socket.socket):
        def sendto(self, data, addr):
            return super().sendto(data, (addr[0], port) if addr[1] == 161 else addr)

    shim = types.SimpleNamespace(**{k: getattr(socket, k) for k in dir(socket) if not k.startswith("__")})
    shim.socket = _Socket
    original = lan_probe.socket
    lan_probe.socket = shim
    try:
        out = []
        LANScanner(None)._scan_udp_port("127.0.0.1", 161, out, threading.Lock())
    finally:
        lan_probe.socket = original
        stop()
    return out, received


def test_an_snmpv3_agent_is_found_without_a_community_string():
    out, received = _udp_probe_161(speaks_v3=True)
    assert [e["port"] for e in out] == [161], out
    assert out[0]["banner"] == "SNMPv3 agent", out
    assert received == [lan_probe.SNMPV3_DISCOVERY_PROBE], received


def test_a_v1_only_agent_on_public_is_not_detected():
    # The honest cost of not guessing: a device that answers only v1/v2c, even on
    # "public", is not asked anything it would answer.
    out, received = _udp_probe_161(speaks_v3=False, community=b"public")
    assert out == [], out
    assert len(received) == 1 and b"public" not in received[0], received


def test_the_probe_sends_one_datagram_and_guesses_nothing():
    _, received = _udp_probe_161(speaks_v3=False, community=b"private")
    assert len(received) == 1, received
    for guess in (b"public", b"private", b"community", b"snmp", b"monitor", b"admin"):
        assert guess not in received[0], guess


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
