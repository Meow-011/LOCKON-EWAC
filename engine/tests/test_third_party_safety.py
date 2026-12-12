"""
A sweep observes somebody else's machines; it does not log in to them.

    python engine/tests/test_third_party_safety.py
    python -m pytest engine/tests/test_third_party_safety.py

Why this exists.

Up to v2.0.6 a DEEP sweep could try a short list of factory logins (admin/admin,
root/root ...) against SSH, FTP and HTTP Basic auth on every host it found, and
every DEEP sweep sent SNMP requests with six guessed community strings. Both are
login attempts on a device the auditor does not own: they can trip a lockout
policy, they show up in the target's logs, and they are access rather than
observation. v2.0.7 removed both. What is held here is that they stay removed:
no credential-trying method on the scanner, no module for it, and an SNMP probe
that carries no community string at all.

Also held: the findings read as audit language, and requests to a device never
go through the system proxy. No network beyond what is faked here.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.lan import LANScanner  # noqa: E402
from scanner.lan_probe import SNMPV3_DISCOVERY_PROBE  # noqa: E402

ENGINE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ── No login attempts ───────────────────────────────────────────────────────

def test_the_scanner_has_no_way_to_try_a_login():
    names = {n.lower() for n in dir(LANScanner)}
    tried = sorted(n for n in names
                   if "cred" in n or "login" in n or "communit" in n or "passw" in n)
    assert not tried, tried


def test_the_factory_login_module_is_gone():
    assert not os.path.exists(os.path.join(ENGINE_DIR, "scanner", "lan_credentials.py"))
    try:
        __import__("scanner.lan_credentials")
    except ImportError:
        return
    raise AssertionError("scanner.lan_credentials is still importable")


def test_no_engine_code_imports_an_ssh_client():
    offending = []
    for root, dirs, files in os.walk(ENGINE_DIR):
        dirs[:] = [d for d in dirs if d not in (".venv", "build", "dist", "tests", "__pycache__")]
        for f in files:
            if f.endswith(".py"):
                path = os.path.join(root, f)
                text = open(path, encoding="utf-8").read()
                if "import paramiko" in text or "from paramiko" in text:
                    offending.append(os.path.relpath(path, ENGINE_DIR))
    assert not offending, offending


class _FakeUdpSocket:
    """Records every datagram; answers with `reply`, or times out when None."""

    def __init__(self, reply, sent):
        self._reply, self._sent = reply, sent

    def settimeout(self, _t):
        pass

    def sendto(self, data, addr):
        self._sent.append((bytes(data), addr))

    def recvfrom(self, _n):
        import socket
        if self._reply is None:
            raise socket.timeout()
        return self._reply, ("10.0.0.5", 161)

    def close(self):
        pass


def _udp_161(reply):
    import threading
    from scanner import lan_probe
    sent, results = [], []
    saved = lan_probe.socket.socket
    lan_probe.socket.socket = lambda *a, **k: _FakeUdpSocket(reply, sent)
    try:
        LANScanner(None)._scan_udp_port("10.0.0.5", 161, results, threading.Lock())
    finally:
        lan_probe.socket.socket = saved
    return sent, results


def test_the_snmp_probe_is_one_request_with_no_community_string():
    sent, _ = _udp_161(reply=None)
    assert sent == [(SNMPV3_DISCOVERY_PROBE, ("10.0.0.5", 161))], sent
    for guess in (b"public", b"private", b"community", b"monitor", b"admin"):
        assert guess not in sent[0][0], guess


def test_an_snmpv3_agent_that_answers_is_listed_without_a_guessed_banner():
    sent, results = _udp_161(reply=b"\x30\x6a\x02\x01\x03report")
    assert len(sent) == 1, sent
    assert results == [{"port": 161, "protocol": "UDP", "service": "SNMP",
                        "banner": "SNMPv3 agent"}], results


def test_an_agent_that_does_not_answer_is_not_listed():
    _, results = _udp_161(reply=None)
    assert results == [], results


# ── Findings read as audit language ─────────────────────────────────────────

def _finding_descriptions(module_file):
    """The literal text of every `"description": ...` value in a module's source."""
    import ast
    tree = ast.parse(open(module_file, encoding="utf-8").read())
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and key.value == "description":
                parts = value.values if isinstance(value, ast.JoinedStr) else [value]
                out.append("".join(p.value for p in parts
                                   if isinstance(p, ast.Constant) and isinstance(p.value, str)))
    return out


def test_service_findings_are_written_as_audit_language():
    """
    v2 is audit-only, and its findings say what is exposed and why it matters.

    The service checks still carried v1's wording: "An attacker could ... write SSH
    keys", "vulnerable to brute-force attacks", "SMB relay attacks (e.g.,
    ntlmrelayx)". That names an attack tool and sketches how to use the weakness,
    in a document handed to the organisation being audited.
    """
    import re
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "scanner", "vuln_engine.py")
    descriptions = _finding_descriptions(path)
    assert len(descriptions) >= 10, descriptions
    banned = re.compile(r"attacker|attacks?\b|ntlmrelayx|brute|exploit|ssh keys|lua script", re.I)
    offending = [d for d in descriptions if banned.search(d)]
    assert not offending, offending


# ── Requests to a device never go through the system proxy ──────────────────

def test_the_direct_opener_ignores_the_system_proxy():
    import urllib.request
    from scanner import lan_http
    saved = urllib.request.getproxies
    urllib.request.getproxies = lambda: {"http": "http://10.0.0.1:3128",
                                         "https": "http://10.0.0.1:3128"}
    try:
        default = urllib.request.build_opener()
        direct = lan_http.opener()
    finally:
        urllib.request.getproxies = saved
    proxies = lambda o: [h.proxies for h in o.handlers  # noqa: E731
                         if isinstance(h, urllib.request.ProxyHandler)]
    assert any(proxies(default)), "the system proxy is what a plain opener uses"
    # An empty ProxyHandler registers no protocol and so is not listed at all;
    # what matters is that the default one, which reads the registry, is gone.
    assert not any(proxies(direct)), proxies(direct)


def test_every_check_that_talks_to_a_device_goes_direct():
    """web exposure, the header check and HSTS all built a plain urllib
    opener: on a machine with a corporate proxy, the proxy answered."""
    import urllib.request
    from scanner import lan_http, web_exposure, vuln_engine
    asked = []

    def record(request, timeout, context=None):
        asked.append(request.full_url)
        raise OSError("no network in tests")

    saved_open, saved_opener = lan_http.urlopen, lan_http.opener
    lan_http.urlopen = record

    class _Opener:
        def open(self, request, timeout=None):
            return record(request, timeout)

    lan_http.opener = lambda *h: _Opener()
    try:
        from scanner import ssl_check
        ssl_check.check_hsts("10.0.0.7")
        vuln_engine.VulnEngine(lambda *a, **k: None).check_server_headers("10.0.0.7", 80)
        try:
            web_exposure._open("http://10.0.0.7/.env", 1, None)
        except OSError:
            pass
    finally:
        lan_http.urlopen, lan_http.opener = saved_open, saved_opener
    assert any(u.startswith("https://10.0.0.7") for u in asked), asked   # HSTS
    assert "http://10.0.0.7:80/" in asked, asked                          # headers
    assert "http://10.0.0.7/.env" in asked, asked                          # exposure
    assert urllib.request.urlopen.__module__ == "urllib.request"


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
