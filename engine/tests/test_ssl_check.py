"""Tests for the TLS inspection module's claims.

    python engine/tests/test_ssl_check.py
    python -m pytest engine/tests/test_ssl_check.py

Why this exists.

`ssl_check.py` had no tests and four ways of stating something it had not
observed. It is not yet reachable from the UI, so none of this has reached a
report — which is exactly why it is worth fixing now rather than after someone
wires the panel.

1. **HSTS was reported as disabled on any failure.** `check_hsts` returned
   `{"enabled": False}` for a refused connection, a timeout, a bad handshake, a
   host that does not exist. `deep_ssl_scan` turned that into a MEDIUM finding:
   "HSTS not enabled. Susceptible to SSL stripping attacks." A remediation task,
   for a server the tool never spoke to.

2. **Deprecated TLS acceptance was tested with `except OSError: pass  # Good —
   server refused`.** `OSError` covers connection refused, timeout, reset and
   unreachable, so a host that was down produced an empty list, and the report
   credited it with refusing TLS 1.0 and 1.1. On a modern OpenSSL the *client*
   usually cannot offer those protocols at all, which produced the same false
   pass — on most installs, not as an edge case.

3. **SHA-1 was detected by searching the whole DER for eleven OID bytes.** Those
   bytes can appear inside a modulus, an extension, an embedded SCT; their
   presence somewhere in the file does not make them the signature algorithm.
   The same shape as reading a PMKID off the tail of an information element: a
   confident HIGH finding from a substring match. It also missed SHA-1 with
   ECDSA or DSA entirely.

4. **`expired` and `self_signed` defaulted to False**, so a host that refused
   the connection came back looking like one with a valid CA-issued certificate;
   and `self_signed` compared four fields that are all empty on a partially
   parsed certificate, making `"" == ""` into a MEDIUM finding.

No networking: the DER parsing is exercised on constructed bytes, and the
failure paths on stubbed sockets.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import ssl_check  # noqa: E402


# ── DER helpers, to build certificates by hand ──────────────────────────────

def _der_len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, value):
    return bytes([tag]) + _der_len(len(value)) + value


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _oid(dotted):
    arcs = [int(a) for a in dotted.split(".")]
    body = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunks = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunks.append((arc & 0x7F) | 0x80)
            arc >>= 7
        body += bytes(reversed(chunks))
    return _tlv(0x06, body)


def _certificate(sig_oid_dotted, tbs_extra=b""):
    """A minimal Certificate whose signatureAlgorithm is `sig_oid_dotted`."""
    tbs = _seq(_tlv(0x02, b"\x01"), tbs_extra)
    algid = _seq(_oid(sig_oid_dotted), _tlv(0x05, b""))
    signature = _tlv(0x03, b"\x00" + b"\xab" * 16)
    return _seq(tbs, algid, signature)


SHA256_RSA = "1.2.840.113549.1.1.11"
SHA1_RSA = "1.2.840.113549.1.1.5"
SHA1_ECDSA = "1.2.840.10045.4.1"


# ── OID decoding ────────────────────────────────────────────────────────────

def test_oid_round_trips_through_the_decoder():
    for dotted in (SHA256_RSA, SHA1_RSA, SHA1_ECDSA, "1.2.840.10040.4.3", "1.3.14.3.2.29"):
        raw = _oid(dotted)
        decoded = ssl_check._oid_to_string(raw[2:])
        assert decoded == dotted, f"{dotted} -> {decoded}"


def test_a_truncated_oid_decodes_to_none_rather_than_a_wrong_number():
    # Last byte with the continuation bit set means more bytes were expected.
    assert ssl_check._oid_to_string(b"\x2a\x86\x48\x86") is None
    assert ssl_check._oid_to_string(b"") is None
    assert ssl_check._oid_to_string(None) is None


# ── Length parsing ──────────────────────────────────────────────────────────

def test_short_and_long_form_lengths_are_both_read():
    short = _tlv(0x04, b"x" * 10)
    tag, start, end = ssl_check._read_tlv(short, 0)
    assert (tag, end - start) == (0x04, 10)

    long = _tlv(0x04, b"x" * 300)
    tag, start, end = ssl_check._read_tlv(long, 0)
    assert (tag, end - start) == (0x04, 300)


def test_a_truncated_value_is_rejected_rather_than_read_past_the_buffer():
    # Declares 100 bytes, carries 3.
    assert ssl_check._read_tlv(b"\x04\x64abc", 0) is None


def test_the_indefinite_length_form_is_rejected():
    # 0x80 is BER's indefinite form and is not legal DER. Accepting it would
    # mean walking a structure whose extent is unknown.
    assert ssl_check._read_tlv(b"\x30\x80\x00\x00", 0) is None


def test_an_absurd_length_prefix_is_rejected():
    assert ssl_check._read_tlv(b"\x04\x88" + b"\xff" * 8, 0) is None


# ── Signature algorithm ─────────────────────────────────────────────────────

def test_the_signature_algorithm_is_read_from_the_field_that_holds_it():
    assert ssl_check.signature_algorithm_oid(_certificate(SHA256_RSA)) == SHA256_RSA
    assert ssl_check.signature_algorithm_oid(_certificate(SHA1_RSA)) == SHA1_RSA


def test_the_sha1_oid_appearing_elsewhere_is_not_a_sha1_signature():
    # This is the defect, reproduced: the SHA-1 OID bytes are placed inside the
    # tbsCertificate — where they could plausibly sit in a key or an extension
    # — while the actual signatureAlgorithm is SHA-256. The old substring search
    # raised a HIGH finding on this certificate.
    der = _certificate(SHA256_RSA, tbs_extra=_tlv(0x04, _oid(SHA1_RSA)))
    assert _oid(SHA1_RSA) in der, "the bytes really are present in the file"
    assert ssl_check.signature_algorithm_oid(der) == SHA256_RSA
    assert ssl_check.signature_algorithm_oid(der) not in ssl_check._SHA1_SIGNATURE_OIDS


def test_sha1_with_ecdsa_and_dsa_are_recognised():
    # The substring search looked for one RSA OID, so these were invisible.
    for dotted in (SHA1_ECDSA, "1.2.840.10040.4.3"):
        assert ssl_check.signature_algorithm_oid(_certificate(dotted)) in ssl_check._SHA1_SIGNATURE_OIDS


def test_garbage_yields_none_not_a_verdict():
    for der in (b"", b"\x00", b"not a certificate", None, _tlv(0x04, b"just an octet string")):
        assert ssl_check.signature_algorithm_oid(der) is None


def test_a_certificate_missing_its_algorithm_identifier_yields_none():
    # Two elements where three are required.
    der = _seq(_seq(_tlv(0x02, b"\x01")), _tlv(0x03, b"\x00\xab"))
    assert ssl_check.signature_algorithm_oid(der) is None


# ── HSTS ────────────────────────────────────────────────────────────────────

class _FakeResponse:
    def __init__(self, headers):
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _with_urlopen(fn):
    original = ssl_check.lan_http.urlopen
    ssl_check.lan_http.urlopen = fn
    try:
        return ssl_check.check_hsts("10.0.0.1")
    finally:
        ssl_check.lan_http.urlopen = original


def test_hsts_present_is_reported_with_its_value():
    r = _with_urlopen(lambda *a, **k: _FakeResponse({"Strict-Transport-Security": "max-age=31536000"}))
    assert r["enabled"] is True
    assert r["value"] == "max-age=31536000"


def test_hsts_absent_from_a_real_answer_is_a_finding():
    r = _with_urlopen(lambda *a, **k: _FakeResponse({}))
    assert r["enabled"] is False, "the server answered and the header was not there"
    assert r["error"] is None


def test_a_failed_request_is_unknown_and_not_absent():
    # The whole point. This used to be enabled=False, which deep_ssl_scan then
    # turned into "HSTS not enabled — susceptible to SSL stripping".
    def refuse(*a, **k):
        raise ConnectionRefusedError("refused")

    r = _with_urlopen(refuse)
    assert r["enabled"] is None
    assert "ConnectionRefusedError" in r["error"]


def test_a_timeout_is_unknown_too():
    def timeout(*a, **k):
        raise TimeoutError("timed out")

    assert _with_urlopen(timeout)["enabled"] is None


def test_an_http_error_response_still_counts_as_an_answer():
    # A 401 on an admin console is an answer from the server, and it carries the
    # header. Treating it as a failed measurement would lose a real observation.
    import urllib.error

    def unauthorised(*a, **k):
        raise urllib.error.HTTPError(
            "https://10.0.0.1/", 401, "Unauthorized",
            {"Strict-Transport-Security": "max-age=600"}, None
        )

    r = _with_urlopen(unauthorised)
    assert r["enabled"] is True
    assert r["value"] == "max-age=600"


# ── Deprecated TLS ──────────────────────────────────────────────────────────

def _with_connect(raiser):
    original = ssl_check.socket.create_connection
    ssl_check.socket.create_connection = raiser
    try:
        return ssl_check.check_deprecated_tls("10.0.0.1")
    finally:
        ssl_check.socket.create_connection = original


def test_an_unreachable_host_leaves_both_versions_untested():
    # The defect: `except OSError: pass  # Good — server refused`. A host that
    # is down does not refuse anything.
    def refuse(*a, **k):
        raise ConnectionRefusedError("refused")

    r = _with_connect(refuse)
    assert r["accepted"] == []
    assert r["refused"] == [], "nothing was refused; nothing was reached"
    assert len(r["untested"]) == 2, r
    assert all("could not connect" in u["reason"] or "cannot offer" in u["reason"]
               for u in r["untested"]), r["untested"]


def test_a_timeout_leaves_the_version_untested_rather_than_refused():
    def timeout(*a, **k):
        raise TimeoutError("timed out")

    r = _with_connect(timeout)
    assert r["refused"] == []
    assert len(r["untested"]) == 2


def test_the_three_lists_are_always_present():
    def refuse(*a, **k):
        raise ConnectionRefusedError("refused")

    r = _with_connect(refuse)
    assert set(r) == {"accepted", "refused", "untested"}


# ── deep_ssl_scan composition ───────────────────────────────────────────────

def _stub_deep(cert=None, tls=None, ciphers=None, hsts=None):
    originals = (ssl_check.check_certificate, ssl_check.check_deprecated_tls,
                 ssl_check.check_weak_ciphers, ssl_check.check_hsts)
    ssl_check.check_certificate = lambda *a, **k: (cert if cert is not None else
                                                   {"findings": [], "ip": "10.0.0.1"})
    ssl_check.check_deprecated_tls = lambda *a, **k: (tls if tls is not None else
                                                      {"accepted": [], "refused": [], "untested": []})
    ssl_check.check_weak_ciphers = lambda *a, **k: (ciphers if ciphers is not None else
                                                    {"weak": [], "strong": [], "error": None,
                                                     "caveat": "negotiated only"})
    ssl_check.check_hsts = lambda *a, **k: (hsts if hsts is not None else
                                            {"enabled": True, "value": "max-age=1", "error": None})
    try:
        return ssl_check.deep_ssl_scan("10.0.0.1")
    finally:
        (ssl_check.check_certificate, ssl_check.check_deprecated_tls,
         ssl_check.check_weak_ciphers, ssl_check.check_hsts) = originals


def _findings_text(report):
    return " | ".join(f.get("finding", "") for f in report["findings"])


def test_an_unknown_hsts_state_raises_no_finding():
    report = _stub_deep(hsts={"enabled": None, "value": None, "error": "ConnectionRefusedError: refused"})
    assert "HSTS" not in _findings_text(report), report["findings"]
    assert any(i["check"] == "hsts" for i in report["inconclusive"]), report["inconclusive"]


def test_hsts_genuinely_absent_still_raises_a_finding():
    report = _stub_deep(hsts={"enabled": False, "value": None, "error": None})
    assert "HSTS not enabled" in _findings_text(report)


def test_an_untested_tls_version_is_named_rather_than_passed_over():
    report = _stub_deep(tls={
        "accepted": [], "refused": [],
        "untested": [{"version": "TLSv1.0", "reason": "this client cannot offer TLSv1.0"}],
    })
    assert "Deprecated" not in _findings_text(report)
    assert any(i["check"] == "deprecated_tls/TLSv1.0" for i in report["inconclusive"])


def test_an_accepted_deprecated_version_is_a_high_finding():
    report = _stub_deep(tls={
        "accepted": [{"version": "TLSv1.0", "negotiated": "TLSv1"}],
        "refused": [], "untested": [],
    })
    high = [f for f in report["findings"] if f["severity"] == "HIGH"]
    assert len(high) == 1 and "TLSv1.0" in high[0]["finding"]


def test_the_cipher_caveat_always_travels_with_the_result():
    # An empty `weak` list means "the one suite we negotiated was strong", not
    # "no weak suites are enabled". If that distinction is not in the payload it
    # cannot be in the report.
    report = _stub_deep()
    assert any(i["check"] == "cipher_audit/enumeration" for i in report["inconclusive"]), \
        report["inconclusive"]


def test_a_failed_cipher_check_is_inconclusive_not_clean():
    report = _stub_deep(ciphers={"weak": [], "strong": [], "error": "timed out", "caveat": "x"})
    assert any(i["check"] == "cipher_audit" and i["reason"] == "timed out"
               for i in report["inconclusive"])


def test_the_placeholder_ok_finding_does_not_sit_beside_real_ones():
    report = _stub_deep(
        cert={"findings": [{"severity": "OK", "finding": "Certificate appears valid"}]},
        hsts={"enabled": False, "value": None, "error": None},
    )
    assert all(f["severity"] != "OK" for f in report["findings"]), report["findings"]


def test_a_clean_scan_keeps_its_ok_finding():
    report = _stub_deep(cert={"findings": [{"severity": "OK", "finding": "Certificate appears valid"}]})
    assert [f["severity"] for f in report["findings"]] == ["OK"]


# ── Defaults ────────────────────────────────────────────────────────────────

def test_an_unreachable_host_does_not_look_like_a_valid_certificate():
    original = ssl_check.socket.create_connection

    def refuse(*a, **k):
        raise ConnectionRefusedError("refused")

    ssl_check.socket.create_connection = refuse
    try:
        info = ssl_check.check_certificate("10.0.0.1")
    finally:
        ssl_check.socket.create_connection = original

    # These were False by default, which reads as "checked, and fine".
    assert info["expired"] is None
    assert info["self_signed"] is None
    assert info["signature_algorithm"] is None
    assert info["findings"], "the failure itself must be reported"


# -- A certificate that cannot be parsed must not void the other checks ------

#: Any non-empty DER is enough. The module only needs `der` to be truthy to
#: reach the signature-algorithm branch; nothing here asserts on its contents.
_SOME_DER = bytes([0x30, 0x82, 0x01, 0x0A])


class _FakeSSock:
    """A TLS socket whose certificate will not parse into a dict."""

    def __init__(self, version, cipher, der):
        self._version = version
        self._cipher = cipher
        self._der = der

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def version(self):
        return self._version

    def cipher(self):
        return self._cipher

    def getpeercert(self, binary_form=False):
        # The real CERT_NONE behaviour this module's own comment records: the
        # DER is there, the parsed dict is empty.
        return self._der if binary_form else {}


class _FakeSock:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _check_with_unparseable_cert(version="TLSv1", cipher=("AES256-SHA", "TLSv1", 256)):
    """
    Drive `check_certificate` against a host whose certificate will not parse.

    The connection succeeds and hands back an empty parsed dict and four bytes
    of DER that are not a certificate. Any further connection raises, as the
    CERT_REQUIRED retry this module once made did for every untrusted issuer.
    """
    orig_conn = ssl_check.socket.create_connection
    orig_ctx = ssl_check.ssl.SSLContext
    calls = {"n": 0}

    def create_connection(*a, **k):
        calls["n"] += 1
        if calls["n"] > 1:
            raise ssl_check.ssl.SSLCertVerificationError("self signed certificate")
        return _FakeSock()

    class FakeContext:
        def __init__(self, *a, **k):
            self.check_hostname = False
            self.verify_mode = None
            self.minimum_version = None
            self.options = 0

        def set_ciphers(self, spec):
            pass

        def load_default_certs(self):
            pass

        def wrap_socket(self, sock, server_hostname=None):
            return _FakeSSock(version, cipher, _SOME_DER)

    ssl_check.socket.create_connection = create_connection
    ssl_check.ssl.SSLContext = FakeContext
    try:
        return ssl_check.check_certificate("10.0.0.7")
    finally:
        ssl_check.socket.create_connection = orig_conn
        ssl_check.ssl.SSLContext = orig_ctx


def test_an_unparseable_certificate_does_not_raise_into_the_error_handler():
    """
    `not_before` was bound inside `if cert:` and read outside it.

    Every self-signed host therefore raised `NameError: not_before` into the
    blanket `except Exception`, which recorded the crash as an INFO finding.
    """
    info = _check_with_unparseable_cert()
    crashes = [f for f in info["findings"]
               if "not defined" in str(f.get("finding", ""))
               or "not_before" in str(f.get("finding", ""))]
    assert not crashes, "the scan crashed and logged it as a finding: %r" % (crashes,)


def test_a_weak_protocol_is_still_reported_when_the_certificate_will_not_parse():
    """
    The real cost of the NameError: four checks sit after the line that raised.

    A self-signed appliance on TLSv1 reported the self-signed MEDIUM and an INFO
    about an undefined name, and the report read "no weak protocol" about a host
    this check never ran against.
    """
    info = _check_with_unparseable_cert(version="TLSv1")
    weak = [f for f in info["findings"] if "Weak protocol" in str(f.get("finding", ""))]
    assert weak, "TLSv1 was not reported; findings were %r" % (info["findings"],)
    assert weak[0]["severity"] == "HIGH"


def test_a_weak_cipher_is_still_reported_when_the_certificate_will_not_parse():
    info = _check_with_unparseable_cert(
        version="TLSv1.2", cipher=("DES-CBC3-SHA", "TLSv1.2", 112))
    weak = [f for f in info["findings"] if "Weak cipher" in str(f.get("finding", ""))]
    assert weak, "a 112-bit cipher was not reported; findings were %r" % (info["findings"],)


def test_the_self_signed_finding_is_not_lost_either():
    """The one finding that did survive has to keep surviving."""
    info = _check_with_unparseable_cert()
    assert any("Self-signed or untrusted" in str(f.get("finding", ""))
               for f in info["findings"])


# -- A real self-signed certificate, served on localhost ----------------------
#
# Everything above stubs the socket. These do not: they generate a certificate,
# serve it from a TLS listener on 127.0.0.1 and point `check_certificate` at it,
# because the defect was in what a real `getpeercert()` hands back. Under
# CERT_NONE the parsed dict is `{}`, and the CERT_REQUIRED retry fails for any
# certificate this machine does not trust -- which is every self-signed and
# internal-CA certificate on a LAN. `expired`, `self_signed`,
# `days_until_expiry` and `not_yet_valid` stayed None, and those are the only
# fields the rule set scores, so not one certificate rule could ever fire for
# the certificates a LAN audit actually finds.

def _make_cert(tmpdir, not_before, not_after, issuer_cn=None, cn="nas.lan"):
    """Write a key and a certificate to `tmpdir`; return (certfile, keyfile).

    Self-signed unless `issuer_cn` names a different issuer (then it is signed
    by a throwaway key standing in for an internal CA).
    """
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    if issuer_cn:
        issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
        signer = ec.generate_private_key(ec.SECP256R1())
    else:
        issuer, signer = subject, key
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before).not_valid_after(not_after)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(signer, hashes.SHA256())
    )
    certfile = os.path.join(tmpdir, "cert.pem")
    keyfile = os.path.join(tmpdir, "key.pem")
    with open(certfile, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(keyfile, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return certfile, keyfile


def _serve_and_check(not_before, not_after, issuer_cn=None):
    """Serve a generated certificate on localhost and run check_certificate."""
    import socket
    import ssl
    import tempfile
    import threading

    with tempfile.TemporaryDirectory() as tmpdir:
        certfile, keyfile = _make_cert(tmpdir, not_before, not_after, issuer_cn)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(certfile, keyfile)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(5)
        port = listener.getsockname()[1]
        stop = threading.Event()

        def serve():
            # check_certificate may connect more than once; answer each.
            while not stop.is_set():
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                try:
                    with server_ctx.wrap_socket(conn, server_side=True) as tls:
                        try:
                            tls.recv(1)
                        except OSError:
                            pass
                except (ssl.SSLError, OSError):
                    pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        try:
            return ssl_check.check_certificate("127.0.0.1", port, timeout=5)
        finally:
            stop.set()
            listener.close()
            t.join(timeout=5)


def _utc(**delta):
    from datetime import datetime, timedelta, timezone
    return datetime.now(timezone.utc) + timedelta(**delta)


def test_an_expired_self_signed_certificate_is_read_as_both():
    info = _serve_and_check(_utc(days=-400), _utc(days=-10))
    assert info["expired"] is True, info
    assert info["self_signed"] is True, info
    assert info["days_until_expiry"] < 0, info
    assert info["not_yet_valid"] is False, info
    assert info["cn"] == "nas.lan", info
    assert info["sans"] == ["nas.lan"], info
    text = " | ".join(f["finding"] for f in info["findings"])
    assert "Certificate EXPIRED" in text, text
    assert "Self-signed certificate" in text, text


def test_an_internal_ca_certificate_is_not_called_self_signed():
    info = _serve_and_check(_utc(days=-10), _utc(days=12), issuer_cn="Corp Internal CA")
    assert info["self_signed"] is False, info
    assert info["expired"] is False, info
    assert 10 <= info["days_until_expiry"] <= 12, info
    assert info["issuer"] == "Corp Internal CA", info


def test_a_certificate_that_starts_in_the_future_is_not_yet_valid():
    info = _serve_and_check(_utc(days=5), _utc(days=400))
    assert info["not_yet_valid"] is True, info
    assert info["expired"] is False, info


# -- A legacy appliance: TLS 1.2, RSA key exchange and CBC-SHA only ------------
#
# Python's default client list on OpenSSL 3 offers ECDHE/DHE key exchange only and
# no SHA-1 suites, so every TLS read of such a device failed its handshake: the
# certificate went unassessed and the Server header, with the CVEs it names, was
# never read. The oldest devices on a network were exactly the ones skipped.

_LEGACY_CIPHERS = "AES128-SHA:AES256-SHA"
_LEGACY_RESPONSE = (b"HTTP/1.0 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n"
                    b"Content-Type: text/html\r\n\r\n<title>printer</title>")


class _LegacyTlsServer:
    """
    A TLS 1.2 server on 127.0.0.1 offering only `ciphers`, with an expired
    self-signed RSA certificate, answering every connection with one HTTP reply.
    """

    def __init__(self, ciphers=_LEGACY_CIPHERS, response=_LEGACY_RESPONSE):
        import socket
        import ssl
        import tempfile
        import threading
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "printer.lan")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(_utc(days=-800)).not_valid_after(_utc(days=-30))
                .sign(key, hashes.SHA256()))
        self._dir = tempfile.TemporaryDirectory()
        certfile = os.path.join(self._dir.name, "c.pem")
        keyfile = os.path.join(self._dir.name, "k.pem")
        with open(certfile, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(keyfile, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM,
                                      serialization.PrivateFormat.TraditionalOpenSSL,
                                      serialization.NoEncryption()))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile, keyfile)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(ciphers + ":@SECLEVEL=0")
        self._ctx, self._response = ctx, response
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(50)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        import threading
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            tls = self._ctx.wrap_socket(conn, server_side=True)
            tls.settimeout(2)
            try:
                tls.recv(4096)
            except OSError:
                pass
            tls.sendall(self._response)
            tls.close()
        except Exception:
            conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self._listener.close()
        self._dir.cleanup()
        return False


def test_a_legacy_servers_certificate_is_read():
    with _LegacyTlsServer() as server:
        info = ssl_check.check_certificate("127.0.0.1", server.port, timeout=5)
    assert info["protocol"] == "TLSv1.2", info["findings"]
    assert info["expired"] is True, info["findings"]
    assert info["self_signed"] is True, info["findings"]


def test_a_legacy_servers_deep_scan_assesses_the_certificate():
    with _LegacyTlsServer() as server:
        report = ssl_check.deep_ssl_scan("127.0.0.1", server.port, timeout=5)
    assert "Certificate EXPIRED" in _findings_text(report), report["findings"]
    assert not any(i["check"] == "certificate" for i in report["inconclusive"]), report["inconclusive"]
    # The server answered, without the header: a measurement, not a failure.
    assert report["hsts"]["enabled"] is False, report["hsts"]


def test_a_legacy_servers_server_header_is_read_by_the_header_check():
    from scanner import web_exposure
    from scanner.vuln_engine import VulnEngine
    with _LegacyTlsServer() as server:
        saved = set(web_exposure.HTTPS_PORTS)
        web_exposure.HTTPS_PORTS.add(server.port)
        try:
            findings = VulnEngine(lambda *a, **k: None).check_server_headers("127.0.0.1", server.port)
        finally:
            web_exposure.HTTPS_PORTS.clear()
            web_exposure.HTTPS_PORTS.update(saved)
    assert any(f.get("code") == "http_server_version" for f in findings), findings


def test_a_legacy_server_is_reachable_by_the_web_exposure_check():
    from scanner import web_exposure
    with _LegacyTlsServer() as server:
        with web_exposure._open(f"https://127.0.0.1:{server.port}/", 5,
                                web_exposure._insecure_context()) as resp:
            assert resp.status == 200
            assert resp.headers.get("Server", "").startswith("Apache/2.4.49")


def test_a_legacy_servers_banner_is_read_by_the_sweep():
    """The sweep's HTTPS banner grab, which is where Server-header CVEs come from."""
    import socket
    import threading
    from scanner.lan import LANScanner

    class _IPC:
        def emit(self, *a, **k):
            pass

    with _LegacyTlsServer() as server:
        # scan_port only takes the TLS branch for the fixed HTTPS ports, so 443 is
        # pointed at the test server for the duration.
        real_connect_ex, real_connect = socket.socket.connect_ex, socket.socket.connect

        def connect_ex(self, addr):
            return real_connect_ex(self, (addr[0], server.port) if addr[1] == 443 else addr)

        def connect(self, addr):
            return real_connect(self, (addr[0], server.port) if addr[1] == 443 else addr)

        socket.socket.connect_ex, socket.socket.connect = connect_ex, connect
        try:
            lan = LANScanner(_IPC())
            lan.timeout = 5
            ports = []
            lan.scan_port("127.0.0.1", 443, ports, threading.Lock())
        finally:
            socket.socket.connect_ex, socket.socket.connect = real_connect_ex, real_connect
    [entry] = ports
    assert entry.get("server_header", "").startswith("Apache/2.4.49"), entry
    assert entry.get("cves"), entry


def test_an_unread_certificate_is_named_as_not_assessed():
    report = _stub_deep(cert={"findings": [{"severity": "HIGH", "finding": "SSL Error: handshake failure"}],
                              "expires": None})
    entries = [i for i in report["inconclusive"] if i["check"] == "certificate"]
    assert entries and "handshake failure" in entries[0]["reason"], report["inconclusive"]


def test_a_weak_family_the_server_accepts_is_found():
    # NULL-SHA256 is offerable on OpenSSL 3; the server accepts only it. The
    # negotiated-suite read alone could never see it, since the default list
    # does not offer it.
    with _LegacyTlsServer(ciphers="NULL-SHA256") as server:
        audit = ssl_check.check_weak_ciphers("127.0.0.1", server.port, timeout=5)
    assert "NULL" in audit["families_accepted"], audit
    assert any(w["name"] == "NULL-SHA256" for w in audit["weak"]), audit


def test_a_weak_family_this_client_cannot_offer_is_not_tested_rather_than_refused():
    import ssl
    unofferable = []
    for family, spec in ssl_check.WEAK_CIPHER_FAMILIES:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            ctx.set_ciphers(spec + ":@SECLEVEL=0")
        except ssl.SSLError:
            unofferable.append(family)
    with _LegacyTlsServer() as server:
        audit = ssl_check.check_weak_ciphers("127.0.0.1", server.port, timeout=5)
    not_tested = {n["family"] for n in audit["families_not_tested"]}
    for family in unofferable:
        assert family in not_tested, (family, audit)
        assert family not in audit["families_refused"], (family, audit)
        assert family in audit["caveat"], audit["caveat"]
    # And the ones it can offer, the legacy server refuses.
    assert "NULL" in audit["families_refused"], audit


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
