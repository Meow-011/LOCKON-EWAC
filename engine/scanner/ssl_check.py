"""LOCKON EWAC — SSL/TLS Certificate Analyzer
Inspects certificates on HTTPS services to detect security misconfigurations.
"""
import ssl
import socket
import logging
import urllib.request
import urllib.error
from datetime import datetime, timezone

from scanner import lan_http

logger = logging.getLogger("SSLCheck")


# ── Signature algorithm, read from the certificate structure ────────────────
#
# SHA-1 used to be detected by searching the whole DER for the
# sha1WithRSAEncryption OID bytes:
#
#     if b'\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05' in der: ...HIGH
#
# Eleven bytes can appear anywhere in a certificate — inside a public key
# modulus, an extension value, an embedded signed certificate timestamp — and
# their presence anywhere does not make them the *signature algorithm*. It is
# the same defect as reading a PMKID off the tail of an information element:
# a confident HIGH finding produced by a substring match. It also missed
# SHA-1 with ECDSA or DSA entirely, because those are different OIDs.
#
# So the field is read from where the structure says it is. X.509 (RFC 5280):
#
#     Certificate ::= SEQUENCE {
#         tbsCertificate       TBSCertificate,
#         signatureAlgorithm   AlgorithmIdentifier,   <- this one
#         signatureValue       BIT STRING }
#
#     AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, ... }

_SHA1_SIGNATURE_OIDS = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10040.4.3": "dsa-with-SHA1",
    "1.3.14.3.2.29": "sha1WithRSASignature",
    "1.3.14.3.2.27": "dsaWithSHA1",
}


def _read_tlv(data, offset):
    """One DER tag-length-value at `offset` -> (tag, value_start, value_end).

    None for anything malformed, truncated, or using an indefinite or
    absurdly long length. Certificates are definite-length by rule.
    """
    if data is None or offset < 0 or offset + 2 > len(data):
        return None
    tag = data[offset]
    length_byte = data[offset + 1]
    if length_byte < 0x80:
        length = length_byte
        header = 2
    else:
        count = length_byte & 0x7F
        # 0 is the indefinite form (not legal in DER); >4 would be a length no
        # certificate has, and is the shape a truncated buffer takes.
        if count == 0 or count > 4 or offset + 2 + count > len(data):
            return None
        length = int.from_bytes(data[offset + 2:offset + 2 + count], "big")
        header = 2 + count
    start = offset + header
    end = start + length
    if end > len(data):
        return None
    return tag, start, end


def _oid_to_string(raw):
    """DER OBJECT IDENTIFIER contents -> dotted string, or None.

    The first byte packs the first two arcs. The `// 40` / `% 40` split is only
    correct while the first arc is 0, 1, or 2 with a second arc below 40, which
    covers every signature OID in use (they all start 1.2 or 1.3).
    """
    if not raw:
        return None
    parts = [str(raw[0] // 40), str(raw[0] % 40)]
    value = 0
    trailing = False
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        trailing = bool(byte & 0x80)
        if not trailing:
            parts.append(str(value))
            value = 0
    if trailing:
        # Last byte had the continuation bit set: the encoding is truncated.
        return None
    return ".".join(parts)


def signature_algorithm_oid(der):
    """The certificate's signatureAlgorithm OID, or None if it cannot be read.

    None means "could not determine", which is not the same as "not SHA-1".
    """
    outer = _read_tlv(der, 0)
    if not outer or outer[0] != 0x30:
        return None
    tbs = _read_tlv(der, outer[1])
    if not tbs or tbs[0] != 0x30:
        return None
    algid = _read_tlv(der, tbs[2])
    if not algid or algid[0] != 0x30:
        return None
    oid = _read_tlv(der, algid[1])
    if not oid or oid[0] != 0x06:
        return None
    return _oid_to_string(der[oid[1]:oid[2]])


def _cert_date(dt):
    """A certificate time in the form OpenSSL prints it ('Jan 01 00:00:00 2026 GMT')."""
    return dt.strftime("%b %d %H:%M:%S %Y GMT")


def _name_attr(name, oid):
    try:
        values = name.get_attributes_for_oid(oid)
    except Exception:
        return None
    return str(values[0].value) if values else None


def parse_certificate(der):
    """The fields this module scores, read from a DER certificate. None if unparseable.

    Nothing here verifies a chain or trusts an issuer: it reads what the
    certificate says about itself, which is all a LAN audit needs to tell an
    expired or self-signed certificate from a current, CA-issued one.

    `self_signed` is True when the issuer name equals the subject name — the
    certificate names itself as its own issuer. A certificate from an internal
    CA has a different issuer and is not self-signed, even though this machine
    does not trust it either.
    """
    if not der:
        return None
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        cert = x509.load_der_x509_certificate(bytes(der))
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        issuer, subject = cert.issuer, cert.subject
    except Exception as e:
        logger.debug("Certificate did not parse: %s", e)
        return None

    sans = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
    except Exception:
        pass

    issuer_label = (_name_attr(issuer, NameOID.ORGANIZATION_NAME)
                    or _name_attr(issuer, NameOID.COMMON_NAME) or "Unknown")
    # An empty subject and an empty issuer are equal, and that says nothing.
    self_signed = (issuer == subject) if len(subject) or len(issuer) else None
    return {
        "not_before": not_before,
        "not_after": not_after,
        "issuer": issuer_label,
        "cn": _name_attr(subject, NameOID.COMMON_NAME) or "Unknown",
        "self_signed": self_signed,
        "sans": sans,
        "serial": format(cert.serial_number, "X"),
    }


def check_certificate(ip, port=443, timeout=3):
    """Analyze SSL/TLS certificate for security issues.
    
    Returns a dict with certificate metadata and a list of findings.
    """
    findings = []
    info = {
        "ip": ip,
        "port": port,
        "protocol": None,
        "cipher_name": None,
        "cipher_bits": None,
        "issuer": None,
        "cn": None,
        "sans": [],
        "expires": None,
        # None until the certificate's dates were actually read. These were
        # False by default, so a host that refused the connection came back
        # looking like a host with a valid, CA-issued certificate.
        "expired": None,
        "self_signed": None,
        "signature_algorithm": None,
        "signature_algorithm_oid": None,
        "findings": [],
    }

    try:
        # Every protocol and suite this build can offer, so a legacy appliance's
        # certificate is read rather than skipped (see lan_http.audit_tls_context).
        ctx = lan_http.audit_tls_context()

        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                # Protocol & cipher info
                info["protocol"] = ssock.version()  # e.g. "TLSv1.3"
                cipher = ssock.cipher()              # (name, version, bits)
                if cipher:
                    info["cipher_name"] = cipher[0]
                    info["cipher_bits"] = cipher[2]

                # The certificate, as the DER the server sent.
                #
                # This used to read `getpeercert(binary_form=False)`, which is
                # `{}` under CERT_NONE, and then retry with CERT_REQUIRED to get
                # a parsed dict. That retry fails for every certificate this
                # machine does not trust — every self-signed and internal-CA
                # certificate, which is what a LAN audit finds. So `expired`,
                # `self_signed`, `days_until_expiry` and `not_yet_valid` stayed
                # None on exactly the hosts they exist for, and the rule set,
                # which scores only those fields, could not raise one
                # certificate finding against a LAN appliance. The DER is
                # always there; it is parsed here, without trusting anything.
                der = ssock.getpeercert(binary_form=True)
                if not der:
                    findings.append({"severity": "INFO", "finding": "No certificate presented"})
                    info["findings"] = findings
                    return info

                parsed = parse_certificate(der)
                if parsed is None:
                    # The bytes would not parse. Nothing about the certificate
                    # is known, so the tri-state fields stay None.
                    info["cn"] = "(Certificate present — could not be parsed)"
                    findings.append({"severity": "MEDIUM", "finding": "Self-signed or untrusted certificate (cannot verify)"})
                else:
                    now_utc = datetime.now(timezone.utc)
                    not_after = parsed["not_after"]
                    not_before = parsed["not_before"]
                    info["expires"] = _cert_date(not_after)
                    info["days_until_expiry"] = (not_after - now_utc).days
                    info["expired"] = not_after < now_utc
                    info["valid_from"] = _cert_date(not_before)
                    info["not_yet_valid"] = not_before > now_utc
                    info["issuer"] = parsed["issuer"]
                    info["cn"] = parsed["cn"]
                    info["self_signed"] = parsed["self_signed"]
                    info["sans"] = parsed["sans"]
                    info["serial"] = parsed["serial"]

                # === Build Findings ===

                # Expired certificate
                if info.get("expired"):
                    findings.append({"severity": "HIGH", "finding": "Certificate EXPIRED", "detail": f"Expired: {info['expires']}"})
                elif info.get("days_until_expiry") is not None and info["days_until_expiry"] < 30:
                    findings.append({"severity": "MEDIUM", "finding": f"Certificate expires in {info['days_until_expiry']} days"})

                # Not yet valid: a mis-set server clock, or a certificate issued
                # ahead of a cutover.
                if info.get("not_yet_valid"):
                    findings.append({
                        "severity": "MEDIUM",
                        "finding": "Certificate is not valid yet",
                        "detail": f"Valid from {info['valid_from']}. Clients will reject it until then; "
                                  "a server or client clock may also be wrong.",
                    })

                # Self-signed
                if info.get("self_signed"):
                    findings.append({"severity": "MEDIUM", "finding": "Self-signed certificate", "detail": f"Issuer = Subject: {info['cn']}"})

                # Weak TLS version
                proto = info.get("protocol", "")
                if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                    findings.append({"severity": "HIGH", "finding": f"Weak protocol: {proto}", "detail": "TLSv1.2+ required for compliance"})

                # Weak cipher
                if cipher and cipher[2] < 128:
                    findings.append({"severity": "MEDIUM", "finding": f"Weak cipher: {cipher[0]} ({cipher[2]}-bit)"})

                # Wildcard certificate (informational)
                if (info.get("cn") or "").startswith("*"):
                    findings.append({"severity": "INFO", "finding": f"Wildcard certificate: {info['cn']}"})

                # Signature algorithm, read from the field that holds it.
                if der:
                    sig_oid = signature_algorithm_oid(der)
                    info["signature_algorithm_oid"] = sig_oid
                    info["signature_algorithm"] = _SHA1_SIGNATURE_OIDS.get(sig_oid) or sig_oid
                    if sig_oid in _SHA1_SIGNATURE_OIDS:
                        findings.append({
                            "severity": "HIGH",
                            "finding": f"Certificate signed with SHA-1 ({_SHA1_SIGNATURE_OIDS[sig_oid]})",
                            "detail": "SHA-1 is not collision resistant and modern browsers reject "
                                      "these certificates. Re-issue with SHA-256."
                        })
                    elif sig_oid is None:
                        # Not a pass. The structure could not be walked, so the
                        # algorithm is unknown — which the caller has to be able
                        # to tell apart from "checked, and it is fine".
                        info["signature_algorithm"] = None

                # No findings = clean
                if not findings:
                    findings.append({"severity": "OK", "finding": "Certificate appears valid"})

    except ssl.SSLError as e:
        findings.append({"severity": "HIGH", "finding": f"SSL Error: {str(e)[:100]}"})
    except ConnectionRefusedError:
        findings.append({"severity": "INFO", "finding": "Connection refused"})
    except socket.timeout:
        findings.append({"severity": "INFO", "finding": "Connection timed out"})
    except Exception as e:
        findings.append({"severity": "INFO", "finding": f"Error: {str(e)[:100]}"})

    info["findings"] = findings
    return info


# ── Phase 7: Weak Cipher Suite Detection ──
WEAK_CIPHER_KEYWORDS = ["RC4", "DES", "3DES", "NULL", "EXPORT", "anon", "MD5", "RC2"]

def check_weak_ciphers(ip, port=443, timeout=3):
    """The negotiated suite, and which weak suite families the server accepts.

    **Not** a full enumeration. It used to open one connection and read
    `ssock.cipher()`, the single suite the two sides agreed on, so a server that
    still accepts RC4 but prefers AES-GCM reported `weak: []`. `enumerated` stays
    False, and `error` carries the reason when no connection happened at all.

    Beyond the negotiated suite, each weak
    family in `WEAK_CIPHER_FAMILIES` is then offered *on its own*, capped at TLS
    1.2 (OpenSSL always offers its TLS 1.3 suites, which `set_ciphers` does not
    touch): a server that completes that handshake accepts the family. A family
    this OpenSSL build cannot offer at all -- RC4, single DES, 3DES and EXPORT on a
    current OpenSSL 3 -- is listed in `families_not_tested` rather than implied
    absent, because a client that cannot ask cannot hear a refusal.
    """
    weak = []
    strong = []
    error = None
    connected = False
    try:
        ctx = lan_http.audit_tls_context()

        with socket.create_connection((ip, port), timeout=timeout) as sock:
            connected = True
            with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                cipher = ssock.cipher()
                if cipher:
                    name, _, bits = cipher
                    is_weak = any(kw.lower() in name.lower() for kw in WEAK_CIPHER_KEYWORDS) or bits < 128
                    entry = {"name": name, "bits": bits}
                    if is_weak:
                        weak.append(entry)
                    else:
                        strong.append(entry)
                else:
                    error = "the connection reported no cipher suite"
    except Exception as e:
        error = f"{type(e).__name__}: {str(e)[:120]}"
        logger.debug("Cipher scan failed for %s:%d: %s", ip, port, e)

    accepted, refused, not_tested = [], [], []
    for family, spec in WEAK_CIPHER_FAMILIES:
        if not connected:
            # The host was not reached; six more timeouts would say nothing new.
            not_tested.append({"family": family, "reason": f"the host was not reached ({error})"})
            continue
        outcome = _offer_only(ip, port, timeout, spec)
        if outcome[0] == "accepted":
            accepted.append(family)
            name, bits = outcome[1]
            if not any(w["name"] == name for w in weak):
                weak.append({"name": name, "bits": bits, "family": family})
        elif outcome[0] == "refused":
            refused.append(family)
        else:
            not_tested.append({"family": family, "reason": outcome[1]})

    unoffered = [n["family"] for n in not_tested]
    caveat = ("Weak suite families were offered one at a time: "
              + ", ".join(f for f, _ in WEAK_CIPHER_FAMILIES) + ". ")
    if unoffered:
        caveat += ("Not tested: " + ", ".join(unoffered) + " -- this client could not offer "
                   "them or the host was not reached, so their absence here is not evidence "
                   "that the server refuses them. ")
    caveat += ("Other suites the server accepts were not enumerated; only the one it "
               "negotiated was observed.")
    return {
        "weak": weak,
        "strong": strong,
        "enumerated": False,
        "negotiated_only": not (accepted or refused),
        "families_accepted": accepted,
        "families_refused": refused,
        "families_not_tested": not_tested,
        "error": error,
        "caveat": caveat,
    }


#: Weak suite families offered one at a time: (label, OpenSSL cipher string).
WEAK_CIPHER_FAMILIES = (
    ("RC4", "RC4"),
    ("3DES", "3DES"),
    ("DES", "DES"),
    ("EXPORT", "EXP"),
    ("NULL", "eNULL"),
    ("anonymous", "aNULL"),
)


def _offer_only(ip, port, timeout, spec):
    """
    Offer only the suites `spec` names, at TLS 1.2 or below.

    `("accepted", (name, bits))`, `("refused", detail)`, or `("not_tested", reason)`.
    """
    ctx = lan_http.audit_tls_context()
    try:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(spec + ":@SECLEVEL=0")
        if not [c for c in ctx.get_ciphers() if c.get("protocol") != "TLSv1.3"]:
            raise ssl.SSLError("No cipher can be selected.")
    except (ValueError, ssl.SSLError) as e:
        return "not_tested", f"this client's OpenSSL build cannot offer them ({str(e)[:60]})"
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError as e:
        return "not_tested", f"could not connect ({type(e).__name__}: {str(e)[:60]})"
    try:
        with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
            sock = None
            cipher = ssock.cipher()
            if not cipher:
                return "not_tested", "the handshake reported no cipher suite"
            return "accepted", (cipher[0], cipher[2])
    except ssl.SSLError as e:
        return "refused", str(e)[:80]
    except OSError as e:
        return "not_tested", f"connection dropped during handshake ({type(e).__name__})"
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ── Phase 7: Deprecated TLS Version Probing ──
def check_deprecated_tls(ip, port=443, timeout=3):
    """Whether the server accepts TLS 1.0 or TLS 1.1.

    Returns `{"accepted": [...], "refused": [...], "untested": [...]}`.

    The three lists exist because the old version had one, and everything that
    was not an acceptance was silently treated as a refusal:

      * `except (ssl.SSLError, OSError): pass  # Good — server refused` — but
        `OSError` covers ConnectionRefusedError, socket.timeout, a reset and an
        unreachable host. A host that is simply down produced an empty list,
        which the report read as "no deprecated TLS versions accepted". That is
        a security control credited to a machine nobody reached.
      * On a modern OpenSSL the *client* often cannot offer TLS 1.0/1.1 at all
        (`minimum_version` raises, or the security level rejects it). Same empty
        list, same false pass — and this is the common case on a current build,
        not an edge case.

    A refusal is now only recorded when the connection was established and the
    handshake was rejected at the protocol layer. Everything else is untested,
    and the caller must not report an untested version as a refused one.
    """
    accepted = []
    refused = []
    untested = []

    for proto_name, proto_ver in [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]:
        sock = None
        try:
            ctx = lan_http.audit_tls_context()
            try:
                ctx.minimum_version = proto_ver
                ctx.maximum_version = proto_ver
                # OpenSSL's default security level forbids these on most modern
                # builds; without this the handshake fails on the client side
                # and the server never gets a say.
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except (ValueError, ssl.SSLError, OSError) as e:
                untested.append({
                    "version": proto_name,
                    "reason": f"this client cannot offer {proto_name} ({type(e).__name__}: {str(e)[:80]})",
                })
                continue

            # Connection and handshake are separated deliberately: a failure to
            # connect says nothing about which protocols the server accepts.
            try:
                sock = socket.create_connection((ip, port), timeout=timeout)
            except OSError as e:
                untested.append({
                    "version": proto_name,
                    "reason": f"could not connect to {ip}:{port} ({type(e).__name__}: {str(e)[:80]})",
                })
                continue

            try:
                with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                    sock = None  # wrap_socket owns it now
                    negotiated = ssock.version()
                    if negotiated:
                        accepted.append({"version": proto_name, "negotiated": negotiated})
                    else:
                        untested.append({
                            "version": proto_name,
                            "reason": "handshake completed but reported no protocol version",
                        })
            except ssl.SSLError as e:
                # The server was reached and rejected the handshake. This is the
                # only outcome that earns the word "refused".
                refused.append({"version": proto_name, "detail": str(e)[:120]})
            except OSError as e:
                untested.append({
                    "version": proto_name,
                    "reason": f"connection dropped during handshake ({type(e).__name__}: {str(e)[:80]})",
                })
        except Exception as e:
            untested.append({"version": proto_name, "reason": f"{type(e).__name__}: {str(e)[:80]}"})
            logger.debug("Deprecated TLS check failed for %s:%d %s: %s", ip, port, proto_name, e)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    return {"accepted": accepted, "refused": refused, "untested": untested}


# ── Phase 7: HSTS Header Check ──
def check_hsts(ip, port=443, timeout=3):
    """Whether the server sends Strict-Transport-Security.

    Three outcomes, and the third is the point: `enabled` is None when the check
    could not run.

    This returned `{"enabled": False}` for *every* failure — connection refused,
    timeout, a handshake the client could not complete, a host that does not
    exist. `deep_ssl_scan` then raised a MEDIUM finding, "HSTS not enabled —
    susceptible to SSL stripping attacks", about a server it had never spoken
    to. That is a fabricated finding in a document someone acts on, and it is
    the most expensive kind of error this tool can make: a remediation task
    invented out of a failed measurement.
    """
    try:
        ctx = lan_http.audit_tls_context()
        req = urllib.request.Request(
            f"https://{ip}:{port}/",
            headers={"User-Agent": "Mozilla/5.0"}
        )
        with lan_http.urlopen(req, timeout=timeout, context=ctx) as resp:
            hsts = resp.headers.get("Strict-Transport-Security")
            return {"enabled": bool(hsts), "value": hsts or None, "error": None}
    except urllib.error.HTTPError as e:
        # An HTTP error response is still an answer from the server, and the
        # header is carried on it. 401 on an admin console is the common case.
        hsts = None
        try:
            hsts = e.headers.get("Strict-Transport-Security") if e.headers else None
        except Exception:
            pass
        return {"enabled": bool(hsts), "value": hsts or None, "error": None}
    except Exception as e:
        return {"enabled": None, "value": None, "error": f"{type(e).__name__}: {str(e)[:120]}"}


def deep_ssl_scan(ip, port=443, timeout=3):
    """Run every TLS check and combine them into one report.

    The rule applied throughout: a check that did not run produces an entry in
    `inconclusive`, never a finding. Every finding here is supposed to become a
    remediation task for somebody, and a task invented from a failed measurement
    costs real time and real credibility.
    """
    report = check_certificate(ip, port, timeout)
    report["deprecated_tls"] = check_deprecated_tls(ip, port, timeout)
    report["cipher_audit"] = check_weak_ciphers(ip, port, timeout)
    report["hsts"] = check_hsts(ip, port, timeout)

    # Named checks that could not answer. The report prints these instead of
    # letting their silence read as a pass.
    inconclusive = []

    # The certificate itself. When its dates were never read -- no handshake, no
    # certificate, or one that would not parse -- none of the certificate checks
    # ran, and that was said nowhere: the report simply had no certificate
    # findings, which reads as a certificate with nothing wrong with it.
    if report.get("expires") is None:
        why = next((f.get("finding") for f in report.get("findings", [])
                    if f.get("severity") != "OK" and f.get("finding")), None)
        inconclusive.append({
            "check": "certificate",
            "reason": "the certificate was not assessed" + (f" ({why})" if why else ""),
        })

    tls = report["deprecated_tls"]
    for dep in tls.get("accepted", []):
        report["findings"].append({
            "severity": "HIGH",
            "finding": f"Deprecated {dep['version']} accepted",
            "detail": "PCI-DSS and NIST require TLS 1.2 as a minimum."
        })
    for miss in tls.get("untested", []):
        inconclusive.append({
            "check": f"deprecated_tls/{miss['version']}",
            "reason": miss.get("reason", "unknown"),
        })

    audit = report["cipher_audit"]
    for wc in audit.get("weak", []):
        how = "accepted" if wc.get("family") else "negotiated"
        report["findings"].append({
            "severity": "MEDIUM",
            "finding": f"Weak cipher {how}: {wc['name']} ({wc['bits']}-bit)",
            "detail": "Disable this suite in the server configuration."
        })
    if not audit.get("error"):
        # Per family only when the host was reached; otherwise the one entry
        # below says why nothing was tested.
        for miss in audit.get("families_not_tested", []):
            inconclusive.append({"check": f"cipher_audit/{miss['family']}", "reason": miss["reason"]})
    if audit.get("error"):
        inconclusive.append({"check": "cipher_audit", "reason": audit["error"]})
    else:
        # Not a finding, but it bounds what the absence of findings means, so it
        # travels with the result rather than living only in a docstring.
        inconclusive.append({
            "check": "cipher_audit/enumeration",
            "reason": audit.get("caveat", "only the negotiated suite was observed"),
        })

    hsts = report["hsts"]
    if hsts.get("enabled") is False:
        report["findings"].append({
            "severity": "MEDIUM",
            "finding": "HSTS not enabled",
            "detail": "The server answered without a Strict-Transport-Security header, "
                      "so a client can be downgraded to plain HTTP before the first redirect."
        })
    elif hsts.get("enabled") is None:
        # The defect this replaces: any failure to reach the server used to
        # produce the MEDIUM finding above.
        inconclusive.append({
            "check": "hsts",
            "reason": hsts.get("error") or "the HTTPS request did not complete",
        })

    report["inconclusive"] = inconclusive

    # "Certificate appears valid" is a placeholder for "nothing was raised". It
    # must not sit alongside actual findings.
    if any(f.get("severity") != "OK" for f in report["findings"]):
        report["findings"] = [f for f in report["findings"] if f.get("severity") != "OK"]

    return report
