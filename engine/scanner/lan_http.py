"""
HTTP to a device on the audited network, never through a proxy.

`urllib.request.urlopen` takes the Windows system proxy from the registry, and
its `<local>` bypass only covers names without a dot -- not private IP
addresses. On a machine with a corporate proxy, every web check went to the
proxy instead of the device: the proxy's own `Server: squid/...` was reported
as the target's version disclosure, the default-credential check sent its
Basic-auth headers to the proxy, and an exposure run came back "complete"
because the proxy answered every path.

The CVE feed (`cve_feed.py`) still uses the system proxy on purpose: it goes to
the internet, which is what that proxy is for.

Nor does it follow a redirect to another host. urllib follows any redirect, so
a device whose root sent the browser to a cloud login or a vendor portal had
*that* server's headers reported as the device's findings -- its Server
version, its missing X-Frame-Options -- and the sweep sent requests beyond the
LAN. A redirect to the same host on another path, port or scheme is followed;
one to another host is not, and the 3xx answer, which is the device's own, is
what the caller reads (urllib raises it as an HTTPError).
"""
import ssl
import urllib.parse
import urllib.request

#: An empty mapping, not None: None means "read the environment and registry".
NO_PROXY = urllib.request.ProxyHandler({})


def audit_tls_context():
    """
    A TLS client context that can read a legacy appliance, for observation only.

    Every TLS read of a device on the audited network uses this: the certificate
    check, the sweep's HTTPS banner grab, the HSTS check, the web exposure check and
    the Server-header check. They used Python's default client cipher list, which on
    OpenSSL 3 offers only ECDHE/DHE key exchange and no SHA-1 suites -- so a TLS 1.2
    printer, switch or UPS offering only RSA key exchange or CBC-SHA failed the
    handshake. Its certificate was then not assessed and its Server header, with
    the CVEs it names, never read: the oldest devices were the ones skipped.

    Verification is off, as it already was for all of these: a LAN appliance's
    certificate is self-signed or internal-CA, and it is read here, not trusted.
    The lowest protocol version and security level the local OpenSSL build allows
    are enabled, plus connecting to servers without RFC 5746 renegotiation support.
    Nothing sent changes; only what this client will accept from a server widens.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except (ValueError, ssl.SSLError):
        pass
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    return ctx


class StayOnHost(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only when it stays on the host the request was for."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl)).hostname
        if not target or target.lower() != (urllib.parse.urlsplit(req.full_url).hostname or "").lower():
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _is_redirect_handler(h):
    cls = h if isinstance(h, type) else type(h)
    return issubclass(cls, urllib.request.HTTPRedirectHandler)


def opener(*handlers):
    """A urllib opener that connects to the address it is given, directly.

    Redirects stay on the host (`StayOnHost`) unless the caller supplies its own
    redirect handler -- two would both be consulted, and the second would follow
    what the first refused.
    """
    own = () if any(_is_redirect_handler(h) for h in handlers) else (StayOnHost,)
    return urllib.request.build_opener(NO_PROXY, *own, *handlers)


def urlopen(request, timeout, context=None):
    """`urllib.request.urlopen` without the system proxy."""
    handlers = [urllib.request.HTTPSHandler(context=context)] if context is not None else []
    return opener(*handlers).open(request, timeout=timeout)
