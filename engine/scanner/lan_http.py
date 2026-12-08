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
import urllib.parse
import urllib.request

#: An empty mapping, not None: None means "read the environment and registry".
NO_PROXY = urllib.request.ProxyHandler({})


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
