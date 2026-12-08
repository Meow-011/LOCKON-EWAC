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
"""
import urllib.request

#: An empty mapping, not None: None means "read the environment and registry".
NO_PROXY = urllib.request.ProxyHandler({})


def opener(*handlers):
    """A urllib opener that connects to the address it is given, directly."""
    return urllib.request.build_opener(NO_PROXY, *handlers)


def urlopen(request, timeout, context=None):
    """`urllib.request.urlopen` without the system proxy."""
    handlers = [urllib.request.HTTPSHandler(context=context)] if context is not None else []
    return opener(*handlers).open(request, timeout=timeout)
