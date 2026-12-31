"""
What a host is running: TCP connects with banner grabs, service versions and
their CVEs, and the UDP services.

Part of `LANScanner` (`scanner/lan.py`), split out by subject.
"""
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor

from scanner.cve_db import lookup_cves

# Common ports to scan indicating specific services
#: Hard ceiling on concurrent TCP connect probes, across every host being
#: scanned at once.
#:
#: DEEP runs 100 host workers and each host used to spawn one thread per
#: port - 36 in DEEP - so the scanner could ask the OS for roughly 3,600
#: threads at once. They share one pool instead: the number of sockets in
#: flight is a property of the scanner now, not of the subnet's size.
MAX_PORT_PROBE_THREADS = 128

TARGET_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    139: "NetBIOS",
    3389: "RDP",
    8080: "HTTP-Alt"
}


#: Services that send a text greeting as soon as the connection opens.
#: (1433 does not -- TDS waits for the client -- and simply yields nothing.)
GREETING_PORTS = (21, 22, 23, 25, 110, 143, 1433)

#: Web ports read in plain HTTP, and those read over TLS. A Server header read
#: on one of the plain ones can still name the OpenSSL the server uses for TLS;
#: `cve_db.qualify_host_matches` moves its advisories to a TLS port.
#:
#: TLS_PORTS is in order: a DEEP sweep's TLS check reads one port per host, the
#: first of these that is open (`lan.py`). The sweep dialog lists the same ports
#: in the same order (`sweepModes.ts`), and `sweepConfig.test.tsx` holds the two
#: together.
HTTP_PORTS = (80, 8080, 8000, 8888, 9090)
TLS_PORTS = (443, 8443, 9443, 5986, 6443)

# What is read from the services the CVE table has advisories for, and why
# these and not more.
#
# Banners used to be read only from the greeting ports above, so MySQL, Redis
# and Elasticsearch came back with no version and none of their advisories
# could match. Each is now read with the least the service needs to say what
# it is, and nothing that changes it:
#
#   3306  MySQL/MariaDB  sends a handshake first; its server-version string is
#                        read and the connection closed. Nothing is sent.
#   6379  Redis          one `INFO server`, the read-only command the audit's
#                        own Redis check already sends. A server that wants a
#                        password answers -NOAUTH and yields no version.
#   9200  Elasticsearch  one `GET /`, the same request every web port gets.
#                        A secured cluster answers 401 and yields no version.
#
# Not collected, deliberately:
#
#   5432  PostgreSQL     discloses its version only after authentication; there
#                        is nothing to read before it.
#   27017 MongoDB        discloses its version only to a database command
#                        (`buildInfo`), which goes beyond reading what the
#                        service announces. Its advisories stay unmatched, and
#                        the report's coverage note already says absence of a
#                        CVE is not evidence of a patched host.


def _mysql_server_version(data):
    """The server-version string from a MySQL/MariaDB handshake packet, or None.

    Packet: 3-byte length, 1-byte sequence, then protocol version 0x0a and a
    NUL-terminated version string. 0xff there is an error packet -- typically
    "Host ... is not allowed to connect" -- which carries no version.
    """
    if not data or len(data) < 6 or data[4] != 0x0a:
        return None
    end = data.find(b"\x00", 5)
    if end <= 5:
        return None
    version = data[5:end].decode("ascii", errors="ignore").strip()
    return version or None


#: The longest one banner read may take overall, in seconds. The socket timeout
#: bounds each receive, not the read: a service trickling a byte every couple of
#: seconds held a worker for as many receives as the limit allowed.
RECV_DEADLINE_S = 5.0

#: How long a port that accepted the connection is given to send its banner (or,
#: for HTTPS, to finish the handshake and answer). The connect timeout -- 0.5 s
#: in QUICK and DEEP -- used to bound the read as well, so an FTP daemon that
#: looks up the caller before its greeting, or a slow printer, NAS or iLO web
#: server, came back with an empty banner: the port listed open, no version
#: read, and no CVE matched, with nothing to say why. Only ports that are
#: already open wait this long, so a sweep of closed ports is no slower.
BANNER_READ_S = 3.0

#: An SNMPv3 GET with an empty user, engine id and security parameters, flagged
#: reportable: the engine-discovery request (RFC 3414 section 4), as nmap sends it.
#: It carries no community string and no credential. An agent that speaks v3
#: answers with a Report PDU; one that speaks only v1/v2c does not answer at all.
SNMPV3_DISCOVERY_PROBE = (
    b"\x30\x3a\x02\x01\x03\x30\x0f\x02\x02\x4a\x69\x02\x03\x00\xff\xe3\x04\x01\x04"
    b"\x02\x01\x03\x04\x10\x30\x0e\x04\x00\x02\x01\x00\x02\x01\x00\x04\x00\x04\x00"
    b"\x04\x00\x30\x12\x04\x00\x04\x00\xa0\x0c\x02\x02\x37\xf0\x02\x01\x00\x02\x01"
    b"\x00\x30\x00"
)


def _recv_before(sock, n, deadline):
    """
    One `recv(n)`, waiting no later than `deadline` (monotonic). b"" when the
    deadline has passed, the peer closed, or the receive timed out or failed.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return b""
    previous = sock.gettimeout()
    try:
        sock.settimeout(remaining if previous is None else min(previous, remaining))
        return sock.recv(n)
    except (socket.timeout, OSError):
        return b""
    finally:
        try:
            sock.settimeout(previous)
        except OSError:
            pass


def _recv_all(sock, limit=8192, deadline_s=RECV_DEADLINE_S):
    """Read until the peer closes, `limit` bytes, a receive times out, or `deadline_s` passes."""
    deadline = time.monotonic() + deadline_s
    data = b""
    while len(data) < limit:
        chunk = _recv_before(sock, limit - len(data), deadline)
        if not chunk:
            break
        data += chunk
    return data


def _recv_http_head(sock, deadline_s, limit=2048):
    """An HTTP response up to the blank line that ends its headers.

    Read until that line, `limit` bytes, the peer closing, or `deadline_s`. This
    was one `recv(2048)`, which returns whatever the first segment held: a
    server that writes its status line and then its headers in a second write
    -- even a moment later -- came back as "HTTP/1.1 200 OK" alone, with no
    Server header, so no product, no version and none of its CVEs.
    """
    deadline = time.monotonic() + deadline_s
    data = b""
    while len(data) < limit and b"\r\n\r\n" not in data:
        chunk = _recv_before(sock, limit - len(data), deadline)
        if not chunk:
            break
        data += chunk
    return data


#: The blank line that ends an HTTP message's headers. Some embedded servers end
#: their lines with a bare LF.
_HEAD_END = re.compile(r"\r?\n\r?\n")
#: Up to its line end, so a version cut in two by the read limit is not one.
_SERVER_HEADER = re.compile(r"^Server:[ \t]*([^\r\n]*)\r?\n", re.I | re.M)
_TITLE = re.compile(r"(?i)<title>(.*?)</title>")


def http_server_header(text):
    """The Server header of an HTTP or SSDP message, or "".

    Read from the headers alone, as a header of that name. "Server:" was looked
    for anywhere in the answer, so `X-Backend-Server: Apache/2.4.49` in front of
    `Server: nginx/1.28.0`, or a page that prints "Server: Apache/2.4.49", gave
    the host that Apache and its CVEs; and an empty `Server:` took the next
    header line for its value.
    """
    if not text.startswith(("HTTP/", "NOTIFY ")):
        return ""       # no headers: the page itself, or not HTTP at all
    end = _HEAD_END.search(text)
    match = _SERVER_HEADER.search(text[:end.end()] if end else text)
    return match.group(1).strip() if match else ""


def _http_banner(text):
    """A page's title, or the first line of the answer when it has none."""
    parts = _HEAD_END.split(text, maxsplit=1)
    title = _TITLE.search(parts[1] if len(parts) == 2 and text.startswith("HTTP/") else text)
    return title.group(1).strip() if title else text.split("\r\n")[0]


#: The longest a web port is read on for its page's title once its headers are
#: in, in seconds, inside the read's own deadline.
TITLE_READ_S = 1.0


def _title_may_follow(data):
    """Whether an HTTP answer read this far can still send its page's title."""
    head, blank, body = data.partition(b"\r\n\r\n")
    if not blank or not head.startswith(b"HTTP/"):
        return False
    if re.match(rb"HTTP/\d(?:\.\d)? (?:1\d\d|204|304)\b", head):
        return False        # an answer that has no body
    kind = re.search(rb"(?im)^Content-Type:[ \t]*([^\r\n;]*)", head)
    if kind and kind.group(1).strip() and b"html" not in kind.group(1).lower():
        return False        # not a page
    if re.search(rb"(?im)^Content-Encoding:[ \t]*(?!identity)\S", head):
        return False        # compressed: no title to be read in it
    length = re.search(rb"(?im)^Content-Length:[ \t]*(\d{1,18})[ \t]*\r?$", head)
    if length and len(body) >= int(length.group(1)):
        return False        # the whole body is here
    if re.search(rb"(?im)^Transfer-Encoding:[^\r\n]*chunked", head) and (
            body.startswith(b"0\r\n") or b"\r\n0\r\n" in body):
        return False        # the last chunk is here
    # A title stands in the page's head, so nothing after that is waited for.
    return re.search(rb"(?i)</title|</head|<body", body) is None


def _recv_http_page(sock, deadline_s, limit=2048):
    """An HTTP answer's headers, and its body as far as the page's title.

    `_recv_http_head` stops at the blank line, so the title was read only when it
    came in the same segment as the headers. A server that writes the two apart
    -- many cameras and routers -- was shown as "HTTP/1.1 200 OK", and lost the
    name its host and device guess are read from.

    The limit and the deadline are the head's, and the body gets at most
    TITLE_READ_S of it. The read ends as soon as no title can follow
    (`_title_may_follow`), so an answer without a page costs nothing more.
    """
    deadline = time.monotonic() + deadline_s
    data = _recv_http_head(sock, deadline_s, limit)
    deadline = min(deadline, time.monotonic() + TITLE_READ_S)
    while len(data) < limit and _title_may_follow(data):
        chunk = _recv_before(sock, limit - len(data), deadline)
        if not chunk:
            break
        data += chunk
    return data


def _redis_version_line(sock, deadline_s=RECV_DEADLINE_S):
    """`redis_version:x.y.z` from one `INFO server`, or "" if Redis would not say."""
    sock.sendall(b"INFO server\r\n")
    deadline = time.monotonic() + deadline_s
    data = b""
    while b"redis_version:" not in data or not data.endswith(b"\r\n"):
        chunk = _recv_before(sock, 2048, deadline)
        if not chunk:
            break
        data += chunk
        if data.startswith(b"-") or len(data) > 8192:
            break   # an error reply (-NOAUTH, -DENIED) or more than INFO server is
    m = re.search(rb"redis_version:([0-9][\w.\-]*)", data)
    return f"redis_version:{m.group(1).decode('ascii', 'ignore')}" if m else ""


def _elasticsearch_banner(sock, ip):
    """'Elasticsearch 7.10.2' (or 'OpenSearch 2.11.0') from `GET /`, else the status line."""
    import json
    sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
    raw = _recv_all(sock)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = head.split(b"\r\n", 1)[0].decode("utf-8", errors="ignore").strip()
    try:
        doc = json.loads(body.decode("utf-8", errors="ignore"))
    except ValueError:
        return status
    version = doc.get("version") if isinstance(doc, dict) else None
    number = version.get("number") if isinstance(version, dict) else None
    if not isinstance(number, str) or not re.match(r"\d+\.\d+", number):
        return status
    # OpenSearch forked from Elasticsearch 7.10 and answers the same request in
    # the same shape, with its own version numbers. Read as Elasticsearch, an
    # OpenSearch 1.x would match Elasticsearch 1.x advisories.
    if str(version.get("distribution", "")).lower() == "opensearch" or \
            "opensearch" in str(doc.get("tagline", "")).lower():
        return f"OpenSearch {number}"
    return f"Elasticsearch {number}"


class ServiceProbeMixin:
    def _port_probe_pool(self):
        """The shared probe pool, built on first use and kept for the process."""
        if self._port_pool is None:
            with self._port_pool_lock:
                if self._port_pool is None:
                    self._port_pool = ThreadPoolExecutor(
                        max_workers=MAX_PORT_PROBE_THREADS,
                        thread_name_prefix="ewac-port",
                    )
        return self._port_pool

    def scan_port(self, ip, port, open_ports, lock, timeout=None):
        """Probe one TCP port.

        `timeout` is a parameter rather than a read of `self.timeout` because
        STEALTH mode used to raise the shared attribute for the duration of a
        host and put it back afterwards — while ten worker threads were each
        doing the same thing to the same object. One thread's "restore" wrote
        another thread's raised value, so the scanner could be left permanently
        at the stealth timeout and every later QUICK sweep ran three times
        slower, with no way to tell from the outside.
        """
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        connect_s = self.timeout if timeout is None else timeout
        s.settimeout(connect_s)
        result = s.connect_ex((ip, port))
        
        banner = ""
        server_header = ""
        if result == 0:
            read_s = max(connect_s, BANNER_READ_S)
            s.settimeout(read_s)
            # Grab banner for accurate OS detection
            try:
                if port in HTTP_PORTS:
                    s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                    resp = _recv_http_page(s, read_s).decode('utf-8', errors='ignore')
                    server_header = http_server_header(resp)
                    banner = _http_banner(resp)
                elif port in TLS_PORTS:
                    # Permissive, so a legacy appliance's Server header -- and the
                    # CVEs it names -- is read rather than lost to a handshake
                    # Python's default cipher list would refuse.
                    from scanner.lan_http import audit_tls_context
                    context = audit_tls_context()
                    s_ssl = None
                    raw_ssl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    try:
                        raw_ssl.settimeout(read_s)
                        s_ssl = context.wrap_socket(raw_ssl, server_hostname=ip)
                        s_ssl.connect((ip, port))
                        s_ssl.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                        resp = _recv_http_page(s_ssl, read_s).decode('utf-8', errors='ignore')
                        server_header = http_server_header(resp)
                        banner = _http_banner(resp)
                    finally:
                        # wrap_socket detaches raw_ssl, so close whichever owns the fd
                        try:
                            (s_ssl or raw_ssl).close()
                        except Exception:
                            pass
                elif port in GREETING_PORTS:
                    banner = s.recv(256).decode('utf-8', errors='ignore').strip()
                elif port == 3306:
                    banner = _mysql_server_version(s.recv(256)) or ""
                elif port == 6379:
                    banner = _redis_version_line(s)
                elif port == 9200:
                    banner = _elasticsearch_banner(s, ip)
            except Exception:
                pass
            
            # Parse structured version info from banner / server header
            svc_name, svc_version = self._parse_service_version(port, banner, server_header)
                
            with lock:
                port_entry = {
                    "port": port,
                    "service": TARGET_PORTS.get(port, "Unknown"),
                    "banner": banner,
                }
                if server_header:
                    port_entry["server_header"] = server_header
                if svc_name:
                    port_entry["service_name"] = svc_name
                if svc_version:
                    port_entry["service_version"] = svc_version
                
                # Offline CVE Matching. The banner goes along so a distribution
                # build ("OpenSSH_8.9p1 Ubuntu-3ubuntu0.6") is reported as
                # possibly backported rather than as a plain version match.
                cve_hits = lookup_cves(svc_name, svc_version,
                                       banner=f"{server_header} {banner}".strip())
                cve_hits += self._header_product_cves(server_header, svc_name, svc_version, cve_hits)
                if cve_hits:
                    port_entry["cves"] = cve_hits
                
                open_ports.append(port_entry)
        s.close()

    #: Products a Server header names as "Name/version", besides the first.
    _HEADER_PRODUCT_RE = re.compile(
        r'(?<![\w-])(Apache|nginx|Microsoft-IIS|lighttpd|LiteSpeed|Caddy|Tomcat|Jetty|OpenSSL)'
        r'/(\d+\.\d+(?:\.\d+)*[a-z]{0,2})', re.I)

    def _header_product_cves(self, server_header, svc_name, svc_version, already):
        """Advisories for the other products the Server header names.

        "Apache/2.2.22 (Ubuntu) OpenSSL/1.0.1f" describes two products, and the
        version parser returns only the first. The OpenSSL token was never
        looked up, so the header that announces a Heartbleed-vulnerable build
        produced Apache's advisories alone. Each extra hit is tagged with the
        product it matched, since the port entry is named for the first.
        """
        seen = {c.get("cve") for c in already}
        primary = ((svc_name or "").lower(), (svc_version or "").lower())
        out = []
        for m in self._HEADER_PRODUCT_RE.finditer(server_header or ""):
            name, version = m.group(1), m.group(2)
            if (name.lower(), version.lower()) == primary:
                continue
            for hit in lookup_cves(name, version, banner=server_header):
                if hit.get("cve") in seen:
                    continue
                seen.add(hit.get("cve"))
                hit["matched_product"] = f"{name} {version}"
                out.append(hit)
        return out

    def _parse_service_version(self, port, banner, server_header=""):
        """Extract structured service name and version from banner/header."""
        if not banner and not server_header:
            return None, None
        
        # The header first: for HTTP the "banner" is the page's <title>, which is
        # written by whoever made the page, while the Server header is the server
        # describing itself.
        combined = (server_header + " " + banner).strip()

        # SSH: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
        ssh_match = re.search(r'SSH-[\d.]+-([\w]+)[_\s]([\d.p]+)', combined)
        if ssh_match:
            return ssh_match.group(1), ssh_match.group(2)
        
        # FTP: "220 (vsFTPd 3.0.3)" or "220 ProFTPD 1.3.5" or "220 FileZilla Server 0.9.60"
        #
        # A release letter or candidate stays on the version: ProFTPD 1.3.5e and
        # 1.3.5rc3 are not 1.3.5. Read as 1.3.5, a host on 1.3.5e -- four
        # releases past the fix -- was reported HIGH for the 1.3.5 mod_copy flaw.
        ftp_match = re.search(r'(vsFTPd|ProFTPD|Pure-FTPd|FileZilla\s*Server?)\s*'
                              r'(\d+(?:\.\d+)*(?:rc\d+|[a-z](?![a-z]))?)', combined, re.I)
        if ftp_match:
            return ftp_match.group(1).strip(), ftp_match.group(2)
        
        # HTTP Server header: "Apache/2.4.49" or "nginx/1.18.0" or "Microsoft-IIS/10.0"
        #
        # A dotted version is required, and the header is searched before the
        # title. "Apache2 Ubuntu Default Page" -- the title Debian and Ubuntu
        # ship -- used to match first and give version "2", which no CVE range
        # contains, so an Apache 2.4.49 behind that page had its path-traversal
        # CVEs silently dropped.
        http_re = re.compile(r'(Apache|nginx|Microsoft-IIS|lighttpd|LiteSpeed|Caddy|Tomcat|Jetty)'
                             r'(?:/|\s+)(\d+\.\d+(?:\.\d+)*)', re.I)
        for text in (server_header, banner):
            http_match = http_re.search(text or "")
            if http_match:
                return http_match.group(1), http_match.group(2)
        
        # OpenSSL in server header: "OpenSSL/1.1.1"
        ssl_match = re.search(r'(OpenSSL)[/\s]*([\d.a-z]+)', combined, re.I)
        if ssl_match:
            return ssl_match.group(1), ssl_match.group(2)

        # Redis, from the `INFO server` line scan_port collects.
        redis_match = re.search(r'redis_version:(\d+\.\d+(?:\.\d+)*)', combined)
        if redis_match:
            return "Redis", redis_match.group(1)

        # Elasticsearch / OpenSearch, as scan_port summarises `GET /`.
        es_match = re.match(r'(Elasticsearch|OpenSearch) (\d+\.\d+(?:\.\d+)*)', banner or "")
        if es_match:
            return es_match.group(1), es_match.group(2)

        # SMTP: "220 mx ESMTP Exim 4.94.2 ...", "220 mx ESMTP Sendmail 8.15.2/8.15.2",
        # "220 mx ESMTP Postfix" (Postfix does not announce a version by default).
        smtp_match = re.search(r'(Postfix|Exim|Sendmail|Microsoft ESMTP)(?:[\s/]+(\d+\.\d+(?:\.\d+)*))?',
                               combined, re.I)
        if smtp_match:
            return smtp_match.group(1), smtp_match.group(2)

        # MySQL / MariaDB: the handshake's version string, "5.7.42-0ubuntu0.18.04.1".
        if port == 3306:
            # MariaDB announces itself to old clients as "5.5.5-10.6.12-MariaDB".
            # Read as MySQL that is 5.5.5, below the 5.5.24 fix for CVE-2012-2122.
            maria = re.search(r'(?:5\.5\.5-)?(\d+\.\d+\.\d+)-MariaDB', combined, re.I)
            if maria:
                return "MariaDB", maria.group(1)
            ver_match = re.search(r'([\d]+\.[\d]+\.[\d]+)', combined)
            if ver_match:
                return "MySQL", ver_match.group(1)

        # MSSQL: version from banner
        if port == 1433:
            mssql_match = re.search(r'(Microsoft SQL Server|MSSQL)', combined, re.I)
            if mssql_match:
                ver = re.search(r'([\d]+\.[\d]+\.[\d]+)', combined)
                return "MSSQL", ver.group(1) if ver else None

        # Telnet: return trimmed banner
        if port == 23 and banner.strip():
            return "Telnet", banner.strip()[:50]
        
        return None, None

    def _reverse_dns(self, ip):
        """Attempt reverse DNS lookup for hostname.

        One lookup. A `socket.getfqdn` fallback followed it, and that calls
        `gethostbyaddr` again, so an address with no PTR record -- most of a LAN
        -- waited for the resolver to fail twice, on every live host in every
        mode, for the same answer.
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            if hostname and hostname != ip:
                return hostname
        except (socket.herror, socket.gaierror, OSError):
            pass
        return None

    # ── Phase 6 Sprint B: UDP Scanning ──
    UDP_SERVICE_MAP = {
        53: "DNS", 67: "DHCP", 123: "NTP", 137: "NetBIOS-NS",
        161: "SNMP", 500: "IKE/VPN", 1900: "SSDP", 5353: "mDNS",
    }

    def _scan_udp_port(self, ip, port, results, lock):
        """Send a service-specific UDP probe and check for response."""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(1.5)

            # Service-specific probes for reliable detection
            if port == 53:
                # DNS query: version.bind TXT CH
                probe = (b'\xaa\xbb\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
                         b'\x07version\x04bind\x00\x00\x10\x00\x03')
            elif port == 123:
                # NTP version request (mode 3, version 3)
                probe = b'\x1b' + b'\x00' * 47
            elif port == 137:
                # NetBIOS Name query
                probe = (b'\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
                         b'\x20\x43\x4b' + b'\x41' * 30 + b'\x00\x00\x21\x00\x01')
            elif port == 161:
                # One SNMPv3 engine-discovery request, which carries no
                # credential: an agent that speaks v3 answers it with a Report
                # PDU naming its engine, before any user is authenticated.
                #
                # This used to send an SNMPv1 GET once per community in a list
                # of six ("public", "private", ...), which is guessing a
                # password on somebody else's device. A v1/v2c-only agent
                # ignores this request, so it is not detected: that is the price
                # of not guessing community strings.
                probe = SNMPV3_DISCOVERY_PROBE
            elif port == 500:
                # IKE SA_INIT (minimal probe)
                probe = b'\x00' * 28
            elif port == 1900:
                # SSDP M-SEARCH
                probe = (b'M-SEARCH * HTTP/1.1\r\n'
                         b'Host: 239.255.255.250:1900\r\n'
                         b'Man: "ssdp:discover"\r\n'
                         b'ST: ssdp:all\r\nMX: 1\r\n\r\n')
            elif port == 5353:
                # mDNS query for _services
                probe = (b'\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00'
                         b'\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01')
            else:
                probe = b'\x00'

            if probe is not None:
                s.sendto(probe, (ip, port))
            data, _ = s.recvfrom(1024)

            # We got a response — port is open
            banner = ""
            if port == 123 and len(data) >= 48:
                banner = "NTP Server"
            elif port == 161:
                banner = "SNMPv3 agent"
            elif port == 53:
                banner = "DNS Server"
            elif port == 137 and len(data) > 57:
                name = data[57:57+15].decode('ascii', errors='ignore').strip()
                banner = f"NetBIOS: {name}" if name else "NetBIOS"
            elif data:
                banner = data[:64].decode('utf-8', errors='ignore').strip()

            with lock:
                results.append({
                    "port": port,
                    "protocol": "UDP",
                    "service": self.UDP_SERVICE_MAP.get(port, "Unknown"),
                    "banner": banner,
                })
        except socket.timeout:
            pass  # No response = filtered/closed
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
