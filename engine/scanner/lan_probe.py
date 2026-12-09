"""
What a host is running: TCP connects with banner grabs, service versions and
their CVEs, the UDP services, and the SNMP community check.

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
        s.settimeout(self.timeout if timeout is None else timeout)
        result = s.connect_ex((ip, port))
        
        banner = ""
        server_header = ""
        if result == 0:
            # Grab banner for accurate OS detection
            try:
                if port in [80, 8080, 8000, 8888, 9090]:
                    s.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                    resp = s.recv(2048).decode('utf-8', errors='ignore')
                    # Extract Server header
                    srv_match = re.search(r'(?i)Server:\s*(.+?)\r?\n', resp)
                    if srv_match:
                        server_header = srv_match.group(1).strip()
                    # Look for title tag
                    title_match = re.search(r'(?i)<title>(.*?)</title>', resp)
                    if title_match:
                        banner = title_match.group(1).strip()
                    else:
                        banner = resp.split('\r\n')[0] # Fallback to HTTP status/server line
                elif port in [443, 8443, 9443, 5986, 6443]:
                    # Permissive, so a legacy appliance's Server header -- and the
                    # CVEs it names -- is read rather than lost to a handshake
                    # Python's default cipher list would refuse.
                    from scanner.lan_http import audit_tls_context
                    context = audit_tls_context()
                    s_ssl = None
                    raw_ssl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    try:
                        raw_ssl.settimeout(self.timeout)
                        s_ssl = context.wrap_socket(raw_ssl, server_hostname=ip)
                        s_ssl.connect((ip, port))
                        s_ssl.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                        resp = s_ssl.recv(2048).decode('utf-8', errors='ignore')
                        srv_match = re.search(r'(?i)Server:\s*(.+?)\r?\n', resp)
                        if srv_match:
                            server_header = srv_match.group(1).strip()
                        title_match = re.search(r'(?i)<title>(.*?)</title>', resp)
                        if title_match:
                            banner = title_match.group(1).strip()
                        else:
                            banner = resp.split('\r\n')[0]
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
        ftp_match = re.search(r'(vsFTPd|ProFTPD|Pure-FTPd|FileZilla\s*Server?)\s*([\d.]+)', combined, re.I)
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
        """Attempt reverse DNS lookup for hostname."""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            if hostname and hostname != ip:
                return hostname
        except (socket.herror, socket.gaierror, OSError):
            pass
        try:
            fqdn = socket.getfqdn(ip)
            if fqdn and fqdn != ip:
                return fqdn
        except Exception:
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
                # SNMPv1 GET sysDescr.0, once per community in the documented
                # list, and the port is open if any of them is answered.
                #
                # This asked with "public" alone, and an agent ignores a GET whose
                # community it does not know -- so a device configured with
                # "private" or "monitor" read as UDP 161 closed, and
                # `_test_snmp_communities`, which only runs for an open 161, never
                # asked it about the very strings it exists to find.
                probe = None
                for community in self.SNMP_COMMUNITIES:
                    s.sendto(self._build_snmp_get(community, [1, 3, 6, 1, 2, 1, 1, 1, 0]),
                             (ip, port))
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
                banner = self._parse_snmp_value(data) or "SNMP Agent"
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

    # ── Phase 6 Sprint B: SNMP Community String Testing ──
    SNMP_COMMUNITIES = ["public", "private", "community", "snmp", "monitor", "admin"]

    def _build_snmp_get(self, community, oid_parts):
        """Build a minimal SNMPv1 GET-REQUEST packet."""
        # Encode OID
        oid_bytes = bytes([0x2b])  # 1.3 prefix
        for part in oid_parts[2:]:
            if part < 128:
                oid_bytes += bytes([part])
            else:
                # Multi-byte BER encoding
                high = (part >> 7) | 0x80
                low = part & 0x7f
                oid_bytes += bytes([high, low])

        oid_tlv = bytes([0x06, len(oid_bytes)]) + oid_bytes
        # NULL value
        value_tlv = b'\x05\x00'
        # VarBind
        varbind = oid_tlv + value_tlv
        varbind_seq = bytes([0x30, len(varbind)]) + varbind
        # VarBindList
        varbind_list = bytes([0x30, len(varbind_seq)]) + varbind_seq
        # Request ID (simple)
        req_id = b'\x02\x01\x01'
        error = b'\x02\x01\x00'
        error_idx = b'\x02\x01\x00'
        # PDU: GET-REQUEST (0xA0)
        pdu_content = req_id + error + error_idx + varbind_list
        pdu = bytes([0xa0, len(pdu_content)]) + pdu_content
        # Community string
        comm_bytes = community.encode('ascii')
        comm_tlv = bytes([0x04, len(comm_bytes)]) + comm_bytes
        # Version: SNMPv1 = 0
        version = b'\x02\x01\x00'
        # Full message
        msg_content = version + comm_tlv + pdu
        msg = bytes([0x30, len(msg_content)]) + msg_content
        return msg

    def _parse_snmp_value(self, data):
        """Extract the string value from an SNMP GET-RESPONSE."""
        try:
            # Look for an OctetString (tag 0x04) in the response
            idx = data.find(b'\x04', 20)  # Skip headers
            if idx >= 0 and idx + 1 < len(data):
                length = data[idx + 1]
                if idx + 2 + length <= len(data):
                    value = data[idx + 2:idx + 2 + length]
                    return value.decode('utf-8', errors='ignore').strip()
        except Exception:
            pass
        return None

    def _test_snmp_communities(self, ip, timeout=2):
        """Test common SNMP community strings and return successful ones."""
        results = []
        for community in self.SNMP_COMMUNITIES:
            try:
                packet = self._build_snmp_get(community, [1, 3, 6, 1, 2, 1, 1, 1, 0])
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(timeout)
                s.sendto(packet, (ip, 161))
                data, _ = s.recvfrom(4096)
                s.close()

                # If we got a response, the community string is valid
                sys_descr = self._parse_snmp_value(data) or "(response received)"
                results.append({
                    "community": community,
                    "sys_descr": sys_descr
                })
            except socket.timeout:
                continue
            except Exception:
                continue
        return results if results else None
