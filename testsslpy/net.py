"""TCP connection handling and STARTTLS negotiation."""
import socket
import ssl
import struct
import re
from dataclasses import dataclass, field

DEFAULT_PORTS = {"smtp": 25, "pop3": 110, "imap": 143, "ftp": 21, "xmpp": 5222,
                 "postgres": 5432, "ldap": 389, "nntp": 119, "lmtp": 24, "xmpp-server": 5269}


class ConnectError(Exception):
    pass


class StartTLSError(Exception):
    pass


@dataclass
class Target:
    host: str
    port: int = 443
    ip: str = ""
    sni: str = ""
    starttls: str = ""
    xmpphost: str = ""
    connect_timeout: float = 10.0
    read_timeout: float = 8.0
    family: int = socket.AF_INET
    debug: int = 0
    stats: dict = field(default_factory=lambda: {"connections": 0})

    @property
    def addr_str(self):
        return f"[{self.ip}]:{self.port}" if ":" in self.ip else f"{self.ip}:{self.port}"


def is_ip(s):
    for fam in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(fam, s)
            return True
        except OSError:
            pass
    return False


def resolve(host, prefer6=False):
    # Query each family separately: on Windows an AF_UNSPEC lookup can fail
    # completely when only the AAAA query fails.
    def lookup(fam):
        try:
            return [i[4][0] for i in socket.getaddrinfo(host, None, fam, socket.SOCK_STREAM)]
        except (socket.gaierror, OSError):
            return []

    v4 = lookup(socket.AF_INET)
    v6 = lookup(socket.AF_INET6) if socket.has_ipv6 else []
    if not v4 and not v6:
        socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)  # raise the real error
    seen = []
    for a in (v6 + v4 if prefer6 else v4 + v6):
        if a not in seen:
            seen.append(a)
    return seen


def rdns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def _recv_until(sock, pattern, limit=65536):
    data = b""
    rx = re.compile(pattern, re.M)
    while len(data) < limit:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if rx.search(data.decode("latin-1")):
            return data.decode("latin-1")
    raise StartTLSError("unexpected STARTTLS dialog reply: %r" % data[:200])


def _smtp_like(sock, greeting_cmd):
    _recv_until(sock, r"^220 ")
    sock.sendall(greeting_cmd + b" testssl.py\r\n")
    resp = _recv_until(sock, r"^250 ")
    if "STARTTLS" not in resp.upper():
        raise StartTLSError("STARTTLS not offered by server")
    sock.sendall(b"STARTTLS\r\n")
    _recv_until(sock, r"^220")


def starttls_negotiate(sock, proto, target):
    proto = proto.lower()
    if proto == "smtp":
        _smtp_like(sock, b"EHLO")
    elif proto == "lmtp":
        _smtp_like(sock, b"LHLO")
    elif proto == "pop3":
        _recv_until(sock, r"^\+OK")
        sock.sendall(b"STLS\r\n")
        _recv_until(sock, r"^\+OK")
    elif proto == "imap":
        _recv_until(sock, r"^\* ")
        sock.sendall(b"a001 STARTTLS\r\n")
        _recv_until(sock, r"^a001 OK")
    elif proto == "ftp":
        _recv_until(sock, r"^220 ")
        sock.sendall(b"AUTH TLS\r\n")
        _recv_until(sock, r"^234")
    elif proto == "nntp":
        _recv_until(sock, r"^20[01]")
        sock.sendall(b"STARTTLS\r\n")
        _recv_until(sock, r"^382")
    elif proto in ("xmpp", "xmpp-server"):
        ns = "jabber:client" if proto == "xmpp" else "jabber:server"
        to = target.xmpphost or target.host
        sock.sendall(("<?xml version='1.0'?><stream:stream xmlns:stream="
                      "'http://etherx.jabber.org/streams' xmlns='%s' to='%s' version='1.0'>"
                      % (ns, to)).encode())
        _recv_until(sock, r"</stream:features>")
        sock.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
        _recv_until(sock, r"<proceed")
    elif proto == "postgres":
        sock.sendall(struct.pack("!II", 8, 80877103))
        r = sock.recv(1)
        if r != b"S":
            raise StartTLSError("PostgreSQL server refused SSL")
    elif proto == "ldap":
        oid = b"1.3.6.1.4.1.1466.20037"
        ext = b"\x80" + bytes([len(oid)]) + oid
        op = b"\x77" + bytes([len(ext)]) + ext
        msg = b"\x02\x01\x01" + op
        sock.sendall(b"\x30" + bytes([len(msg)]) + msg)
        r = sock.recv(4096)
        # look for resultCode ENUMERATED 0 (0a 01 00) inside ExtendedResponse (0x78)
        if b"\x78" not in r or b"\x0a\x01\x00" not in r:
            raise StartTLSError("LDAP StartTLS refused")
    else:
        raise StartTLSError("unsupported STARTTLS protocol: " + proto)


def connect(target, timeout=None):
    """Open a TCP connection to target (doing STARTTLS dialog if needed)."""
    target.stats["connections"] = target.stats.get("connections", 0) + 1
    fam = socket.AF_INET6 if ":" in target.ip else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(target.connect_timeout)
    try:
        s.connect((target.ip, target.port))
    except OSError as e:
        s.close()
        raise ConnectError(f"can't connect to {target.addr_str}: {e}") from e
    s.settimeout(timeout or target.read_timeout)
    if target.starttls:
        try:
            starttls_negotiate(s, target.starttls, target)
        except (OSError, StartTLSError) as e:
            s.close()
            raise ConnectError(f"STARTTLS ({target.starttls}) failed: {e}") from e
    return s


def permissive_context(max_version=None, ciphers="ALL:COMPLEMENTOFALL:@SECLEVEL=0", verify=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ValueError, AttributeError):
        pass
    if max_version is not None:
        ctx.maximum_version = max_version
    try:
        ctx.set_ciphers(ciphers)
    except ssl.SSLError:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    try:
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    except AttributeError:
        pass
    if verify:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_default_certs()
    return ctx


def ssl_connect(target, ctx, session=None, alpn=None):
    raw = connect(target)
    if alpn:
        ctx.set_alpn_protocols(alpn)
    try:
        s = ctx.wrap_socket(raw, server_hostname=target.sni or None, session=session)
    except Exception:
        raw.close()
        raise
    return s
