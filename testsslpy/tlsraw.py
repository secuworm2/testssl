"""Raw TLS/SSL handshake construction and parsing (socket based, like testssl.sh)."""
import os
import socket
import struct
import time

from . import net

SSLV2, SSLV3, TLS10, TLS11, TLS12, TLS13 = 0x0002, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304
PROTO_KEYS = {"ssl2": SSLV2, "ssl3": SSLV3, "tls1": TLS10, "tls1_1": TLS11,
              "tls1_2": TLS12, "tls1_3": TLS13}
PROTO_NAMES = {SSLV2: "SSLv2", SSLV3: "SSLv3", TLS10: "TLSv1", TLS11: "TLSv1.1",
               TLS12: "TLSv1.2", TLS13: "TLSv1.3"}
KEY_BY_VER = {v: k for k, v in PROTO_KEYS.items()}

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

GROUPS = {
    1: ("sect163k1", 163), 2: ("sect163r1", 163), 3: ("sect163r2", 163), 4: ("sect193r1", 193),
    5: ("sect193r2", 193), 6: ("sect233k1", 233), 7: ("sect233r1", 233), 8: ("sect239k1", 239),
    9: ("sect283k1", 283), 10: ("sect283r1", 283), 11: ("sect409k1", 409), 12: ("sect409r1", 409),
    13: ("sect571k1", 571), 14: ("sect571r1", 571), 15: ("secp160k1", 160), 16: ("secp160r1", 160),
    17: ("secp160r2", 160), 18: ("secp192k1", 192), 19: ("prime192v1", 192), 20: ("secp224k1", 224),
    21: ("secp224r1", 224), 22: ("secp256k1", 256), 23: ("prime256v1", 256), 24: ("secp384r1", 384),
    25: ("secp521r1", 521), 26: ("brainpoolP256r1", 256), 27: ("brainpoolP384r1", 384),
    28: ("brainpoolP512r1", 512), 29: ("X25519", 253), 30: ("X448", 448),
    31: ("brainpoolP256r1tls13", 256), 32: ("brainpoolP384r1tls13", 384),
    33: ("brainpoolP512r1tls13", 512),
    256: ("ffdhe2048", 2048), 257: ("ffdhe3072", 3072), 258: ("ffdhe4096", 4096),
    259: ("ffdhe6144", 6144), 260: ("ffdhe8192", 8192),
    512: ("MLKEM512", 512), 513: ("MLKEM768", 768), 514: ("MLKEM1024", 1024),
    4587: ("SecP256r1MLKEM768", 256), 4588: ("X25519MLKEM768", 253),
    4589: ("SecP384r1MLKEM1024", 384), 25497: ("X25519Kyber768Draft00", 253),
}
EC_GROUPS_TLS12 = [29, 23, 30, 25, 24, 22, 26, 27, 28, 21, 20, 19, 18, 17, 16, 15,
                   1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
GROUPS_TLS13 = [4588, 4587, 4589, 25497, 29, 23, 30, 25, 24, 31, 32, 33,
                256, 257, 258, 259, 260, 512, 513, 514]
DEFAULT_GROUPS = [29, 23, 30, 25, 24, 22, 26, 27, 28, 21, 19, 256, 257, 258, 259, 260]

SIGALGS = {
    0x0101: "RSA+MD5", 0x0201: "RSA+SHA1", 0x0202: "DSA+SHA1", 0x0203: "ECDSA+SHA1",
    0x0301: "RSA+SHA224", 0x0302: "DSA+SHA224", 0x0303: "ECDSA+SHA224",
    0x0401: "RSA+SHA256", 0x0402: "DSA+SHA256", 0x0403: "ECDSA+SHA256",
    0x0501: "RSA+SHA384", 0x0502: "DSA+SHA384", 0x0503: "ECDSA+SHA384",
    0x0601: "RSA+SHA512", 0x0602: "DSA+SHA512", 0x0603: "ECDSA+SHA512",
    0x0804: "RSA-PSS-RSAE+SHA256", 0x0805: "RSA-PSS-RSAE+SHA384", 0x0806: "RSA-PSS-RSAE+SHA512",
    0x0807: "Ed25519", 0x0808: "Ed448", 0x0809: "RSA-PSS-PSS+SHA256",
    0x080A: "RSA-PSS-PSS+SHA384", 0x080B: "RSA-PSS-PSS+SHA512",
    0x081A: "ECDSA-BRAINPOOL+SHA256", 0x081B: "ECDSA-BRAINPOOL+SHA384",
    0x081C: "ECDSA-BRAINPOOL+SHA512",
}
DEFAULT_SIGALGS = [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
                   0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601, 0x0303, 0x0301,
                   0x0302, 0x0402, 0x0502, 0x0602, 0x0203, 0x0201, 0x0202, 0x0101]

EXT_NAMES = {
    0: "server name", 1: "max fragment length", 5: "status request", 10: "supported_groups",
    11: "EC point formats", 13: "signature_algorithms", 15: "heartbeat",
    16: "application layer protocol negotiation", 18: "signed certificate timestamps",
    21: "padding", 22: "encrypt-then-mac", 23: "extended master secret",
    27: "compress_certificate", 28: "record_size_limit", 35: "session ticket",
    41: "pre_shared_key", 42: "early_data", 43: "supported_versions", 44: "cookie",
    45: "psk_key_exchange_modes", 51: "key share", 13172: "next protocol",
    65281: "renegotiation info", 65037: "encrypted_client_hello",
}

ALERTS = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 21: "decryption_failed",
    22: "record_overflow", 30: "decompression_failure", 40: "handshake_failure",
    41: "no_certificate", 42: "bad_certificate", 43: "unsupported_certificate",
    44: "certificate_revoked", 45: "certificate_expired", 46: "certificate_unknown",
    47: "illegal_parameter", 48: "unknown_ca", 49: "access_denied", 50: "decode_error",
    51: "decrypt_error", 60: "export_restriction", 70: "protocol_version",
    71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback",
    90: "user_canceled", 100: "no_renegotiation", 109: "missing_extension",
    110: "unsupported_extension", 112: "unrecognized_name", 113: "bad_certificate_status_response",
    115: "unknown_psk_identity", 116: "certificate_required", 120: "no_application_protocol",
}

# secp256r1 generator point (a valid public key for key_share)
P256_G = bytes.fromhex(
    "04"
    "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
    "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")


def _ext(etype, data):
    return struct.pack("!HH", etype, len(data)) + data


def _u8list(items):
    return bytes([len(items)]) + bytes(items)


def _u16list(values):
    body = b"".join(struct.pack("!H", v) for v in values)
    return struct.pack("!H", len(body)) + body


def ext_sni(host):
    name = host.encode("idna") if not host.isascii() else host.encode()
    entry = b"\x00" + struct.pack("!H", len(name)) + name
    return _ext(0, struct.pack("!H", len(entry)) + entry)


def ext_alpn(protos):
    body = b"".join(bytes([len(p)]) + p.encode() for p in protos)
    return _ext(16, struct.pack("!H", len(body)) + body)


def build_client_hello(version, ciphers, sni=None, *, groups=None, sigalgs=None,
                       compression=(0,), heartbeat=False, alpn=None, status_request=True,
                       sct=True, session_ticket=True, ems=True, etm=True, reneg_ext=True,
                       supported_versions=None, keyshare_groups=(29, 23), padding=True,
                       extra_exts=b"", record_version=None, session_id=None, scsv=()):
    """Build a complete TLS record containing a ClientHello."""
    tls13 = version == TLS13 or (supported_versions and TLS13 in supported_versions)
    legacy = min(version, TLS12)
    rnd = os.urandom(32)
    if session_id is None:
        session_id = os.urandom(32) if tls13 else b""
    cs = list(ciphers) + list(scsv)
    body = struct.pack("!H", legacy) + rnd + bytes([len(session_id)]) + session_id
    body += _u16list(cs) + _u8list(list(compression))
    if version >= TLS10:
        exts = b""
        if sni:
            exts += ext_sni(sni)
        if groups is None:
            groups = DEFAULT_GROUPS
        if groups:
            exts += _ext(10, _u16list(groups))
            exts += _ext(11, b"\x01\x00")  # uncompressed point format
        if version >= TLS12 and sigalgs is not False:
            exts += _ext(13, _u16list(sigalgs or DEFAULT_SIGALGS))
        if status_request:
            exts += _ext(5, b"\x01\x00\x00\x00\x00")
        if sct:
            exts += _ext(18, b"")
        if session_ticket:
            exts += _ext(35, b"")
        if ems:
            exts += _ext(23, b"")
        if etm:
            exts += _ext(22, b"")
        if heartbeat:
            exts += _ext(15, b"\x01")
        if alpn:
            exts += ext_alpn(alpn)
        if reneg_ext and not tls13:
            exts += _ext(0xFF01, b"\x00")
        if tls13:
            sv = supported_versions or [TLS13]
            exts += _ext(43, bytes([2 * len(sv)]) + b"".join(struct.pack("!H", v) for v in sv))
            exts += _ext(45, b"\x01\x01")
            shares = b""
            for g in keyshare_groups:
                if groups and g not in groups:
                    continue
                if g == 29:
                    shares += struct.pack("!HH", 29, 32) + os.urandom(32)
                elif g == 23:
                    shares += struct.pack("!HH", 23, len(P256_G)) + P256_G
            exts += _ext(51, struct.pack("!H", len(shares)) + shares)
            if reneg_ext and TLS12 in sv:
                exts += _ext(0xFF01, b"\x00")
        exts += extra_exts
        if padding:
            cur = 4 + len(body) + 2 + len(exts)
            if 256 <= cur < 512:
                padlen = max(0, 512 - cur - 4)
                exts += _ext(21, b"\x00" * padlen)
        body += struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rv = record_version or (SSLV3 if version == SSLV3 else TLS10)
    return b"\x16" + struct.pack("!HH", rv, len(hs)) + hs


class Response:
    """Parsed server response to a ClientHello."""

    def __init__(self):
        self.server_hello = False
        self.version = None          # negotiated version (effective)
        self.legacy_version = None
        self.record_version = None
        self.random = b""
        self.session_id = b""
        self.cipher = None
        self.compression = None
        self.extensions = {}         # type -> data (ordered)
        self.ext_order = []
        self.hrr = False
        self.selected_group = None
        self.certs = []
        self.ske = None
        self.cert_request = False
        self.cert_status = None
        self.hello_done = False
        self.alert = None            # (level, desc)
        self.error = None            # timeout / reset / closed / no_tls / connect
        self.raw = b""

    @property
    def ok(self):
        return self.server_hello

    def alert_name(self):
        if self.alert:
            return ALERTS.get(self.alert[1], str(self.alert[1]))
        return None

    def __repr__(self):
        return (f"<Response sh={self.server_hello} ver={self.version and hex(self.version)} "
                f"cipher={self.cipher and hex(self.cipher)} alert={self.alert} err={self.error}>")


class Reader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise EOFError()
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_record(self):
        hdr = self.read_exact(5)
        ctype, ver, ln = hdr[0], struct.unpack("!H", hdr[1:3])[0], struct.unpack("!H", hdr[3:5])[0]
        if ctype not in (20, 21, 22, 23, 24) or (ver >> 8) != 3:
            raise ValueError("not a TLS record: " + hdr.hex())
        return ctype, ver, self.read_exact(ln)


def parse_server_hello(resp, body):
    p = 0
    resp.legacy_version = struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    resp.random = body[p:p + 32]
    p += 32
    sl = body[p]
    p += 1
    resp.session_id = body[p:p + sl]
    p += sl
    resp.cipher = struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    resp.compression = body[p]
    p += 1
    resp.version = resp.legacy_version
    if p + 2 <= len(body):
        el = struct.unpack("!H", body[p:p + 2])[0]
        p += 2
        end = p + el
        while p + 4 <= end:
            et, ln = struct.unpack("!HH", body[p:p + 4])
            p += 4
            resp.extensions[et] = body[p:p + ln]
            resp.ext_order.append(et)
            p += ln
    if 43 in resp.extensions and len(resp.extensions[43]) >= 2:
        resp.version = struct.unpack("!H", resp.extensions[43][:2])[0]
    resp.hrr = resp.random == HRR_RANDOM
    if 51 in resp.extensions and len(resp.extensions[51]) >= 2:
        resp.selected_group = struct.unpack("!H", resp.extensions[51][:2])[0]
    resp.server_hello = True


def read_response(sock, want="done", timeout=None):
    """Read server's handshake flight. want: 'hello' or 'done'."""
    resp = Response()
    if timeout:
        sock.settimeout(timeout)
    rd = Reader(sock)
    hsbuf = b""
    try:
        while True:
            ctype, ver, payload = rd.read_record()
            resp.record_version = resp.record_version or ver
            if ctype == 21:
                if len(payload) >= 2:
                    resp.alert = (payload[0], payload[1])
                break
            if ctype == 20 and not resp.server_hello:
                continue  # middlebox compat CCS after a HelloRetryRequest
            if ctype == 20 or ctype == 23:
                break  # TLS 1.3 middlebox compat CCS / encrypted data
            if ctype != 22:
                continue
            hsbuf += payload
            stop = False
            while len(hsbuf) >= 4:
                mtype = hsbuf[0]
                mlen = int.from_bytes(hsbuf[1:4], "big")
                if len(hsbuf) < 4 + mlen:
                    break
                body = hsbuf[4:4 + mlen]
                hsbuf = hsbuf[4 + mlen:]
                if mtype == 2:
                    parse_server_hello(resp, body)
                    if want == "hello" or resp.version == TLS13 or resp.hrr:
                        stop = True
                        break
                elif mtype == 11:
                    q = 3
                    total = int.from_bytes(body[0:3], "big")
                    while q < 3 + total and q + 3 <= len(body):
                        cl = int.from_bytes(body[q:q + 3], "big")
                        q += 3
                        resp.certs.append(body[q:q + cl])
                        q += cl
                elif mtype == 12:
                    resp.ske = body
                elif mtype == 13:
                    resp.cert_request = True
                elif mtype == 22:
                    resp.cert_status = body
                elif mtype == 14:
                    resp.hello_done = True
                    stop = True
                    break
            if stop:
                break
    except socket.timeout:
        resp.error = "timeout"
    except (ConnectionResetError, ConnectionAbortedError):
        resp.error = "reset"
    except EOFError:
        resp.error = "closed"
    except ValueError:
        resp.error = "no_tls"
    except OSError:
        resp.error = "reset"
    return resp


def probe(target, version, ciphers, want="hello", keep_open=False, **kw):
    """Send a ClientHello and read the response. Returns Response (and socket if keep_open)."""
    sni = kw.pop("sni", target.sni)
    retries = kw.pop("retries", 1)
    hello = build_client_hello(version, ciphers, sni=sni, **kw)
    for attempt in range(retries + 1):
        try:
            sock = net.connect(target)
        except net.ConnectError as e:
            r = Response()
            r.error = "connect"
            r.raw = str(e).encode()
            if attempt < retries:
                time.sleep(1)
                continue
            return (r, None) if keep_open else r
        try:
            sock.sendall(hello)
            resp = read_response(sock, want=want)
        except OSError:
            resp = Response()
            resp.error = "reset"
        # transient failure (no answer at all): retry once
        if (attempt < retries and not resp.server_hello and resp.alert is None
                and resp.error in ("reset", "timeout")):
            try:
                sock.close()
            except OSError:
                pass
            time.sleep(0.5)
            continue
        break
    if target.debug >= 2:
        print("   [debug] probe %s %d ciphers -> %r" % (PROTO_NAMES.get(version), len(ciphers), resp))
    if keep_open:
        return resp, sock
    try:
        sock.close()
    except OSError:
        pass
    return resp


def parse_ske(ske, cipher_obj, version):
    """Parse ServerKeyExchange. Returns dict with kx details."""
    if not ske or cipher_obj is None:
        return {}
    out = {}
    try:
        kx = cipher_obj.kx_raw
        p = 0
        if kx.startswith("ECDH"):
            if ske[0] != 3:
                return {"type": "ECDH", "curve": None, "bits": 0}
            curve = struct.unpack("!H", ske[1:3])[0]
            pl = ske[3]
            p = 4 + pl
            out = {"type": "ECDH", "curve": curve, "name": GROUPS.get(curve, ("?", 0))[0],
                   "bits": GROUPS.get(curve, ("?", 0))[1]}
        elif kx.startswith("DH"):
            pl = struct.unpack("!H", ske[0:2])[0]
            prime = ske[2:2 + pl]
            p = 2 + pl
            gl = struct.unpack("!H", ske[p:p + 2])[0]
            g = ske[p + 2:p + 2 + gl]
            p += 2 + gl
            yl = struct.unpack("!H", ske[p:p + 2])[0]
            p += 2 + yl
            pint = int.from_bytes(prime, "big")
            out = {"type": "DH", "bits": pint.bit_length(), "prime": pint,
                   "g": int.from_bytes(g, "big")}
        elif kx.startswith("RSA"):
            ml = struct.unpack("!H", ske[0:2])[0]
            mod = int.from_bytes(ske[2:2 + ml], "big")
            p = 2 + ml
            el = struct.unpack("!H", ske[p:p + 2])[0]
            p += 2 + el
            out = {"type": "RSA", "bits": mod.bit_length()}
        if version == TLS12 and not cipher_obj.anon and p + 2 <= len(ske):
            out["sigalg"] = struct.unpack("!H", ske[p:p + 2])[0]
    except (IndexError, struct.error):
        pass
    return out


# ---------------------------------------------------------------- SSLv2
def build_sslv2_hello(cipher_specs):
    challenge = os.urandom(16)
    specs = b"".join(c.to_bytes(3, "big") for c in cipher_specs)
    msg = b"\x01" + struct.pack("!HHHH", SSLV2, len(specs), 0, len(challenge)) + specs + challenge
    return struct.pack("!H", 0x8000 | len(msg)) + msg


def probe_sslv2(target, cipher_specs):
    """Returns (supported:bool, ciphers:list, cert_der or None, error)."""
    try:
        sock = net.connect(target)
    except net.ConnectError as e:
        return False, [], None, "connect"
    try:
        sock.sendall(build_sslv2_hello(cipher_specs))
        rd = Reader(sock)
        h = rd.read_exact(2)
        if not h[0] & 0x80:
            return False, [], None, "no_sslv2"
        ln = ((h[0] & 0x7F) << 8) | h[1]
        body = rd.read_exact(ln)
        if body[0] != 4:
            return False, [], None, "no_sslv2"
        _hit, _ctype, ver, clen, cslen, _cidlen = struct.unpack("!BBHHHH", body[1:11])
        cert = body[11:11 + clen]
        specs = body[11 + clen:11 + clen + cslen]
        ciphers = [int.from_bytes(specs[i:i + 3], "big") for i in range(0, len(specs) - 2, 3)]
        return True, ciphers, cert, None
    except socket.timeout:
        return False, [], None, "timeout"
    except (EOFError, OSError, struct.error, IndexError):
        return False, [], None, "closed"
    finally:
        try:
            sock.close()
        except OSError:
            pass


def record(ctype, version, payload):
    return bytes([ctype]) + struct.pack("!HH", version, len(payload)) + payload


def read_any(sock, timeout):
    """Read raw records/alerts after handshake manipulation; returns descriptor string."""
    sock.settimeout(timeout)
    rd = Reader(sock)
    try:
        ctype, ver, payload = rd.read_record()
        if ctype == 21 and len(payload) >= 2:
            return "alert:%d" % payload[1], ctype, payload
        return "record:%d" % ctype, ctype, payload
    except socket.timeout:
        return "timeout", None, b""
    except (ConnectionResetError, ConnectionAbortedError):
        return "reset", None, b""
    except EOFError:
        return "closed", None, b""
    except ValueError:
        return "garbage", None, b""
    except OSError:
        return "reset", None, b""
