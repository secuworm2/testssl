"""Client simulation (testssl.sh run_client_simulation, sockets mode).

The recorded ClientHello of each client is replayed (with the SNI replaced by
the target's name), and the server's choice of protocol, cipher and key
exchange is reported.
"""
import os
import struct
from concurrent.futures import ThreadPoolExecutor

from . import ciphers as C
from . import net
from . import tlsraw as T
from .clientsim_data import CLIENTS

P384_G = bytes.fromhex(
    "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e38"
    "72760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a"
    "431d7c90ea0e5f")
P521_G = bytes.fromhex(
    "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1d"
    "c127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f5444957"
    "9b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650")
FFDHE_BYTES = {256: 256, 257: 384, 258: 512, 259: 768, 260: 1024}
# OpenSSL style names as shown by "Server Temp Key"
CURVE_DISPLAY = {23: "P-256", 24: "P-384", 25: "P-521", 19: "P-192", 21: "P-224"}


def _mlkem_ek(k):
    # all-zero polynomial vector (valid: every coefficient < q) + random rho
    return bytes(384 * k) + os.urandom(32)


def key_share_entry(group):
    """A syntactically valid key_share entry for group (None if unsupported)."""
    if group == 29:
        pub = os.urandom(32)
    elif group == 30:
        pub = os.urandom(56)
    elif group == 23:
        pub = T.P256_G
    elif group == 24:
        pub = P384_G
    elif group == 25:
        pub = P521_G
    elif group in FFDHE_BYTES:
        pub = (2).to_bytes(FFDHE_BYTES[group], "big")
    elif group in (512, 513, 514):
        pub = _mlkem_ek({512: 2, 513: 3, 514: 4}[group])
    elif group == 4588:                      # X25519MLKEM768: ML-KEM first
        pub = _mlkem_ek(3) + os.urandom(32)
    elif group == 25497:                     # X25519Kyber768Draft00: X25519 first
        pub = os.urandom(32) + _mlkem_ek(3)
    elif group == 4587:                      # SecP256r1MLKEM768
        pub = T.P256_G + _mlkem_ek(3)
    elif group == 4589:                      # SecP384r1MLKEM1024
        pub = P384_G + _mlkem_ek(4)
    else:
        return None
    return struct.pack("!HH", group, len(pub)) + pub


def parse_hello(rec):
    """Split a ClientHello record into (head, ciphers, extensions[list of (type, data)])."""
    body = rec[9:]
    p = 2 + 32
    p += 1 + body[p]
    cl = struct.unpack("!H", body[p:p + 2])[0]
    ciphers = [struct.unpack("!H", body[p + 2 + i:p + 4 + i])[0] for i in range(0, cl, 2)]
    p += 2 + cl
    p += 1 + body[p]
    head = body[:p]
    exts = []
    if p + 2 <= len(body):
        end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            et, ln = struct.unpack("!HH", body[p:p + 4])
            exts.append((et, body[p + 4:p + 4 + ln]))
            p += 4 + ln
    return head, ciphers, exts


def build_hello(rec_version, head, exts):
    ext_bytes = b"".join(struct.pack("!HH", t, len(d)) + d for t, d in exts)
    body = head + struct.pack("!H", len(ext_bytes)) + ext_bytes
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack("!HH", rec_version, len(hs)) + hs


def modify_clienthello(rec, sni):
    """Replace (or drop, without SNI) the server_name extension, like testssl.sh."""
    head, ciphers, exts = parse_hello(rec)
    if not any(t == 0 for t, _ in exts):
        return rec, head, ciphers, exts
    new = []
    for t, d in exts:
        if t == 0:
            if sni:
                name = sni.encode("idna") if not sni.isascii() else sni.encode()
                entry = b"\x00" + struct.pack("!H", len(name)) + name
                new.append((0, struct.pack("!H", len(entry)) + entry))
        else:
            new.append((t, d))
    rv = struct.unpack("!H", rec[1:3])[0]
    return build_hello(rv, head, new), head, ciphers, new


def simulate(target, client, retries=1):
    """Returns dict(ok, version, cipher, kx) or dict(ok=False, why)."""
    for _ in range(retries + 1):
        r = _simulate(target, client)
        if r["ok"] or r.get("why") not in ("connect", "reset", "timeout", "closed", "no_tls"):
            return r
    return r


def _simulate(target, client):
    name, short, hexhello, lowest, highest, _svc, min_dh, max_dh, _warn = client
    rec = bytes.fromhex(hexhello)
    hello, head, offered, exts = modify_clienthello(rec, target.sni)
    try:
        sock = net.connect(target)
    except net.ConnectError:
        return {"ok": False, "why": "connect"}
    try:
        sock.sendall(hello)
        resp = T.read_response(sock, want="done")
        if resp.server_hello and resp.hrr:
            group = resp.selected_group
            ks = key_share_entry(group) if group is not None else None
            if ks is None:
                return {"ok": False, "why": "hrr"}
            new = [(t, (struct.pack("!H", len(ks)) + ks) if t == 51 else d) for t, d in exts]
            if 44 in resp.extensions:
                new.append((44, resp.extensions[44]))
            rv = struct.unpack("!H", rec[1:3])[0]
            sock.sendall(build_hello(rv, head, new))
            resp = T.read_response(sock, want="done")
            if resp.hrr:
                return {"ok": False, "why": "hrr2"}
    except OSError:
        return {"ok": False, "why": "reset"}
    finally:
        try:
            sock.close()
        except OSError:
            pass
    if not resp.server_hello or resp.cipher not in offered:
        return {"ok": False, "why": resp.alert_name() or resp.error or "bad"}
    ver = resp.version
    if ver < lowest or ver > highest:
        return {"ok": False, "why": "protocol"}
    kx = None
    if ver == T.TLS13:
        g = resp.selected_group
        gname, gbits = T.GROUPS.get(g, ("group %s" % g, 0))
        if g in (4587, 4588, 4589, 25497, 512, 513, 514):
            kx = {"type": gname, "bits": gbits, "curve": ""}
        elif g in FFDHE_BYTES:
            kx = {"type": "DH", "bits": gbits, "curve": gname}
        else:
            kx = {"type": "ECDH", "bits": gbits, "curve": CURVE_DISPLAY.get(g, gname)}
    else:
        cobj = C.lookup(resp.cipher)
        if cobj is not None and cobj.fs:
            d = T.parse_ske(resp.ske, cobj, ver)
            if d.get("type") == "ECDH":
                c = d.get("curve")
                kx = {"type": "ECDH", "bits": d.get("bits", 0),
                      "curve": CURVE_DISPLAY.get(c, d.get("name", ""))}
            elif d.get("type") == "DH":
                bits = d.get("bits", 0)
                if (min_dh != -1 and bits < min_dh) or (max_dh != -1 and bits > max_dh):
                    return {"ok": False, "why": "dh bits"}
                kx = {"type": "DH", "bits": bits, "curve": ""}
    return {"ok": True, "version": ver, "cipher": resp.cipher, "kx": kx}


def _proto_str(ver):
    return {T.SSLV3: "SSLv3  ", T.TLS10: "TLSv1.0", T.TLS11: "TLSv1.1", T.TLS12: "TLSv1.2",
            T.TLS13: "TLSv1.3"}.get(ver, hex(ver))


def _cipher_sev(cobj):
    if cobj is None:
        return "INFO"
    cat = C.category(cobj)
    if cat in ("null", "anull", "export", "low"):
        return "HIGH"
    if cat == "3des":
        return "MEDIUM"
    if cat == "aead_fs" or cobj.tls13:
        return "OK"
    return "INFO"


def _kx_sev(kx):
    t, bits = kx["type"], kx["bits"]
    if t == "DH":
        return "HIGH" if bits < 1024 else "MEDIUM" if bits < 2048 else "OK"
    if t == "ECDH":
        return "HIGH" if bits < 224 else "OK"
    return "OK"


def run(scanner):
    sc, o, t = scanner, scanner.o, scanner.t
    if t.starttls:
        svc = t.starttls.upper().rstrip("S")
    elif sc.service == "HTTP":
        svc = "HTTP"
    else:
        svc = ""
    o.write()
    o.write(" " + o.c("Running client simulations " + ("(HTTP) " if svc == "HTTP" else "")
                      + "via sockets", "underline"))
    o.write()
    if not svc:
        o.write(" Could not determine the protocol, only simulating generic clients.")
    o.write(" Browser                      Protocol  Cipher Suite Name (OpenSSL)       Forward Secrecy")
    o.write("-" * 96)
    # same as testssl.sh: [[ service =~ $client_service ]] (empty service matches all)
    clients = [c for c in CLIENTS if c[5] == "ANY" or svc in c[5]]
    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(lambda c: simulate(t, c), clients))
    stats = sc.results.setdefault("clientsim", {})
    for c, r in zip(clients, results):
        name, short = c[0], c[1]
        prefix = " " + name.ljust(29)
        if not r["ok"]:
            o.write(prefix + "No connection")
            o.add("clientsimulation-" + short, "INFO", "No connection")
            stats[short] = None
            if t.debug:
                o.write("   [debug] " + r.get("why", ""))
            continue
        cobj = C.lookup(r["cipher"])
        cname = cobj.openssl if cobj else "0x%04x" % r["cipher"]
        kx = r["kx"]
        if kx is None:
            kxs, ksev = "No FS", "INFO"
        elif kx["type"] in ("ECDH", "DH"):
            kxs = ("%d bit %s" % (kx["bits"], kx["type"])).ljust(12)
            if kx["curve"]:
                kxs += " (%s)" % kx["curve"]
            ksev = _kx_sev(kx)
        else:
            kxs, ksev = kx["type"].ljust(12), "OK"
        proto = _proto_str(r["version"])
        o.write(prefix + proto + "   " + o.c(cname.ljust(34), _cipher_sev(cobj)) + o.c(kxs.rstrip(), ksev))
        o.add("clientsimulation-" + short, "INFO", "%s %s" % (proto.strip(), cname))
        stats[short] = (r["version"], r["cipher"])
        if c[8]:
            o.write(" " * 28 + c[8])
