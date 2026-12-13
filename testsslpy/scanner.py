"""Main checks: protocols, ciphers, FS, server defaults, certificate, HTTP headers."""
import datetime
import os
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from . import ciphers as C
from . import net
from . import tlsraw as T
from . import x509

TLS_PROTOS = ["ssl3", "tls1", "tls1_1", "tls1_2", "tls1_3"]
ALL_PROTOS = ["ssl2"] + TLS_PROTOS
NAME = {"ssl2": "SSLv2", "ssl3": "SSLv3", "tls1": "TLS 1", "tls1_1": "TLS 1.1",
        "tls1_2": "TLS 1.2", "tls1_3": "TLS 1.3"}
NAME2 = {"ssl2": "SSLv2", "ssl3": "SSLv3", "tls1": "TLSv1", "tls1_1": "TLSv1.1",
         "tls1_2": "TLSv1.2", "tls1_3": "TLSv1.3"}
TLS13_CIPHERS = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305]

RFC7919_PREFIX = "FFFFFFFFFFFFFFFFADF85458A2BB4A9A"
MODP_PREFIX = "FFFFFFFFFFFFFFFFC90FDAA22168C234"
MODP_NAMES = {768: "RFC2409/Oakley Group 1", 1024: "RFC2409/Oakley Group 2",
              1536: "RFC3526/Oakley Group 5", 2048: "RFC3526/Oakley Group 14",
              3072: "RFC3526/Oakley Group 15", 4096: "RFC3526/Oakley Group 16",
              6144: "RFC3526/Oakley Group 17", 8192: "RFC3526/Oakley Group 18"}


def dh_group_name(prime, bits):
    h = "%X" % prime
    if h.startswith(RFC7919_PREFIX):
        return f"RFC7919/ffdhe{bits}"
    if h.startswith(MODP_PREFIX):
        return MODP_NAMES.get(bits, "RFC2409/3526 MODP")
    return "custom/unknown group"


def kx_display(ci, info):
    if not info:
        return ci.kx if ci.kx in ("RSA", "PSK", "SRP", "KRB5", "GOST") else ci.kx
    t = info.get("type")
    if t == "ECDH":
        return f"ECDH {info.get('bits', '')}".strip()
    if t == "DH":
        return f"DH {info.get('bits', '')}"
    if t == "RSA":
        return f"RSA {info.get('bits', '')}"
    if t == "group":
        n, b = T.GROUPS.get(info["group"], ("?", 0))
        if info["group"] >= 256 and info["group"] <= 260:
            return f"DH {b}"
        if info["group"] in (512, 513, 514):
            return f"KEM {b}"
        return f"ECDH {b}"
    return ci.kx


class Scanner:
    def __init__(self, target, out, opts):
        self.t = target
        self.o = out
        self.opts = opts
        self.protos = {}            # key -> bool
        self.proto_detail = {}
        self.sslv2_ciphers = []
        self.sslv2_cert = None
        self.ciphers = {}           # key -> [codes] (in server's order if it has one)
        self.kxinfo = {}            # (key, code) -> dict
        self.server_order = {}      # key -> True/False/None
        self.service = ""
        self.service_err = ""
        self.client_auth = False
        self.http_headers = None
        self.http_status = ""
        self.certs = []             # list of dict(chain=[Certificate], au=..., resp=Response)
        self.cert_results = []
        self.results = {}           # misc results for rating
        self.groups_found = []
        self.dh_groups = []
        self.hsts_age = None
        self.trust_ok = None
        self.name_ok = None

    # ================================================================ helpers
    def supported(self, key):
        return bool(self.protos.get(key))

    def best_tls12(self):
        for k in ("tls1_2", "tls1_1", "tls1", "ssl3"):
            if self.protos.get(k):
                return k
        return None

    def highest(self):
        for k in ("tls1_3", "tls1_2", "tls1_1", "tls1", "ssl3", "ssl2"):
            if self.protos.get(k):
                return k
        return None

    def probe(self, key, ciphers, **kw):
        return T.probe(self.t, T.PROTO_KEYS[key], ciphers, **kw)

    def ssl_ctx(self, **kw):
        return net.permissive_context(**kw)

    def all_offered(self):
        """Union of offered cipher objects (TLS) + SSLv2."""
        seen = {}
        for k in TLS_PROTOS:
            for code in self.ciphers.get(k, []):
                seen.setdefault(code, C.CIPHERS[code])
        res = list(seen.values())
        res += [C.SSL2[c] for c in self.sslv2_ciphers if c in C.SSL2]
        return res

    def offered_matching(self, pred, protos=None):
        """Return {proto: [codes]} of offered ciphers matching pred (uses enumeration or probes)."""
        out = {}
        for k in protos or TLS_PROTOS:
            if not self.supported(k):
                continue
            if k in self.ciphers:
                m = [c for c in self.ciphers[k] if pred(C.CIPHERS[c])]
            else:
                cand = [c for c in C.ciphers_for(k) if pred(C.CIPHERS[c])]
                m = []
                if cand:
                    r = self.probe(k, cand, want="hello")
                    if r.ok and r.version == T.PROTO_KEYS[k] and r.cipher in cand:
                        m = [r.cipher]
            if m:
                out[k] = m
        return out

    # ================================================================ pre-checks
    def detect_service(self):
        if self.t.starttls:
            self.service = self.t.starttls.upper()
            return
        try:
            s = net.ssl_connect(self.t, self.ssl_ctx())
        except Exception as e:
            self.service = ""
            self.service_err = str(e)
            return
        try:
            s.settimeout(self.t.read_timeout)
            s.sendall(self._http_request().encode())
            data = s.recv(4096)
            if data.startswith(b"HTTP/"):
                self.service = "HTTP"
            elif data[:4] in (b"220 ", b"220-"):
                self.service = "SMTP/FTP?"
            elif data.startswith(b"+OK"):
                self.service = "POP3"
            elif data.startswith(b"* OK"):
                self.service = "IMAP"
            else:
                self.service = ""
        except Exception:
            self.service = ""
        finally:
            try:
                s.close()
            except Exception:
                pass

    def _http_request(self, extra=""):
        host = self.t.sni or self.t.host
        return (f"GET {self.opts.uri} HTTP/1.1\r\nHost: {host}\r\n"
                "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) testssl.py\r\n"
                f"Accept: text/html,*/*\r\n{extra}Connection: close\r\n\r\n")

    # ================================================================ protocols
    def check_protocols(self):
        o = self.o
        o.header("Testing protocols via sockets")

        def p_ssl2():
            ok, ciphers, cert, err = T.probe_sslv2(self.t, list(C.SSL2.keys()))
            return ok and bool(ciphers), (ciphers, cert, err)

        def p_tls(k):
            ver = T.PROTO_KEYS[k]
            ciphers = TLS13_CIPHERS if k == "tls1_3" else C.ciphers_for(k)
            r = self.probe(k, ciphers, want="hello", scsv=[0x00FF] if k == "ssl3" else ())
            if r.error == "connect":
                return None, r
            return (r.ok and r.version == ver), r

        with ThreadPoolExecutor(max_workers=6) as ex:
            f2 = ex.submit(p_ssl2)
            fs = {k: ex.submit(p_tls, k) for k in TLS_PROTOS}
            ssl2_ok, (s2c, s2cert, _err) = f2.result()
            res = {k: f.result() for k, f in fs.items()}

        self.protos["ssl2"] = ssl2_ok
        self.sslv2_ciphers = s2c if ssl2_ok else []
        self.sslv2_cert = s2cert
        if ssl2_ok:
            o.result("SSLv2", "offered (NOT ok)", "CRITICAL", "SSLv2", width=12)
        else:
            o.result("SSLv2", "not offered (OK)", "OK", "SSLv2", width=12)
        if all(v[0] is None for v in res.values()):
            raise net.ConnectError(res["tls1_2"][1].raw.decode(errors="replace"))
        for k in TLS_PROTOS:
            ok, r = res[k]
            self.protos[k] = bool(ok)
            self.proto_detail[k] = r
            label = NAME2[k]
            if k == "ssl3":
                if ok:
                    o.result(label, "offered (NOT ok)", "HIGH", "SSLv3", width=12)
                else:
                    o.result(label, "not offered (OK)", "OK", "SSLv3", width=12)
            elif k in ("tls1", "tls1_1"):
                if ok:
                    o.result(label, "offered (deprecated)", "LOW", NAME2[k], width=12)
                else:
                    o.result(label, "not offered", "INFO", NAME2[k], width=12)
            elif k == "tls1_2":
                if ok:
                    o.result(label, "offered (OK)", "OK", NAME2[k], width=12)
                else:
                    o.result(label, "not offered", "MEDIUM", NAME2[k], width=12)
            elif k == "tls1_3":
                if ok:
                    o.result(label, "offered (OK): final", "OK", NAME2[k], width=12)
                else:
                    o.result(label, "not offered", "INFO", NAME2[k], width=12)
        if not any(self.protos.values()):
            o.warn("No SSL/TLS protocol could be negotiated. Is this a TLS service? "
                   "(STARTTLS needed? use --starttls)")
            return False
        return True

    # ================================================================ ciphers
    def enum_proto(self, k):
        if k in self.ciphers:
            return self.ciphers[k]
        if not self.supported(k):
            self.ciphers[k] = []
            return []
        ver = T.PROTO_KEYS[k]
        allc = TLS13_CIPHERS[:] if k == "tls1_3" else C.ciphers_for(k)
        want = "hello" if k == "tls1_3" else "done"

        def loop(cands):
            found = []
            remaining = list(cands)
            while remaining:
                r = self.probe(k, remaining, want=want)
                if not (r.ok and r.version == ver and r.cipher in remaining):
                    break
                found.append(r.cipher)
                remaining.remove(r.cipher)
                self._store_kx(k, r)
            return found

        found = loop(allc)
        if not found:
            # some servers choke on long cipher lists -> retry in chunks
            for i in range(0, len(allc), 48):
                found += loop(allc[i:i + 48])
        else:
            missing = [c for c in allc if c not in found]
            # verify nothing else is supported when offered in smaller sets
            if len(allc) > 100:
                for i in range(0, len(missing), 64):
                    extra = loop(missing[i:i + 64])
                    found += [c for c in extra if c not in found]
        # server order determination
        order = None
        if len(found) >= 2:
            a, b = found[0], found[-1]
            r1 = self.probe(k, [b, a], want="hello")
            r2 = self.probe(k, [a, b], want="hello")
            if r1.ok and r2.ok:
                order = r1.cipher == r2.cipher
                if order and found[0] != r1.cipher:
                    pass
        elif len(found) == 1:
            order = None
        self.server_order[k] = order
        if order is False:
            found.sort(key=lambda c: C.strength_order(C.CIPHERS[c]))
        self.ciphers[k] = found
        return found

    def _store_kx(self, k, r):
        if k == "tls1_3":
            if r.selected_group is not None:
                self.kxinfo[(k, r.cipher)] = {"type": "group", "group": r.selected_group}
        else:
            info = T.parse_ske(r.ske, C.CIPHERS.get(r.cipher), T.PROTO_KEYS[k])
            if info:
                self.kxinfo[(k, r.cipher)] = info
            if r.certs:
                ci = C.CIPHERS.get(r.cipher)
                au = "RSA" if ci.au in ("RSA",) else ("ECDSA" if "ECDSA" in ci.au else ci.au)
                if au in ("RSA", "ECDSA", "DSS") and not any(c["au"] == au for c in self.certs):
                    self.certs.append({"au": au, "ders": r.certs, "resp": r, "proto": k})

    def enum_all(self):
        todo = [k for k in TLS_PROTOS if self.supported(k) and k not in self.ciphers]
        if not todo:
            return
        with ThreadPoolExecutor(max_workers=len(todo)) as ex:
            list(ex.map(self.enum_proto, todo))

    def _cipher_row(self, ci, k=None, extra=""):
        info = self.kxinfo.get((k, ci.code)) if k else None
        if info is None and k is None:
            for kk in TLS_PROTOS:
                if (kk, ci.code) in self.kxinfo:
                    info = self.kxinfo[(kk, ci.code)]
                    break
        kx = kx_display(ci, info)
        return (f" {ci.hexcode:<8} {ci.openssl:<33} {kx:<10} {ci.enc:<11} {ci.bits:<8} "
                f"{ci.iana}{extra}")

    def _cipher_sev(self, ci):
        cat = C.category(ci)
        return {"null": "CRITICAL", "anull": "CRITICAL", "export": "CRITICAL", "low": "HIGH",
                "3des": "MEDIUM", "cbc": "LOW", "aead_nofs": "INFO", "aead_fs": "OK"}[cat]

    def _table_header(self):
        o = self.o
        o.write(" Hexcode  Cipher Suite Name (OpenSSL)       KeyExch.   Encryption  Bits     "
                "Cipher Suite Name (IANA/RFC)")
        o.write("-" * 125)

    def check_server_preference(self):
        o = self.o
        o.header("Testing server's cipher preferences")
        self.enum_all()
        self._table_header()
        any_order = []
        for k in ALL_PROTOS:
            o.write(NAME2[k], end="")
            if k == "ssl2":
                if self.sslv2_ciphers:
                    o.write("")
                    for c in self.sslv2_ciphers:
                        ci = C.SSL2.get(c)
                        if ci:
                            o.write(o.c(self._cipher_row(ci), "CRITICAL"))
                            o.add(f"cipher_order-ssl2_{ci.hexcode}", "CRITICAL", ci.openssl)
                else:
                    o.write("")
                    o.write(" -")
                continue
            codes = self.ciphers.get(k, [])
            if not codes:
                o.write("")
                o.write(" -")
                continue
            ordr = self.server_order.get(k)
            if ordr is True:
                o.write(" (server order)")
                any_order.append(True)
            elif ordr is False:
                o.write(" (no server order, thus listed by strength)")
                any_order.append(False)
            else:
                o.write("")
            for c in codes:
                ci = C.CIPHERS[c]
                sev = self._cipher_sev(ci)
                o.write(o.c(self._cipher_row(ci, k), sev if sev not in ("OK", "INFO") else ""))
            o.add(f"cipherorder_{NAME2[k]}", "INFO", " ".join(C.CIPHERS[c].openssl for c in codes))
        o.write()
        if any_order:
            if all(any_order):
                o.result("Has server cipher order?", "yes (OK)", "OK", "cipher_order")
            elif not any(any_order):
                o.result("Has server cipher order?", "no (NOT ok)", "MEDIUM", "cipher_order")
            else:
                o.result("Has server cipher order?", "only for some protocols", "LOW", "cipher_order")
        self._negotiated()

    def _negotiated(self):
        o = self.o
        try:
            s = net.ssl_connect(self.t, self.ssl_ctx())
            ver, cname = s.version(), s.cipher()
            s.close()
            o.result("Negotiated protocol", ver, "OK" if ver in ("TLSv1.2", "TLSv1.3") else "LOW",
                     "protocol_negotiated")
            o.result("Negotiated cipher", cname[0] if cname else "?", "INFO", "cipher_negotiated")
        except Exception as e:
            # fallback via sockets
            k = self.highest()
            if k and k != "ssl2" and self.ciphers.get(k):
                ci = C.CIPHERS[self.ciphers[k][0]]
                o.result("Negotiated protocol", NAME2[k], "INFO", "protocol_negotiated")
                o.result("Negotiated cipher", ci.openssl, "INFO", "cipher_negotiated")

    def check_each_cipher_per_proto(self):
        o = self.o
        o.header("Testing ciphers per protocol via sockets")
        self.enum_all()
        self._table_header()
        for k in ALL_PROTOS:
            o.write(NAME2[k])
            if k == "ssl2":
                for c in self.sslv2_ciphers:
                    if c in C.SSL2:
                        o.write(o.c(self._cipher_row(C.SSL2[c]), "CRITICAL"))
                continue
            for c in sorted(self.ciphers.get(k, []), key=lambda x: C.strength_order(C.CIPHERS[x])):
                ci = C.CIPHERS[c]
                sev = self._cipher_sev(ci)
                o.write(o.c(self._cipher_row(ci, k), sev if sev not in ("OK", "INFO") else ""))
                o.add(f"cipher-{k}_{ci.hexcode}", sev, f"{NAME2[k]} {ci.openssl}")

    def check_each_cipher(self):
        o = self.o
        o.header("Testing all ciphers against the server, ordered by encryption strength")
        self.enum_all()
        offered = {}
        for k in TLS_PROTOS:
            for c in self.ciphers.get(k, []):
                offered.setdefault(c, []).append(NAME2[k])
        self._table_header()
        rows = sorted(offered, key=lambda x: C.strength_order(C.CIPHERS[x]))
        for c in rows:
            ci = C.CIPHERS[c]
            sev = self._cipher_sev(ci)
            o.write(o.c(self._cipher_row(ci, extra="   (" + ", ".join(offered[c]) + ")"),
                        sev if sev not in ("OK", "INFO") else ""))
            o.add(f"cipher_{ci.hexcode}", sev, f"{ci.openssl} {','.join(offered[c])}")
        for c in self.sslv2_ciphers:
            if c in C.SSL2:
                o.write(o.c(self._cipher_row(C.SSL2[c], extra="   (SSLv2)"), "CRITICAL"))
        o.write(f"\n {len(rows) + len(self.sslv2_ciphers)} cipher(s) offered "
                f"(of {len(C.CIPHERS) + len(C.SSL2)} tested)")

    # ================================================================ categories
    def check_std_ciphers(self):
        o = self.o
        o.header("Testing cipher categories")
        self.enum_all()
        offered = self.all_offered()
        cats = {}
        for ci in offered:
            cats.setdefault(C.category(ci), []).append(ci)
        rows = [
            ("null", "NULL ciphers (no encryption)", "CRITICAL", "OK"),
            ("anull", "Anonymous NULL Ciphers (no authentication)", "CRITICAL", "OK"),
            ("export", "Export ciphers (w/o ADH+NULL)", "CRITICAL", "OK"),
            ("low", "LOW: 64 Bit + DES, RC[2,4], MD5 (w/o export)", "HIGH", "OK"),
            ("3des", "Triple DES Ciphers / IDEA", "MEDIUM", "INFO"),
            ("cbc", "Obsoleted CBC ciphers (AES, ARIA etc.)", "LOW", "OK"),
            ("aead_nofs", "Strong encryption (AEAD ciphers) with no FS", "INFO", "INFO"),
            ("aead_fs", "Forward Secrecy strong encryption (AEAD ciphers)", "OK", "MEDIUM"),
        ]
        for key, label, sev_on, sev_off in rows:
            if cats.get(key):
                txt = "offered (OK)" if sev_on == "OK" else ("offered (NOT ok)" if sev_on in (
                    "HIGH", "CRITICAL") else "offered")
                o.result(label, txt, sev_on, f"cipherlist_{key.upper()}", width=51,
                         finding=txt + ": " + " ".join(c.openssl for c in cats[key]))
            else:
                txt = "not offered (OK)" if sev_off == "OK" else "not offered"
                o.result(label, txt, sev_off, f"cipherlist_{key.upper()}", width=51)
        self.results["categories"] = cats

    # ================================================================ forward secrecy
    def check_fs(self):
        o = self.o
        o.header("Testing robust forward secrecy (FS) -- omitting Null Authentication/Encryption, 3DES, RC4")
        self.enum_all()
        fs = [ci for ci in self.all_offered()
              if ci.fs and not ci.anon and not ci.null and ci.enc not in ("3DES", "RC4", "DES", "IDEA")
              and not ci.export]
        fs.sort(key=C.strength_order)
        if fs:
            o.result("FS is offered (OK)", " ".join(c.openssl for c in fs[:6]), "OK", "FS",
                     finding=" ".join(c.openssl for c in fs))
            rest = fs[6:]
            while rest:
                o.cont(" ".join(c.openssl for c in rest[:6]))
                rest = rest[6:]
        else:
            o.result("FS is offered", "No ciphers supporting Forward Secrecy offered", "HIGH", "FS")
        self.results["fs"] = bool(fs)
        # elliptic curves / groups
        groups = self.enum_groups()
        ec = [g for g in groups if g < 256 or g >= 4587]
        ff = [g for g in groups if 256 <= g <= 260]
        kem = [g for g in groups if 512 <= g <= 514]
        if ec:
            names = [T.GROUPS.get(g, (str(g), 0))[0] for g in ec]
            weak = [T.GROUPS[g][0] for g in ec if g in T.GROUPS and T.GROUPS[g][1] < 224]
            sev = "MEDIUM" if weak else "OK"
            o.result("Elliptic curves offered", " ".join(names), sev, "FS_ECDHE_curves")
        elif any(ci.kx == "ECDH" for ci in fs):
            o.result("Elliptic curves offered", "(could not determine)", "INFO", "FS_ECDHE_curves")
        if kem:
            o.result("ML-KEM groups offered", " ".join(T.GROUPS[g][0] for g in kem), "OK", "FS_KEMs")
        # DH
        dh_names = []
        for (k, code), info in self.kxinfo.items():
            if info.get("type") == "DH":
                n = f"{dh_group_name(info['prime'], info['bits'])} ({info['bits']} bits)"
                if n not in dh_names:
                    dh_names.append(n)
                self.dh_groups.append(info["bits"])
        for g in ff:
            n = f"{T.GROUPS[g][0]} (TLS 1.3/RFC7919)"
            dh_names.append(n)
        if dh_names:
            weak = self.dh_groups and min(self.dh_groups) < 2048
            o.result("DH group offered", ", ".join(dh_names),
                     "MEDIUM" if weak else "OK", "DH_groups")
        # signature algorithms TLS 1.2
        if self.supported("tls1_2"):
            sigs = self.enum_sigalgs_tls12()
            if sigs:
                names = [T.SIGALGS.get(s, "0x%04x" % s) for s in sigs]
                weak = [n for n in names if "SHA1" in n or "MD5" in n]
                o.result("TLS 1.2 sig_algs offered", " ".join(names[:5]),
                         "LOW" if weak else "OK", "FS_TLS12_sig_algs", finding=" ".join(names))
                rest = names[5:]
                while rest:
                    o.cont(" ".join(rest[:5]))
                    rest = rest[5:]

    def enum_groups(self):
        if self.groups_found:
            return self.groups_found
        found = []
        if self.supported("tls1_3"):
            remaining = list(T.GROUPS_TLS13)
            while remaining:
                r = self.probe("tls1_3", TLS13_CIPHERS, want="hello", groups=remaining,
                               keyshare_groups=(29, 23))
                if not (r.ok and r.version == T.TLS13 and r.selected_group in remaining):
                    break
                found.append(r.selected_group)
                remaining.remove(r.selected_group)
        k12 = "tls1_2" if self.supported("tls1_2") else self.best_tls12()
        if k12:
            ecdhe = [c for c in self.ciphers.get(k12, []) if C.CIPHERS[c].kx == "ECDH"] or \
                    [c for c in C.ciphers_for(k12) if C.CIPHERS[c].kx == "ECDH"]
            if ecdhe:
                remaining = [g for g in T.EC_GROUPS_TLS12]
                while remaining:
                    r = self.probe(k12, ecdhe, want="done", groups=remaining)
                    if not r.ok or r.version != T.PROTO_KEYS[k12]:
                        break
                    info = T.parse_ske(r.ske, C.CIPHERS.get(r.cipher), r.version)
                    g = info.get("curve")
                    if g is None or g not in remaining:
                        break
                    if g not in found:
                        found.append(g)
                    remaining.remove(g)
        order = T.EC_GROUPS_TLS12 + T.GROUPS_TLS13
        found.sort(key=lambda g: (order.index(g) if g in order else 999))
        # stable unique
        res = []
        for g in found:
            if g not in res:
                res.append(g)
        self.groups_found = res
        return res

    def enum_sigalgs_tls12(self):
        offered = self.ciphers.get("tls1_2")
        found = []
        for au_pred in (lambda c: c.au == "RSA", lambda c: "ECDSA" in c.au, lambda c: c.au == "DSS"):
            pool = offered if offered is not None else C.ciphers_for("tls1_2")
            fsc = [c for c in pool if C.CIPHERS[c].fs and not C.CIPHERS[c].anon
                   and au_pred(C.CIPHERS[c])]
            if not fsc:
                continue
            remaining = list(T.DEFAULT_SIGALGS)
            while remaining:
                r = self.probe("tls1_2", fsc, want="done", sigalgs=remaining)
                if not r.ok or r.version != T.TLS12:
                    break
                info = T.parse_ske(r.ske, C.CIPHERS.get(r.cipher), T.TLS12)
                sa = info.get("sigalg")
                if sa is None or sa not in remaining:
                    break
                if sa not in found:
                    found.append(sa)
                remaining.remove(sa)
        return found

    # ================================================================ server defaults
    def fetch_certs(self):
        """Get certificate chains for each key type (TLS<=1.2 sockets, else ssl module)."""
        k = self.best_tls12()
        if k:
            for au, pred in (("RSA", lambda c: c.au == "RSA" and c.kx_raw != "RSA_PSK"),
                             ("ECDSA", lambda c: "ECDSA" in c.au),
                             ("DSS", lambda c: c.au == "DSS")):
                if any(c["au"] == au for c in self.certs):
                    continue
                cands = [c for c in C.ciphers_for(k) if pred(C.CIPHERS[c])]
                r = self.probe(k, cands, want="done")
                if r.ok and r.certs and r.version == T.PROTO_KEYS[k]:
                    self.certs.append({"au": au, "ders": r.certs, "resp": r, "proto": k})
        if not self.certs:
            try:
                s = net.ssl_connect(self.t, self.ssl_ctx())
                ders = []
                try:
                    chain = s.get_unverified_chain() or []
                    for c in chain:
                        ders.append(c if isinstance(c, bytes) else c.public_bytes(ssl.Encoding.DER)
                                    if hasattr(c, "public_bytes") else ssl.PEM_cert_to_DER_cert(str(c)))
                except Exception:
                    ders = [s.getpeercert(binary_form=True)]
                s.close()
                if ders and ders[0]:
                    leaf = x509.parse(ders[0])
                    au = "ECDSA" if leaf and leaf.key_alg == "EC" else (leaf.key_alg if leaf else "?")
                    self.certs.append({"au": au, "ders": ders, "resp": None, "proto": "tls1_3"})
            except Exception:
                pass
        # sort: RSA first
        self.certs.sort(key=lambda c: {"RSA": 0, "ECDSA": 1}.get(c["au"], 2))

    def check_server_defaults(self):
        o = self.o
        o.header("Testing server defaults (Server Hello)")
        k12 = self.best_tls12()
        r12 = None
        if k12:
            r12 = self.probe(k12, C.ciphers_for(k12), want="done", heartbeat=True,
                             alpn=["h2", "http/1.1"] if self.service == "HTTP" else None,
                             extra_exts=T._ext(13172, b""))
        exts = []
        if r12 and r12.ok:
            exts += r12.ext_order
        if self.supported("tls1_3"):
            r13 = self.probe("tls1_3", TLS13_CIPHERS, want="hello")
            for e in r13.ext_order:
                if e not in exts:
                    exts.append(e)
        if exts:
            o.result("TLS extensions (standard)",
                     " ".join(f'"{T.EXT_NAMES.get(e, "unknown")}/#{e}"' for e in exts), "INFO",
                     "TLS_extensions")
        else:
            o.result("TLS extensions (standard)", "(none)", "INFO", "TLS_extensions")
        self.results["exts"] = exts
        # session ticket / resumption
        self._session_tests()
        # NPN / ALPN
        if r12 and r12.ok and 13172 in r12.extensions:
            npn = _parse_npn(r12.extensions[13172])
            o.result("NPN/SPDY", ", ".join(npn) + " (advertised)" if npn else "not offered", "INFO",
                     "NPN")
        else:
            o.result("NPN/SPDY", "not offered", "INFO", "NPN")
        self._alpn_test()
        # TLS clock skew
        if r12 and r12.ok and r12.random:
            gmt = struct.unpack("!I", r12.random[:4])[0]
            skew = gmt - int(time.time())
            if abs(skew) < 86400:
                o.result("TLS clock skew", f"{skew:+d} sec from localtime", "INFO", "TLS_timestamp")
            else:
                o.result("TLS clock skew", "Random values, no fingerprinting possible", "INFO",
                         "TLS_timestamp")
        elif self.supported("tls1_3"):
            o.result("TLS clock skew", "Random values, no fingerprinting possible", "INFO",
                     "TLS_timestamp")
        # client authentication
        cr = r12.cert_request if r12 else False
        self.client_auth = cr
        o.result("Client Authentication", "requested (certificate request sent)" if cr else "none",
                 "INFO", "clientAuth")
        # certificates
        self.fetch_certs()
        if not self.certs:
            o.warn("Could not retrieve server certificate")
            return
        multi = len(self.certs) > 1
        if multi:
            o.result("Certificates offered", f"{len(self.certs)} ("
                     + ", ".join(c["au"] for c in self.certs) + ")", "INFO", "cert_numbers")
        for idx, cinfo in enumerate(self.certs, 1):
            self._report_cert(cinfo, idx if multi else None)

    def _session_tests(self):
        o = self.o
        k12 = self.best_tls12()
        maxv = ssl.TLSVersion.TLSv1_2 if k12 and k12 != "ssl3" else None
        # tickets
        ticket_txt, id_txt = "no", "no"
        lifetime = None
        try:
            ctx = self.ssl_ctx(max_version=maxv)
            s = net.ssl_connect(self.t, ctx)
            if maxv is None and self.service == "HTTP":
                s.sendall(self._http_request().encode())
                try:
                    s.recv(1024)
                except Exception:
                    pass
            sess = s.session
            s.close()
            if sess is not None and sess.has_ticket:
                lifetime = sess.ticket_lifetime_hint
                s2 = net.ssl_connect(self.t, ctx, session=sess)
                ticket_txt = "yes" if s2.session_reused else "no"
                s2.close()
        except Exception:
            ticket_txt = "?"
        if lifetime is not None:
            sev = "LOW" if lifetime > 86400 else "INFO"
            o.result("Session Ticket RFC 5077 hint", f"{lifetime} seconds"
                     + (", > 24h is not recommended" if lifetime > 86400 else ""), sev,
                     "TLS_session_ticket")
        else:
            o.result("Session Ticket RFC 5077 hint", "no -- no lifetime advertised", "INFO",
                     "TLS_session_ticket")
        # session IDs
        if k12 and k12 != "ssl3":
            try:
                ctx = self.ssl_ctx(max_version=maxv)
                ctx.options |= ssl.OP_NO_TICKET
                s = net.ssl_connect(self.t, ctx)
                sess = s.session
                sid = sess.id if sess is not None else b""
                s.close()
                if sess is not None and sid:
                    s2 = net.ssl_connect(self.t, ctx, session=sess)
                    id_txt = "yes" if s2.session_reused else "no"
                    s2.close()
                o.result("SSL Session ID support", "yes" if sid else "no", "INFO", "SSL_sessionID_support")
            except Exception:
                id_txt = "?"
        o.result("Session Resumption", f"Tickets: {ticket_txt}, ID: {id_txt}", "INFO",
                 "sessionresumption")

    def _alpn_test(self):
        o = self.o
        protos = ["h2", "spdy/3.1", "http/1.1", "grpc-exp", "h2c", "acme-tls/1"]
        got = []
        for p in protos:
            try:
                ctx = self.ssl_ctx()
                s = net.ssl_connect(self.t, ctx, alpn=[p])
                sel = s.selected_alpn_protocol()
                s.close()
                if sel == p:
                    got.append(p)
            except Exception:
                continue
        o.result("ALPN/HTTP2", ", ".join(got) + " (offered)" if got else "not offered", "INFO", "ALPN")
        self.results["alpn"] = got

    # ---------------------------------------------------------------- certificate
    def _verify(self, au=None):
        """Verify chain with Windows/OS trust store via ssl module."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        except ValueError:
            pass
        cs = "ALL:@SECLEVEL=0"
        if au == "RSA":
            cs = "aRSA:@SECLEVEL=0"
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        elif au == "ECDSA":
            cs = "aECDSA:@SECLEVEL=0"
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        elif au == "DSS":
            cs = "aDSS:@SECLEVEL=0"
            ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.set_ciphers(cs)
        except ssl.SSLError:
            pass
        try:
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        except AttributeError:
            pass
        try:
            s = net.ssl_connect(self.t, ctx)
            s.close()
            return True, "Ok"
        except ssl.SSLCertVerificationError as e:
            return False, e.verify_message or str(e)
        except Exception as e:
            return None, str(e)

    def _report_cert(self, cinfo, idx):
        o = self.o
        ders = cinfo["ders"]
        chain = [x509.parse(d) for d in ders]
        leaf = chain[0]
        if leaf is None:
            o.warn("certificate could not be parsed")
            return
        o.write()
        if idx:
            o.write(" " + o.c(f"Server Certificate #{idx}", "bold") + f" ({cinfo['au']})")
        sid = lambda s: s + (f" <cert#{idx}>" if idx else "")
        sa = leaf.sig_alg
        sev = "CRITICAL" if "MD5" in sa or "MD2" in sa else ("HIGH" if "SHA1" in sa else "OK")
        o.result("Signature Algorithm", sa + (" (NOT ok)" if sev != "OK" else ""), sev,
                 sid("cert_signatureAlgorithm"))
        kb = leaf.key_bits
        if leaf.key_alg == "RSA":
            sev = "CRITICAL" if kb < 1024 else ("HIGH" if kb < 2048 else "OK")
        elif leaf.key_alg == "EC":
            sev = "HIGH" if kb < 224 else "OK"
        else:
            sev = "INFO"
        o.result("Server key size", leaf.key_str(), sev, sid("cert_keySize"))
        self.results.setdefault("cert_keysizes", []).append((leaf.key_alg, kb))
        o.result("Server key usage", ", ".join(leaf.key_usage) or "--", "INFO", sid("cert_keyUsage"))
        o.result("Server extended key usage", ", ".join(leaf.ext_key_usage) or "--", "INFO",
                 sid("cert_extKeyUsage"))
        sl = len(leaf.serial_bytes.lstrip(b"\x00"))
        o.result("Serial", f"{leaf.serial_bytes.hex().upper()} (OK: length {sl})" if 8 <= sl <= 20
                 else f"{leaf.serial_bytes.hex().upper()} (NOT ok: length {sl})",
                 "OK" if 8 <= sl <= 20 else "LOW", sid("cert_serialNumber"))
        o.result("Fingerprints", f"SHA1 {leaf.fingerprint('sha1')}", "INFO",
                 sid("cert_fingerprintSHA1"))
        o.cont(f"SHA256 {leaf.fingerprint('sha256')}")
        o.add(sid("cert_fingerprintSHA256"), "INFO", leaf.fingerprint("sha256"))
        o.result("Common Name (CN)", leaf.cn or "(no CN field in subject)", "INFO", sid("cert_commonName"))
        san = leaf.san_dns + leaf.san_ip
        o.result("subjectAltName (SAN)", " ".join(san) if san else "missing (NOT ok)",
                 "INFO" if san else "HIGH", sid("cert_subjectAltName"))
        iss = leaf.issuer_cn + (f" ({leaf.issuer_o} from {leaf.issuer_c})" if leaf.issuer_o else "")
        o.result("Issuer", iss, "INFO", sid("cert_caIssuers"))
        # hostname
        host = self.t.sni or self.t.host
        if leaf.matches_host(host):
            txt = "Ok via SAN" if leaf.san_dns or leaf.san_ip else "Ok via CN"
            o.result("Trust (hostname)", txt, "OK", sid("cert_trust"))
            nm = True
        else:
            o.result("Trust (hostname)", f"certificate does not match supplied URI ({host})", "HIGH",
                     sid("cert_trust"))
            nm = False
        # chain of trust
        ok, msg = self._verify(cinfo["au"] if cinfo.get("resp") is not None else None)
        if ok:
            o.result("Chain of trust", "Ok", "OK", sid("cert_chain_of_trust"))
        elif ok is False:
            extra = ""
            if leaf.self_signed:
                extra = " (self signed)"
            elif len(chain) == 1:
                extra = " (chain incomplete)"
            o.result("Chain of trust", f"NOT ok{extra}: {msg}", "CRITICAL", sid("cert_chain_of_trust"))
        else:
            o.result("Chain of trust", f"could not verify ({msg})", "WARN", sid("cert_chain_of_trust"))
        if self.trust_ok is None or ok is False:
            self.trust_ok = ok
        if self.name_ok is None or not nm:
            self.name_ok = nm
        vt = leaf.validation_type
        o.result("EV cert (experimental)", "yes" if vt == "EV" else "no", "INFO", sid("cert_certificatePolicies_EV"))
        if vt:
            o.result("Certificate validation type", vt, "INFO", sid("cert_validation_type"))
        # validity
        now = datetime.datetime.now(datetime.timezone.utc)
        nb, na = leaf.not_before, leaf.not_after
        if nb and na:
            days = (na - now).days
            span = f"({nb:%Y-%m-%d %H:%M} --> {na:%Y-%m-%d %H:%M})"
            if now < nb:
                o.result("Certificate Validity (UTC)", f"NOT valid yet {span}", "CRITICAL",
                         sid("cert_notBefore"))
            elif days < 0:
                o.result("Certificate Validity (UTC)", f"expired {span}", "CRITICAL", sid("cert_expirationStatus"))
                self.results["cert_expired"] = True
            elif days < 30:
                o.result("Certificate Validity (UTC)", f"expires < 30 days ({days}) {span}", "HIGH",
                         sid("cert_expirationStatus"))
            elif days < 60:
                o.result("Certificate Validity (UTC)", f"expires < 60 days ({days}) {span}", "MEDIUM",
                         sid("cert_expirationStatus"))
            else:
                o.result("Certificate Validity (UTC)", f"{days} >= 60 days {span}", "OK",
                         sid("cert_expirationStatus"))
            life = (na - nb).days
            if nb >= datetime.datetime(2020, 9, 1, tzinfo=datetime.timezone.utc) and life > 398:
                o.result("Certificate validity period", f"{life} days, > 398 days is too long", "LOW",
                         sid("cert_validityPeriod"))
        # ETS / revocation
        o.result("Certificate Revocation List", " ".join(leaf.crl_urls) or "--",
                 "INFO", sid("cert_crlDistributionPoints"))
        o.result("OCSP URI", " ".join(leaf.ocsp_urls) or "--", "INFO", sid("cert_ocspURL"))
        if not leaf.crl_urls and not leaf.ocsp_urls and not leaf.self_signed:
            o.cont("NOT ok -- neither CRL nor OCSP URI provided", "HIGH")
            o.add(sid("cert_revocation"), "HIGH", "neither CRL nor OCSP URI provided")
        resp = cinfo.get("resp")
        if resp is not None:
            if resp.cert_status:
                st = parse_ocsp(resp.cert_status)
                txt = "offered"
                sev = "OK"
                if st:
                    if st.get("status") and st["status"] != "successful":
                        txt += f", OCSP response status: {st['status']}"
                        sev = "MEDIUM"
                    elif st.get("cert"):
                        txt += f", cert status: {st['cert']}"
                        if st["cert"] == "revoked":
                            sev = "CRITICAL"
                        if st.get("next") and st["next"] < now:
                            txt += " (response expired)"
                            sev = "MEDIUM"
                o.result("OCSP stapling", txt, sev, sid("OCSP_stapling"))
            else:
                o.result("OCSP stapling", "not offered", "LOW", sid("OCSP_stapling"))
        else:
            o.result("OCSP stapling", "not tested (TLS 1.3 only server)", "INFO", sid("OCSP_stapling"))
        o.result("OCSP must staple extension", "supported" if leaf.must_staple else "--", "INFO",
                 sid("cert_mustStapleExtension"))
        ct = []
        if leaf.has_sct:
            ct.append("certificate extension")
        if resp is not None and 18 in resp.extensions:
            ct.append("TLS extension")
        o.result("Certificate Transparency", "yes (" + ", ".join(ct) + ")" if ct else "--", "INFO",
                 sid("certificate_transparency"))
        o.result("Certificates provided", str(len(ders)), "INFO", sid("certs_countServer"))
        # chain order
        ordered = all(chain[i] and chain[i + 1] and chain[i].issuer == chain[i + 1].subject
                      for i in range(len(chain) - 1))
        if len(chain) > 1:
            o.result("Chain order", "ok" if ordered else "wrong order / unrelated certificates sent",
                     "OK" if ordered else "LOW", sid("certs_chain_order"))
        for i, ic in enumerate(chain[1:], 1):
            if ic is None or ic.not_after is None:
                continue
            d = (ic.not_after - now).days
            lbl = "Intermediate cert validity" if i == 1 else ""
            sev = "CRITICAL" if d < 0 else ("MEDIUM" if d < 40 else "OK")
            txt = f"#{i}: {'expired' if d < 0 else 'ok > 40 days' if d >= 40 else f'expires in {d} days'}" \
                  f" ({ic.not_after:%Y-%m-%d %H:%M}). {ic.cn} <-- {ic.issuer_cn}"
            if lbl:
                o.result(lbl, txt, sev, sid(f"intermediate_cert_notAfter_{i}"))
            else:
                o.cont(txt, sev)
                o.add(sid(f"intermediate_cert_notAfter_{i}"), sev, txt)
            if "SHA1" in ic.sig_alg or "MD5" in ic.sig_alg:
                o.cont(f"#{i}: weak signature algorithm {ic.sig_alg}", "HIGH")

    # ================================================================ HTTP header
    def _http_get(self, extra=""):
        s = net.ssl_connect(self.t, self.ssl_ctx())
        s.settimeout(self.t.read_timeout)
        try:
            s.sendall(self._http_request(extra).encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 65536:
                chunk = s.recv(8192)
                if not chunk:
                    break
                data += chunk
        finally:
            try:
                s.close()
            except Exception:
                pass
        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lines = head.split("\r\n")
        status = lines[0] if lines else ""
        hdrs = []
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs.append((k.strip(), v.strip()))
        return status, hdrs

    def check_http_header(self):
        o = self.o
        if self.service != "HTTP":
            return
        o.header(f"Testing HTTP header response @ \"{self.opts.uri}\"")
        try:
            status, hdrs = self._http_get()
        except Exception as e:
            o.warn(f"HTTP request failed: {e}")
            return
        self.http_headers = hdrs
        H = {}
        for k, v in hdrs:
            H.setdefault(k.lower(), []).append(v)
        code = " ".join(status.split(" ")[1:])
        loc = H.get("location", [""])[0]
        o.result("HTTP Status Code", code + (f", redirecting to \"{loc}\"" if loc else ""), "INFO",
                 "HTTP_status_code")
        if "date" in H:
            try:
                from email.utils import parsedate_to_datetime
                d = parsedate_to_datetime(H["date"][0])
                skew = int((d - datetime.datetime.now(datetime.timezone.utc)).total_seconds())
                o.result("HTTP clock skew", f"{skew:+d} sec from localtime", "INFO", "HTTP_clock_skew")
            except Exception:
                pass
        else:
            o.result("HTTP clock skew", "Got no HTTP time, maybe try different URL?", "INFO",
                     "HTTP_clock_skew")
        # HSTS
        hsts = H.get("strict-transport-security")
        if hsts:
            v = hsts[0]
            age = None
            for part in v.split(";"):
                part = part.strip()
                if part.lower().startswith("max-age"):
                    try:
                        age = int(part.split("=", 1)[1].strip().strip('"'))
                    except ValueError:
                        pass
            self.hsts_age = age
            if age is None:
                o.result("Strict Transport Security", f"invalid: {v}", "MEDIUM", "HSTS")
            else:
                days = age // 86400
                sev = "OK" if age >= 15552000 else ("LOW" if age > 0 else "MEDIUM")
                txt = f"{days} days={age} s" + (" (< 180 days, too short)" if sev != "OK" else "")
                sub = "includeSubDomains" in v.lower()
                pre = "preload" in v.lower()
                txt += ", " + ("includeSubDomains" if sub else "just this domain")
                txt += ", " + ("preload" if pre else "no preload")
                o.result("Strict Transport Security", txt, sev, "HSTS")
            if len(hsts) > 1:
                o.cont("multiple HSTS headers (NOT ok)", "MEDIUM")
        else:
            o.result("Strict Transport Security", "not offered", "LOW", "HSTS")
            self.hsts_age = 0
        o.result("Public Key Pinning", "-- (HPKP header present, deprecated)" if "public-key-pins" in H
                 else "--", "INFO", "HPKP")
        o.result("Server banner", H.get("server", ["(no \"Server\" line in header, interesting!)"])[0],
                 "INFO", "banner_server")
        apps = []
        for h in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-version",
                  "x-runtime", "x-generator", "x-drupal-cache", "x-pingback", "liferay-portal"):
            for v in H.get(h, []):
                apps.append(f"{h.title()}: {v}")
        o.result("Application banner", apps[0] if apps else "--", "INFO", "banner_application")
        for a in apps[1:]:
            o.cont(a)
        cookies = H.get("set-cookie", [])
        if cookies:
            parts = []
            for ck in cookies:
                name = ck.split("=", 1)[0]
                fl = ck.lower()
                sec = "secure" if "; secure" in fl or fl.endswith(";secure") or ";secure;" in fl else "NOT secure"
                ho = "HttpOnly" if "httponly" in fl else "NOT HttpOnly"
                parts.append(f"{name} ({sec}, {ho})")
            o.result("Cookie(s)", f"{len(cookies)} issued: " + ", ".join(parts),
                     "LOW" if any("NOT secure" in p for p in parts) else "INFO", "cookie_count")
        else:
            o.result("Cookie(s)", "(none issued at \"/\")", "INFO", "cookie_count")
        sec_h = ["x-frame-options", "x-content-type-options", "content-security-policy",
                 "content-security-policy-report-only", "referrer-policy", "permissions-policy",
                 "x-xss-protection", "cross-origin-opener-policy", "cross-origin-embedder-policy",
                 "cross-origin-resource-policy", "expect-ct", "cache-control", "pragma",
                 "x-permitted-cross-domain-policies"]
        found = [(h, H[h][0]) for h in sec_h if h in H]
        if found:
            first = True
            for h, v in found:
                txt = f"{_title(h)}: {v[:100]}"
                if first:
                    o.result("Security headers", txt, "OK" if h != "x-xss-protection" else "INFO",
                             "security_headers")
                    first = False
                else:
                    o.cont(txt)
        else:
            o.result("Security headers", "--", "MEDIUM", "security_headers")
        proxies = []
        for h in ("via", "x-cache", "x-squid", "x-varnish", "x-served-by", "x-cache-hits", "x-proxy-cache"):
            for v in H.get(h, []):
                proxies.append(f"{_title(h)}: {v}")
        o.result("Reverse Proxy banner", proxies[0] if proxies else "--", "INFO", "banner_reverseproxy")
        for p in proxies[1:]:
            o.cont(p)


def _title(h):
    return "-".join(p.capitalize() for p in h.split("-"))


def _parse_npn(data):
    out = []
    i = 0
    while i < len(data):
        ln = data[i]
        out.append(data[i + 1:i + 1 + ln].decode("ascii", "replace"))
        i += 1 + ln
    return out


def parse_ocsp(body):
    names = {0: "successful", 1: "malformedRequest", 2: "internalError", 3: "tryLater",
             5: "sigRequired", 6: "unauthorized"}
    try:
        if body[0] != 1:
            return None
        ln = int.from_bytes(body[1:4], "big")
        der = body[4:4 + ln]
        _t, resp, _ = x509.read_tlv(der, 0)
        kids = x509.children(resp)
        st = kids[0][1][0]
        if st != 0:
            return {"status": names.get(st, str(st))}
        rb = x509.children(kids[1][1])[0][1]
        basic = x509.children(rb)[1][1]
        _t, bseq, _ = x509.read_tlv(basic, 0)
        tbs = x509.children(x509.children(bseq)[0][1])
        i = 1 if tbs[0][0] == 0xA0 else 0
        responses = x509.children(tbs[i + 2][1])
        single = x509.children(responses[0][1])
        tag = single[1][0]
        cert = {0x80: "good", 0xA1: "revoked", 0x82: "unknown"}.get(tag, "?")
        res = {"status": "successful", "cert": cert, "this": x509.decode_time(*single[2])}
        if len(single) > 3 and single[3][0] == 0xA0:
            res["next"] = x509.decode_time(*x509.children(single[3][1])[0])
        return res
    except Exception:
        return None
