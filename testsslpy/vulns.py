"""Vulnerability checks (socket based)."""
import os
import struct

from . import ciphers as C
from . import tlsraw as T
from . import x509
from .scanner import TLS_PROTOS, NAME2, TLS13_CIPHERS

W = 41  # label width for vulnerability section


class Vulns:
    def __init__(self, scanner):
        self.s = scanner
        self.t = scanner.t
        self.o = scanner.o
        self.res = scanner.results.setdefault("vulns", {})

    def header(self):
        self.o.header("Testing vulnerabilities")

    def _r(self, label, txt, sev, id_, cve=""):
        self.o.result(label, txt, sev, id_, cve=cve, width=W)
        self.res[id_] = sev

    def _pre13(self):
        return self.s.best_tls12()

    # ------------------------------------------------------------------ Heartbleed
    def heartbleed(self):
        label, cve = "Heartbleed (CVE-2014-0160)", "CVE-2014-0160"
        k = self._pre13()
        if not k:
            return self._r(label, "not vulnerable (OK), no SSL3/TLS1.0-1.2", "OK", "heartbleed", cve)
        ver = T.PROTO_KEYS[k]
        r, sock = T.probe(self.t, ver, C.ciphers_for(k), want="done", keep_open=True, heartbeat=True)
        if sock is None or not r.ok:
            return self._r(label, "test failed (no handshake)", "WARN", "heartbleed", cve)
        try:
            if 15 not in r.extensions:
                return self._r(label, "not vulnerable (OK), no heartbeat extension", "OK", "heartbleed", cve)
            sock.sendall(T.record(24, ver, b"\x01\x40\x00"))
            vuln = False
            for _ in range(4):
                desc, ctype, payload = T.read_any(sock, 4)
                if ctype == 24:
                    vuln = len(payload) > 3
                    break
                if ctype is None or ctype == 21:
                    break
            if vuln:
                self._r(label, "VULNERABLE (NOT ok)", "CRITICAL", "heartbleed", cve)
            else:
                self._r(label, "not vulnerable (OK)", "OK", "heartbleed", cve)
        finally:
            sock.close()

    # ------------------------------------------------------------------ CCS
    def ccs(self):
        label, cve = "CCS (CVE-2014-0224)", "CVE-2014-0224"
        k = self._pre13()
        if not k:
            return self._r(label, "not vulnerable (OK)", "OK", "CCS", cve)
        ver = T.PROTO_KEYS[k]
        r, sock = T.probe(self.t, ver, C.ciphers_for(k), want="done", keep_open=True)
        if sock is None or not r.hello_done:
            if sock:
                sock.close()
            return self._r(label, "test failed (no ServerHelloDone)", "WARN", "CCS", cve)
        try:
            sock.sendall(T.record(20, ver, b"\x01"))
            d1, c1, p1 = T.read_any(sock, 3)
            if d1.startswith("alert:"):
                return self._r(label, "not vulnerable (OK)", "OK", "CCS", cve)
            if d1 in ("closed", "reset"):
                return self._r(label, "not vulnerable (OK)", "OK", "CCS", cve)
            sock.sendall(T.record(20, ver, b"\x01"))
            d2, c2, p2 = T.read_any(sock, 3)
            if d2 in ("alert:20", "alert:21"):
                return self._r(label, "VULNERABLE (NOT ok)", "HIGH", "CCS", cve)
            if d2.startswith("alert:"):
                return self._r(label, "not vulnerable (OK)", "OK", "CCS", cve)
            return self._r(label, "likely not vulnerable (OK), no alert after early CCS", "OK", "CCS", cve)
        except OSError:
            return self._r(label, "not vulnerable (OK)", "OK", "CCS", cve)
        finally:
            sock.close()

    # ------------------------------------------------------------------ ROBOT
    def robot(self):
        label, cve = "ROBOT", "CVE-2017-17382 CVE-2017-17427 CVE-2017-17428 CVE-2017-13098 " \
                              "CVE-2017-1000385 CVE-2017-13099 CVE-2016-6883 CVE-2012-5081 CVE-2017-6168"
        k = self._pre13()
        if not k:
            return self._r(label, "not vulnerable (OK), no RSA key transport (TLS 1.3 only)", "OK", "ROBOT", cve)
        ver = T.PROTO_KEYS[k]
        rsa = [c for c in C.ciphers_for(k) if C.CIPHERS[c].kx_raw == "RSA"]
        r = T.probe(self.t, ver, rsa, want="done")
        if not (r.ok and r.version == ver and r.certs):
            if r.error and r.alert is None:
                return self._r(label, f"test failed ({r.error})", "WARN", "ROBOT", cve)
            return self._r(label, "not vulnerable (OK), no RSA key transport cipher", "OK", "ROBOT", cve)
        cert = x509.parse(r.certs[0])
        if cert is None or cert.rsa_n is None:
            return self._r(label, "not vulnerable (OK), no RSA certificate", "OK", "ROBOT", cve)
        n, e = cert.rsa_n, cert.rsa_e
        kbytes = (n.bit_length() + 7) // 8
        cipher = r.cipher
        vb = struct.pack("!H", ver)

        def nz(ln):
            b = bytearray(os.urandom(ln))
            for i in range(ln):
                while b[i] == 0:
                    b[i] = os.urandom(1)[0]
            return bytes(b)

        pad = kbytes - 3 - 48
        if pad < 8:
            return self._r(label, "test skipped (RSA key too small)", "WARN", "ROBOT", cve)
        variants = {
            "good": b"\x00\x02" + nz(pad) + b"\x00" + vb + os.urandom(46),
            "bad1_wrong_header": b"\x41\x17" + nz(pad) + b"\x00" + vb + os.urandom(46),
            "bad2_zero_wrong_pos": b"\x00\x02" + nz(pad) + b"\x11" + nz(46) + b"\x00\x11",
            "bad3_no_zero": b"\x00\x02" + nz(pad) + b"\x11" + nz(48),
            "bad4_wrong_version": b"\x00\x02" + nz(pad) + b"\x00\x02\x02" + os.urandom(46),
        }

        def one(pms):
            m = int.from_bytes(pms, "big")
            if m >= n:
                return "skip"
            c = pow(m, e, n).to_bytes(kbytes, "big")
            body = c if ver == T.SSLV3 else struct.pack("!H", kbytes) + c
            cke = b"\x10" + len(body).to_bytes(3, "big") + body
            rr, sock = T.probe(self.t, ver, [cipher], want="done", keep_open=True)
            if sock is None or not rr.hello_done:
                if sock:
                    sock.close()
                return "nohandshake"
            try:
                sock.sendall(T.record(22, ver, cke) + T.record(20, ver, b"\x01") +
                             T.record(22, ver, os.urandom(64)))
                d1, _, _ = T.read_any(sock, 3)
                d2 = ""
                if d1.startswith("alert"):
                    d2, _, _ = T.read_any(sock, 2)
                return f"{d1}|{d2}"
            except OSError:
                return "reset"
            finally:
                sock.close()

        res1 = {k2: one(v) for k2, v in variants.items()}
        if len(set(res1.values())) == 1:
            if "nohandshake" in res1.values():
                return self._r(label, "test failed", "WARN", "ROBOT", cve)
            return self._r(label, "not vulnerable (OK)", "OK", "ROBOT", cve)
        res2 = {k2: one(v) for k2, v in variants.items()}
        if res1 != res2:
            return self._r(label, "inconclusive (inconsistent server responses)", "WARN", "ROBOT", cve)
        strong = res1["good"] != res1["bad1_wrong_header"]
        txt = "VULNERABLE (NOT ok) - " + ("strong oracle" if strong else "weak oracle")
        if self.t.debug:
            txt += " " + str(res1)
        return self._r(label, txt, "HIGH", "ROBOT", cve)

    # ------------------------------------------------------------------ renegotiation
    def renegotiation(self):
        o = self.o
        k = self._pre13()
        label = "Secure Renegotiation (RFC 5746)"
        if not k:
            self._r(label, "not vulnerable (OK), TLS 1.3 only", "OK", "secure_renego")
        elif k == "ssl3":
            r = T.probe(self.t, T.SSLV3, C.ciphers_for("ssl3"), want="hello", scsv=[0x00FF])
            sev = "OK" if 0xFF01 in r.extensions else "HIGH"
            self._r(label, "supported (OK)" if sev == "OK" else "Not supported / VULNERABLE (NOT ok)",
                    sev, "secure_renego")
        else:
            r = T.probe(self.t, T.PROTO_KEYS[k], C.ciphers_for(k), want="hello")
            if r.ok and 0xFF01 in r.extensions:
                self._r(label, "supported (OK)", "OK", "secure_renego")
            elif r.ok:
                self._r(label, "Not supported / VULNERABLE (NOT ok)", "HIGH", "secure_renego",
                        "CVE-2009-3555")
            else:
                self._r(label, "test failed", "WARN", "secure_renego")
        self.client_renegotiation(k)

    def client_renegotiation(self, k):
        from . import renego
        label, cve, id_ = "Secure Client-Initiated Renegotiation", "CVE-2011-1473", "secure_client_renego"
        if not k:
            return self._r(label, "not vulnerable (OK)", "OK", id_, cve)
        if self.s.client_auth:
            return self._r(label, "client x509-based authentication prevents this from being tested",
                           "WARN", id_, cve)
        if not renego.available():
            return self._r(label, "not tested (%s)" % renego.load_error(), "WARN", id_, cve)
        http = self.s.service == "HTTP"
        attempts = 10 if http else 1           # testssl.sh: SSL_RENEG_ATTEMPTS / non-HTTP: 1
        tries = attempts + 1
        limit = attempts * 3 + 3
        r = renego.client_renegotiation(self.t, tries, total_timeout=limit)
        if r.get("error"):
            return self._r(label, "test failed (%s)" % r["error"], "WARN", id_, cve)
        n, outcome = r["successes"], r["outcome"]
        if not http:
            if n >= 1:
                return self._r(label, "VULNERABLE (NOT ok), potential DoS threat", "MEDIUM", id_, cve)
            if outcome == "timeout":
                return self._r(label, "likely not vulnerable (OK), timed out (%ds)" % limit, "OK", id_, cve)
            return self._r(label, "not vulnerable (OK)", "OK", id_, cve)
        if outcome == "done":
            return self._r(label, "VULNERABLE (NOT ok), DoS threat (%d attempts)" % attempts,
                           "HIGH", id_, cve)
        if n == 0:
            if outcome == "timeout":
                return self._r(label, "likely not vulnerable (OK), timed out (%ds)" % limit, "OK", id_, cve)
            return self._r(label, "not vulnerable (OK)", "OK", id_, cve)
        if outcome == "timeout":
            return self._r(label, "not vulnerable (OK) -- mitigated (%d successful reneg within %d in "
                           "%ds(timeout))" % (n, attempts, limit), "OK", id_, cve)
        return self._r(label, "not vulnerable (OK) -- mitigated (disconnect after %d/%d attempts)"
                       % (n, attempts), "OK", id_, cve)

    # ------------------------------------------------------------------ CRIME
    def crime(self):
        label, cve = "CRIME, TLS (CVE-2012-4929)", "CVE-2012-4929"
        k = self._pre13()
        if not k:
            return self._r(label, "not vulnerable (OK)", "OK", "CRIME_TLS", cve)
        r = T.probe(self.t, T.PROTO_KEYS[k], C.ciphers_for(k), want="hello", compression=(1, 0))
        if r.ok and r.compression == 1:
            self._r(label, "VULNERABLE (NOT ok)", "HIGH", "CRIME_TLS", cve)
        elif r.ok:
            self._r(label, "not vulnerable (OK)", "OK", "CRIME_TLS", cve)
        else:
            # server may reject compression offering outright -> also not vulnerable
            self._r(label, "not vulnerable (OK)", "OK", "CRIME_TLS", cve)

    # ------------------------------------------------------------------ BREACH
    def breach(self):
        label, cve = "BREACH (CVE-2013-3587)", "CVE-2013-3587"
        if self.s.service != "HTTP":
            return self._r(label, "not tested (no HTTP service)", "INFO", "BREACH", cve)
        try:
            _status, hdrs = self.s._http_get("Accept-Encoding: gzip,deflate,compress,br,zstd\r\n")
        except Exception as e:
            return self._r(label, f"test failed ({e})", "WARN", "BREACH", cve)
        enc = [v for k, v in hdrs if k.lower() == "content-encoding"]
        if enc:
            self._r(label, f"potentially NOT ok, \"{enc[0]}\" HTTP compression detected. "
                           "- only supplied \"" + self.s.opts.uri + "\" tested", "MEDIUM", "BREACH", cve)
            self.o.cont("Can be ignored for static pages or if no secrets in the page", width=W)
        else:
            self._r(label, "no gzip/deflate/compress/br HTTP compression (OK) - only supplied \""
                    + self.s.opts.uri + "\" tested", "OK", "BREACH", cve)

    # ------------------------------------------------------------------ POODLE
    def poodle(self):
        label, cve = "POODLE, SSL (CVE-2014-3566)", "CVE-2014-3566"
        if not self.s.supported("ssl3"):
            return self._r(label, "not vulnerable (OK)", "OK", "POODLE_SSL", cve)
        m = self.s.offered_matching(lambda c: c.cbc, ["ssl3"])
        if m:
            self._r(label, "VULNERABLE (NOT ok), uses SSLv3+CBC", "HIGH", "POODLE_SSL", cve)
        else:
            self._r(label, "not vulnerable (OK), no SSLv3 CBC ciphers", "OK", "POODLE_SSL", cve)

    # ------------------------------------------------------------------ FALLBACK SCSV
    def fallback_scsv(self):
        label = "TLS_FALLBACK_SCSV (RFC 7507)"
        sup = [k for k in TLS_PROTOS if self.s.supported(k)]
        if len(sup) < 2:
            return self._r(label, "No fallback possible (OK), no protocol below "
                           + (NAME2[sup[0]] if sup else "?") + " offered", "OK", "fallback_SCSV")
        low = sup[-2]
        r = T.probe(self.t, T.PROTO_KEYS[low], C.ciphers_for(low) if low != "tls1_3" else TLS13_CIPHERS,
                    want="hello", scsv=[0x5600])
        if r.alert and r.alert[1] == 86:
            self._r(label, "Downgrade attack prevention supported (OK)", "OK", "fallback_SCSV")
        elif r.ok:
            self._r(label, "Downgrade attack prevention NOT supported", "MEDIUM", "fallback_SCSV")
        else:
            self._r(label, f"Check failed, unexpected result ({r.alert_name() or r.error})", "WARN",
                    "fallback_SCSV")

    # ------------------------------------------------------------------ SWEET32
    def sweet32(self):
        label, cve = "SWEET32 (CVE-2016-2183, CVE-2016-6329)", "CVE-2016-2183 CVE-2016-6329"
        m = self.s.offered_matching(lambda c: c.enc in ("3DES", "IDEA", "DES", "RC2") and c.cbc)
        s2 = [c for c in self.s.sslv2_ciphers if c in C.SSL2 and C.SSL2[c].enc in ("3DES", "IDEA", "DES", "RC2")]
        if m or s2:
            names = sorted({C.CIPHERS[c].openssl for v in m.values() for c in v} |
                           {C.SSL2[c].openssl for c in s2})
            self._r(label, "VULNERABLE, uses 64 bit block ciphers", "LOW", "SWEET32", cve)
            self.o.cont(" ".join(names), width=W)
        else:
            self._r(label, "not vulnerable (OK)", "OK", "SWEET32", cve)

    # ------------------------------------------------------------------ FREAK
    def freak(self):
        label, cve = "FREAK (CVE-2015-0204)", "CVE-2015-0204"
        m = self.s.offered_matching(lambda c: c.export and c.kx_raw.startswith("RSA"),
                                    ["ssl3", "tls1", "tls1_1", "tls1_2"])
        if m:
            self._r(label, "VULNERABLE (NOT ok), uses EXPORT RSA ciphers", "HIGH", "FREAK", cve)
        else:
            self._r(label, "not vulnerable (OK)", "OK", "FREAK", cve)

    # ------------------------------------------------------------------ DROWN
    def drown(self):
        label, cve = "DROWN (CVE-2016-0800, CVE-2016-0703)", "CVE-2016-0800 CVE-2016-0703"
        if self.s.supported("ssl2"):
            self._r(label, "VULNERABLE (NOT ok), SSLv2 offered", "CRITICAL", "DROWN", cve)
        else:
            self._r(label, "not vulnerable on this host and port (OK)", "OK", "DROWN", cve)
            if self.s.certs:
                leaf = x509.parse(self.s.certs[0]["ders"][0])
                if leaf and leaf.key_alg == "RSA":
                    self.o.cont("make sure you don't use this certificate elsewhere with SSLv2 enabled "
                                "services, see", width=W)
                    self.o.cont("https://search.censys.io/search?resource=hosts&virtual_hosts=INCLUDE&q="
                                + leaf.fingerprint("sha256").lower(), width=W)

    # ------------------------------------------------------------------ LOGJAM
    def logjam(self):
        label, cve = "LOGJAM (CVE-2015-4000), experimental", "CVE-2015-4000"
        m = self.s.offered_matching(lambda c: c.export and c.kx_raw.startswith("DH"),
                                    ["ssl3", "tls1", "tls1_1", "tls1_2"])
        if m:
            return self._r(label, "VULNERABLE (NOT ok): uses DH EXPORT ciphers", "HIGH", "LOGJAM", cve)
        dh = [info for (k, c), info in self.s.kxinfo.items() if info.get("type") == "DH"]
        if not dh:
            k = self._pre13()
            if k:
                cands = [c for c in C.ciphers_for(k) if C.CIPHERS[c].kx == "DH" and not C.CIPHERS[c].export]
                r = T.probe(self.t, T.PROTO_KEYS[k], cands, want="done")
                if r.ok:
                    info = T.parse_ske(r.ske, C.CIPHERS.get(r.cipher), r.version)
                    if info.get("type") == "DH":
                        dh = [info]
        if not dh:
            return self._r(label, "not vulnerable (OK): no DH EXPORT ciphers, no DH key detected with <= TLS 1.2",
                           "OK", "LOGJAM", cve)
        bits = min(i["bits"] for i in dh)
        from .scanner import dh_group_name
        name = dh_group_name(dh[0]["prime"], dh[0]["bits"])
        if bits <= 1024:
            self._r(label, f"VULNERABLE (NOT ok): uses DH group with {bits} bits ({name})", "HIGH",
                    "LOGJAM", cve)
        else:
            self._r(label, f"not vulnerable (OK): no DH EXPORT ciphers, DH group {name} ({bits} bits)",
                    "OK", "LOGJAM", cve)

    # ------------------------------------------------------------------ BEAST
    def beast(self):
        label, cve = "BEAST (CVE-2011-3389)", "CVE-2011-3389"
        m = self.s.offered_matching(lambda c: c.cbc, ["ssl3", "tls1"])
        if not m:
            return self._r(label, "not vulnerable (OK), no SSL3 or TLS1 CBC ciphers", "OK", "BEAST", cve)
        higher = [NAME2[k] for k in ("tls1_1", "tls1_2", "tls1_3") if self.s.supported(k)]
        names = sorted({C.CIPHERS[c].openssl for v in m.values() for c in v})
        protos = " ".join(NAME2[k] for k in m)
        if higher:
            self._r(label, f"{protos}: VULNERABLE -- but also supports higher protocols "
                           f"{' '.join(higher)} (likely mitigated)", "LOW", "BEAST", cve)
        else:
            self._r(label, f"{protos}: VULNERABLE (NOT ok)", "MEDIUM", "BEAST", cve)
        rest = names
        while rest:
            self.o.cont(" ".join(rest[:4]), width=W)
            rest = rest[4:]

    # ------------------------------------------------------------------ LUCKY13
    def lucky13(self):
        label, cve = "LUCKY13 (CVE-2013-0169), experimental", "CVE-2013-0169"
        m = self.s.offered_matching(lambda c: c.cbc, ["tls1", "tls1_1", "tls1_2"])
        if m:
            self._r(label, "potentially VULNERABLE, uses cipher block chaining (CBC) ciphers with TLS. "
                           "Check patches", "LOW", "LUCKY13", cve)
        else:
            self._r(label, "not vulnerable (OK)", "OK", "LUCKY13", cve)

    # ------------------------------------------------------------------ RC4
    def rc4(self):
        label, cve = "RC4 (CVE-2013-2566, CVE-2015-2808)", "CVE-2013-2566 CVE-2015-2808"
        m = self.s.offered_matching(lambda c: c.enc == "RC4")
        s2 = [c for c in self.s.sslv2_ciphers if c in C.SSL2 and C.SSL2[c].enc == "RC4"]
        if m or s2:
            names = sorted({C.CIPHERS[c].openssl for v in m.values() for c in v} |
                           {C.SSL2[c].openssl for c in s2})
            self._r(label, "VULNERABLE (NOT ok): " + " ".join(names), "HIGH", "RC4", cve)
        else:
            self._r(label, "no RC4 ciphers detected (OK)", "OK", "RC4", cve)

    def run_all(self, which):
        self.header()
        order = [("heartbleed", self.heartbleed), ("ccs", self.ccs), ("robot", self.robot),
                 ("renegotiation", self.renegotiation), ("crime", self.crime), ("breach", self.breach),
                 ("poodle", self.poodle), ("fallback", self.fallback_scsv), ("sweet32", self.sweet32),
                 ("freak", self.freak), ("drown", self.drown), ("logjam", self.logjam),
                 ("beast", self.beast), ("lucky13", self.lucky13), ("rc4", self.rc4)]
        for name, fn in order:
            if name in which:
                try:
                    fn()
                except Exception as e:  # keep going
                    self.o.warn(f"{name}: test error: {e}")
