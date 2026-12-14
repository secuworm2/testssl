"""Exact-suite TLS checks for the Windows testssl.py distribution."""
import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from functools import lru_cache
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from testsslpy import ciphers, cli, net, scanner, tlsraw, vulns, x509


@dataclass
class Check:
    status: str
    detail: str = ""
    backend: str = ""
    fingerprint: str = ""
    http: str = "-"
    negotiated_id: str = ""
    issuer: str = ""
    method: str = "single suite"
    certificate_key: str = ""
    server_signature: str = ""

    def record(self):
        parts = [self.status, self.backend, self.detail]
        if self.fingerprint:
            parts.append("certificate SHA-256 " + self.fingerprint)
        return " / ".join(filter(None, parts))


def failure(detail, backend):
    lower = detail.lower()
    if any(x in lower for x in ("certificat", "certpath", "pkix", "trust anchor", "subject alternative")):
        status = "CERT ERROR"
    elif "timed out" in lower or "timeout" in lower:
        status = "TIMEOUT"
    elif any(x in lower for x in ("unexpected_eof", "terminated the handshake", "connection reset",
                                  "connection closed", "connectionreseterror", "remote host closed", "end of stream", "eofexception")):
        status = "PEER CLOSED"
    elif "alert" in lower or "handshake_failure" in lower:
        status = "TLS ALERT"
    elif any(x in lower for x in ("unavailable", "no ciphers available", "classnotfoundexception",
                                  "noclassdeffounderror", "unsupportedclassversionerror", "nosuchproviderexception")):
        status = "NO CLIENT"
    else:
        status = "CHECK FAILED"
    return Check(status, " ".join(detail.split())[:300], backend)


def java_runtime():
    configured = os.environ.get("TESTSSL_JAVA")
    if configured:
        return configured
    java_home = os.environ.get("JAVA_HOME")
    on_path = shutil.which("java")
    candidates = [
        Path(java_home) / "bin" / "java.exe" if java_home else None,
        Path(on_path) if on_path else None,
        Path(sys.executable).parent / "BurpSuite" / "jre" / "bin" / "java.exe",
    ]
    return next((str(path) for path in candidates if path and path.is_file()), None)


def java_command():
    java = java_runtime()
    classes = str(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    provider = Path(os.environ.get("TESTSSL_BCJSSE_JAR") or
                    Path(sys.executable).parent / "BurpSuite" / "burpsuite.jar")
    alternate = provider.is_file()
    if alternate:
        classes += os.pathsep + str(provider)
    return java, classes, "alternate" if alternate else "single"


@lru_cache(maxsize=1)
def java_suites():
    java, classes, mode = java_command()
    if not java:
        return set()
    try:
        proc = subprocess.run([java, "-cp", classes, "Tls12Check", "--list", mode],
                              capture_output=True, timeout=25, encoding="utf-8", errors="replace",
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return set()
    return {line for line in proc.stdout.splitlines() if line.startswith("TLS_")}


def signature_schemes(profile):
    if profile == "DEFAULT":
        return []
    prefix = {"RSA": "rsa_", "ECDSA": "ecdsa_"}[profile]
    return [name for name in ssl.get_sigalgs() if name.startswith(prefix)]


def java_failure(attempts):
    results = [failure(msg, backend) for backend, msg in attempts]
    # A provider with the cipher can give TLS evidence even when another lacks it.
    result = next((r for r in results if r.status == "CERT ERROR"), None)
    if result is None:
        result = next((r for r in results if r.status != "NO CLIENT"), results[0])
    result.detail = " | ".join(name + ": " + msg for name, msg in attempts)
    return result


def java_handshake(target, suites, authority, profile="DEFAULT"):
    java, classes, mode = java_command()
    if not java or target.starttls:
        return Check("NO CLIENT", "Java TLS verifier unavailable for this connection")
    requested = {suite.iana: suite.code for suite in suites}
    args = [java, "-cp", classes, "Tls12Check", target.ip, str(target.port),
            target.sni or "", ",".join(requested), str(max(1, int(target.connect_timeout * 1000))),
            str(max(1, int(target.read_timeout * 1000))), authority, mode, ",".join(signature_schemes(profile))]
    timeout = (4 if mode == "alternate" else 2) * (target.connect_timeout + 2 * target.read_timeout) + 10
    try:
        proc = subprocess.run(args, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired:
        return Check("TIMEOUT", "Java verifier timed out", "JSSE")
    except OSError as error:
        return Check("NO CLIENT", str(error), "JSSE")
    attempts = []
    for line in proc.stdout.splitlines():
        fields = line.split("\t")
        if (len(fields) == 7 and fields[0] in ("OK", "UNTRUSTED") and fields[1] in requested and proc.returncode == 0
                and re.fullmatch(r"[0-9a-f]{64}", fields[2])
                and re.fullmatch(r"-|[1-5][0-9]{2}|NO_RESPONSE", fields[4])):
            return Check("TLS OK" if fields[0] == "OK" else "TLS OK*", " / ".join(msg for _, msg in attempts),
                         fields[3], fields[2], fields[4], "0x%04x" % requested[fields[1]], fields[5],
                         "Java multi-suite offer" if len(requested) > 1 else "single suite", fields[6])
        if len(fields) == 3 and fields[0] == "FAIL":
            attempts.append((fields[1], fields[2]))
    if not attempts:
        return Check("CHECK FAILED", "Java verifier exit %s" % proc.returncode, "JSSE")
    return java_failure(attempts)


@lru_cache(maxsize=1)
def tls12_names():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.set_ciphers("ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    return {item["id"] & 0xffff: item["name"] for item in ctx.get_ciphers() if item["protocol"] != "TLSv1.3"}


def http_status(tls, authority):
    try:
        tls.sendall(("HEAD / HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n").encode("ascii"))
        with tls.makefile("rb") as stream:
            line = stream.readline(256)
        match = re.fullmatch(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r?\n", line)
        return match[1].decode("ascii") if match else "NO_RESPONSE"
    except OSError:
        return "NO_RESPONSE"


def native_session(target, key, names, authority, method, profile="DEFAULT"):
    # Each invocation has its own context. A diagnostic retry never changes system TLS policy.
    context = ssl.create_default_context()
    if profile != "DEFAULT":
        try:
            context.set_server_sigalgs(":".join(signature_schemes(profile)))
            # Include P-521, observed in the external scan, alongside common EC and finite-field groups.
            context.set_groups("X25519:P-256:P-384:P-521:X448:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192")
        except (ssl.SSLError, AttributeError, ValueError) as error:
            return Check("NO CLIENT", str(error), "OpenSSL")
    if key:
        version = ssl.TLSVersion.TLSv1_3 if key == "tls1_3" else ssl.TLSVersion.TLSv1_2
        context.minimum_version = context.maximum_version = version
    if names:
        try:
            if key == "tls1_3":
                # CCM_8 is otherwise silently suppressed by OpenSSL before it sends ClientHello.
                context.set_ciphers("DEFAULT:@SECLEVEL=0")
                context.set_ciphersuites(":".join(names))
            else:
                context.set_ciphers(":".join(names) + ":@SECLEVEL=0")
        except (ValueError, ssl.SSLError, AttributeError) as error:
            return Check("NO CLIENT", str(error), "OpenSSL")
    if authority:
        context.set_alpn_protocols(["http/1.1"])
    local_ids = {item["name"]: item["id"] & 0xffff for item in context.get_ciphers()}
    last_message = ""
    def trace(connection, direction, version, kind, message, data):
        nonlocal last_message
        if direction == "read" and getattr(kind, "name", None) in ("HANDSHAKE", "ALERT"):
            last_message = getattr(message, "name", str(message))
    context._msg_callback = trace
    trust_error = ""
    for attempt in range(2):
        last_message = ""
        try:
            with net.connect(target) as raw:
                with context.wrap_socket(raw, server_hostname=target.sni or target.ip) as tls:
                    name = tls.cipher()[0]
                    if ((key and tls.version() != scanner.NAME2[key]) or (names and name not in names)
                            or name not in local_ids):
                        return Check("MISMATCH", "Negotiated a different protocol or cipher", "OpenSSL")
                    der = tls.getpeercert(binary_form=True)
                    cert = x509.parse(der)
                    result = Check("TLS OK*" if trust_error else "TLS OK", trust_error, "OpenSSL",
                                   hashlib.sha256(der).hexdigest(), negotiated_id="0x%04x" % local_ids[name],
                                   issuer=str(cert.issuer) if cert else "", method=method,
                                   certificate_key=cert.key_alg if cert else "", server_signature=tls.server_sigalg() or "")
                    result.http = http_status(tls, authority) if authority else "-"
                    return result
        except ssl.SSLCertVerificationError as error:
            trust_error = str(error)
            if attempt:
                return Check("CERT ERROR", trust_error, "OpenSSL")
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        except net.ConnectError as error:
            return Check("CONNECT ERROR", str(error), "OpenSSL")
        except (OSError, ValueError) as error:
            result = failure(type(error).__name__ + ": " + str(error), "OpenSSL")
            result.detail += " / last incoming TLS message: " + (last_message or "none observed")
            if trust_error:
                result.detail += " / initial certificate error: " + trust_error
            return result


def verify_suite(target, key, suite, authority="", profile="DEFAULT"):
    name = suite.iana if key == "tls1_3" else tls12_names().get(suite.code)
    if name:
        return native_session(target, key, [name], authority, "single suite", profile)
    if key == "tls1_2" and suite.iana in java_suites():
        return java_handshake(target, [suite], authority, profile)
    return Check("NO CLIENT", "Local TLS library cannot offer this suite")


def complete_groups(target, checks, authority="", controls=None, profile="DEFAULT"):
    verified = dict(controls or {})
    for key in ("tls1_2", "tls1_3"):
        pending = {}
        for (proto, code), check in checks.items():
            if proto == key and not check.negotiated_id and (key, code) not in verified:
                name = ciphers.CIPHERS[code].iana if key == "tls1_3" else tls12_names().get(code)
                if name:
                    pending[code] = name
        extra = {}
        if key == "tls1_2" and profile != "DEFAULT":
            for seed in ([0xc02b, 0xc02c] if profile == "RSA" else [0xc02f, 0xc030]):
                if seed in tls12_names():
                    extra[seed] = tls12_names()[seed]
        while pending and len(pending) + len(extra) > 1:
            group = native_session(target, key, list(pending.values()) + list(extra.values()),
                                   authority, "multi-suite offer", profile)
            chosen = int(group.negotiated_id, 16) if group.negotiated_id else None
            if chosen in extra:
                del extra[chosen]
                continue
            if chosen not in pending:
                break
            verified[key, chosen] = group
            del pending[chosen]
    legacy = {code for (key, code), check in checks.items() if key == "tls1_2" and not check.negotiated_id
              and code not in tls12_names() and ciphers.CIPHERS[code].iana in java_suites()}
    if legacy:
        # Include normal RSA and ECDSA controls. Each successful connection proves just one suite.
        seeds = {"RSA": [0xc02f, 0xc030], "ECDSA": [0xc02b, 0xc02c],
                 "DEFAULT": [0xc02f, 0xc02b, 0xc02c]}[profile]
        candidates = list(dict.fromkeys(seeds + sorted(legacy)))
        while legacy and len(candidates) > 1:
            group = java_handshake(target, [ciphers.CIPHERS[code] for code in candidates], authority, profile)
            chosen = int(group.negotiated_id, 16) if group.negotiated_id else None
            if chosen not in candidates:
                for code in legacy:
                    checks["tls1_2", code].detail += " | multi-suite: " + group.record()
                break
            if ("tls1_2", chosen) in checks:
                verified["tls1_2", chosen] = group
            candidates.remove(chosen)
            legacy.discard(chosen)
    return verified


def catalog_cases():
    entries = {("tls1_2", code): {"catalog"} for code in ciphers.ciphers_for("tls1_2")
               if ciphers.CIPHERS[code].au in ("RSA", "ECDSA")}
    entries.update({("tls1_3", code): {"catalog"} for code, suite in ciphers.CIPHERS.items() if suite.tls13})
    return entries


def measure_profile(target, cases, profile, authority="", controls=None):
    singles = {}
    for key, code in cases:
        suite = ciphers.CIPHERS[code]
        if profile == "DEFAULT" or key == "tls1_3" or suite.au == profile:
            singles[key, code] = verify_suite(target, key, suite, authority, profile)
    others = complete_groups(target, singles, authority, controls, profile)
    evidence = {}
    for pair, single in singles.items():
        alternative = others.get(pair)
        best = single
        if alternative and (not single.negotiated_id or (alternative.status == "TLS OK" and single.status != "TLS OK")):
            best = alternative
        evidence[pair] = (best, single if best is not single else None)
    return evidence


class EvidenceScanner(scanner.Scanner):
    def __init__(self, target, out, opts):
        super().__init__(target, out, opts)
        self.selections = {}
        self.verifications = {}
        self.group_checked = set()
        self.auth_checked = False
        out.evidence_scanner = self

    def _auth_results(self):
        if self.auth_checked:
            return
        self.auth_checked = True
        cases = catalog_cases()
        self.o.header("Full TLS handshakes by requested server signature family")
        for profile in ("RSA", "ECDSA"):
            found = 0
            result = measure_profile(self.t, cases, profile)
            for (key, code), (check, _) in result.items():
                suite = ciphers.CIPHERS[code]
                finding = "%s %s %s [%s] key=%s" % (profile, scanner.NAME2[key], suite.iana,
                                                    check.status, check.certificate_key or "-")
                self.o.add("auth_%s_%s_%s" % (profile, key, suite.hexcode), "INFO",
                           finding + " " + check.record())
                if check.negotiated_id:
                    found += 1
                    self.o.write(" " + finding)
            self.o.write(" %s: %d completed out of %d applicable suites." % (profile, found, len(result)))

    def check_server_preference(self):
        super().check_server_preference()
        self._auth_results()

    def check_each_cipher(self):
        super().check_each_cipher()
        self._auth_results()

    def check_each_cipher_per_proto(self):
        super().check_each_cipher_per_proto()
        self._auth_results()

    def probe(self, key, ciphers, **kwargs):
        result = super().probe(key, ciphers, **kwargs)
        if (key not in ("tls1_2", "tls1_3") or isinstance(result, tuple) or not result.server_hello
                or result.version != tlsraw.PROTO_KEYS[key] or result.cipher not in ciphers):
            return result
        pair = (key, result.cipher)
        observed = "ServerHelloDone" if result.hello_done else "ServerHello"
        if result.alert:
            observed += " then TLS alert %s" % (result.alert,)
        elif result.error:
            observed += " then " + str(result.error)
        if kwargs.get("want") == "done" or pair not in self.selections:
            self.selections[pair] = observed
        return result

    def evidence(self, key, code):
        if key in self.ciphers and key not in self.group_checked:
            self.group_checked.add(key)
            batch = {(key, ident): self.verifications.get((key, ident)) or verify_suite(self.t, key, ciphers.CIPHERS[ident])
                     for ident in self.ciphers[key] if (key, ident) in self.selections}
            for pair, check in complete_groups(self.t, batch).items():
                if not batch[pair].negotiated_id:
                    batch[pair] = check
            self.verifications.update(batch)
        pair = (key, code)
        if pair not in self.verifications:
            self.verifications[pair] = verify_suite(self.t, key, ciphers.CIPHERS[code])
        return self.verifications[pair]

    def _table_header(self):
        super()._table_header()
        self.o.write(" TLS OK = verified handshake, TLS OK* = completed with unverified certificate.")

    def _cipher_row(self, ci, k=None, extra=""):
        row = super()._cipher_row(ci, k, extra)
        statuses = []
        for key in ("tls1_2", "tls1_3"):
            if k in (key, None) and (key, ci.code) in self.selections:
                statuses.append(self.evidence(key, ci.code).status)
        return row + ("  [" + ", ".join(statuses) + "]" if statuses else "")

    def _negotiated(self):
        try:
            with net.ssl_connect(self.t, self.ssl_ctx()) as tls:
                version, cipher = tls.version(), tls.cipher()[0]
        except (OSError, ValueError, net.ConnectError) as error:
            self.o.result("Negotiated protocol", "unverified", "INFO", "protocol_negotiated")
            self.o.result("Negotiated cipher", "handshake incomplete: " + str(error),
                          "INFO", "cipher_negotiated")
            return
        self.o.result("Negotiated protocol", version, "OK" if version in ("TLSv1.2", "TLSv1.3") else "LOW",
                      "protocol_negotiated")
        self.o.result("Negotiated cipher", cipher, "INFO", "cipher_negotiated")


class EvidenceOutput(cli.Output):
    def notes(self, finding_id, finding):
        owner = getattr(self, "evidence_scanner", None)
        if owner is None:
            return []
        notes = []
        words = set(finding.split())
        for (key, code), raw in owner.selections.items():
            suite = ciphers.CIPHERS[code]
            specific = {"cipher-" + key + "_" + suite.hexcode, "cipher_" + suite.hexcode}
            summary = finding_id in ("cipherorder_" + scanner.NAME2[key], "cipherlist_3DES") and suite.openssl in words
            if finding_id in specific or summary:
                notes.append("%s %s %s, SNI %s, %s, %s" % (scanner.NAME2[key], suite.hexcode,
                             owner.t.addr_str, owner.t.sni or "<none>", raw, owner.evidence(key, code).record()))
        return notes

    def add(self, id_, severity, finding, cve=""):
        notes = self.notes(id_, finding)
        if notes:
            finding += " | " + " | ".join(notes)
        super().add(id_, severity, finding, cve)

    def result(self, label, value, severity="INFO", id_=None, cve="", width=32, finding=None):
        super().result(label, value, severity, id_, cve, width, finding)
        if id_ == "cipherlist_3DES" and self.notes(id_, finding or value):
            owner = self.evidence_scanner
            for (key, code), check in owner.verifications.items():
                if ciphers.CIPHERS[code].enc == "3DES":
                    self.cont("%s %s [%s]" % (scanner.NAME2[key], ciphers.CIPHERS[code].openssl, check.status),
                              width=width)


class EvidenceVulns(vulns.Vulns):
    def sweet32(self):
        # This is a configuration finding. No encrypted application data is sent.
        def is_block64(suite):
            return suite.enc == "3DES" or (suite.enc in ("IDEA", "DES", "RC2") and suite.cbc)

        matches = self.s.offered_matching(is_block64)
        if self.s.supported("tls1_2") and "tls1_2" not in self.s.ciphers:
            # Standalone -W normally receives only the first match for each protocol.
            remaining = [code for code in ciphers.ciphers_for("tls1_2") if ciphers.CIPHERS[code].enc == "3DES"]
            while remaining:
                response = self.s.probe("tls1_2", remaining, want="done")
                if not response.ok or response.version != tlsraw.TLS12 or response.cipher not in remaining:
                    break
                remaining.remove(response.cipher)
            selected = [code for key, code in self.s.selections
                        if key == "tls1_2" and ciphers.CIPHERS[code].enc == "3DES"]
            matches["tls1_2"] = list(dict.fromkeys(matches.get("tls1_2", []) + selected))
        legacy = [ciphers.SSL2[code].openssl for code in self.s.sslv2_ciphers
                  if code in ciphers.SSL2 and ciphers.SSL2[code].enc in ("3DES", "IDEA", "DES", "RC2")]
        observations = ["SSLv2 " + name + " selected" for name in legacy]
        confirmed = False
        untrusted = False
        if "tls1_2" not in self.s.group_checked:
            batch = {("tls1_2", code): self.s.evidence("tls1_2", code)
                     for code in matches.get("tls1_2", []) if ("tls1_2", code) in self.s.selections}
            for pair, check in complete_groups(self.s.t, batch).items():
                if not batch[pair].negotiated_id:
                    self.s.verifications[pair] = check
        for protocol, codes in matches.items():
            for code in codes:
                status = "selected, full handshake unverified"
                if (protocol, code) in self.s.selections:
                    check = self.s.evidence(protocol, code)
                    status = check.status
                    confirmed |= check.status == "TLS OK"
                    untrusted |= check.status == "TLS OK*"
                observations.append("%s %s %s" % (scanner.NAME2[protocol], ciphers.CIPHERS[code].openssl, status))
        if confirmed:
            outcome, severity = "64-bit block cipher handshake confirmed", "LOW"
        elif untrusted:
            outcome, severity = "64-bit block cipher handshake completed, peer identity unverified", "LOW"
        elif observations:
            outcome, severity = "64-bit block cipher selected, full handshake unverified", "INFO"
        else:
            outcome, severity = "No 64-bit block cipher observed in the tested offers", "INFO"
        detail = " | ".join([outcome] + observations)
        self._r("SWEET32 (64-bit block ciphers)", detail, severity, "SWEET32", "CVE-2016-2183 CVE-2016-6329")


def load_candidates(path):
    cases = {}
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        fields = line.partition("#")[0].split()
        if not fields:
            continue
        if len(fields) != 3 or fields[0] not in ("1.2", "1.3") or not re.fullmatch(r"0x[0-9a-fA-F]{1,4}", fields[1]):
            raise ValueError("Invalid protocol, cipher ID or source on line %d" % number)
        key = "tls1_2" if fields[0] == "1.2" else "tls1_3"
        code = int(fields[1], 16)
        suite = ciphers.CIPHERS.get(code)
        if suite is None or suite.tls13 != (key == "tls1_3"):
            raise ValueError("Unknown cipher or protocol mismatch on line %d" % number)
        cases.setdefault((key, code), set()).add(fields[2])
    if not cases:
        raise ValueError("The comparison file has no cipher suites")
    return cases


def compare(argv):
    parser = argparse.ArgumentParser(description="Measure TLS 1.2/1.3 with default, RSA-only and ECDSA-only server signatures, then request HEAD /.")
    parser.add_argument("--compare-ciphers", type=Path, metavar="FILE", help="candidate list or source labels for the full catalog")
    parser.add_argument("--scan-ciphers", action="store_true", help="include the full RSA/ECDSA TLS 1.2 and TLS 1.3 catalog")
    parser.add_argument("uri", help="HTTPS origin")
    parser.add_argument("--ip", type=ipaddress.ip_address)
    parser.add_argument("--sni")
    parser.add_argument("--jsonfile", type=Path)
    parser.add_argument("--connect-timeout", type=float, default=5)
    parser.add_argument("--read-timeout", type=float, default=6)
    args = parser.parse_args(argv)
    try:
        url = urlsplit(args.uri)
        if url.scheme.lower() != "https" or not url.hostname or url.username is not None or url.password is not None:
            raise ValueError("Use an https:// URL without credentials")
        if min(args.connect_timeout, args.read_timeout) <= 0 or max(args.connect_timeout, args.read_timeout) > 300:
            raise ValueError("Timeouts must be between 0 and 300 seconds (exclusive of 0)")
        host, port = url.hostname.encode("idna").decode(), url.port or 443
        authority = "[" + host + "]" if ":" in host else host
        if port != 443:
            authority += ":" + str(port)
        if not re.fullmatch(r"[A-Za-z0-9._:\[\]-]+", authority):
            raise ValueError("Invalid HTTP host")
        cases = catalog_cases() if args.scan_ciphers else {}
        if args.compare_ciphers:
            cases.update(load_candidates(args.compare_ciphers))
        if not cases:
            raise ValueError("Choose --scan-ciphers or --compare-ciphers FILE")
        ip = str(args.ip) if args.ip else socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)[0][4][0]
        sni = args.sni if args.sni is not None else ("" if net.is_ip(host) else host)
        target = net.Target(host=host, port=port, ip=ip, sni=sni, connect_timeout=args.connect_timeout,
                            read_timeout=args.read_timeout)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print("Peer %s | SNI %s | HEAD / | %d suites" % (target.addr_str, sni or "<none>", len(cases)), flush=True)
    try:
        with net.connect(target):
            pass
    except net.ConnectError as error:
        print("TCP connection failed before TLS. No suites tested. " + str(error), file=sys.stderr)
        return 2
    controls = []
    verified = {}
    for key, label in ((None, "default TLS"), ("tls1_2", "TLS 1.2 defaults")):
        control = native_session(target, key, None, authority, label)
        controls.append(asdict(control) | {"method": label})
        print("Control %-17s %-13s %-7s HTTP %s" % (label, control.status, control.negotiated_id, control.http), flush=True)
        if control.negotiated_id:
            code = int(control.negotiated_id, 16)
            entry = ("tls1_3" if ciphers.CIPHERS.get(code) and ciphers.CIPHERS[code].tls13 else "tls1_2", code)
            verified[entry] = control
    measured = {}
    for profile in ("DEFAULT", "RSA", "ECDSA"):
        print("Testing %s server signatures..." % profile, flush=True)
        measured[profile] = measure_profile(target, cases, profile, authority, verified if profile == "DEFAULT" else None)
    print("TLS  ID      Default       RSA only      ECDSA only    HTTP   Cipher suite", flush=True)
    records = []
    for (key, code), sources in cases.items():
        suite = ciphers.CIPHERS[code]
        observations = {profile: results[key, code] for profile, results in measured.items() if (key, code) in results}
        # Report the best actual connection; keep the separate observations even if they use different certs.
        result, single = max(observations.values(), key=lambda pair: (
            bool(pair[0].negotiated_id), pair[0].http.isdigit(), pair[0].status == "TLS OK"))
        version = "1.2" if key == "tls1_2" else "1.3"
        source = ",".join(sorted(sources))
        columns = [observations[p][0].status if p in observations else "-" for p in measured]
        print("%-4s 0x%04x  %-13s %-13s %-13s %-6s %s" % (version, code, *columns, result.http, suite.iana), flush=True)
        profiles = {p: dict(**asdict(check), single_offer=asdict(first) if first else None)
                    for p, (check, first) in observations.items()}
        records.append(dict(protocol=version, id="0x%04x" % code, cipher=suite.iana, source=source,
                            profiles=profiles, single_offer=asdict(single) if single else None, **asdict(result)))
    ok = sum(bool(row["negotiated_id"]) for row in records)
    trusted = sum(row["status"] == "TLS OK" for row in records)
    http = sum(row["http"].isdigit() for row in records)
    print("TLS completed: %d/%d. Certificate verified: %d. HTTP responses: %d." % (ok, len(records), trusted, http))
    print("TLS OK* = encryption completed, certificate trust unavailable. HEAD / carries no credentials.")
    if args.jsonfile:
        data = dict(completed_utc=datetime.now(timezone.utc).isoformat(), host=host, ip=ip, port=port, sni=sni,
                    controls=controls, results=records)
        tmp = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.jsonfile.parent, delete=False)
        try:
            with tmp:
                json.dump(data, tmp, ensure_ascii=False, indent=2)
            os.replace(tmp.name, args.jsonfile)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    if "--compare-ciphers" in sys.argv[1:] or "--scan-ciphers" in sys.argv[1:]:
        sys.exit(compare(sys.argv[1:]))
    if "--help" in sys.argv:
        print("TLS 1.2/1.3 RSA and ECDSA profiles: --scan-ciphers [--compare-ciphers FILE] [--ip IP] [--jsonfile FILE] https://host")
    cli.Scanner = EvidenceScanner
    cli.Output = EvidenceOutput
    cli.Vulns = EvidenceVulns
    cli.__version__ = "1.0.0+tls-evidence.5"
    sys.exit(cli.main())
