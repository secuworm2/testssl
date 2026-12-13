"""Command line interface (option names follow testssl.sh)."""
import argparse
import datetime
import os
import socket
import sys
import time

from . import __version__
from . import net
from .output import Output, enable_windows_ansi
from .scanner import Scanner
from .vulns import Vulns
from . import rating

VULN_FLAGS = {
    "heartbleed": "heartbleed", "ccs": "ccs", "robot": "robot", "renegotiation": "renegotiation",
    "crime": "crime", "breach": "breach", "poodle": "poodle", "tls_fallback": "fallback",
    "sweet32": "sweet32", "freak": "freak", "drown": "drown", "logjam": "logjam", "beast": "beast",
    "lucky13": "lucky13", "rc4": "rc4",
}


def build_parser():
    p = argparse.ArgumentParser(
        prog="testssl.py", add_help=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="testssl.py %s -- Python port of testssl.sh, runs natively on Windows\n"
                    "Checks a server's TLS/SSL configuration: protocols, ciphers, certificate, "
                    "vulnerabilities." % __version__,
        epilog="examples:\n"
               "  python testssl.py example.com\n"
               "  python testssl.py -p -s -U https://example.com:8443\n"
               "  python testssl.py --starttls smtp mail.example.com:587\n"
               "  python testssl.py --jsonfile out.json --htmlfile out.html example.com\n")
    p.add_argument("uri", nargs="?", help="host[:port] or URL (https://host:port/path)")
    p.add_argument("--help", action="help", help="show this help and exit")
    p.add_argument("-v", "--version", action="version", version="testssl.py " + __version__)
    p.add_argument("--file", "-iL", dest="file", help="mass testing: one URI per line")

    g = p.add_argument_group("single check options (default: run everything except -e/-E)")
    g.add_argument("-p", "--protocols", action="store_true", help="check TLS/SSL protocols")
    g.add_argument("-s", "--std", "--categories", dest="std", action="store_true",
                   help="tests certain lists of cipher suites by strength")
    g.add_argument("-f", "--fs", "--pfs", dest="fs", action="store_true",
                   help="checks (perfect) forward secrecy settings")
    g.add_argument("-P", "--server-preference", "--preference", dest="preference", action="store_true",
                   help="displays the server's picks: protocol+cipher, cipher order per protocol")
    g.add_argument("-S", "--server-defaults", dest="defaults", action="store_true",
                   help="displays the server's default picks and certificate info")
    g.add_argument("-h", "--header", "--headers", dest="header", action="store_true",
                   help="tests HSTS, HPKP, server/app banner, security headers, cookie, reverse proxy")
    g.add_argument("-e", "--each-cipher", dest="each_cipher", action="store_true",
                   help="checks each local cipher remotely")
    g.add_argument("-E", "--cipher-per-proto", dest="cipher_per_proto", action="store_true",
                   help="checks those per protocol")
    g.add_argument("-c", "--client-simulation", dest="client_sim", action="store_true",
                   help="test client simulations, see which client negotiates with which cipher")
    g.add_argument("-9", "--full", dest="full", action="store_true",
                   help="full run plus ciphers per protocol (-E)")
    g.add_argument("-U", "--vulnerable", "--vulnerabilities", dest="vulnerable", action="store_true",
                   help="tests all (of the following) vulnerabilities")
    g.add_argument("-H", "--heartbleed", action="store_true", help="tests for Heartbleed")
    g.add_argument("-I", "--ccs", "--ccs-injection", dest="ccs", action="store_true",
                   help="tests for CCS injection vulnerability")
    g.add_argument("-BB", "--robot", action="store_true", help="tests for Return of Bleichenbacher's Oracle Threat")
    g.add_argument("-R", "--renegotiation", action="store_true", help="tests for renegotiation vulnerabilities")
    g.add_argument("-C", "--compression", "--crime", dest="crime", action="store_true",
                   help="tests for CRIME vulnerability (TLS compression)")
    g.add_argument("-B", "--breach", action="store_true", help="tests for BREACH (HTTP compression)")
    g.add_argument("-O", "--poodle", action="store_true", help="tests for POODLE (SSL)")
    g.add_argument("-Z", "--tls-fallback", dest="tls_fallback", action="store_true",
                   help="checks TLS_FALLBACK_SCSV mitigation")
    g.add_argument("-W", "--sweet32", action="store_true", help="tests 64 bit block ciphers (3DES, RC2, IDEA)")
    g.add_argument("-F", "--freak", action="store_true", help="tests for FREAK vulnerability")
    g.add_argument("-D", "--drown", action="store_true", help="tests for DROWN vulnerability")
    g.add_argument("-J", "--logjam", action="store_true", help="tests for LOGJAM vulnerability")
    g.add_argument("-A", "--beast", action="store_true", help="tests for BEAST vulnerability")
    g.add_argument("-L", "--lucky13", action="store_true", help="tests for LUCKY13")
    g.add_argument("-4", "--rc4", "--appelbaum", dest="rc4", action="store_true", help="which RC4 ciphers are being offered?")
    g.add_argument("--rating", action="store_true", help="show rating (default with full run)")

    t = p.add_argument_group("tuning / connect options")
    t.add_argument("-t", "--starttls", metavar="PROTO",
                   help="STARTTLS: smtp, lmtp, pop3, imap, ftp, xmpp, xmpp-server, nntp, postgres, ldap")
    t.add_argument("--xmpphost", help="XMPP domain (default: target host)")
    t.add_argument("--sni", help="SNI name to send (default: host from URI)")
    t.add_argument("--ip", help="test this IP instead of resolving (\"one\" = first resolved only)")
    t.add_argument("-6", dest="ipv6", action="store_true", help="prefer IPv6 addresses")
    t.add_argument("--connect-timeout", type=float, default=10.0, help="TCP connect timeout (s)")
    t.add_argument("--openssl-timeout", "--read-timeout", dest="read_timeout", type=float, default=8.0,
                   help="read timeout (s)")
    t.add_argument("--all-ips", action="store_true", help="test all resolved IPs (default: first only)")

    out = p.add_argument_group("output options")
    out.add_argument("--quiet", action="store_true", help="don't output the banner")
    out.add_argument("--color", type=int, default=None, choices=[0, 1, 2, 3], help="0: no colors, >0 colors")
    out.add_argument("--jsonfile", "-oj", dest="jsonfile", help="write findings as JSON to file")
    out.add_argument("--csvfile", "-oC", dest="csvfile", help="write findings as CSV to file")
    out.add_argument("--htmlfile", "-oH", dest="htmlfile", help="write findings as HTML table to file")
    out.add_argument("--logfile", "-oL", dest="logfile", help="write screen output (plain text) to file")
    out.add_argument("--debug", type=int, default=0, help="debug level 0-2")
    return p


def parse_uri(uri, starttls=None):
    path = "/"
    u = uri.strip()
    if "://" in u:
        scheme, u = u.split("://", 1)
    if "/" in u:
        u, rest = u.split("/", 1)
        path = "/" + rest
    port = None
    if u.startswith("["):
        host, _, rest = u[1:].partition("]")
        if rest.startswith(":"):
            port = int(rest[1:])
    elif u.count(":") == 1:
        host, ps = u.split(":")
        port = int(ps)
    else:
        host = u
    if port is None:
        port = net.DEFAULT_PORTS.get((starttls or "").lower(), 443)
    return host, port, path


def banner(o):
    o.write("")
    o.write("#" * 78)
    o.write(o.c(f"    testssl.py  {__version__}", "bold") + "   -- Python/Windows port of testssl.sh")
    o.write("    pure-Python sockets implementation, no OpenSSL binary / WSL / bash needed")
    o.write("    This program is free software. Distribution and modification under")
    o.write("    GPLv2 permitted. USAGE w/o ANY WARRANTY. USE IT AT YOUR OWN RISK!")
    o.write("    Please file bugs @ your own repo; based on https://testssl.sh/")
    o.write("#" * 78)
    o.write("")


def scan_one(args, uri, o):
    host, port, path = parse_uri(uri, args.starttls)
    args.uri_path = path
    try:
        if net.is_ip(host):
            ips = [host]
        elif args.ip and args.ip != "one":
            ips = [args.ip]
        else:
            ips = net.resolve(host, args.ipv6)
    except socket.gaierror as e:
        o.warn(f"Can't resolve {host}: {e}")
        return 1
    if not ips:
        o.warn(f"No IP address for {host}")
        return 1
    if not args.all_ips:
        ips = ips[:1]
    rc = 0
    for ip in ips:
        rc |= scan_ip(args, host, ip, port, path, o)
    return rc


def scan_ip(args, host, ip, port, path, o):
    sni = args.sni if args.sni else ("" if net.is_ip(host) else host)
    target = net.Target(host=host, port=port, ip=ip, sni=sni, starttls=(args.starttls or "").lower(),
                        xmpphost=args.xmpphost or "", connect_timeout=args.connect_timeout,
                        read_timeout=args.read_timeout, debug=args.debug)
    o.cur_ip, o.cur_port, o.cur_host = ip, port, host
    args.uri = path

    class Opts:
        uri = path

    start = time.time()
    o.write(" Start " + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") +
            "        -->> " + o.c(f"{target.addr_str} ({host})", "bold") + " <<--")
    o.write()
    other = net.resolve(host) if not net.is_ip(host) else []
    if len(other) > 1:
        o.write(" Further IP addresses:   " + " ".join(a for a in other if a != ip))
    rd = net.rdns(ip)
    o.write(f" rDNS ({ip}):".ljust(25) + (rd or "--"))

    # reachability
    try:
        s = net.connect(target)
        s.close()
    except net.ConnectError as e:
        o.warn(str(e))
        o.add("scanProblem", "FATAL", str(e))
        return 1

    sc = Scanner(target, o, Opts)
    sc.detect_service()
    if target.starttls:
        o.write(" Service set:".ljust(25) + f"STARTTLS via {target.starttls.upper()}")
    elif sc.service:
        o.write(" Service detected:".ljust(25) + sc.service)
    else:
        o.write(" Service detected:".ljust(25) + "Couldn't determine what's running on port "
                f"{port}, assuming no HTTP service => skipping all HTTP checks")
        if sc.service_err:
            o.write(" ".ljust(25) + "(Python ssl handshake failed: "
                    + sc.service_err[:90] + " -- server may only offer ciphers/protocols "
                    "unsupported by the local OpenSSL; socket based checks are unaffected)")
    o.add("service", "INFO", sc.service or "unknown")

    single = [args.protocols, args.std, args.fs, args.preference, args.defaults, args.header,
              args.each_cipher, args.cipher_per_proto, args.vulnerable, args.rating, args.client_sim] + \
             [getattr(args, f) for f in VULN_FLAGS]
    full = not any(single) or args.full
    if args.full:
        args.cipher_per_proto = True

    try:
        # protocols are always needed internally
        if full or args.protocols:
            ok = sc.check_protocols()
        else:
            import io, contextlib
            silent = Output(color=False)
            real_o = sc.o
            sc.o = silent
            with contextlib.redirect_stdout(io.StringIO()):
                ok = sc.check_protocols()
            sc.o = real_o
        if not ok:
            return 1
        if full or args.std:
            sc.check_std_ciphers()
        if full or args.fs:
            sc.check_fs()
        if full or args.defaults:
            sc.check_server_defaults()
        if full or args.preference:
            sc.check_server_preference()
        if args.cipher_per_proto:
            sc.check_each_cipher_per_proto()
        if args.each_cipher:
            sc.check_each_cipher()
        if full or args.header:
            sc.check_http_header()
        which = set()
        if full or args.vulnerable:
            which = set(VULN_FLAGS.values())
        else:
            which = {v for f, v in VULN_FLAGS.items() if getattr(args, f)}
        if which:
            if not sc.certs and "drown" in which:
                try:
                    sc.fetch_certs()
                except Exception:
                    pass
            Vulns(sc).run_all(which)
        if full or args.client_sim:
            from . import clientsim
            clientsim.run(sc)
        if full or args.rating:
            if not sc.certs:
                import io, contextlib
                with contextlib.redirect_stdout(io.StringIO()):
                    sc.fetch_certs()
            if full or args.rating:
                if not sc.results.get("cert_keysizes"):
                    from . import x509
                    for c in sc.certs:
                        leaf = x509.parse(c["ders"][0])
                        if leaf:
                            sc.results.setdefault("cert_keysizes", []).append((leaf.key_alg, leaf.key_bits))
                            if sc.name_ok is None:
                                sc.name_ok = leaf.matches_host(target.sni or host)
            rating.rate(sc, o)
    except net.ConnectError as e:
        o.warn(str(e))
        o.add("scanProblem", "FATAL", str(e))
        return 1
    except KeyboardInterrupt:
        o.warn("interrupted")
        raise
    dur = int(time.time() - start)
    o.write()
    o.write(" Done " + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S") +
            f" [{dur:5d}s] -->> {target.addr_str} ({host}) <<--   ({target.stats['connections']} connections)")
    o.write()
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.uri and not args.file:
        parser.print_help()
        return 1
    color = args.color if args.color is not None else (1 if sys.stdout.isatty() else 0)
    if color:
        if not enable_windows_ansi():
            color = 0
    o = Output(color=bool(color), quiet=args.quiet, logfile=args.logfile)
    if not args.quiet:
        banner(o)
    uris = []
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            uris = [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
    if args.uri:
        uris.append(args.uri)
    rc = 0
    try:
        for u in uris:
            rc |= scan_one(args, u, o)
            if len(uris) > 1:
                o.write("=" * 78)
    except KeyboardInterrupt:
        rc = 130
    finally:
        if args.jsonfile:
            o.save_json(args.jsonfile)
            print(f" JSON written to {args.jsonfile}")
        if args.csvfile:
            o.save_csv(args.csvfile)
            print(f" CSV written to {args.csvfile}")
        if args.htmlfile:
            o.save_html(args.htmlfile, "testssl.py: " + ", ".join(uris))
            print(f" HTML written to {args.htmlfile}")
        o.close()
    return rc
