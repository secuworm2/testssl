"""Client-initiated renegotiation test (CVE-2011-1473).

Python's ssl module cannot renegotiate, so this drives the OpenSSL library that
ships with Python (libssl) directly through ctypes -- the same thing testssl.sh
does with "openssl s_client" and the "R" command.
"""
import ctypes
import ctypes.util
import os
import socket
import ssl  # noqa: F401  (makes sure Python's libssl/libcrypto are loaded)
import struct
import sys
import time

from . import net

SSL_CTRL_SET_TLSEXT_HOSTNAME = 55
SSL_CTRL_GET_RI_SUPPORT = 76
SSL_CTRL_SET_MAX_PROTO_VERSION = 124
SSL_OP_LEGACY_SERVER_CONNECT = 1 << 2
SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION = 1 << 18

_lib = None
_lib_err = None


def _candidates():
    names = ["libssl-3-x64", "libssl-3", "libssl-1_1-x64", "libssl-1_1"]
    dirs = [os.path.join(sys.base_prefix, "DLLs"), getattr(sys, "_MEIPASS", ""),
            os.path.dirname(sys.executable)]
    out = []
    for n in names:
        out.append(n)
        for d in dirs:
            if d:
                out.append(os.path.join(d, n + ".dll"))
    found = ctypes.util.find_library("ssl")
    if found:
        out.append(found)
    out += ["libssl.so.3", "libssl.so", "libssl.3.dylib"]
    return out


def _load():
    global _lib, _lib_err
    if _lib is not None or _lib_err is not None:
        return _lib
    for cand in _candidates():
        try:
            lib = ctypes.CDLL(cand)
            lib.TLS_client_method  # noqa: B018  (OpenSSL >= 1.1)
            break
        except (OSError, AttributeError):
            continue
    else:
        _lib_err = "OpenSSL library (libssl) not found"
        return None
    vp, ci, cl, cu = ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_uint64
    sigs = {
        "TLS_client_method": (vp, []),
        "SSL_CTX_new": (vp, [vp]),
        "SSL_CTX_free": (None, [vp]),
        "SSL_CTX_set_options": (cu, [vp, cu]),
        "SSL_CTX_ctrl": (cl, [vp, ci, cl, vp]),
        "SSL_CTX_set_cipher_list": (ci, [vp, ctypes.c_char_p]),
        "SSL_CTX_set_security_level": (None, [vp, ci]),
        "SSL_new": (vp, [vp]),
        "SSL_free": (None, [vp]),
        "SSL_set_fd": (ci, [vp, ci]),
        "SSL_ctrl": (cl, [vp, ci, cl, vp]),
        "SSL_connect": (ci, [vp]),
        "SSL_renegotiate": (ci, [vp]),
        "SSL_do_handshake": (ci, [vp]),
        "SSL_get_error": (ci, [vp, ci]),
        "SSL_get_version": (ctypes.c_char_p, [vp]),
        "SSL_shutdown": (ci, [vp]),
    }
    try:
        for name, (res, args) in sigs.items():
            f = getattr(lib, name)
            f.restype = res
            f.argtypes = args
    except AttributeError as e:
        _lib_err = "OpenSSL library lacks %s" % e
        return None
    _lib = lib
    return lib


def available():
    return _load() is not None


def load_error():
    _load()
    return _lib_err


def _set_rcvtimeo(sock, seconds):
    ms = max(1, int(seconds * 1000))
    if os.name == "nt":
        val = struct.pack("<L", ms)
    else:
        val = struct.pack("ll", int(seconds), int((seconds % 1) * 1e6))
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, val)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, val)
    except OSError:
        pass


def client_renegotiation(target, tries, per_try_timeout=3.0, total_timeout=None, wait=0.25):
    """Do a TLS <= 1.2 handshake, then up to `tries` client-initiated renegotiations.

    Returns dict: error (str|None), version, secure_reneg (bool), successes (int),
    outcome ('done' all succeeded | 'closed' server refused/closed | 'timeout').
    """
    lib = _load()
    if lib is None:
        return {"error": _lib_err}
    total_timeout = total_timeout or (tries * 3 + 3)
    try:
        sock = net.connect(target)
    except net.ConnectError as e:
        return {"error": str(e)}
    sock.settimeout(None)               # blocking socket for OpenSSL
    _set_rcvtimeo(sock, max(per_try_timeout, target.read_timeout))
    ctx = lib.SSL_CTX_new(lib.TLS_client_method())
    ssl_ = None
    res = {"error": None, "version": None, "secure_reneg": None, "successes": 0,
           "outcome": "closed"}
    try:
        if not ctx:
            res["error"] = "SSL_CTX_new failed"
            return res
        lib.SSL_CTX_set_options(ctx, SSL_OP_LEGACY_SERVER_CONNECT
                                | SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION)
        lib.SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, 0x0303, None)  # no TLS 1.3
        lib.SSL_CTX_set_security_level(ctx, 0)
        lib.SSL_CTX_set_cipher_list(ctx, b"ALL:COMPLEMENTOFALL:@SECLEVEL=0")
        ssl_ = lib.SSL_new(ctx)
        lib.SSL_set_fd(ssl_, sock.fileno())
        if target.sni:
            lib.SSL_ctrl(ssl_, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, ctypes.c_char_p(target.sni.encode()))
        if lib.SSL_connect(ssl_) != 1:
            res["error"] = "handshake failed"
            return res
        res["version"] = (lib.SSL_get_version(ssl_) or b"").decode()
        res["secure_reneg"] = bool(lib.SSL_ctrl(ssl_, SSL_CTRL_GET_RI_SUPPORT, 0, None))
        _set_rcvtimeo(sock, per_try_timeout)
        start = time.monotonic()
        for _ in range(tries):
            time.sleep(wait)
            if time.monotonic() - start > total_timeout:
                res["outcome"] = "timeout"
                return res
            t0 = time.monotonic()
            if lib.SSL_renegotiate(ssl_) != 1:
                res["outcome"] = "closed"
                return res
            if lib.SSL_do_handshake(ssl_) == 1:
                res["successes"] += 1
                continue
            res["outcome"] = "timeout" if time.monotonic() - t0 >= per_try_timeout * 0.9 else "closed"
            return res
        res["outcome"] = "done"
        return res
    finally:
        if ssl_:
            lib.SSL_free(ssl_)
        if ctx:
            lib.SSL_CTX_free(ctx)
        try:
            sock.close()
        except OSError:
            pass
