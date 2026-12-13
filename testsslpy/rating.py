"""Rating, loosely following the SSL Labs SSL Server Rating Guide (as testssl.sh does)."""
from . import ciphers as C

PROTO_SCORE = {"ssl2": 0, "ssl3": 80, "tls1": 90, "tls1_1": 95, "tls1_2": 100, "tls1_3": 100}


def _kx_bits_score(bits):
    if bits <= 0:
        return 0
    if bits < 512:
        return 20
    if bits < 1024:
        return 40
    if bits < 2048:
        return 80
    if bits < 4096:
        return 90
    return 100


def _ec_to_rsa(bits):
    if bits >= 512:
        return 15360
    if bits >= 384:
        return 7680
    if bits >= 253:
        return 3072
    if bits >= 224:
        return 2048
    if bits >= 160:
        return 1024
    return 512


def _cipher_score(bits):
    if bits == 0:
        return 0
    if bits < 128:
        return 20
    if bits < 256:
        return 80
    return 100


def _grade(score):
    for limit, g in ((80, "A"), (65, "B"), (50, "C"), (35, "D"), (20, "E")):
        if score >= limit:
            return g
    return "F"


_ORDER = ["A+", "A", "A-", "B", "C", "D", "E", "F", "M", "T"]


def _cap(cur, cap):
    if cap in ("T", "M"):
        return cap if cur not in ("T",) else cur
    return cap if _ORDER.index(cap) > _ORDER.index(cur) else cur


def rate(sc, out):
    o = out
    o.header("Rating (experimental)")
    o.write(" Rating specs (not complete)  SSL Labs's 'SSL Server Rating Guide' (version 2009r)")
    o.write(" Specification documentation  https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide")
    protos = [k for k in PROTO_SCORE if sc.protos.get(k)]
    if not protos:
        return
    reasons = []
    # protocol score
    best = max(PROTO_SCORE[k] for k in protos)
    worst = min(PROTO_SCORE[k] for k in protos)
    pscore = (best + worst) / 2
    # key exchange
    kx_bits = []
    for alg, bits in sc.results.get("cert_keysizes", []):
        if alg == "RSA":
            kx_bits.append(bits)
        elif alg in ("EC", "Ed25519", "Ed448"):
            kx_bits.append(_ec_to_rsa(bits))
    for info in sc.kxinfo.values():
        if info.get("type") == "DH":
            kx_bits.append(info["bits"])
        elif info.get("type") == "ECDH" and info.get("bits"):
            kx_bits.append(_ec_to_rsa(info["bits"]))
        elif info.get("type") == "RSA":
            kx_bits.append(info["bits"])
    kscore = _kx_bits_score(min(kx_bits)) if kx_bits else 90
    # cipher strength
    offered = sc.all_offered()
    bits = [c.bits for c in offered] or [128]
    cscore = (_cipher_score(max(bits)) + _cipher_score(min(bits))) / 2
    total = round(pscore * 0.3 + kscore * 0.3 + cscore * 0.4)
    grade = _grade(total)

    v = sc.results.get("vulns", {})
    cats = {C.category(c) for c in offered}
    # caps
    if sc.protos.get("ssl2"):
        grade = _cap(grade, "F"); reasons.append("Grade capped to F. SSLv2 is offered")
    if any(v.get(x) in ("HIGH", "CRITICAL") for x in ("heartbleed", "CCS", "ROBOT")):
        grade = _cap(grade, "F"); reasons.append("Grade capped to F. Vulnerable to Heartbleed/CCS/ROBOT")
    if "export" in cats:
        grade = _cap(grade, "F"); reasons.append("Grade capped to F. Export ciphers offered")
    if "null" in cats or "anull" in cats:
        grade = _cap(grade, "F"); reasons.append("Grade capped to F. NULL/anonymous ciphers offered")
    dh = [i["bits"] for i in sc.kxinfo.values() if i.get("type") == "DH"]
    if dh and min(dh) < 1024:
        grade = _cap(grade, "F"); reasons.append("Grade capped to F. DH params < 1024 bits")
    elif dh and min(dh) < 2048:
        grade = _cap(grade, "B"); reasons.append("Grade capped to B. DH params < 2048 bits")
    if sc.protos.get("ssl3"):
        grade = _cap(grade, "B"); reasons.append("Grade capped to B. SSLv3 is offered")
    if v.get("POODLE_SSL") == "HIGH":
        grade = _cap(grade, "C"); reasons.append("Grade capped to C. Vulnerable to POODLE")
    if any(c.enc == "RC4" for c in offered):
        rc4cap = "B" if not (sc.protos.get("tls1_1") or sc.protos.get("tls1_2")) else "C"
        grade = _cap(grade, rc4cap)
        reasons.append(f"Grade capped to {rc4cap}. RC4 is offered")
    if not sc.protos.get("tls1_2") and not sc.protos.get("tls1_3"):
        grade = _cap(grade, "C"); reasons.append("Grade capped to C. TLS 1.2 or 1.3 not offered")
    if v.get("CRIME_TLS") == "HIGH":
        grade = _cap(grade, "C"); reasons.append("Grade capped to C. Vulnerable to CRIME")
    if v.get("secure_renego") == "HIGH":
        grade = _cap(grade, "C"); reasons.append("Grade capped to C. Secure renegotiation not supported")
    if "3des" in cats and (sc.protos.get("tls1_1") or sc.protos.get("tls1_2") or sc.protos.get("tls1_3")):
        grade = _cap(grade, "C"); reasons.append("Grade capped to C. 64 bit block ciphers (3DES/IDEA) offered with TLS 1.1+")
    if sc.protos.get("tls1") or sc.protos.get("tls1_1"):
        grade = _cap(grade, "B"); reasons.append("Grade capped to B. TLS 1.1 offered" if sc.protos.get("tls1_1")
                                                 and not sc.protos.get("tls1") else
                                                 "Grade capped to B. TLS 1.0 offered")
    if not sc.results.get("fs", True):
        grade = _cap(grade, "B"); reasons.append("Grade capped to B. Forward Secrecy not supported")
    if not any(c.aead for c in offered):
        grade = _cap(grade, "B"); reasons.append("Grade capped to B. No AEAD ciphers offered")
    for alg, b in sc.results.get("cert_keysizes", []):
        if alg == "RSA" and b < 2048:
            kcap = "B" if b >= 1024 else "F"
            grade = _cap(grade, kcap)
            reasons.append(f"Grade capped to {kcap}. RSA key size {b} bits")
    if sc.results.get("cert_expired"):
        grade = _cap(grade, "T"); reasons.append("Grade capped to T. Certificate expired")
    if sc.trust_ok is False:
        grade = _cap(grade, "T"); reasons.append("Grade capped to T. Issues with the chain of trust")
    if sc.name_ok is False:
        grade = _cap(grade, "M"); reasons.append("Grade capped to M. Domain name mismatch")
    # A- / A+
    if grade == "A":
        if v.get("fallback_SCSV") == "MEDIUM":
            grade = "A-"; reasons.append("Grade capped to A-. TLS_FALLBACK_SCSV not supported")
        elif sc.hsts_age is not None and sc.hsts_age >= 15552000:
            grade = "A+"
        elif sc.service == "HTTP" and (sc.hsts_age or 0) < 15552000:
            reasons.append("Grade A+ not reached: HSTS max-age missing or < 180 days")

    o.write()
    o.result("Protocol Support (weighted)", f"{pscore:.0f} ({pscore * 0.3:.0f})", "INFO", "protocol_support_score")
    o.result("Key Exchange     (weighted)", f"{kscore:.0f} ({kscore * 0.3:.0f})", "INFO", "key_exchange_score")
    o.result("Cipher Strength  (weighted)", f"{cscore:.0f} ({cscore * 0.4:.0f})", "INFO", "cipher_strength_score")
    o.result("Final Score", str(total), "INFO", "final_score")
    sev = "OK" if grade.startswith("A") else ("MEDIUM" if grade in ("B", "C") else "CRITICAL")
    o.result("Overall Grade", grade, sev, "overall_grade")
    seen = set()
    for r in reasons:
        if r in seen:
            continue
        seen.add(r)
        o.cont(r, "INFO")
        o.add("grade_cap_reason", "INFO", r)
    return grade
