"""Minimal X.509 DER parser (no external dependencies)."""
import datetime
import hashlib
import ipaddress

OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O",
    "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "2.5.4.15": "businessCategory",
    "1.2.840.113549.1.9.1": "emailAddress", "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionC",
    "2.5.4.9": "street", "2.5.4.17": "postalCode", "0.9.2342.19200300.100.1.25": "DC",
}
SIG_ALGS = {
    "1.2.840.113549.1.1.2": "MD2 with RSA", "1.2.840.113549.1.1.4": "MD5 with RSA",
    "1.2.840.113549.1.1.5": "SHA1 with RSA", "1.2.840.113549.1.1.11": "SHA256 with RSA",
    "1.2.840.113549.1.1.12": "SHA384 with RSA", "1.2.840.113549.1.1.13": "SHA512 with RSA",
    "1.2.840.113549.1.1.14": "SHA224 with RSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ECDSA with SHA1", "1.2.840.10045.4.3.1": "ECDSA with SHA224",
    "1.2.840.10045.4.3.2": "ECDSA with SHA256", "1.2.840.10045.4.3.3": "ECDSA with SHA384",
    "1.2.840.10045.4.3.4": "ECDSA with SHA512", "1.2.840.10040.4.3": "DSA with SHA1",
    "2.16.840.1.101.3.4.3.2": "DSA with SHA256", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
}
KEY_ALGS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10046.2.1": "DH",
}
CURVES = {
    "1.2.840.10045.3.1.7": ("P-256", 256), "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521), "1.3.132.0.10": ("secp256k1", 256),
    "1.2.840.10045.3.1.1": ("P-192", 192), "1.3.132.0.33": ("P-224", 224),
    "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 256), "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 384),
    "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 512),
}
EKU = {
    "1.3.6.1.5.5.7.3.1": "TLS Web Server Authentication", "1.3.6.1.5.5.7.3.2": "TLS Web Client Authentication",
    "1.3.6.1.5.5.7.3.3": "Code Signing", "1.3.6.1.5.5.7.3.4": "E-mail Protection",
    "1.3.6.1.5.5.7.3.8": "Time Stamping", "1.3.6.1.5.5.7.3.9": "OCSP Signing",
    "2.5.29.37.0": "Any Extended Key Usage",
}
KEY_USAGE = ["Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment",
             "Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only"]


class DERError(Exception):
    pass


def read_tlv(data, pos):
    if pos + 2 > len(data):
        raise DERError("truncated")
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + ln > len(data):
        raise DERError("length overflow")
    return tag, data[pos:pos + ln], pos + ln


def children(data):
    pos = 0
    out = []
    while pos < len(data):
        tag, val, pos = read_tlv(data, pos)
        out.append((tag, val))
    return out


def decode_oid(b):
    if not b:
        return ""
    first = b[0]
    parts = [str(first // 40) if first < 80 else "2", str(first % 40 if first < 80 else first - 80)]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(val))
            val = 0
    return ".".join(parts)


def decode_str(tag, val):
    if tag == 0x1E:  # BMPString
        return val.decode("utf-16-be", "replace")
    if tag == 0x1C:
        return val.decode("utf-32-be", "replace")
    return val.decode("utf-8", "replace")


def decode_time(tag, val):
    s = val.decode("ascii", "replace").rstrip("Z")
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSS
            yy = int(s[0:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime.datetime(year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]),
                                     int(s[10:12]) if len(s) >= 12 else 0, tzinfo=datetime.timezone.utc)
        return datetime.datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]),
                                 int(s[12:14]) if len(s) >= 14 else 0, tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def parse_name(data):
    rdns = []
    for _tag, rdnset in children(data):
        for _t2, atv in children(rdnset):
            kids = children(atv)
            if len(kids) >= 2:
                oid = decode_oid(kids[0][1])
                rdns.append((OID_NAMES.get(oid, oid), decode_str(kids[1][0], kids[1][1])))
    return rdns


def name_str(rdns):
    return ", ".join(f"{k}={v}" for k, v in rdns)


def _find_tagged(data, wanted_tag, out, depth=0):
    """Recursively collect primitive values with given tag."""
    if depth > 12:
        return
    try:
        for tag, val in children(data):
            if tag == wanted_tag:
                out.append(val)
            elif tag & 0x20:
                _find_tagged(val, wanted_tag, out, depth + 1)
    except DERError:
        pass


class Certificate:
    def __init__(self, der):
        self.der = der
        self.subject = []
        self.issuer = []
        self.not_before = None
        self.not_after = None
        self.serial = 0
        self.serial_bytes = b""
        self.version = 1
        self.sig_alg = "?"
        self.sig_alg_oid = ""
        self.key_alg = "?"
        self.key_bits = 0
        self.key_curve = ""
        self.rsa_n = None
        self.rsa_e = None
        self.san_dns = []
        self.san_ip = []
        self.basic_ca = False
        self.key_usage = []
        self.ext_key_usage = []
        self.crl_urls = []
        self.ocsp_urls = []
        self.ca_issuers = []
        self.policies = []
        self.has_sct = False
        self.must_staple = False
        self.extensions = []
        self._parse()

    def _parse(self):
        _t, cert, _ = read_tlv(self.der, 0)
        parts = children(cert)
        tbs = parts[0][1]
        sigalg = children(parts[1][1])
        self.sig_alg_oid = decode_oid(sigalg[0][1])
        self.sig_alg = SIG_ALGS.get(self.sig_alg_oid, self.sig_alg_oid)
        f = children(tbs)
        i = 0
        if f[0][0] == 0xA0:
            self.version = children(f[0][1])[0][1][0] + 1
            i = 1
        self.serial_bytes = f[i][1]
        self.serial = int.from_bytes(self.serial_bytes, "big")
        i += 2  # serial, signature alg
        self.issuer = parse_name(f[i][1])
        validity = children(f[i + 1][1])
        self.not_before = decode_time(*validity[0])
        self.not_after = decode_time(*validity[1])
        self.subject = parse_name(f[i + 2][1])
        self._parse_spki(f[i + 3][1])
        for tag, val in f[i + 4:]:
            if tag == 0xA3:
                self._parse_exts(children(val)[0][1])

    def _parse_spki(self, spki):
        kids = children(spki)
        alg = children(kids[0][1])
        oid = decode_oid(alg[0][1])
        self.key_alg = KEY_ALGS.get(oid, oid)
        bits = kids[1][1][1:]
        if self.key_alg in ("RSA", "RSASSA-PSS"):
            rsa = children(children(bits)[0][1])
            self.rsa_n = int.from_bytes(rsa[0][1], "big")
            self.rsa_e = int.from_bytes(rsa[1][1], "big")
            self.key_bits = self.rsa_n.bit_length()
        elif self.key_alg == "EC":
            if len(alg) > 1 and alg[1][0] == 0x06:
                cname, cbits = CURVES.get(decode_oid(alg[1][1]), (decode_oid(alg[1][1]), 0))
                self.key_curve, self.key_bits = cname, cbits
            if not self.key_bits:
                self.key_bits = (len(bits) - 1) * 4
        elif self.key_alg == "Ed25519":
            self.key_bits = 253
        elif self.key_alg == "Ed448":
            self.key_bits = 456
        elif self.key_alg == "DSA":
            try:
                params = children(alg[1][1])
                self.key_bits = int.from_bytes(params[0][1], "big").bit_length()
            except (DERError, IndexError):
                pass

    def _parse_exts(self, data):
        for _t, ext in children(data):
            kids = children(ext)
            oid = decode_oid(kids[0][1])
            val = kids[-1][1]
            self.extensions.append(oid)
            try:
                self._parse_ext(oid, val)
            except (DERError, IndexError):
                pass

    def _parse_ext(self, oid, val):
        if oid == "2.5.29.17":
            for tag, v in children(children(val)[0][1]):
                if tag == 0x82:
                    self.san_dns.append(v.decode("ascii", "replace"))
                elif tag == 0x87:
                    try:
                        self.san_ip.append(str(ipaddress.ip_address(v)))
                    except ValueError:
                        pass
        elif oid == "2.5.29.19":
            for tag, v in children(children(val)[0][1]):
                if tag == 0x01:
                    self.basic_ca = v != b"\x00"
        elif oid == "2.5.29.15":
            bs = children(val)[0][1]
            unused, bits = bs[0], bs[1:]
            num = int.from_bytes(bits, "big") if bits else 0
            nbits = len(bits) * 8
            for idx, name in enumerate(KEY_USAGE):
                if idx < nbits and num & (1 << (nbits - 1 - idx)):
                    self.key_usage.append(name)
        elif oid == "2.5.29.37":
            for _tag, v in children(children(val)[0][1]):
                o = decode_oid(v)
                self.ext_key_usage.append(EKU.get(o, o))
        elif oid == "2.5.29.31":
            urls = []
            _find_tagged(val, 0x86, urls)
            self.crl_urls = [u.decode("ascii", "replace") for u in urls]
        elif oid == "1.3.6.1.5.5.7.1.1":
            for _tag, ad in children(children(val)[0][1]):
                k = children(ad)
                method = decode_oid(k[0][1])
                if k[1][0] == 0x86:
                    url = k[1][1].decode("ascii", "replace")
                    if method == "1.3.6.1.5.5.7.48.1":
                        self.ocsp_urls.append(url)
                    elif method == "1.3.6.1.5.5.7.48.2":
                        self.ca_issuers.append(url)
        elif oid == "2.5.29.32":
            for _tag, pi in children(children(val)[0][1]):
                self.policies.append(decode_oid(children(pi)[0][1]))
        elif oid == "1.3.6.1.4.1.11129.2.4.2":
            self.has_sct = True
        elif oid == "1.3.6.1.5.5.7.1.24":
            self.must_staple = b"\x02\x01\x05" in val

    # ---- helpers
    def get(self, rdns, key):
        return [v for k, v in rdns if k == key]

    @property
    def cn(self):
        v = self.get(self.subject, "CN")
        return v[0] if v else ""

    @property
    def issuer_cn(self):
        v = self.get(self.issuer, "CN")
        return v[0] if v else name_str(self.issuer)

    @property
    def issuer_o(self):
        v = self.get(self.issuer, "O")
        return v[0] if v else ""

    @property
    def issuer_c(self):
        v = self.get(self.issuer, "C")
        return v[0] if v else ""

    @property
    def self_signed(self):
        return self.subject == self.issuer

    def fingerprint(self, algo="sha256"):
        return hashlib.new(algo, self.der).hexdigest().upper()

    @property
    def is_ev(self):
        return "2.23.140.1.1" in self.policies

    @property
    def validation_type(self):
        if "2.23.140.1.1" in self.policies:
            return "EV"
        if "2.23.140.1.2.2" in self.policies:
            return "OV"
        if "2.23.140.1.2.3" in self.policies:
            return "IV"
        if "2.23.140.1.2.1" in self.policies:
            return "DV"
        return ""

    def matches_host(self, host):
        host = host.lower().rstrip(".")
        names = [n.lower() for n in self.san_dns] or ([self.cn.lower()] if self.cn else [])
        try:
            ipaddress.ip_address(host)
            return host in self.san_ip
        except ValueError:
            pass
        for n in names:
            if n == host:
                return True
            if n.startswith("*.") and "." in host:
                if host.split(".", 1)[1] == n[2:] and host.split(".", 1)[0]:
                    return True
        return False

    def key_str(self):
        if self.key_alg == "RSA":
            return f"RSA {self.key_bits} bits (exponent is {self.rsa_e})"
        if self.key_alg == "EC":
            return f"EC {self.key_bits} bits (curve {self.key_curve})"
        return f"{self.key_alg} {self.key_bits} bits"


def parse(der):
    try:
        return Certificate(der)
    except (DERError, IndexError, ValueError):
        return None
