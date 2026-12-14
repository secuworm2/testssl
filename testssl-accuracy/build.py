"""Build from the known Windows testssl.py 1.0.0 distribution without repackaging its dependencies."""
import argparse
from array import array
import hashlib
import marshal
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib


ORIGINAL_SHA256 = "ddc8710cf9c3e0f9f34ace14237c77cd332f2158a75f65181296443b3a800728"
COOKIE = struct.Struct("!8sIIII64s")
ENTRY = struct.Struct("!IIIIBc")
SOURCE = Path(__file__).resolve().parent


def build(original, destination, javac):
    raw = original.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ORIGINAL_SHA256 or sys.version_info[:2] != (3, 15):
        raise ValueError("This build requires the original testssl.exe 1.0.0 and Python 3.15.")
    magic, size, toc_offset, toc_size, version, library = COOKIE.unpack(raw[-COOKIE.size:])
    start = len(raw) - size
    end = start + toc_offset + toc_size
    if magic != b"MEI\x0c\x0b\x0a\x0b\x0e" or end != len(raw) - COOKIE.size or version != 315:
        raise ValueError("Unexpected PyInstaller archive format")

    code = compile((SOURCE / "testssl_accuracy.py").read_bytes(), "testssl_accuracy.py", "exec")
    launcher = marshal.dumps(code)
    with tempfile.TemporaryDirectory() as temp:
        subprocess.run([javac, "--release", "8", "-Xlint:-options", "-d", temp,
                        str(SOURCE / "Tls12Check.java")], check=True)
        helper = (Path(temp) / "Tls12Check.class").read_bytes()

    payload = bytearray()
    toc = bytearray()

    def append(name, kind, compressed, unpacked_size, data):
        length = (ENTRY.size + len(name) + 1 + 15) // 16 * 16
        toc.extend(ENTRY.pack(length, len(payload), len(data), unpacked_size, compressed, kind))
        toc.extend(name.ljust(length - ENTRY.size, b"\0"))
        payload.extend(data)

    cursor = start + toc_offset
    while cursor < end:
        length, offset, packed, unpacked, compressed, kind = ENTRY.unpack_from(raw, cursor)
        name = raw[cursor + ENTRY.size:cursor + length].rstrip(b"\0")
        data = raw[start + offset:start + offset + packed]
        if kind == b"s" and name == b"testssl":
            data, unpacked, compressed = zlib.compress(launcher, 9), len(launcher), 1
        append(name, kind, compressed, unpacked, data)
        cursor += length
    append(b"Tls12Check.class", b"x", 1, len(helper), zlib.compress(helper, 9))
    footer = COOKIE.pack(magic, len(payload) + len(toc) + COOKIE.size,
                         len(payload), len(toc), version, library)
    image = bytearray(raw[:start]) + payload + toc + footer
    # PE optional-header CheckSum covers the executable including the appended archive.
    pe_header = struct.unpack_from("<I", image, 0x3c)[0]
    checksum_offset = pe_header + 24 + 64
    struct.pack_into("<I", image, checksum_offset, 0)
    words = array("H", image + bytes(len(image) % 2))
    if sys.byteorder != "little":
        words.byteswap()
    total = sum(words)
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    struct.pack_into("<I", image, checksum_offset, total + len(image))
    with destination.open("xb") as out:
        out.write(image)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--javac", default="javac")
    args = parser.parse_args()
    build(args.original, args.destination, args.javac)
