"""Generate the executable PBKDF2 and scrypt vectors and check them against a model of RFC 7914."""

import argparse
import hashlib
import hmac
from pathlib import Path
import struct


HERE = Path(__file__).resolve().parent
LIMIT = (2**32 - 1) * 32


def octets(text):
    return bytes.fromhex(text)


# RFC 7914, section 8: one call of Salsa20/8.
SALSA = (
    octets("7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1d"
           "ee24f319df9b3d8514121e4b5ac5aa3276021d2909c74829edebc68db8b8c25e"),
    octets("a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29"
           "b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81"),
)
# Sections 9 and 10 have the same input, with r = 1, and section 10 has N = 16.
BLOCK = octets("f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad"
               "89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7"
               "894991447213bb226c25b54da86370fbcd984380374666bb8ffcb5bf40c254b0"
               "67d27c51ce4ad5fed829c90b505a571b7f4d1cad6a523cda770e67bceaaf7e89")
BLOCK_MIX = octets("a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29"
                   "b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81"
                   "20edc975323881a80540f64c162dcd3c21077cfe5f8d5fe2b1a4168f953678b7"
                   "7d3b3d803b60e4ab920996e59b4d53b65d2a225877d5edf5842cb9f14eefe425")
RO_MIX = octets("79ccc193629debca047f0b70604bf6b62ce3dd4a9626e355fafc6198e6ea2b46"
                "d58413673b99b029d665c357601fb426a0b2f4bba200ee9f0a43d19b571a9c71"
                "ef1142e65d5a266fddca832ce59faa7cac0b9cf1be2bffca300d01ee387619c4"
                "ae12fd4438f203a0e4e1c47ec314861f4e9087cb33396a6873e8f9d2539a4b8e")
# Section 11: password, salt, rounds and derived key.
PBKDF2 = (
    (b"passwd", b"salt", 1,
     octets("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")),
    (b"Password", b"NaCl", 80000,
     octets("4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
            "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d")),
)
# Section 12: password, salt, N, r, p and derived key. The fourth case needs 1 GiB and is left out.
SCRYPT = (
    (b"", b"", 16, 1, 1,
     octets("77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
            "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")),
    (b"password", b"NaCl", 1024, 8, 16,
     octets("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
            "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")),
    (b"pleaseletmein", b"SodiumChloride", 16384, 8, 1,
     octets("7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
            "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887")),
)
# Output lengths around the ends of blocks, and round counts.
SIZES = (0, 1, 31, 32, 33, 63, 64, 65, 100)
ROUNDS = (1, 2, 3, 7)
# N, r, p and the output length of more scrypt cases.
SHAPES = ((2, 1, 1, 16), (2, 2, 3, 32), (4, 3, 2, 33), (64, 5, 1, 100), (32, 4, 3, 1), (16, 1, 2, 0))


def pattern(size):
    return bytes((i * 37 + 11) % 256 for i in range(size))


def xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def pbkdf2(password, salt, rounds, size):
    """RFC 8018, section 5.2."""
    if rounds < 1 or size > LIMIT:
        raise ValueError("The parameters are not allowed.")
    out = b""
    for number in range(1, -(-size // 32) + 1):
        u = total = hmac.new(password, salt + struct.pack(">I", number), hashlib.sha256).digest()
        for _ in range(rounds - 1):
            u = hmac.new(password, u, hashlib.sha256).digest()
            total = xor(total, u)
        out += total
    return out[:size]


def salsa20_8(data):
    """Section 3, with its thirty-two lines as (target, source, source, rotation)."""
    lines = (
        (4, 0, 12, 7), (8, 4, 0, 9), (12, 8, 4, 13), (0, 12, 8, 18),
        (9, 5, 1, 7), (13, 9, 5, 9), (1, 13, 9, 13), (5, 1, 13, 18),
        (14, 10, 6, 7), (2, 14, 10, 9), (6, 2, 14, 13), (10, 6, 2, 18),
        (3, 15, 11, 7), (7, 3, 15, 9), (11, 7, 3, 13), (15, 11, 7, 18),
        (1, 0, 3, 7), (2, 1, 0, 9), (3, 2, 1, 13), (0, 3, 2, 18),
        (6, 5, 4, 7), (7, 6, 5, 9), (4, 7, 6, 13), (5, 4, 7, 18),
        (11, 10, 9, 7), (8, 11, 10, 9), (9, 8, 11, 13), (10, 9, 8, 18),
        (12, 15, 14, 7), (13, 12, 15, 9), (14, 13, 12, 13), (15, 14, 13, 18),
    )
    start = struct.unpack("<16I", data)
    x = list(start)
    for _ in range(4):
        for target, one, other, count in lines:
            total = (x[one] + x[other]) % 2**32
            x[target] ^= (total << count | total >> (32 - count)) % 2**32
    return struct.pack("<16I", *((a + b) % 2**32 for a, b in zip(x, start, strict=True)))


def block_mix(block):
    """Section 4."""
    parts = [block[i:i + 64] for i in range(0, len(block), 64)]
    x, y = parts[-1], []
    for part in parts:
        x = salsa20_8(xor(x, part))
        y.append(x)
    return b"".join(y[::2] + y[1::2])


def ro_mix(block, n):
    """Section 5."""
    x, table = block, []
    for _ in range(n):
        table.append(x)
        x = block_mix(x)
    for _ in range(n):
        x = block_mix(xor(x, table[int.from_bytes(x[-64:], "little") % n]))
    return x


def scrypt(password, salt, n, r, p, size):
    """Section 6."""
    width = 128 * r
    data = pbkdf2(password, salt, 1, p * width)
    mixed = b"".join(ro_mix(data[i:i + width], n) for i in range(0, p * width, width))
    return pbkdf2(password, mixed, 1, size)


def library(password, salt, n, r, p, size):
    """Python's scrypt. It refuses an output of no bytes."""
    if size == 0:
        return b""
    return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, dklen=size, maxmem=2**28)


def literal(data, indent=0):
    """An array of bytes, wrapped at sixteen a line."""
    return array([f"{byte:#04x}" for byte in data], 16, indent)


def words(data, indent=0):
    """The same bytes as an array of little-endian words, wrapped at eight a line."""
    return array([f"{word:#010x}" for word in struct.unpack(f"<{len(data) // 4}I", data)], 8, indent)


def array(items, width, indent):
    rows = [", ".join(items[i:i + width]) for i in range(0, len(items), width)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


def vectors():
    lines = ["//! Generated by scrypt/tests/reference.py. Cases 1–9 live in main.rt.", "",
             "use super::{check_pbkdf2, check_scrypt};", "",
             "/// The key of the first case in RFC 7914, section 12.",
             f"pub(super) const FIRST: [u8; 64] = {literal(SCRYPT[0][5])};", ""]
    for note, name, data in (
        ("The input of Salsa20/8 in RFC 7914, section 8.", "SALSA_IN", SALSA[0]),
        ("Its output.", "SALSA_OUT", SALSA[1]),
        ("The input of sections 9 and 10, with r = 1.", "BLOCK", BLOCK),
        ("The output of scryptBlockMix in section 9.", "BLOCK_MIX", BLOCK_MIX),
        ("The output of scryptROMix in section 10, with N = 16.", "RO_MIX", RO_MIX),
        ("An input of scryptBlockMix with r = 3.", "WIDE", pattern(384)),
        ("Its output.", "WIDE_MIX", block_mix(pattern(384))),
    ):
        lines.extend((f"/// {note}",
                      f"pub(super) const {name}: [u32; {len(data) // 4}] = {words(data)};", ""))
    lines.append("pub(super) fn run() -> u8 {")
    index = 9

    def case(note, function, *values):
        nonlocal index
        index += 1
        lines.extend((f"    // {note}", f"    if !{function}(", *(f"        {value}," for value in values),
                      f"    ) {{ return {index}; }}"))

    def derived(password, salt, rounds, key, note):
        case(note, "check_pbkdf2", f"&{literal(password, 8)}", f"&{literal(salt, 8)}", rounds,
             f"&{literal(key, 8)}")

    def stretched(password, salt, n, r, p, key, note):
        case(note, "check_scrypt", f"&{literal(password, 8)}", f"&{literal(salt, 8)}", f"{n}, {r}, {p}",
             f"&{literal(key, 8)}")

    for password, salt, rounds, key in PBKDF2:
        derived(password, salt, rounds, key, f"RFC 7914, section 11, c = {rounds}.")
    for size in SIZES:
        for rounds in ROUNDS:
            password, salt = pattern(size), pattern(size % 7)
            derived(password, salt, rounds, pbkdf2(password, salt, rounds, size),
                    f"{size} bytes of output, c = {rounds}.")
    for password, salt, n, r, p, key in SCRYPT[:2]:
        stretched(password, salt, n, r, p, key, f"RFC 7914, section 12, N = {n}.")
    for n, r, p, size in SHAPES:
        password, salt = pattern(70), pattern(13)
        stretched(password, salt, n, r, p, scrypt(password, salt, n, r, p, size),
                  f"N = {n}, r = {r}, p = {p}, {size} bytes of output.")
    if index > 255:
        raise ValueError("A process exit code holds at most 255 cases.")
    return "\n".join([*lines, "    0", "}", ""])


def survey():
    """The published values against the model, and the model against Python's own functions."""
    def same(left, right, what):
        if left != right:
            raise ValueError(f"The model differs: {what}.")

    same(salsa20_8(SALSA[0]), SALSA[1], "section 8")
    same(block_mix(BLOCK), BLOCK_MIX, "section 9")
    same(ro_mix(BLOCK, 16), RO_MIX, "section 10")
    for password, salt, rounds, key in PBKDF2:
        same(hashlib.pbkdf2_hmac("sha256", password, salt, rounds, len(key)), key, "section 11, hashlib")
        same(pbkdf2(password, salt, rounds, len(key)), key, "section 11")
    for password, salt, n, r, p, key in SCRYPT:
        same(library(password, salt, n, r, p, len(key)), key, "section 12, hashlib")
    password, salt, n, r, p, key = SCRYPT[0]
    same(scrypt(password, salt, n, r, p, len(key)), key, "section 12")
    # The input of sections 8 to 10 is the one that the first case of section 12 meets.
    same(pbkdf2(password, salt, 1, 128), BLOCK, "section 10 as a step of section 12")
    same(xor(BLOCK[64:], BLOCK[:64]), SALSA[0], "section 8 as a step of section 9")
    for size in SIZES[1:]:
        for rounds in ROUNDS:
            password, salt = pattern(size), pattern(size % 7)
            same(pbkdf2(password, salt, rounds, size),
                 hashlib.pbkdf2_hmac("sha256", password, salt, rounds, size), f"PBKDF2, {size} bytes")
    for n, r, p, size in SHAPES:
        password, salt = pattern(70), pattern(13)
        same(scrypt(password, salt, n, r, p, size), library(password, salt, n, r, p, size),
             f"scrypt, N = {n}, r = {r}, p = {p}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    if cli.parse_args().emit:
        print(vectors(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale scrypt vectors. Review the output of --emit")
    survey()
    print(f"Checked sections 8 to 12 of RFC 7914 without the 1 GiB case, {len(SIZES) * len(ROUNDS)} more "
          f"keys of PBKDF2 and {len(SHAPES)} more of scrypt against a model and Python's hashlib.")


if __name__ == "__main__":
    main()
