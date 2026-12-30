"""Generate the executable BLAKE2b vectors and check them against hashlib and a model of RFC 7693."""

import argparse
import hashlib
import re
from pathlib import Path


HERE = Path(__file__).resolve().parent
MASK = 0xFFFFFFFFFFFFFFFF
ABC = b"abc"
KEY = bytes(range(64))
# RFC 7693, appendix A: BLAKE2b-512 of "abc".
PUBLISHED_ABC = (
    "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
    "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
)
# RFC 7693, appendix E: the hash of all the digests that the self-test computes.
PUBLISHED_SELF_TEST = "c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475"


def pattern(size):
    return bytes((i * 37 + 11) % 256 for i in range(size))


# The lengths around the ends of blocks, each without a key and with one.
SIZES = (0, 1, 127, 128, 129, 255, 256, 257)
# A message, a key and a digest length each.
WHOLE = (
    (ABC, b"", 64),
    *((pattern(size), key, 64) for size in SIZES for key in (b"", KEY)),
    (pattern(600), b"", 64),
    (b"\xff" * 128, b"\xff" * 64, 64),
    (ABC, b"\x00", 64),
    (ABC, KEY[:63], 64),
    (ABC, b"", 1),
    (ABC, b"", 32),
    (ABC, KEY, 16),
    (pattern(129), KEY[:20], 20),
    (pattern(128), KEY[:32], 48),
    (pattern(128), b"", 63),
)
# A message cut in two at an offset. Each piece is fed by its own call.
SPLITS = (
    (b"", b"", 0),
    (b"", KEY, 0),
    (ABC, b"", 1),
    (ABC, KEY, 3),
    (pattern(128), b"", 128),
    (pattern(128), KEY, 0),
    (pattern(129), b"", 128),
    (pattern(256), b"", 127),
    (pattern(256), KEY, 128),
    (pattern(256), KEY, 129),
    (pattern(257), b"", 1),
    (pattern(257), KEY, 256),
    (pattern(400), KEY, 273),
)


def primes(count):
    found = []
    candidate = 2
    while len(found) < count:
        if all(candidate % p for p in found):
            found.append(candidate)
        candidate += 1
    return found


def root_bits(prime):
    """The first 64 bits of the fractional part of a prime's square root (section 2.6)."""
    target = prime << 128
    low, high = 0, target
    while low < high:
        middle = (low + high + 1) // 2
        if middle * middle <= target:
            low = middle
        else:
            high = middle - 1
    return low & MASK


IV = [root_bits(p) for p in primes(8)]

# Section 2.7, typed from the RFC's table.
SIGMA = [[int(entry) for entry in row.split()] for row in """
 0  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15
14 10  4  8  9 15 13  6  1 12  0  2 11  7  5  3
11  8 12  0  5  2 15 13 10 14  3  6  7  1  9  4
 7  9  3  1 13 12 11 14  2  6  5 10  4  0 15  8
 9  0  5  7  2  4 10 15 14  1 11 12  6  8  3 13
 2 12  6 10  0 11  8  3  4 13  7  5 15 14  1  9
12  5  1 15 14 13  4 10  0  7  6  3  9  2  8 11
13 11  7 14 12  1  3  9  5  0 15  4  8  6  2 10
 6 15 14  9 11  3  0  8 12  2 13  7  1  4 10  5
10  2  8  4  7  6  1  5 15 11  9 14  3 12 13  0
""".strip().splitlines()]


def rotr(x, n):
    return (x >> n | x << (64 - n)) & MASK


def mix(v, a, b, c, d, x, y):
    """Section 3.1, the function G."""
    v[a] = (v[a] + v[b] + x) & MASK
    v[d] = rotr(v[d] ^ v[a], 32)
    v[c] = (v[c] + v[d]) & MASK
    v[b] = rotr(v[b] ^ v[c], 24)
    v[a] = (v[a] + v[b] + y) & MASK
    v[d] = rotr(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & MASK
    v[b] = rotr(v[b] ^ v[c], 63)


def compress(h, block, t, final):
    """Section 3.2, the function F."""
    m = [int.from_bytes(block[i:i + 8], "little") for i in range(0, 128, 8)]
    v = h + IV
    v[12] ^= t & MASK
    v[13] ^= t >> 64
    if final:
        v[14] ^= MASK
    for i in range(12):
        s = SIGMA[i % 10]
        mix(v, 0, 4, 8, 12, m[s[0]], m[s[1]])
        mix(v, 1, 5, 9, 13, m[s[2]], m[s[3]])
        mix(v, 2, 6, 10, 14, m[s[4]], m[s[5]])
        mix(v, 3, 7, 11, 15, m[s[6]], m[s[7]])
        mix(v, 0, 5, 10, 15, m[s[8]], m[s[9]])
        mix(v, 1, 6, 11, 12, m[s[10]], m[s[11]])
        mix(v, 2, 7, 8, 13, m[s[12]], m[s[13]])
        mix(v, 3, 4, 9, 14, m[s[14]], m[s[15]])
    return [h[i] ^ v[i] ^ v[i + 8] for i in range(8)]


def model(message, key, size):
    """Section 3.3."""
    data = (key.ljust(128, b"\0") if key else b"") + message
    blocks = [data[i:i + 128].ljust(128, b"\0") for i in range(0, len(data), 128)] or [bytes(128)]
    h = list(IV)
    h[0] ^= 0x01010000 ^ len(key) << 8 ^ size
    for i, block in enumerate(blocks[:-1]):
        h = compress(h, block, (i + 1) * 128, False)
    h = compress(h, blocks[-1], len(data), True)
    return b"".join(word.to_bytes(8, "little") for word in h)[:size]


def digest(message, key=b"", size=64):
    value = hashlib.blake2b(message, key=key, digest_size=size).digest()
    if model(message, key, size) != value:
        raise ValueError(f"The model and hashlib disagree on {len(message)} bytes.")
    return value


def self_test():
    """Appendix E, for BLAKE2b."""
    def sequence(size):
        a, b, out = 0xDEAD4BAD * size & 0xFFFFFFFF, 1, bytearray()
        for _ in range(size):
            a, b = b, (a + b) & 0xFFFFFFFF
            out.append(b >> 24)
        return bytes(out)

    seen = b""
    for size in (20, 32, 48, 64):
        for length in (0, 3, 128, 129, 255, 1024):
            seen += digest(sequence(length), b"", size)
            seen += digest(sequence(length), sequence(size), size)
    return digest(seen, b"", 32)


def literal(data, indent):
    """An array literal, wrapped at sixteen bytes a line."""
    rows = [", ".join(f"{byte:#04x}" for byte in data[i:i + 16]) for i in range(0, len(data), 16)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


FIXED = 6


def vectors():
    lines = [f"//! Generated by blake2b/tests/reference.py. Cases 1–{FIXED} live in main.rt.",
             "", "use super::{check_split, check_whole};", "",
             "/// RFC 7693 appendix A: the digest of \"abc\".",
             f"pub(super) const ABC: [u8; 64] = {literal(digest(ABC), 0)};", "",
             "/// RFC 7693 appendix E: the digest of all the self-test's digests.",
             f"pub(super) const SELF_TEST: [u8; 32] = {literal(self_test(), 0)};",
             "", "pub(super) fn run() -> u8 {"]
    index = FIXED
    for data, key, size in WHOLE:
        index += 1
        lines.extend((f"    // {len(data)} bytes, a key of {len(key)}, a digest of {size}.",
                      "    if !check_whole(",
                      f"        &{literal(data, 8)},",
                      f"        &{literal(key, 8)},",
                      f"        &{literal(digest(data, key, size), 8)},",
                      f"    ) {{ return {index}; }}"))
    for data, key, cut in SPLITS:
        index += 1
        lines.extend((f"    // {len(data)} bytes, a key of {len(key)}, cut after {cut}.",
                      "    if !check_split(",
                      f"        &{literal(data[:cut], 8)},",
                      f"        &{literal(data[cut:], 8)},",
                      f"        &{literal(key, 8)},",
                      f"        &{literal(digest(data, key), 8)},",
                      f"    ) {{ return {index}; }}"))
    if index > 255:
        raise ValueError("A process exit code holds at most 255 cases.")
    return "\n".join([*lines, "    0", "}", ""])


def numbers(path, start, end):
    """The numbers of a table in a source file, in order."""
    text = path.read_text(encoding="utf-8")
    text = text[text.index(start) + len(start):]
    return [int(entry, 0) for entry in re.findall(r"0x[0-9a-f]+|\d+", text[:text.index(end)])]


def survey():
    """The published digests, the constants in both sources, and every length up to 600 bytes."""
    if digest(ABC).hex() != PUBLISHED_ABC or self_test().hex() != PUBLISHED_SELF_TEST:
        raise ValueError("A digest differs from the one in the RFC.")
    source, specs = HERE.parent / "src/lib.rt", HERE.parent / "specs/Defs.antt"
    order = [entry for row in SIGMA for entry in row]
    if numbers(source, "const IV: [u64; 8] = [", "];") != IV or numbers(specs, "\nIV =\n", "[]") != IV:
        raise ValueError("The initialization vector is not that of the first 8 primes.")
    if (numbers(source, "const SIGMA: [[usize; 16]; 10] = [", "];") != order
            or numbers(specs, "\nSIGMA =\n", "\n  ∷ []") != order):
        raise ValueError("The message order differs from the RFC's table.")
    for size in range(601):
        for key in (b"", KEY):
            digest(pattern(size), key)
    for size in range(1, 65):
        for length in range(65):
            digest(ABC, KEY[:length], size)
    return 601


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    if cli.parse_args().emit:
        print(vectors(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale BLAKE2b vectors. Review the output of --emit")
    lengths = survey()
    print(f"Checked {len(WHOLE)} messages, {len(SPLITS)} cuts, both digests of RFC 7693, {lengths} lengths "
          "with and without a key, every key and digest length, and both copies of the constants.")


if __name__ == "__main__":
    main()
