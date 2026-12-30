"""Check the RFC 8439 Poly1305 vectors against an independent model and generate the Rattle cases.

The model evaluates a polynomial with Python's big integers: a message of n blocks c1 .. cn has the
tag (c1 * r^n + .. + cn * r) % (2^130 - 5) + s. It clamps r byte by byte. The Rattle code works
block by block on three limbs, and clamps with a mask.
"""

import argparse
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**130 - 5
FIRST = 2  # cases below FIRST + 1 live in main.rt

IETF = (b"Any submission to the IETF intended by the Contributor for publication as all or part of an "
        b"IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is "
        b"considered an \"IETF Contribution\". Such statements include oral statements in IETF "
        b"sessions, as well as written and electronic communications made at any time or place, which "
        b"are addressed to")
WABE = (b"'Twas brillig, and the slithy toves\nDid gyre and gimble in the wabe:\n"
        b"All mimsy were the borogoves,\nAnd the mome raths outgrabe.")
ZERO = "00" * 16
ONES = "ff" * 16
ONE = "01" + "00" * 15
TWO = "02" + "00" * 15
WIDE = "0100000000000000" + "0400000000000000"
MIXED = "e33594d7505e43b90000000000000000" + "3394d7505e4379cd0100000000000000" + ZERO
SCRAP = "36e5f6b5c5e06070f0efca96227a863e"
# Key, message, tag. Section 2.5.2, then the eleven vectors of section A.3 in order.
OFFICIAL = (
    ("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
     b"Cryptographic Forum Research Group".hex(), "a8061dc1305136c6c22b8baf0c0127a9"),
    (ZERO + ZERO, ZERO * 4, ZERO),
    (ZERO + SCRAP, IETF.hex(), SCRAP),
    (SCRAP + ZERO, IETF.hex(), "f3477e7cd95417af89a6b8794c310cf0"),
    ("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     WABE.hex(), "4541669a7eaaee61e708dc7cbcc5eb62"),
    (TWO + ZERO, ONES, "03" + "00" * 15),
    (TWO + ONES, TWO, "03" + "00" * 15),
    (ONE + ZERO, ONES + "f0" + "ff" * 15 + "11" + "00" * 15, "05" + "00" * 15),
    (ONE + ZERO, ONES + "fb" + "fe" * 15 + "01" * 16, ZERO),
    (TWO + ZERO, "fd" + "ff" * 15, "fa" + "ff" * 15),
    (WIDE + ZERO, MIXED + ONE, "14000000000000005500000000000000"),
    (WIDE + ZERO, MIXED, "13" + "00" * 15),
)
# Section 2.8.2: the one-time key, the associated data, the ciphertext, the block of lengths, the tag.
AEAD = (
    "7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff",
    "50515253c0c1c2c3c4c5c6c7",
    "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b6116",
    "0c000000000000007200000000000000",
    "1ae10b594f09e26a7e902ecbd0600691",
)


def poly1305(key, message):
    if len(key) != 32:
        raise ValueError("A key has 32 bytes.")
    half = bytearray(key[:16])
    for i in (3, 7, 11, 15):  # the top four bits of these bytes are clear
        half[i] &= 15
    for i in (4, 8, 12):  # the bottom two bits of these bytes are clear
        half[i] &= 252
    r, s = int.from_bytes(half, "little"), int.from_bytes(key[16:], "little")
    pieces = [message[i:i + 16] for i in range(0, len(message), 16)]
    total = sum((int.from_bytes(piece, "little") + (1 << 8 * len(piece))) * pow(r, len(pieces) - i, P)
                for i, piece in enumerate(pieces))
    return ((total % P + s) % 2**128).to_bytes(16, "little")


def padded(piece):
    return piece + bytes(-len(piece) % 16)


def lengths(first, second):
    return len(first).to_bytes(8, "little") + len(second).to_bytes(8, "little")


def pattern(length, start=3):
    return bytes((7 * i + start) % 256 for i in range(length))


def summing_to(total):
    """Three whole blocks that sum to `total`, their high bits counted. With r = 1 that is the accumulator."""
    left, out = total - 3 * 2**128, b""
    for _ in range(3):
        part = min(left, 2**128 - 1)
        out, left = out + part.to_bytes(16, "little"), left - part
    if left:
        raise ValueError("The total is out of reach.")
    return out


def messages():
    """Every message case as (key, message, tag), the RFC's and those of the model."""
    official = [tuple(map(bytes.fromhex, row)) for row in OFFICIAL]
    more = [(pattern(32, 201), pattern(n)) for n in (0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65)]
    more += [(bytes.fromhex(ONES + ONES), b"\xff" * n) for n in (16, 47, 64, 80)]
    more += [(bytes.fromhex(ONE + s), summing_to(total)) for s in (ZERO, ONES)
             for total in (P - 1, P, P + 1, P + 4, P + 5, P + 6)]
    return official, [(key, message, poly1305(key, message)) for key, message in more]


def triples():
    """Every padded case as (key, first piece, second piece, lengths, tag)."""
    official = [tuple(map(bytes.fromhex, AEAD))]
    key, more = pattern(32, 90), []
    for a, b in ((0, 0), (0, 5), (16, 0), (1, 16), (15, 17), (32, 31)):
        first, second = pattern(a), pattern(b, 50)
        end = lengths(first, second)
        more.append((key, first, second, end, poly1305(key, padded(first) + padded(second) + end)))
    return official, more


def literal(data):
    items = [f"{byte:#04x}" for byte in data]
    if len(items) <= 16:
        return "[" + ", ".join(items) + "]"
    lines = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    lines = [f"//! Generated by poly1305/tests/reference.py. Cases 1 to {FIRST} live in main.rt.", "",
             "use super::{check, check_padded};", "", "pub(super) fn run() -> u8 {"]
    index = FIRST

    def add(name, row):
        nonlocal index
        index += 1
        body = "".join(f"        &{literal(item)},\n" for item in row)
        lines.append(f"    if !{name}(\n{body}    ) {{ return {index}; }}")

    titles = ("RFC 8439 section 2.5.2, then all of section A.3",
              "Lengths at the edge of a block, large limbs, and sums around 2^130 - 5, from the Python model")
    for title, group in zip(titles, messages()):
        lines.append(f"    // Key, message, tag. {title}.")
        for row in group:
            add("check", row)
    titles = ("RFC 8439 section 2.8.2", "Other lengths, from the Python model")
    for title, group in zip(titles, triples()):
        lines.append(f"    // Key, two pieces to pad, a block of lengths, tag. {title}.")
        for row in group:
            add("check_padded", row)
    return "\n".join([*lines, "    0", "}", ""]), index


def check_official():
    rows = messages()[0]
    for key, message, tag in rows:
        if poly1305(key, message) != tag:
            raise ValueError("The model disagrees with a tag of the RFC.")
    for key, first, second, end, tag in triples()[0]:
        if lengths(first, second) != end or poly1305(key, padded(first) + padded(second) + end) != tag:
            raise ValueError("The model disagrees with section 2.8.2 of the RFC.")
    return len(rows) + 1


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    text, count = cases()
    official = check_official()
    if cli.parse_args().emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale Poly1305 cases. Review the output of --emit")
    print(f"Checked {official} RFC 8439 vectors. {count - FIRST} generated cases are current.")


if __name__ == "__main__":
    main()
