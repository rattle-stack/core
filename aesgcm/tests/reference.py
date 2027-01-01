"""Check AES-GCM against a model of our own and generate the Rattle cases.

The model does not work as the library does. It makes the S-box as a table, by looking for each inverse, and it
multiplies two blocks of GHASH as whole polynomials and divides once at the end. Both are quick to read and bad
for secrets, so use the model for tests only. It needs no other package and no network.

vectors.json has the vectors of Wycheproof. VECTORS.txt says where all the vectors are from.
"""

import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS_SHA256 = "985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7"


# ---- FIPS 197

def times(a, b, modulus, degree):
    """The product of two polynomials over GF(2), as numbers, and its remainder."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        a <<= 1
        b >>= 1
    while product.bit_length() > degree:
        product ^= modulus << (product.bit_length() - degree - 1)
    return product


def byte_times(a, b):
    return times(a, b, 0x11B, 8)


def make_sbox():
    table = []
    for byte in range(256):
        inverse = next((other for other in range(256) if byte_times(byte, other) == 1), 0)
        bits = [inverse >> i & 1 for i in range(8)]
        table.append(sum(
            (bits[i] ^ bits[(i + 4) % 8] ^ bits[(i + 5) % 8] ^ bits[(i + 6) % 8] ^ bits[(i + 7) % 8] ^ (0x63 >> i & 1)) << i
            for i in range(8)))
    return table


SBOX = make_sbox()


def expand(key):
    """The round keys, 16 bytes each."""
    words = [key[i:i + 4] for i in range(0, len(key), 4)]
    size = len(words)
    constant = 1
    for i in range(size, 4 * (size + 7)):
        word = words[-1]
        if i % size == 0:
            word = bytes(SBOX[b] for b in word[1:] + word[:1])
            word = bytes([word[0] ^ constant]) + word[1:]
            constant = byte_times(constant, 2)
        elif size > 6 and i % size == 4:
            word = bytes(SBOX[b] for b in word)
        words.append(xor(words[i - size], word))
    return [b"".join(words[i:i + 4]) for i in range(0, len(words), 4)]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def aes(key, block):
    first, *middle, last = expand(key)
    # Four rows of four bytes, as the standard draws the state.
    rows = [list(xor(block, first)[r::4]) for r in range(4)]

    def sub_and_shift():
        for r in range(4):
            row = [SBOX[b] for b in rows[r]]
            rows[r] = row[r:] + row[:r]

    def add(round_key):
        for r in range(4):
            rows[r] = list(xor(rows[r], round_key[r::4]))

    for round_key in middle:
        sub_and_shift()
        columns = list(zip(*rows))
        for r, factors in enumerate([(2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2)]):
            for c, column in enumerate(columns):
                rows[r][c] = 0
                for factor, byte in zip(factors, column):
                    rows[r][c] ^= byte_times(factor, byte)
        add(round_key)
    sub_and_shift()
    add(last)
    return bytes(b for column in zip(*rows) for b in column)


# ---- NIST SP 800-38D

def polynomial(block):
    """The first bit of a block is the coefficient of x^0."""
    return int(format(int.from_bytes(block, "big"), "0128b")[::-1], 2)


def from_polynomial(number):
    return int(format(number, "0128b")[::-1], 2).to_bytes(16, "big")


def ghash(h, data):
    total = 0
    for i in range(0, len(data), 16):
        total = times(total ^ polynomial(data[i:i + 16]), polynomial(h), 1 << 128 | 0x87, 128)
    return from_polynomial(total)


def stream(key, nonce, counter, size):
    blocks = (aes(key, nonce + (counter + i).to_bytes(4, "big")) for i in range((size + 15) // 16))
    return b"".join(blocks)[:size]


def tag_of(key, nonce, aad, sent):
    def padded(data):
        return data + bytes(-len(data) % 16)
    lengths = (8 * len(aad)).to_bytes(8, "big") + (8 * len(sent)).to_bytes(8, "big")
    hashed = ghash(aes(key, bytes(16)), padded(aad) + padded(sent) + lengths)
    return xor(hashed, stream(key, nonce, 1, 16))


def seal(key, nonce, aad, text):
    sent = xor(text, stream(key, nonce, 2, len(text)))
    return sent, tag_of(key, nonce, aad, sent)


def open_(key, nonce, aad, sent, tag):
    if tag != tag_of(key, nonce, aad, sent):
        return None
    return xor(sent, stream(key, nonce, 2, len(sent)))


# ---- Published examples

def h(text):
    return bytes.fromhex(text)


# FIPS 197: appendix B, and the vectors C.1 and C.3 that the edition of 2001 prints. Key, input, output.
BLOCKS = [
    (h("2b7e151628aed2a6abf7158809cf4f3c"), h("3243f6a8885a308d313198a2e0370734"), h("3925841d02dc09fbdc118597196a0b32")),
    (bytes(range(16)), h("00112233445566778899aabbccddeeff"), h("69c4e0d86a7b0430d8cdb78070b4c55a")),
    (bytes(range(32)), h("00112233445566778899aabbccddeeff"), h("8ea2b7ca516745bfeafc49904b496089")),
]

K = h("feffe9928665731c6d6a8f9467308308")
N = h("cafebabefacedbaddecaf888")
P = h("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
A = h("feedfacedeadbeeffeedfacedeadbeefabaddad2")
C128 = h("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
         "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985")
C256 = h("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
         "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad")
# McGrew and Viega, appendix B, test cases 1 to 4 and 13 to 16. Key, nonce, additional data, text, ciphertext, tag.
GCM = [
    (bytes(16), bytes(12), b"", b"", b"", h("58e2fccefa7e3061367f1d57a4e7455a")),
    (bytes(16), bytes(12), b"", bytes(16), h("0388dace60b6a392f328c2b971b2fe78"), h("ab6e47d42cec13bdf53a67b21257bddf")),
    (K, N, b"", P, C128, h("4d5c2af327cd64a62cf35abd2ba6fab4")),
    (K, N, A, P[:60], C128[:60], h("5bc94fbc3221a5db94fae95ae7121a47")),
    (bytes(32), bytes(12), b"", b"", b"", h("530f8afbc74536b9a963b4f1c4cb738b")),
    (bytes(32), bytes(12), b"", bytes(16), h("cea7403d4d606b6e074ec5d3baf39d18"), h("d0d1c8a799996bf0265b98b5d48ab919")),
    (K + K, N, b"", P, C256, h("b094dac5d93471bdec1a502270e3cc6c")),
    (K + K, N, A, P[:60], C256[:60], h("76fc6ece0f4e1768cddf8853bb2d551b")),
]


def wycheproof():
    """The tests with a key of 128 or 256 bits, a nonce of 96 and a tag of 128: (valid, case) for each."""
    raw = (HERE / "vectors.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == VECTORS_SHA256
    out = []
    for group in json.loads(raw)["testGroups"]:
        if group["keySize"] in (128, 256) and group["ivSize"] == 96 and group["tagSize"] == 128:
            for test in group["tests"]:
                assert test["result"] in ("valid", "invalid")
                case = tuple(h(test[name]) for name in ("key", "iv", "aad", "msg", "ct", "tag"))
                out.append((test["result"] == "valid", test["tcId"], case))
    assert len(out) == 133 and sum(valid for valid, _, _ in out) == 79
    return out


# ---- Cases of our own

def pattern(start, size):
    return bytes((start + 7 * i) % 256 for i in range(size))


def lengths():
    """Texts and additional data on both sides of the edge of a block."""
    out = []
    for size in (16, 32):
        for text, aad in ((1, 15), (15, 16), (17, 17), (31, 1), (33, 32)):
            key, nonce = pattern(size, size), pattern(text, 12)
            case = (key, nonce, pattern(90, aad), pattern(40, text))
            out.append(case + seal(*case))
    return out


def forgeries():
    """What was changed, and key, nonce, additional data, ciphertext, tag."""
    out = []
    for size in (16, 32):
        key, nonce, aad = pattern(3, size), pattern(5, 12), pattern(8, 20)
        sent, tag = seal(key, nonce, aad, pattern(1, 35))

        def flip(data, place, bit=1):
            return data[:place] + bytes([data[place] ^ bit]) + data[place + 1:]
        out += [
            ("the first bit of the tag", key, nonce, aad, sent, flip(tag, 0, 0x80)),
            ("the last bit of the tag", key, nonce, aad, sent, flip(tag, 15)),
            ("a tag of zeros", key, nonce, aad, sent, bytes(16)),
            ("the last byte of the ciphertext", key, nonce, aad, flip(sent, 34), tag),
            ("the additional data", key, nonce, flip(aad, 0), sent, tag),
            ("the nonce", key, flip(nonce, 11), aad, sent, tag),
            ("the last bit of the key", flip(key, size - 1), nonce, aad, sent, tag),
            ("a ciphertext that lost its end", key, nonce, aad, sent[:-1], tag),
            ("a zero byte more behind the additional data", key, nonce, aad + b"\0", sent, tag),
            ("a zero byte more behind the ciphertext", key, nonce, aad, sent + b"\0", tag),
        ]
    return out


def check():
    assert SBOX[0x53] == 0xED and SBOX[0] == 0x63 and len(set(SBOX)) == 256
    for key, block, out in BLOCKS:
        assert aes(key, block) == out
    for key, nonce, aad, text, sent, tag in GCM + lengths():
        assert seal(key, nonce, aad, text) == (sent, tag)
        assert open_(key, nonce, aad, sent, tag) == text
    for valid, number, (key, nonce, aad, text, sent, tag) in wycheproof():
        assert open_(key, nonce, aad, sent, tag) == (text if valid else None), number
        if valid:
            assert seal(key, nonce, aad, text) == (sent, tag), number
    for why, key, nonce, aad, sent, tag in forgeries():
        assert open_(key, nonce, aad, sent, tag) is None, why


# ---- The Rattle file

FIRST = 11  # Cases 1 to 10 live in main.rt.
PER_FUNCTION = 16


def array(data):
    if not data:
        return "[]"
    if len(data) > 8 and len(set(data)) == 1:
        return f"[{data[0]:#04x}; {len(data)}]"
    items = [f"{b:#04x}" for b in data]
    items[0] += "u8"
    if len(items) <= 16:
        return "[" + ", ".join(items) + "]"
    rows = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "[\n" + "".join(f"            {row},\n" for row in rows) + "        ]"


def call(name, arguments, number):
    lines = "".join(f"        {a},\n" for a in arguments)
    return f"    if !{name}(\n{lines}    ) {{ return {number}; }}\n"


def emit():
    parts = []  # A comment or None, the check, its arguments.

    def good(note, case):
        key, nonce, aad, text, sent, tag = case
        parts.append((note, f"check_{8 * len(key)}", ["&" + array(key), "&" + array(nonce), "&" + array(aad),
                      "&" + array(text), "&mut " + array(text), "&" + array(sent), "&" + array(tag)]))

    def bad(note, case):
        key, nonce, aad, sent, tag = case
        parts.append((note, f"check_refused_{8 * len(key)}", ["&" + array(key), "&" + array(nonce), "&" + array(aad),
                      "&" + array(sent), "&mut " + array(sent), "&" + array(tag)]))

    for i, case in enumerate(GCM):
        good(f"McGrew and Viega, test case {i + 1 if i < 4 else i + 9}.", case)
    for valid, number, case in wycheproof():
        if valid:
            good(f"Wycheproof {number}.", case)
        else:
            bad(f"Wycheproof {number}, invalid.", case[:3] + case[4:])
    for case in lengths():
        good(f"{len(case[3])} bytes, with {len(case[2])} bytes of additional data.", case)
    for why, *case in forgeries():
        bad(f"Changed: {why}.", case)
    assert FIRST + len(parts) <= 256

    groups = [parts[i:i + PER_FUNCTION] for i in range(0, len(parts), PER_FUNCTION)]
    out = ["//! Generated by aesgcm/tests/reference.py. Cases 1 to 10 live in main.rt.\n//!\n"
           "//! Key, nonce, additional data, message, the message again, ciphertext, tag. A case that must be refused\n"
           "//! has the ciphertext twice and no message.\n\n"
           "use super::{check_128, check_256, check_refused_128, check_refused_256};\n\n"
           "pub(super) fn run() -> u8 {\n"]
    for g in range(len(groups)):
        out.append(f"    let failed = group_{g}();\n    if failed != 0 {{ return failed; }}\n")
    out.append("    0\n}\n")
    number = FIRST
    for g, group in enumerate(groups):
        out.append(f"\nfn group_{g}() -> u8 {{\n")
        for note, name, arguments in group:
            out.append(f"    // {note}\n" + call(name, arguments, number))
            number += 1
        out.append("    0\n}\n")
    return "".join(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", action="store_true", help="print tests/src/cases.rt")
    arguments = parser.parse_args()
    check()
    if arguments.emit:
        print(emit(), end="")
    else:
        assert (HERE / "src/cases.rt").read_text() == emit(), "cases.rt is not current"
        print("The model gives every published answer, and cases.rt is current.")
