"""Check PASETO version 4 tokens against a model of our own and generate the Rattle cases.

The model takes a token apart at its dots with Python's base64 and string functions, which is not how the
library does it. BLAKE2b comes from hashlib. Ed25519 is the model in ed25519/tests/reference.py, which adds
points with the addition law of the curve. XChaCha20 is written out here. It needs no other package and no
network.

vectors.json has the official test vectors, including those that must fail. VECTORS.txt says where they are
from. Every other token is made here.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import re
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent


def model(name):
    """The model of another library."""
    spec = importlib.util.spec_from_file_location(name + "_model", HERE.parents[1] / name / "tests/reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ed25519 = model("ed25519")


# ---- The model

def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def decode(text):
    """The bytes of a text, or None if it is not the one text for them."""
    if not re.fullmatch(rb"[A-Za-z0-9_-]*", text, re.ASCII) or len(text) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    return data if encode(data) == text else None


def pae(*pieces):
    """Common.md, "PAE Definition"."""
    out = len(pieces).to_bytes(8, "little")
    for piece in pieces:
        out += (len(piece) & (2**63 - 1)).to_bytes(8, "little") + piece
    return out


def joined(purpose, body, footer):
    parts = [b"v4", purpose, encode(body)]
    return b".".join(parts + [encode(footer)] if footer else parts)


def apart(purpose, token, footer):
    """The body of a token of this purpose with this footer, or None."""
    parts = token.split(b".")
    if parts[:2] != [b"v4", purpose] or len(parts) != (4 if footer else 3):
        return None
    if footer and decode(parts[3]) != footer:
        return None
    return decode(parts[2])


def sign(seed, message, footer, implicit):
    signature = ed25519.sign(seed, pae(b"v4.public.", message, footer, implicit))
    return joined(b"public", message + signature, footer)


def verify(public, token, footer, implicit):
    """The message of a right token, or None. A key of small order has no right tokens, as in libsodium."""
    body = apart(b"public", token, footer)
    if body is None or len(body) < 64 or ed25519.has_small_order(public):
        return None
    message, signature = body[:-64], body[-64:]
    right = ed25519.verify(public, pae(b"v4.public.", message, footer, implicit), signature)
    return message if right else None


def quarter(s, a, b, c, d):
    for x, y, z, bits in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
        s[x] = (s[x] + s[y]) & 0xffffffff
        mixed = s[z] ^ s[x]
        s[z] = (mixed << bits | mixed >> (32 - bits)) & 0xffffffff


def states(key, last):
    """The first state of ChaCha with these 16 bytes in its last row, and the state after 20 rounds."""
    first = list(struct.unpack("<16L", b"expand 32-byte k" + key + last))
    s = first[:]
    for _ in range(10):
        for column in range(4):
            quarter(s, column, column + 4, column + 8, column + 12)
        for column in range(4):
            quarter(s, column, 4 + (column + 1) % 4, 8 + (column + 2) % 4, 12 + (column + 3) % 4)
    return first, s


def hchacha20(key, nonce):
    """draft-irtf-cfrg-xchacha-03 section 2.2."""
    _, s = states(key, nonce)
    return struct.pack("<8L", *s[:4], *s[12:])


def xchacha20(key, nonce, data, counter=0):
    """draft-irtf-cfrg-xchacha-03 section 2.3."""
    subkey, stream = hchacha20(key, nonce[:16]), b""
    while len(stream) < len(data):
        first, s = states(subkey, struct.pack("<LL", counter, 0) + nonce[16:])
        stream += struct.pack("<16L", *((a + b) & 0xffffffff for a, b in zip(first, s)))
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream))


def blake2b(size, key, data):
    return hashlib.blake2b(data, digest_size=size, key=key).digest()


def split_keys(key, nonce):
    """Ek with n2, and Ak."""
    return blake2b(56, key, b"paseto-encryption-key" + nonce), blake2b(32, key, b"paseto-auth-key-for-aead" + nonce)


def encrypt(key, nonce, message, footer, implicit):
    pair, mac_key = split_keys(key, nonce)
    sent = xchacha20(pair[:32], pair[32:], message)
    return joined(b"local", nonce + sent + blake2b(32, mac_key, pae(b"v4.local.", nonce, sent, footer, implicit)), footer)


def decrypt(key, token, footer, implicit):
    """The message of a right token, or None."""
    body = apart(b"local", token, footer)
    if body is None or len(body) < 64:
        return None
    nonce, sent, tag = body[:32], body[32:-32], body[-32:]
    pair, mac_key = split_keys(key, nonce)
    if tag != blake2b(32, mac_key, pae(b"v4.local.", nonce, sent, footer, implicit)):
        return None
    return xchacha20(pair[:32], pair[32:], sent)


# ---- Keys and texts for the tests. They are public: never use them.

DRAFT_NONCE = bytes.fromhex("000000090000004a0000000031415927")
DRAFT_SUBKEY = bytes.fromhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
DRAFT_TEXT = bytes.fromhex(
    "5468652064686f6c65202870726f6e6f756e6365642022646f6c65222920697320616c736f206b6e6f776e2061732074"
    "686520417369617469632077696c6420646f672c2072656420646f672c20616e642077686973746c696e6720646f672e"
    "2049742069732061626f7574207468652073697a65206f662061204765726d616e20736865706865726420627574206c"
    "6f6f6b73206d6f7265206c696b652061206c6f6e672d6c656767656420666f782e205468697320686967686c7920656c"
    "757369766520616e6420736b696c6c6564206a756d70657220697320636c6173736966696564207769746820776f6c76"
    "65732c20636f796f7465732c206a61636b616c732c20616e6420666f78657320696e20746865207461786f6e6f6d6963"
    "2066616d696c792043616e696461652e")
DRAFT_SENT = bytes.fromhex(
    "7d0a2e6b7f7c65a236542630294e063b7ab9b555a5d5149aa21e4ae1e4fbce87ecc8e08a8b5e350abe622b2ffa617b20"
    "2cfad72032a3037e76ffdcdc4376ee053a190d7e46ca1de04144850381b9cb29f051915386b8a710b8ac4d027b8b050f"
    "7cba5854e028d564e453b8a968824173fc16488b8970cac828f11ae53cabd20112f87107df24ee6183d2274fe4c8b148"
    "5534ef2c5fbc1ec24bfc3663efaa08bc047d29d25043532db8391a8a3d776bf4372a6955827ccb0cdd4af403a7ce4c63"
    "d595c75a43e045f0cce1f29c8b93bd65afc5974922f214a40b7c402cdb91ae73c0b63615cdad0480680f16515a7ace9d"
    "39236464328a37743ffc28f4ddb324f4d0f5bbdc270c65b1749a6efff1fbaa09536175ccd29fb9e6057b307320d31683"
    "8a9c71f70b5b5907a66f7ea49aadc409")
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))["tests"]
SEED = bytes(range(1, 33))
PUBLIC = ed25519.public_key(SEED)
KEY = bytes(range(64, 96))
NONCE = bytes(range(160, 192))
OTHER_PUBLIC = ed25519.public_key(bytes(32))
KID = b'{"kid":"test"}'
CLAIMS = b'{"sub":"42"}'


def flip(text, place):
    """Another character of the alphabet, with the highest bit of its value changed."""
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    value = alphabet.index(text[place]) ^ 32
    return text[:place] + alphabet[value:value + 1] + text[place + 1:]


def loose(text):
    """The same bytes with an unused bit set. Python's decoder would take it."""
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    assert len(text) % 4
    return text[:-1] + alphabet[alphabet.index(text[-1]) + 1:][:1]


def broken(purpose, token):
    """Texts that are near a token with the footer KID, each with a name."""
    _, _, body, footer = token.split(b".")
    head = b"v4." + purpose + b"."
    other = b"v4." + (b"local" if purpose == b"public" else b"public") + b"."
    made = [("the other purpose", other + body + b"." + footer)]
    for name, text in (("version 3", b"v3." + purpose + b"."), ("version 5", b"v5." + purpose + b"."),
                       ("a capital V", b"V4." + purpose + b"."), ("no version", purpose + b"."),
                       ("no dot after the purpose", b"v4." + purpose), ("two dots after the purpose", head + b".")):
        made.append((name, text + body + b"." + footer))
    made += [
        ("the first character of the body changed", head + flip(body, 0) + b"." + footer),
        ("a character in the middle of the body changed", head + flip(body, len(body) // 2) + b"." + footer),
        ("the last whole byte of the body changed", head + flip(body, len(body) - 2) + b"." + footer),
        ("the footer changed", head + body + b"." + flip(footer, 3)),
        ("the end of the footer changed", head + body + b"." + flip(footer, len(footer) - 2)),
        ("the footer left out", head + body),
        ("the footer left out and its dot kept", head + body + b"."),
        ("the footer shorter", head + body + b"." + footer[:-4]),
        ("the footer twice", head + body + b"." + footer + b"." + footer),
        ("a dot at the end", token + b"."),
        ("a dot in the body", head + body[:8] + b"." + body[8:] + b"." + footer),
        ("no dot before the footer", head + body + footer),
        ("padding on the footer", head + body + b"." + footer + b"=" * (-len(footer) % 4 or 4)),
        ("padding on the body", head + body + b"=" * (-len(body) % 4 or 4) + b"." + footer),
        ("an unused bit in the footer", head + body + b"." + loose(footer)),
        ("the body a character shorter", head + body[:-1] + b"." + footer),
        ("the body a character longer", head + body + b"A." + footer),
        ("a space at the start", b" " + token),
        ("a line break at the end", token + b"\n"),
        ("a plus sign in the body", head + b"+" + body[1:] + b"." + footer),
        ("an empty body", head + b"." + footer),
        ("only the header", head),
        ("the header without its last dot", head[:-1]),
        ("nothing", b""),
    ]
    if len(body) % 4:
        made.append(("an unused bit in the body", head + loose(body) + b"." + footer))
    return made


def official(purpose):
    """The official vectors, each read as this purpose: key, seed or nonce, and the rest."""
    for vector in VECTORS:
        token, footer = vector["token"].encode(), vector["footer"].encode()
        implicit = vector["implicit-assertion"].encode()
        message = None if vector["expect-fail"] else vector["payload"].encode()
        if purpose == b"public" and "public-key" in vector:
            yield vector["name"], bytes.fromhex(vector["public-key"]), bytes.fromhex(vector["secret-key-seed"]), \
                message, footer, implicit, token
        if purpose == b"local" and "key" in vector:
            yield vector["name"], bytes.fromhex(vector["key"]), bytes.fromhex(vector["nonce"]), \
                message, footer, implicit, token


def public_cases():
    """Lists of (note, seed, message, footer, implicit, token) and (note, key, token, footer, implicit, message)."""
    signing, reading = [], []
    for name, key, seed, message, footer, implicit, token in official(b"public"):
        if message is not None:
            signing.append((f"Official vector {name}", seed, message, footer, implicit, token))
        reading.append((f"Official vector {name}", key, token, footer, implicit, message))
    # A token that the official list gives with a local key, here under the key of the other vectors.
    key = next(official(b"public"))[1]
    for vector in VECTORS:
        if "public-key" not in vector and vector["expect-fail"]:
            reading.append((f"Official vector {vector['name']} under a public key", key, vector["token"].encode(),
                            vector["footer"].encode(), vector["implicit-assertion"].encode(), None))
    for note, message, footer, implicit in (
            ("An empty message", b"", b"", b""), ("An empty message with a footer", b"", KID, b""),
            ("One byte", b"a", b"", b"x"), ("Two bytes", b"ab", b"f", b""), ("Three bytes", b"abc", b"fo", b"xy"),
            ("Bytes that are no text", bytes(range(200, 256)), b"\x00\xff.", b"\x00"),
            ("Claims", CLAIMS, KID, b"tenant 7")):
        token = sign(SEED, message, footer, implicit)
        signing.append((note, SEED, message, footer, implicit, token))
        reading.append((note, PUBLIC, token, footer, implicit, message))
    token = sign(SEED, CLAIMS, KID, b"tenant 7")
    for note, text in broken(b"public", token):
        reading.append((note, PUBLIC, text, KID, b"tenant 7", None))
    plain = sign(SEED, CLAIMS, b"", b"")
    short = b"v4.public." + encode(bytes(63))
    reading += [
        ("Another key", OTHER_PUBLIC, token, KID, b"tenant 7", None),
        ("A key that is no point", b"\x02" + bytes(31), token, KID, b"tenant 7", None),
        ("Another implicit assertion", PUBLIC, token, KID, b"tenant 8", None),
        ("No implicit assertion", PUBLIC, token, KID, b"", None),
        ("The implicit assertion in the footer", PUBLIC, token, KID + b"tenant 7", b"", None),
        ("Another expected footer", PUBLIC, token, KID[:-1] + b" ", b"tenant 7", None),
        ("No expected footer", PUBLIC, token, b"", b"tenant 7", None),
        ("A footer expected where there is none", PUBLIC, plain, KID, b"", None),
        ("A dot after a token without a footer", PUBLIC, plain + b".", b"", b"", None),
        ("The same bytes in the implicit assertion and not the footer", PUBLIC, plain, b"", KID, None),
        ("A body of 63 bytes", PUBLIC, short, b"", b"", None),
        ("A signature of zeros", PUBLIC, b"v4.public." + encode(CLAIMS + bytes(64)), b"", b"", None),
    ]
    # With R the neutral point and S = 0, the check of RFC 8032 accepts any message under these keys.
    forged = encode_point(ed25519.ZERO) + bytes(32)
    for number, point in enumerate(ed25519.small_points()):
        weak, text = encode_point(point), b"v4.public." + encode(b'{"admin":true}' + forged)
        if not ed25519.verify(weak, pae(b"v4.public.", b'{"admin":true}', b"", b""), forged):
            raise ValueError("RFC 8032 should accept this signature.")
        reading.append((f"Small order: {number} times a point of order 8 as the key, and a token that anyone can make",
                        weak, text, b"", b"", None))
    if weak_token() != b"v4.public." + encode(b'{"admin":true}' + forged):
        raise ValueError("This is not the token that was reported.")
    return signing, reading


def encode_point(point):
    return ed25519.encode(point)


def weak_token():
    """A token without a footer that `verify_public` took for the key 01 00 .. 00 before version 0.18.0."""
    return b"v4.public.eyJhZG1pbiI6dHJ1ZX0B" + b"A" * 84


def local_cases():
    """Lists of (note, key, nonce, message, footer, implicit, token) and of what `public_cases` has second."""
    making, reading = [], []
    for name, key, nonce, message, footer, implicit, token in official(b"local"):
        if message is not None:
            making.append((f"Official vector {name}", key, nonce, message, footer, implicit, token))
        reading.append((f"Official vector {name}", key, token, footer, implicit, message))
    # 4-F-1 is a v4.local token made with the 32 bytes of a public key as its symmetric key. A checker of
    # v4.public tokens has to refuse it. Whoever makes a LocalKey of a public key would accept it.
    first = next(vector for vector in VECTORS if vector["name"] == "4-F-1")
    if decrypt(bytes.fromhex(first["public-key"]), first["token"].encode(), first["footer"].encode(),
               first["implicit-assertion"].encode()) is None:
        raise ValueError("4-F-1 is not what this comment says.")
    for size, footer, implicit in ((0, b"", b""), (0, KID, b""), (1, b"", b"x"), (2, b"f", b""), (63, b"fo", b"xy"),
                                   (64, b"", b""), (65, b"\x00\xff.", b"\x00"), (200, KID, b"tenant 7")):
        message = bytes((7 * i + 3) % 256 for i in range(size))
        token = encrypt(KEY, NONCE, message, footer, implicit)
        making.append((f"A message of {size} bytes", KEY, NONCE, message, footer, implicit, token))
        reading.append((f"A message of {size} bytes", KEY, token, footer, implicit, message))
    token = encrypt(KEY, NONCE, CLAIMS, KID, b"tenant 7")
    for note, text in broken(b"local", token):
        reading.append((note, KEY, text, KID, b"tenant 7", None))
    body = apart(b"local", token, KID)
    for note, place in (("nonce", 0), ("nonce", 31), ("ciphertext", 32), ("ciphertext", -33), ("tag", -32), ("tag", -1)):
        end = "last" if place in (31, -33, -1) else "first"
        changed = bytearray(body)
        changed[place] ^= 1
        reading.append((f"One bit of the {end} byte of the {note} changed", KEY, joined(b"local", bytes(changed), KID), KID,
                        b"tenant 7", None))
    plain = encrypt(KEY, NONCE, CLAIMS, b"", b"")
    reading += [
        ("Another key", bytes(32), token, KID, b"tenant 7", None),
        ("One bit of the key changed", bytes([KEY[0] ^ 1]) + KEY[1:], token, KID, b"tenant 7", None),
        ("Another implicit assertion", KEY, token, KID, b"tenant 8", None),
        ("No implicit assertion", KEY, token, KID, b"", None),
        ("The implicit assertion in the footer", KEY, token, KID + b"tenant 7", b"", None),
        ("Another expected footer", KEY, token, KID[:-1] + b" ", b"tenant 7", None),
        ("No expected footer", KEY, token, b"", b"tenant 7", None),
        ("A footer expected where there is none", KEY, plain, KID, b"", None),
        ("The same bytes in the implicit assertion and not the footer", KEY, plain, b"", KID, None),
        ("A body of 63 bytes", KEY, b"v4.local." + encode(bytes(63)), b"", b"", None),
        ("A body of 64 zeros", KEY, b"v4.local." + encode(bytes(64)), b"", b"", None),
        ("A public token under its own public key", PUBLIC, sign(SEED, CLAIMS, b"", b""), b"", b"", None),
    ]
    return making, reading


def footer_cases():
    """(note, token, whether there is a footer to read, the footer)"""
    return [
        ("The footer of a token that nobody made", b"v4.public.AAAA.Zm9v", True, b"foo"),
        ("No footer", b"v4.local.AAAA", True, b""),
        ("A dot with nothing behind it", b"v4.local.AA.", False, b""),
        ("A version, a purpose and a body that no standard names", b"v9.any.?.Zm9v", True, b"foo"),
        ("A footer with padding", b"v4.local.AAAA.Zg==", False, b""),
        ("A footer with an unused bit", b"v4.local.AAAA.Zh", False, b""),
        ("A fifth part", b"v4.local.AAAA.Zm9v.Zm9v", False, b""),
        ("Only a version and a purpose", b"v4.local", False, b""),
        ("Nothing", b"", False, b""),
    ]


def length_cases():
    """(note, length of a token, length of its footer, and for each purpose whether there is such a message and its
    length). The model makes tokens of every size and looks for one that is as long."""
    def found(purpose, token, footer):
        sizes = [n for n in range(200) if len(joined(purpose, bytes(n + 64), bytes(footer))) == token]
        return (True, sizes[0]) if sizes else (False, 0)

    rows = []
    for token, footer in ((0, 0), (94, 0), (95, 0), (96, 0), (97, 0), (98, 0), (99, 0), (100, 0), (101, 0),
                          (99, 1), (100, 1), (102, 1), (115, 14), (118, 14)):
        rows.append((f"A token of {token} characters and a footer of {footer} bytes", token, footer,
                     *found(b"public", token, footer), *found(b"local", token, footer)))
    return rows


# ---- The Rattle cases

def literal(data):
    out = ""
    for byte in data:
        if byte in (34, 92):
            out += "\\" + chr(byte)
        elif 32 <= byte < 127:
            out += chr(byte)
        else:
            out += f"\\x{byte:02x}"
    return f'b"{out}"'


def cases():
    number = 0
    lines = ["//! Generated by paseto/tests/reference.py. The keys here are public: never use them.", "",
             "@USE@", ""]

    def group(name, comment, function, rows):
        nonlocal number
        lines.extend([f"/// {comment}", f"fn {name}() -> u8 {{"])
        for note, *values in rows:
            number += 1
            lines.append(f"    // {note}.")
            lines.append(f"    if !{function}(")
            for value in values:
                text = literal(value) if isinstance(value, bytes) else str(value).lower()
                lines.append(f"        {text},")
            lines.append(f"    ) {{ return {number}; }}")
        lines.extend(["    0", "}", ""])
        return name

    def told(reading, check):
        rows = []
        for note, key, token, footer, implicit, message in reading:
            if check(key, token, footer, implicit) != message:
                raise ValueError(f"The model disagrees: {note}")
            rows.append((note, key, token, footer, implicit, message is not None, message or b""))
        return rows

    signing, reading = public_cases()
    for note, seed, message, footer, implicit, token in signing:
        if sign(seed, message, footer, implicit) != token:
            raise ValueError(f"The model disagrees: {note}")
    names = [
        group("signs", "v4.public: seed, message, footer, implicit assertion and the token.", "signs_public", signing),
        group("verifies", "v4.public: key, token, expected footer and implicit assertion, whether it is right, and "
              "its message.", "reads_public", told(reading, verify)),
    ]
    making, reading = local_cases()
    for note, key, nonce, message, footer, implicit, token in making:
        if encrypt(key, nonce, message, footer, implicit) != token:
            raise ValueError(f"The model disagrees: {note}")
    names += [
        group("encrypts", "v4.local: key, nonce, message, footer, implicit assertion and the token.", "makes_local",
              making),
        group("decrypts", "v4.local: key, token, expected footer and implicit assertion, whether it is right, and "
              "its message.", "reads_local", told(reading, decrypt)),
        group("footers", "A token, whether there is a footer to read, and the footer.", "gives_footer", footer_cases()),
        group("lengths", "The lengths of a token and its footer, and for v4.public and v4.local whether a message has "
              "such a token, and its length.", "gives_lengths", length_cases()),
    ]
    used = ["gives_footer", "gives_lengths", "makes_local", "reads_local", "reads_public", "signs_public"]
    if number > 250:
        raise ValueError("Too many cases for an exit code.")
    lines[2] = f"use super::{{{', '.join(sorted(used))}}};"
    lines.append("pub fn run() -> u8 {")
    for name in names[:-1]:
        lines.extend([f"    let code = {name}();", "    if code != 0 { return code; }"])
    lines.extend([f"    {names[-1]}()", "}", ""])
    return "\n".join(lines), number


def numbers(data):
    """A list for the checker."""
    words, lines = [str(byte) for byte in data] + ["[]"], ["   "]
    for word in words:
        if len(lines[-1]) + len(word) + 3 > 110:
            lines.append("   ")
        lines[-1] += (" " if word == words[0] and lines == ["   "] else " ") + word + " ∷"
    return "\n".join(lines)[:-2]


def examples():
    """lemmas/Examples.antt"""
    vectors = {vector["name"]: vector for vector in VECTORS}
    made, signed = vectors["4-E-7"], vectors["4-S-3"]
    key, nonce = bytes.fromhex(made["key"]), bytes.fromhex(made["nonce"])
    message, footer, implicit = (made[name].encode() for name in ("payload", "footer", "implicit-assertion"))
    pair, mac_key = split_keys(key, nonce)
    body = apart(b"local", made["token"].encode(), footer)
    signed_footer = signed["footer"].encode()
    signature = apart(b"public", signed["token"].encode(), signed_footer)[-64:]
    lists = [
        ("draft-key", "The key of the draft's example.", bytes(range(32))), ("draft-nonce", "Its nonce.", DRAFT_NONCE),
        ("draft-subkey", "Its result.", DRAFT_SUBKEY),
        ("e7-key", "The official vector 4-E-7: its key.", key), ("e7-nonce", "Its nonce.", nonce),
        ("e7-message", "Its payload.", message), ("e7-footer", "Its footer.", footer),
        ("e7-implicit", "Its implicit assertion.", implicit),
        ("e7-pair", "Ek and then n2. The vectors do not list them.", pair), ("e7-mac_key", "Ak.", mac_key),
        ("e7-sent", "The ciphertext in its token.", body[32:-32]), ("e7-tag", "The tag in its token.", body[-32:]),
        ("e7-token", "Its token.", made["token"].encode()),
        ("s3-message", "The official vector 4-S-3: its payload.", signed["payload"].encode()),
        ("s3-footer", "Its footer.", signed_footer), ("s3-signature", "The signature in its token.", signature),
        ("s3-token", "Its token.", signed["token"].encode()),
    ]
    shown = "\n\n".join(f"-- {note}\nabbrev pub {name} : List ℕ\n{name} =\n{numbers(data)}" for name, note, data in lists)
    return EXAMPLES.replace("@LISTS@", shown).replace("@N@", small(nonce)).replace("@M@", small(message))


def small(data):
    """A proof that each number is less than 256."""
    return "(omega, " * len(data) + "tt" + ")" * len(data)


EXAMPLES = """\
-- Generated by paseto/tests/reference.py. The checker computes the definitions on examples of the standards.
-- It does not compute the Ed25519 equation of a v4.public token here: the compiled tests do.

from Rattle.stack_blake2b.specs.Defs use
    F, G, IV, SIGMA, blake2b, block_at, columns, diagonals, finalize, h0, hash_input, last_block, mix, pad,
    param, rotr, round, start, word_at
from Rattle.stack_chacha20.specs.Defs use
    add_words, block, column_round, diagonal_round, double_round, initial, keystream, quarter, quarter_at, rotl,
    rounds, serialise, word
from Rattle.stack_jws.specs.Defs use Bytes
from Rattle.stack_paseto.specs.Defs use
    LE64, Local, PAE, authentication_key, encrypt, hchacha20, local_body, local_header, local_input, public_header,
    sealed, split_key, tag, token_of, xchacha20
from Rattle.stack_paseto.specs.Lemmas.Local use open-sealed
from RattleGenerated.Prelude use List, [], drop, refl, take, ℕ, ◌++◌, ◌∷◌, ◌<◌, ◌≡◌
from native.List use replicate
from std.Path use ap, subst, ◌∙◌

@LISTS@

-- ---- Common.md, "PAE Definition": the three examples with a result

pub pae-none : PAE [] ≡ replicate 8 0
unfolding LE64 replicate
pae-none = refl

pub pae-empty : PAE [ [] ] ≡ 1 ∷ replicate 15 0
unfolding LE64 replicate
pae-empty = refl

-- "test"
pub pae-test :
  PAE [ 116 ∷ 101 ∷ 115 ∷ 116 ∷ [] ]
    ≡ 1 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 4 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 0 ∷ 116 ∷ 101 ∷ 115 ∷ 116 ∷ []
unfolding LE64
pae-test = refl

-- ---- draft-irtf-cfrg-xchacha-03 section 2.2.1

pub hchacha20-draft : hchacha20 draft-key draft-nonce ≡ draft-subkey
unfolding hchacha20 column_round diagonal_round double_round initial quarter quarter_at rotl rounds serialise word
hchacha20-draft = refl

-- ---- v4.local: the official vector 4-E-7

pub e7-split : split_key e7-key e7-nonce ≡ e7-pair
unfolding
    split_key F G IV SIGMA blake2b block_at columns diagonals finalize h0 hash_input last_block mix pad param
    replicate rotr round start word_at
e7-split = refl

pub e7-authentication : authentication_key e7-key e7-nonce ≡ e7-mac_key
unfolding
    authentication_key F G IV SIGMA blake2b block_at columns diagonals finalize h0 hash_input last_block mix pad
    param replicate rotr round start word_at
e7-authentication = refl

e7-cipher : xchacha20 (take 32 e7-pair) (drop 32 e7-pair) e7-message ≡ e7-sent
unfolding
    xchacha20 hchacha20 add_words block column_round diagonal_round double_round initial keystream quarter quarter_at
    rotl rounds serialise word
e7-cipher = refl

pub e7-encrypted : encrypt e7-key e7-nonce e7-message ≡ e7-sent
e7-encrypted = ap (λ k. xchacha20 (take 32 k) (drop 32 k) e7-message) e7-split ∙ e7-cipher

e7-mac : blake2b 32 e7-mac_key (local_input e7-nonce e7-sent e7-footer e7-implicit) ≡ e7-tag
unfolding
    LE64 F G IV SIGMA blake2b block_at columns diagonals finalize h0 hash_input last_block mix pad param
    replicate rotr round start word_at
e7-mac = refl

pub e7-tagged : tag e7-key e7-nonce e7-sent e7-footer e7-implicit ≡ e7-tag
unfolding tag
e7-tagged = ap (λ k. blake2b 32 k (local_input e7-nonce e7-sent e7-footer e7-implicit)) e7-authentication ∙ e7-mac

e7-text : token_of local_header (e7-nonce ++ (e7-sent ++ e7-tag)) e7-footer ≡ e7-token
e7-text = refl

-- What the definition makes of the key, the nonce and the payload is the token in the official list.
pub e7-sealed : sealed e7-key e7-nonce e7-footer e7-implicit e7-message ≡ e7-token
e7-sealed =
  ap (λ c. token_of local_header (e7-nonce ++ (c ++ tag e7-key e7-nonce c e7-footer e7-implicit)) e7-footer) e7-encrypted
    ∙ ap (λ t. token_of local_header (e7-nonce ++ (e7-sent ++ t)) e7-footer) e7-tagged
    ∙ e7-text

pub e7-right : Local e7-key e7-footer e7-implicit e7-message e7-token
e7-right =
  subst (Local e7-key e7-footer e7-implicit e7-message) e7-sealed
    (open-sealed e7-key e7-nonce e7-footer e7-implicit e7-message (refl, @N@) @M@ omega)

-- ---- v4.public: the official vector 4-S-3

-- Its token has this payload, footer and signature.
pub s3-text : token_of public_header (s3-message ++ s3-signature) s3-footer ≡ s3-token
s3-text = refl
"""


def check_model():
    # The examples of Common.md.
    if pae() != bytes(8) or pae(b"") != b"\x01" + bytes(15) or pae(b"test") != b"\x01" + bytes(7) + b"\x04" + bytes(7) + b"test":
        raise ValueError("PAE does not pass.")
    # draft-irtf-cfrg-xchacha-03 sections 2.2.1 and A.3.2.2.
    if hchacha20(bytes(range(32)), DRAFT_NONCE) != DRAFT_SUBKEY:
        raise ValueError("HChaCha20 does not pass.")
    if xchacha20(bytes(range(128, 160)), bytes(range(64, 87)) + b"\x58", DRAFT_TEXT, 1) != DRAFT_SENT:
        raise ValueError("XChaCha20 does not pass.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    cli.add_argument("--emit-examples", action="store_true", help="print lemmas/Examples.antt")
    options = cli.parse_args()
    ed25519.check_model()
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if options.emit_examples:
        print(examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale paseto cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale paseto examples. Review the output of --emit-examples")
    print(f"Checked {len(VECTORS)} official vectors and {count} cases. All are current.")


if __name__ == "__main__":
    main()
