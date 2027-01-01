"""Check RFC 9180 with P-256 against a model of our own and generate the Rattle cases.

The model is plain Python, and HKDF comes from Python's hmac. Points are added with the chord and tangent formulas in x
and y. AES finds its S-box by a search for inverses, GHASH multiplies polynomials on integers, and both AEADs join their
input in memory. Nothing here is written for secrets.

vectors.json holds appendices A.3.1, A.3.2, A.5.1 and A.5.2 of the RFC. VECTORS.txt says where they come from.
"""

import argparse
import hashlib
import hmac
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARTS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
FIRST = 8  # cases up to this one live in main.rt
AEADS = {1: "Aead::Aes128Gcm", 3: "Aead::ChaCha20Poly1305"}
# The first candidate for a key pair from these 32 bytes starts with ff ff ff ff 18 and is above the order of the curve.
# It took a search to find them: only one input in 2^32 is like that.
AGAIN = b"stack_hpkep256: try again QdiWJA"


# P-256.

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)


def plus(one, two):
    if one is None or two is None:
        return two if one is None else one
    (x, y), (u, v) = one, two
    if x != u:
        slope = (v - y) * pow(u - x, -1, P)
    elif (y + v) % P == 0:
        return None
    else:
        slope = 3 * (x * x - 1) * pow(2 * y, -1, P)
    third = (slope * slope - x - u) % P
    return third, (slope * (x - third) - y) % P


def times(k, point):
    total = None
    for digit in f"{k:b}":
        total = plus(total, total)
        if digit == "1":
            total = plus(total, point)
    return total


def number(data):
    return int.from_bytes(data, "big")


def octets(value):
    return value.to_bytes(32, "big")


def side(x, b=B):
    return (x**3 - 3 * x + b) % P


def point_of(key):
    """DeserializePublicKey with the partial validation, or None."""
    if len(key) != 65 or key[0] != 4:
        return None
    x, y = number(key[1:33]), number(key[33:])
    return (x, y) if x < P and y < P and y * y % P == side(x) else None


def key_of(point):
    return b"\x04" + octets(point[0]) + octets(point[1])


# The AEADs.

def double(a):
    return a << 1 ^ (0x11B if a & 0x80 else 0)


def byte_times(a, b):
    total = 0
    for i in range(7, -1, -1):
        total = double(total) ^ (a if b >> i & 1 else 0)
    return total


def sbox():
    table = []
    for a in range(256):
        inverse = next((b for b in range(256) if byte_times(a, b) == 1), 0)
        wide = inverse * 0x101
        table.append(inverse ^ 0x63 ^ (wide >> 4 ^ wide >> 5 ^ wide >> 6 ^ wide >> 7) & 0xFF)
    return table


SBOX = sbox()


def aes(key, block):
    words = [key[i:i + 4] for i in range(0, 16, 4)]
    constant = 1
    while len(words) < 44:
        word = words[-1]
        if len(words) % 4 == 0:
            word = bytes(SBOX[b] for b in word[1:] + word[:1])
            word = bytes([word[0] ^ constant]) + word[1:]
            constant = double(constant)
        words.append(bytes(a ^ b for a, b in zip(word, words[-4])))
    keys = [b"".join(words[i:i + 4]) for i in range(0, 44, 4)]
    state = bytes(a ^ b for a, b in zip(block, keys[0]))
    for turn in range(1, 11):
        state = bytes(SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16))
        if turn < 10:
            state = bytes(
                byte_times(2, state[i]) ^ byte_times(3, state[i // 4 * 4 + (i + 1) % 4])
                ^ state[i // 4 * 4 + (i + 2) % 4] ^ state[i // 4 * 4 + (i + 3) % 4] for i in range(16))
        state = bytes(a ^ b for a, b in zip(state, keys[turn]))
    return state


def padded(data):
    return data + bytes(-len(data) % 16)


def gcm_crypt(key, nonce, text):
    stream = b"".join(aes(key, nonce + (2 + i).to_bytes(4, "big")) for i in range(-(-len(text) // 16)))
    return bytes(a ^ b for a, b in zip(text, stream))


def gcm_tag(key, nonce, aad, sent):
    def turned(block):
        return int(f"{number(block):0128b}"[::-1], 2)

    h, total = turned(aes(key, bytes(16))), 0
    data = padded(aad) + padded(sent) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(sent)).to_bytes(8, "big")
    for i in range(0, len(data), 16):
        total ^= turned(data[i:i + 16])
        wide = 0
        for bit in range(128):
            wide ^= total << bit if h >> bit & 1 else 0
        for bit in range(254, 127, -1):
            wide ^= (1 << 128 | 0x87) << bit - 128 if wide >> bit & 1 else 0
        total = wide
    mask = aes(key, nonce + b"\x00\x00\x00\x01")
    return bytes(a ^ b for a, b in zip(int(f"{total:0128b}"[::-1], 2).to_bytes(16, "big"), mask))


def chacha_block(key, counter, nonce):
    def rotate(value, bits):
        return (value << bits | value >> 32 - bits) & 0xFFFFFFFF

    raw = b"expand 32-byte k" + key + counter.to_bytes(4, "little") + nonce
    first = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 64, 4)]
    s = list(first)
    for turn in range(20):
        for i in range(4):
            shift = turn % 2
            a, b, c, d = i, 4 + (i + shift) % 4, 8 + (i + 2 * shift) % 4, 12 + (i + 3 * shift) % 4
            for bits_d, bits_b in ((16, 12), (8, 7)):
                s[a] = s[a] + s[b] & 0xFFFFFFFF
                s[d] = rotate(s[d] ^ s[a], bits_d)
                s[c] = s[c] + s[d] & 0xFFFFFFFF
                s[b] = rotate(s[b] ^ s[c], bits_b)
    return b"".join((x + y & 0xFFFFFFFF).to_bytes(4, "little") for x, y in zip(s, first))


def chacha_crypt(key, nonce, text):
    stream = b"".join(chacha_block(key, 1 + i, nonce) for i in range(-(-len(text) // 64)))
    return bytes(a ^ b for a, b in zip(text, stream))


def chacha_tag(key, nonce, aad, sent):
    once = chacha_block(key, 0, nonce)[:32]
    data = padded(aad) + padded(sent) + len(aad).to_bytes(8, "little") + len(sent).to_bytes(8, "little")
    r, total = int.from_bytes(once[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF, 0
    for i in range(0, len(data), 16):
        total = (total + int.from_bytes(data[i:i + 16] + b"\x01", "little")) * r % (2**130 - 5)
    return ((total + int.from_bytes(once[16:], "little")) % 2**128).to_bytes(16, "little")


def crypt(aead, key, nonce, text):
    return (gcm_crypt if aead == 1 else chacha_crypt)(key, nonce, text)


def tag_of(aead, key, nonce, aad, sent):
    return (gcm_tag if aead == 1 else chacha_tag)(key, nonce, aad, sent)


# HKDF.

def extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk, info, size):
    out, block = b"", b""
    for counter in range(1, -(-size // 32) + 1):
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
    return out[:size]


# RFC 9180.

class Refused(Exception):
    """A refusal, with the name that the library gives it."""


KEM = b"KEM\x00\x10"


def hpke(aead):
    return b"HPKE\x00\x10\x00\x01" + aead.to_bytes(2, "big")


def labeled_extract(suite, salt, label, ikm):
    return extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite, prk, label, info, size):
    return expand(prk, size.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info, size)


def public_key(secret):
    if not 0 < number(secret) < N:
        raise Refused("Secret")
    return key_of(times(number(secret), G))


def candidate(ikm, counter):
    return labeled_expand(KEM, labeled_extract(KEM, b"", b"dkp_prk", ikm), b"candidate", bytes([counter]), 32)


def derive_key_pair(ikm):
    for counter in range(256):
        secret = candidate(ikm, counter)
        if 0 < number(secret) < N:
            return secret, public_key(secret)
    raise Refused("Pair")


def dh(secret, key):
    point = point_of(key)
    product = None if point is None else times(number(secret), point)
    if product is None:
        raise Refused("Key")
    return octets(product[0])


def extract_and_expand(product, context):
    return labeled_expand(KEM, labeled_extract(KEM, b"", b"eae_prk", product), b"shared_secret", context, 32)


def encap(ephemeral, recipient):
    enc = public_key(ephemeral)
    return extract_and_expand(dh(ephemeral, recipient), enc + recipient), enc


def decap(enc, secret):
    own = public_key(secret)
    return extract_and_expand(dh(secret, enc), enc + own)


class Context:
    def __init__(self, aead, mode, shared, info, psk=b"", psk_id=b""):
        if mode == 1 and not (psk and psk_id):
            raise Refused("Psk")
        self.aead, suite = aead, hpke(aead)
        self.around = (bytes([mode]) + labeled_extract(suite, b"", b"psk_id_hash", psk_id)
                       + labeled_extract(suite, b"", b"info_hash", info))
        self.secret = labeled_extract(suite, shared, b"secret", psk)
        self.key = labeled_expand(suite, self.secret, b"key", self.around, 16 if aead == 1 else 32)
        self.base_nonce = labeled_expand(suite, self.secret, b"base_nonce", self.around, 12)
        self.exporter_secret = labeled_expand(suite, self.secret, b"exp", self.around, 32)

    def nonce(self, seq):
        return (number(self.base_nonce) ^ seq).to_bytes(12, "big")

    def seal(self, seq, aad, text):
        sent = crypt(self.aead, self.key, self.nonce(seq), text)
        return sent + tag_of(self.aead, self.key, self.nonce(seq), aad, sent)

    def open(self, seq, aad, sealed):
        if len(sealed) < 16 or tag_of(self.aead, self.key, self.nonce(seq), aad, sealed[:-16]) != sealed[-16:]:
            raise Refused("Tag")
        return crypt(self.aead, self.key, self.nonce(seq), sealed[:-16])

    def export(self, exporter_context, size):
        return labeled_expand(hpke(self.aead), self.exporter_secret, b"sec", exporter_context, size)


def refusal(function, *arguments):
    """The name of the refusal, or None."""
    try:
        function(*arguments)
    except Refused as why:
        return str(why)
    return None


# The checks of the model.

def expect(where, what, got, wanted):
    if got != wanted:
        raise ValueError(f"{where}: the model differs: {what}.")


def values(part):
    return {name: bytes.fromhex(value) for name, value in part.items() if isinstance(value, str) and name != "section"}


def context_of(part):
    v = values(part)
    return Context(part["aead_id"], part["mode"], v["shared_secret"], v["info"], v.get("psk", b""), v.get("psk_id", b""))


def check_part(part):
    """Every value that the RFC prints for one setup."""
    where, v = part["section"], values(part)
    expect(where, "the ephemeral pair", derive_key_pair(v["ikmE"]), (v["skEm"], v["pkEm"]))
    expect(where, "the recipient's pair", derive_key_pair(v["ikmR"]), (v["skRm"], v["pkRm"]))
    expect(where, "Encap", encap(v["skEm"], v["pkRm"]), (v["shared_secret"], v["enc"]))
    expect(where, "Decap", decap(v["enc"], v["skRm"]), v["shared_secret"])
    context = context_of(part)
    expect(where, "key_schedule_context", context.around, v["key_schedule_context"])
    for name in ("secret", "key", "base_nonce", "exporter_secret"):
        expect(where, name, getattr(context, name), v[name])
    for one in part["encryptions"]:
        seq, (aad, nonce, pt, ct) = one["seq"], (bytes.fromhex(one[name]) for name in ("aad", "nonce", "pt", "ct"))
        expect(where, f"nonce {seq}", context.nonce(seq), nonce)
        expect(where, f"message {seq}", context.seal(seq, aad, pt), ct)
        expect(where, f"opening {seq}", context.open(seq, aad, ct), pt)
    for one in part["exports"]:
        expect(where, "an export", context.export(bytes.fromhex(one["exporter_context"]), 32),
               bytes.fromhex(one["exported_value"]))


def check_again():
    expect("DeriveKeyPair", "the first candidate is out of range", number(candidate(AGAIN, 0)) >= N, True)
    expect("DeriveKeyPair", "the second one is used", derive_key_pair(AGAIN)[0], candidate(AGAIN, 1))


def lemma_lists():
    """The lists of lemmas/Vectors.antt: appendix A.3.1, parts of A.5.1 and A.3.2, and the pair from AGAIN."""
    lists = {}
    for prefix, part, names in (("rfc", PARTS[0], ("info", "ikmE", "skEm", "pkRm", "skRm", "enc", "shared_secret", "key",
                                                   "base_nonce", "exporter_secret")),
                                ("rfc5", PARTS[2], ("info", "shared_secret", "key", "base_nonce", "exporter_secret")),
                                ("rfc_psk", PARTS[1], ("info", "shared_secret", "psk", "psk_id", "key", "base_nonce",
                                                       "exporter_secret"))):
        v = values(part)
        lists |= {f"{prefix}_{name}": v[name] for name in names}
        for one in part["encryptions"]:
            if one["seq"] in {"rfc": (0, 256), "rfc5": (1,)}.get(prefix, ()):
                lists |= {f"{prefix}_aad_{one['seq']}": bytes.fromhex(one["aad"]),
                          f"{prefix}_ct_{one['seq']}": bytes.fromhex(one["ct"])}
    v = values(PARTS[0])
    lists["rfc_pt"] = bytes.fromhex(PARTS[0]["encryptions"][0]["pt"])
    lists["rfc_dh"] = dh(v["skEm"], v["pkRm"])
    lists["rfc_exporter_context"] = bytes.fromhex(PARTS[0]["exports"][2]["exporter_context"])
    lists["rfc_exported"] = bytes.fromhex(PARTS[0]["exports"][2]["exported_value"])
    lists |= {"again_ikm": AGAIN, "again_first": candidate(AGAIN, 0), "again_second": candidate(AGAIN, 1),
              "again_prk": labeled_extract(KEM, b"", b"dkp_prk", AGAIN), "again_key": derive_key_pair(AGAIN)[1]}
    return lists


def antt_lists():
    out = []
    for name, data in lemma_lists().items():
        rows = [" ∷ ".join(map(str, data[i:i + 16])) for i in range(0, len(data), 16)]
        out.append(f"abbrev pub {name} : List ℕ\n{name} =\n    " + "\n    ∷ ".join(rows) + " ∷ []\n")
    return "\n".join(out)


def check_lemmas():
    text = (HERE / "../lemmas/Vectors.antt").read_text(encoding="utf-8")
    named = {name: bytes(int(n) for n in re.findall(r"\d+", body))
             for name, body in re.findall(r"^((?:rfc|rfc5|again)_\w+) =\n((?: .*\n)+)", text, re.M)}
    if named != lemma_lists():
        raise ValueError("lemmas/Vectors.antt does not hold the values of the RFC and of the model.")


# The generated cases.

def pattern(size, start):
    return bytes((start + 73 * i) % 256 for i in range(size))


def literal(data, indent):
    """An array literal, wrapped at sixteen bytes a line."""
    rows = [", ".join(f"{byte:#04x}" for byte in data[i:i + 16]) for i in range(0, len(data), 16)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


def root(square):
    y = pow(square, (P + 1) // 4, P)
    return y if y * y % P == square % P else None


def first_x(start, step):
    while root(side(start)) is None:
        start += step
    return start


def odd_point():
    """A point of order 3 on y^2 = x^3 - 3x + b for another b."""
    x = 1
    while True:
        other = (9 - 3 * x**4 + 18 * x * x) * pow(12 * x, -1, P) % P
        y = root(side(x, other))
        if y:
            return x, y
        x += 1


def bad_keys():
    """Lists of bytes that are no public key of this KEM."""
    good = key_of(times(7, G))
    x, y = times(7, G)
    small = first_x(0, 1)
    low = root(side(small))
    near = first_x(5, 1)
    compressed = bytes([2 + y % 2]) + octets(x)
    return [
        ("nothing", b""), ("one zero byte, which SEC 1 uses for the point at infinity", bytes(1)),
        ("the compressed form", compressed), ("x and y without the byte 4", good[1:]),
        ("the last byte is missing", good[:-1]),
        ("one byte more", good + b"\x00"), ("the byte 4 twice", b"\x04" + good),
        ("the compressed form, filled with zeros", compressed + bytes(32)),
        ("65 zero bytes", bytes(65)), ("the hybrid form", bytes([6 + y % 2]) + good[1:]),
        ("the first byte is 2", b"\x02" + good[1:]), ("the first byte is 132", b"\x84" + good[1:]),
        ("x = 0 and y = 0", b"\x04" + bytes(64)), ("y is one too high", key_of((x, y + 1))),
        ("x is one too high", key_of((x + 1, y))), ("x and y are exchanged", key_of((y, x))),
        ("x is p", b"\x04" + octets(P) + octets(low)),
        ("x is p and a little more", b"\x04" + octets(P + near) + octets(root(side(near)))),
        ("y is p", b"\x04" + octets(x) + octets(P)), ("all bits are set", b"\x04" + b"\xff" * 64),
        ("a point of order 2 on another curve", key_of((1, 0))),
        ("a point of order 3 on another curve", key_of(odd_point())),
    ]


def good_edges():
    """Secrets and keys at the ends of their ranges: these are right, and the shared secret can be all zeros."""
    zero = key_of((0, root(B)))
    return [
        ("the largest ephemeral secret", octets(N - 1), octets(2)),
        ("the smallest one, and the largest secret of the recipient", octets(1), octets(N - 1)),
        ("both secrets are 1", octets(1), octets(1)),
    ], zero


def vectors():
    lines = [f"//! Generated by hpkep256/tests/reference.py. Cases 1 to {FIRST} live in main.rt. The keys are public:",
             "//! never use them.", "", "use stack_hpkep256::{Aead, Refusal};", "",
             "use super::{check_bad_key, check_bad_secret, check_export, check_message, check_pair, check_setup, check_shot,",
             "    check_zero, Setup};", "",
             "/// The text of every message of the appendices.",
             f"pub(super) const TEXT: [u8; 29] = {literal(bytes.fromhex(PARTS[0]['encryptions'][0]['pt']), 0)};", ""]
    for part in PARTS:
        v = values(part)
        lines += [f"/// Appendix {part['section']}.",
                  f"pub(super) const {part['section'].replace('.', '')}: Setup = Setup {{",
                  f"    aead: {AEADS[part['aead_id']]},"]
        for field, key in (("ephemeral", "skEm"), ("secret", "skRm"), ("recipient", "pkRm"), ("enc", "enc")):
            lines.append(f"    {field}: {literal(v[key], 4)},")
        lines += ["};", ""]
    lines += ["pub(super) fn run() -> u8 {"]
    index = FIRST

    def case(note, function, *arguments):
        nonlocal index
        index += 1
        lines.append(f"    // {note}")
        lines.append(f"    if !{function}(")
        for argument in arguments:
            text = f"&{literal(argument, 8)}" if isinstance(argument, bytes) else str(argument)
            lines.append(f"        {text},")
        lines.append(f"    ) {{ return {index}; }}")

    for part in PARTS:
        v, where = values(part), f"Appendix {part['section']}"
        name = f"&{part['section'].replace('.', '')}"
        psk, psk_id = v.get("psk", b""), v.get("psk_id", b"")
        case(f"{where}: the ephemeral key pair.", "check_pair", v["ikmE"], v["skEm"], v["pkEm"])
        case(f"{where}: the recipient's key pair.", "check_pair", v["ikmR"], v["skRm"], v["pkRm"])
        case(f"{where}: enc.", "check_setup", name, v["info"], psk, psk_id)
        for one in part["encryptions"]:
            case(f"{where}: sequence number {one['seq']}.", "check_message", name, v["info"], psk, psk_id, one["seq"],
                 bytes.fromhex(one["aad"]), bytes.fromhex(one["ct"]))
        for one in part["exports"]:
            case(f"{where}: an exported value.", "check_export", name, v["info"], psk, psk_id,
                 bytes.fromhex(one["exporter_context"]), bytes.fromhex(one["exported_value"]))
    case("The first candidate is not below the order, and the second one is used.", "check_pair", AGAIN,
         *derive_key_pair(AGAIN))
    # Values of the model alone: texts around the ends of blocks, and exports of other lengths.
    for part in PARTS:
        v, name = values(part), f"&{part['section'].replace('.', '')}"
        for size in (0, 1, 15, 16, 17, 63, 64, 65, 200):
            info, aad, text = pattern(size % 7 * 11, 5), pattern(size % 5 * 9, 7), pattern(size, 11)
            psk, psk_id = (pattern(32 + size, 13), pattern(1 + size % 9, 17)) if part["mode"] else (b"", b"")
            context = Context(part["aead_id"], part["mode"], v["shared_secret"], info, psk, psk_id)
            case(f"The model: one message of {size} bytes.", "check_shot", name, info, psk, psk_id, aad, text,
                 context.seal(0, aad, text))
        for size in (0, 31, 33, 100):
            case(f"The model: {size} exported bytes.", "check_export", name, v["info"], v.get("psk", b""),
                 v.get("psk_id", b""), pattern(size, 19), context_of(part).export(pattern(size, 19), size))
    # Keys and secrets that are refused, and some at the ends of their ranges that are not.
    for note, key in bad_keys():
        expect("bad keys", note, refusal(encap, octets(5), key), "Key")
        expect("bad keys", note, refusal(decap, key, octets(5)), "Key")
        case(f"No public key: {note}.", "check_bad_key", key)
    for note, secret in (("0", 0), ("n", N), ("n + 1", N + 1), ("2^256 - 1", 2**256 - 1)):
        expect("bad secrets", note, refusal(public_key, octets(secret)), "Secret")
        case(f"No secret: {note}.", "check_bad_secret", octets(secret))
    edges, zero = good_edges()
    for aead in AEADS:
        for note, ephemeral, secret in edges:
            lines.append(f"    // At the end of a range: {note}.")
            index += 1
            shared, enc = encap(ephemeral, public_key(secret))
            sealed = Context(aead, 0, shared, b"edge").seal(0, b"", b"edge")
            parts = (ephemeral, secret, public_key(secret), enc)
            fields = (AEADS[aead], *(literal(part, 8) for part in parts))
            setup = "".join(f"        {field}: {value},\n" for field, value in
                            zip(("aead", "ephemeral", "secret", "recipient", "enc"), fields))
            lines.append(f"    if !check_shot(&Setup {{\n{setup}    }}, b\"edge\", &[], &[], &[], b\"edge\", "
                         f"&{literal(sealed, 4)}) {{ return {index}; }}")
        # [1]Q for the point Q with x = 0: the product is 32 zero bytes, and it is not refused.
        shared, enc = encap(octets(1), zero)
        expect("x = 0", "the product", dh(octets(1), zero), bytes(32))
        case("The product has x = 0, and is taken.", "check_zero", AEADS[aead], zero, enc,
             Context(aead, 0, shared, b"").seal(0, b"", b"zero"))
    if index > 255:
        raise ValueError("A process exit code holds at most 255 cases.")
    return "\n".join([*lines, "    0", "}", ""])


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    cli.add_argument("--lists", action="store_true", help="print the lists for lemmas/Vectors.antt")
    options = cli.parse_args()
    for part in PARTS:
        check_part(part)
    check_again()
    if options.emit or options.lists:
        print(vectors() if options.emit else antt_lists(), end="")
        return
    check_lemmas()
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale HPKE cases. Review the output of --emit")
    print(f"Checked {sum(len(part['encryptions']) for part in PARTS)} messages and "
          f"{sum(len(part['exports']) for part in PARTS)} exports of RFC 9180, appendices A.3 and A.5, with their key "
          "schedules, and that the Rattle cases are current.")


if __name__ == "__main__":
    main()
