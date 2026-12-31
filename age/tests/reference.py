"""A model of age v1 for X25519 identities, from c2sp.org/age, RFC 5869, 7748, 8439 and BIP 173.

python3 -B age/tests/reference.py           checks the model on vectors/, and that src/cases.rt is up to date.
python3 -B age/tests/reference.py --write   writes src/cases.rt again.

vectors/ has the files of C2SP/CCTV (age/testdata at commit b88c4b206254ac543df240097e0f1fcc6a664821) with
one X25519 identity, no armor and no compression. Their license is 0BSD, CC0-1.0 or the Unlicense.
"""
import base64, hashlib, hmac, re, struct, sys, zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
CHUNK = 65536


def unpadded(text):
    """Canonical Base64 without padding, or None."""
    if not re.fullmatch(rb"[A-Za-z0-9+/]*", text) or len(text) % 4 == 1:
        return None
    raw = base64.b64decode(text + b"=" * (-len(text) % 4))
    return raw if base64.b64encode(raw).rstrip(b"=") == text else None


def hkdf(ikm, salt, info):
    prk = hmac.digest(salt or bytes(32), ikm, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")


def x25519(k, u):
    p, a24 = 2**255 - 19, 121665
    k = bytearray(k); k[0] &= 248; k[31] = k[31] & 127 | 64
    k, u = int.from_bytes(k, "little"), int.from_bytes(u, "little") % 2**255 % p
    x2, z2, x3, z3, swap = 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = k >> t & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % p, b * b % p, d * a % p, c * b % p
        e = aa - bb
        x3, z3, x2, z2 = (da + cb)**2 % p, u * (da - cb)**2 % p, aa * bb % p, e * (aa + a24 * e) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def chacha(key, counter, nonce):
    start = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, *struct.unpack("<8L", key), counter, *struct.unpack("<3L", nonce)]
    s = start[:]
    def quarter(a, b, c, d):
        for x, y, z, n in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = s[x] + s[y] & 0xffffffff
            v = s[z] ^ s[x]
            s[z] = (v << n | v >> 32 - n) & 0xffffffff
    for _ in range(10):
        for i in range(4): quarter(i, i + 4, i + 8, i + 12)
        for i in range(4): quarter(i, (i + 1) % 4 + 4, (i + 2) % 4 + 8, (i + 3) % 4 + 12)
    return struct.pack("<16L", *(a + b & 0xffffffff for a, b in zip(s, start)))


def open_box(key, nonce, box):
    """ChaCha20-Poly1305 without additional data. None if the tag is wrong or missing."""
    if len(box) < 16:
        return None
    body, tag = box[:-16], box[-16:]
    one = chacha(key, 0, nonce)
    r = int.from_bytes(one[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    data = body + bytes(-len(body) % 16) + struct.pack("<QQ", 0, len(body))
    acc = 0
    for i in range(0, len(data), 16):
        acc = (acc + int.from_bytes(data[i:i + 16], "little") + (1 << 128)) * r % (2**130 - 5)
    if ((acc + int.from_bytes(one[16:32], "little")) % 2**128).to_bytes(16, "little") != tag:
        return None
    stream = b"".join(chacha(key, 1 + i, nonce) for i in range((len(body) + 63) // 64))
    return bytes(a ^ b for a, b in zip(body, stream))


def identity(text):
    """The 32 secret bytes of AGE-SECRET-KEY-1..., all upper case or all lower case. None for other text."""
    if text not in (text.upper(), text.lower()):
        return None
    text = text.lower()
    hrp, digits = b"age-secret-key-", b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    if not text.startswith(hrp + b"1") or len(text) != len(hrp) + 1 + 52 + 6:
        return None
    values = [digits.find(c) for c in text[len(hrp) + 1:]]
    if -1 in values:
        return None
    check = 1
    for v in [c >> 5 for c in hrp] + [0] + [c & 31 for c in hrp] + values:
        top = check >> 25
        check = (check & 0x1ffffff) << 5 ^ v
        for i, g in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            check ^= g if top >> i & 1 else 0
    number = 0
    for v in values[:52]:
        number = number << 5 | v
    if check != 1 or number & 15:
        return None
    return (number >> 4).to_bytes(32, "big")


def header(data):
    """(stanzas as (arguments, body), the bytes under the MAC, the MAC, the rest) or None."""
    line = b"age-encryption.org/v1\n"
    if not data.startswith(line):
        return None
    at, stanzas = len(line), []
    while True:
        end = data.find(b"\n", at)
        if end < 0:
            return None
        text = data[at:end]
        if text.startswith(b"---"):
            mac = unpadded(text[4:]) if text.startswith(b"--- ") else None
            if mac is None or len(mac) != 32 or not stanzas:
                return None
            return stanzas, data[:at + 3], mac, data[end + 1:]
        if not re.fullmatch(rb"->( [\x21-\x7e]+)+", text):
            return None
        arguments, body, at = text[3:].split(b" "), b"", end + 1
        while True:
            end = data.find(b"\n", at)
            if end < 0:
                return None
            part = unpadded(data[at:end])
            if part is None or end - at > 64:
                return None
            body, short, at = body + part, end - at < 64, end + 1
            if short:
                break
        stanzas.append((arguments, body))


def unwrap(secret, stanzas):
    """The file key, 'no match', or None for a stanza that must be refused."""
    if len(stanzas) > 1 and any(a[0] == b"scrypt" for a, _ in stanzas):
        return None
    public = x25519(secret, bytes([9]) + bytes(31))
    for arguments, body in stanzas:
        if arguments[0] != b"X25519":
            continue
        share = unpadded(arguments[1]) if len(arguments) == 2 else None
        if share is None or len(share) != 32 or len(body) != 32:
            return None
        shared = x25519(secret, share)
        if shared == bytes(32):
            return None
        key = open_box(hkdf(shared, share + public, b"age-encryption.org/v1/X25519"), bytes(12), body)
        if key is not None:
            return key
    return "no match"


def decrypt(secret, data):
    parsed = header(data)
    if parsed is None:
        return "header failure", b""
    stanzas, signed, mac, payload = parsed
    key = unwrap(secret, stanzas)
    if key is None:
        return "header failure", b""
    if key == "no match":
        return key, b""
    if hmac.digest(hkdf(key, b"", b"header"), signed, "sha256") != mac:
        return "HMAC failure", b""
    if len(payload) < 16:
        return "header failure", b""
    stream, rest, out, count = hkdf(key, payload[:16], b"payload"), payload[16:], b"", 0
    while True:
        # A full chunk may be a middle one even if nothing follows. Then the end is missing, which the
        # next round finds. The test files fix this order, since they hash what a reader releases.
        box, rest = rest[:CHUNK + 16], rest[CHUNK + 16:]
        nonce, last = count.to_bytes(11, "big"), False
        plain = open_box(stream, nonce + b"\x00", box) if len(box) == CHUNK + 16 else None
        if plain is None:
            plain, last = open_box(stream, nonce + b"\x01", box), True
        if plain is None or not plain and count:
            return "payload failure", out
        out, count = out + plain, count + 1
        if last:
            return ("payload failure" if rest else "success"), out


def read_vector(path):
    head, _, data = path.read_bytes().partition(b"\n\n")
    fields = [line.split(": ", 1) for line in head.decode().split("\n")]
    if ("compressed", "zlib") in map(tuple, fields):
        data = zlib.decompress(data)
    return fields, data


def cases():
    """The text of src/cases.rt. The model has to give each file the answer that it names."""
    show = lambda data: "[" + ", ".join(map(str, data)) + "]"
    rows, files = [], sorted((HERE / "vectors").iterdir())
    for number, path in enumerate(files, 1):
        fields, data = read_vector(path)
        want = dict(fields)
        secret = identity(want["identity"].encode())
        verdict, out = decrypt(secret, data)
        assert verdict == want["expect"], (path.name, verdict)
        assert "payload" not in want or hashlib.sha256(out).hexdigest() == want["payload"], path.name
        key = show(bytes.fromhex(want["file key"])) if verdict in ("success", "payload failure") else None
        call = f"opens(&{show(secret)}, &{show(data)}, &{key})" if key else f"stays_shut(&{show(secret)}, &{show(data)})"
        rows.append(f"    // {path.name}: {verdict}\n    if !{call} {{\n        return {number};\n    }}\n")
    return len(files), """//! Generated by age/tests/reference.py from the files in vectors/. Their identities are public: never use them.

use super::{opens, stays_shut};

pub(super) fn run() -> u8 {
""" + "".join(rows) + "    0\n}\n"


if __name__ == "__main__":
    count, text = cases()
    target = HERE / "src/cases.rt"
    if sys.argv[1:] == ["--write"]:
        target.write_text(text)
    assert target.read_text() == text, "src/cases.rt is not what this script writes"
    print(f"The model agrees with {count} files of the age test suite, and src/cases.rt is up to date.")
