"""Check Web Push against a model of our own and generate the Rattle cases.

The model shares nothing with the library. SHA-256 and HMAC are Python's. P-256, AES-128, GCM, ECDSA and the check of a
JSON claims set are written here. It needs no other package and no network.

vectors.json holds the examples of RFC 8291, RFC 8188 and RFC 8292, and VECTORS.txt says where they come from.
"""

import argparse
import base64
import hashlib
import hmac
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
DAY = 86400


def unbase(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def rebase(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


# ---- P-256, FIPS 186-5 and SP 800-186, with affine points and None for the point at infinity

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def plus(p, q):
    if p is None or q is None:
        return q if p is None else p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        slope = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return x, (slope * (p[0] - x) - p[1]) % P


def times(n, p):
    out = None
    while n:
        if n & 1:
            out = plus(out, p)
        p, n = plus(p, p), n >> 1
    return out


def octets(point):
    return point[0].to_bytes(32, "big") + point[1].to_bytes(32, "big")


def public_of(secret):
    """The 65 bytes of the uncompressed form, or None."""
    d = int.from_bytes(secret, "big")
    return b"\x04" + octets(times(d, G)) if 0 < d < N else None


def point_of(key):
    if len(key) != 65 or key[0] != 4:
        return None
    x, y = int.from_bytes(key[1:33], "big"), int.from_bytes(key[33:], "big")
    good = x < P and y < P and (y * y - (x * x * x + A * x + B)) % P == 0
    return (x, y) if good else None


def shared(secret, key):
    d, point = int.from_bytes(secret, "big"), point_of(key)
    return times(d, point)[0].to_bytes(32, "big") if 0 < d < N and point else None


def mac(key, *parts):
    return hmac.new(key, b"".join(parts), hashlib.sha256).digest()


def ecdsa_sign(secret, message):
    """The deterministic signature of RFC 6979, section 3.2."""
    d, digest = int.from_bytes(secret, "big"), hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    short = (z % N).to_bytes(32, "big")
    key, value = bytes(32), b"\x01" * 32
    for mark in (b"\x00", b"\x01"):
        key = mac(key, value, mark, secret, short)
        value = mac(key, value)
    while True:
        value = mac(key, value)
        k = int.from_bytes(value, "big")
        if 0 < k < N:
            r = times(k, G)[0] % N
            s = pow(k, -1, N) * (z + r * d) % N
            if r and s:
                return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        key = mac(key, value, b"\x00")
        value = mac(key, value)


def ecdsa_verify(key, message, signature):
    point = point_of(key)
    if point is None or len(signature) != 64:
        return False
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    if not (0 < r < N and 0 < s < N):
        return False
    z, back = int.from_bytes(hashlib.sha256(message).digest(), "big"), pow(s, -1, N)
    found = plus(times(z * back % N, G), times(r * back % N, point))
    return found is not None and found[0] % N == r


# ---- AES-128 and GCM, FIPS 197 and SP 800-38D

def double(a):
    return (a << 1) ^ (0x11B if a & 0x80 else 0)


def sbox():
    logs, powers, a = {}, [], 1
    for i in range(255):
        logs[a] = i
        powers.append(a)
        a ^= double(a)
    table = []
    for byte in range(256):
        b = powers[-logs[byte] % 255] if byte else 0
        table.append(b ^ 0x63)
        for turn in range(1, 5):
            table[-1] ^= ((b << turn) | (b >> (8 - turn))) & 0xFF
    return table


SBOX = sbox()


def aes(key, block):
    words, rcon = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        word = list(words[-1])
        if i % 4 == 0:
            word = [SBOX[b] for b in word[1:] + word[:1]]
            word[0] ^= rcon
            rcon = double(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], word)])
    state = [a ^ b for a, b in zip(block, sum(words[:4], []))]
    for turn in range(1, 11):
        state = [SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if turn < 10:
            mixed = []
            for c in range(0, 16, 4):
                col = state[c:c + 4]
                every = col[0] ^ col[1] ^ col[2] ^ col[3]
                mixed += [col[i] ^ every ^ double(col[i] ^ col[(i + 1) % 4]) for i in range(4)]
            state = mixed
        state = [a ^ b for a, b in zip(state, sum(words[4 * turn:4 * turn + 4], []))]
    return bytes(state)


def stream(key, nonce, data, first):
    out = b""
    for at in range(0, len(data), 16):
        pad = aes(key, nonce + (first + at // 16).to_bytes(4, "big"))
        out += bytes(a ^ b for a, b in zip(data[at:at + 16], pad))
    return out


def gcm_tag(key, nonce, sealed):
    h, y = int.from_bytes(aes(key, bytes(16)), "big"), 0
    whole = sealed + bytes(-len(sealed) % 16) + (8 * len(sealed)).to_bytes(16, "big")
    for at in range(0, len(whole), 16):
        x, v, y = y ^ int.from_bytes(whole[at:at + 16], "big"), h, 0
        for bit in range(127, -1, -1):
            if x >> bit & 1:
                y ^= v
            v = (v >> 1) ^ (0xE1 << 120 if v & 1 else 0)
    return stream(key, nonce, y.to_bytes(16, "big"), 1)


# ---- RFC 8188 and RFC 8291

def expand(prk, info, size):
    return mac(prk, info, b"\x01")[:size]


def derive(salt, ikm):
    prk = mac(salt, ikm)
    return prk, expand(prk, b"Content-Encoding: aes128gcm\x00", 16), expand(prk, b"Content-Encoding: nonce\x00", 12)


def message_ikm(ecdh, auth, ua_public, as_public):
    return expand(mac(auth, ecdh), b"WebPush: info\x00" + ua_public + as_public, 32)


def protect(key, nonce, plain):
    sealed = stream(key, nonce, plain, 2)
    return sealed + gcm_tag(key, nonce, sealed)


def body(secret, salt, ua_public, auth, plain, rs=4096, idlen=None):
    """A body with any record in it, also a wrong one."""
    own = public_of(secret)
    _, key, nonce = derive(salt, message_ikm(shared(secret, ua_public), auth, ua_public, own))
    return salt + rs.to_bytes(4, "big") + bytes([len(own) if idlen is None else idlen]) + own + protect(key, nonce, plain)


def seal(secret, salt, ua_public, auth, text, padding):
    """The body, or the set of the reasons to refuse."""
    wrong = set()
    if len(text) + padding > 3993:
        wrong.add("Long")
    if public_of(secret) is None:
        wrong.add("Secret")
    if point_of(ua_public) is None:
        wrong.add("Key")
    return wrong or body(secret, salt, ua_public, auth, text + b"\x02" + bytes(padding))


def open_(secret, auth, data):
    """The text, or the one reason to refuse, in the order of the library."""
    if len(data) < 103 or data[20] != 65:
        return "Header"
    salt, rs, own, rest = data[:16], int.from_bytes(data[16:20], "big"), data[21:86], data[86:]
    if rs < 18 or len(rest) > rs:
        return "Header"
    mine = public_of(secret)
    if mine is None:
        return "Secret"
    ecdh = shared(secret, own)
    if ecdh is None:
        return "Key"
    _, key, nonce = derive(salt, message_ikm(ecdh, auth, mine, own))
    if gcm_tag(key, nonce, rest[:-16]) != rest[-16:]:
        return "Sealed"
    plain = stream(key, nonce, rest[:-16], 2).rstrip(b"\x00")
    return plain[:-1] if plain[-1:] == b"\x02" else "Sealed"


# ---- RFC 8292

HEADER = b'{"typ":"JWT","alg":"ES256"}'
ORIGIN = re.compile(rb"(https://([a-z0-9_-]+(?:\.[a-z0-9_-]+)*)(?::([1-9][0-9]{0,4}))?)(?:[/?#].*)?", re.S)
SUBJECT = re.compile(rb"(?:mailto:|https:)[!#-\[\]-~]*")


def origin(url):
    found = ORIGIN.fullmatch(url)
    if not found or (found[3] and (found[3] == b"443" or int(found[3]) > 65535)):
        return None
    return found[1]


def claims_of(audience, expires, subject):
    claims = {"aud": audience.decode(), "exp": expires}
    if subject:
        claims["sub"] = subject.decode()
    return json.dumps(claims, separators=(",", ":")).encode()


def value_of(secret, claims, header=HEADER):
    signed = rebase(header) + b"." + rebase(claims)
    return b"vapid t=" + signed + b"." + rebase(ecdsa_sign(secret, signed)) + b", k=" + rebase(public_of(secret))


def vapid(secret, endpoint, subject, now, expires):
    """The value, or the set of the reasons to refuse."""
    wrong = set()
    audience = origin(endpoint)
    if audience is None:
        wrong.add("Audience")
    if subject and not SUBJECT.fullmatch(subject):
        wrong.add("Subject")
    if not now < expires <= now + DAY or expires >= 10**11:
        wrong.add("Expiry")
    if public_of(secret) is None:
        wrong.add("Secret")
    if wrong:
        return wrong
    claims = claims_of(audience, expires, subject)
    return {"Long"} if len(claims) > 1024 else value_of(secret, claims)


def strict(text):
    """Base64url that is the text of some bytes, or None."""
    if not re.fullmatch(rb"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    return data if rebase(data) == text else None


def unique(pairs):
    if len({name for name, _ in pairs}) != len(pairs):
        raise ValueError("a name occurs twice")
    return dict(pairs)


def is_time(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def check(field, audience, wanted, now, room):
    """The key, the claims and the expiry, or the one reason to refuse."""
    if field[:6].lower() != b"vapid " or b'"' in field:
        return "Header"
    given = [part.strip(b" \t") for part in field[6:].split(b",")]
    tokens = [part[2:] for part in given if part[:2].lower() == b"t="]
    keys = [part[2:] for part in given if part[:2].lower() == b"k="]
    if len(tokens) != 1 or len(keys) != 1:
        return "Header"
    key = strict(keys[0])
    if key is None or len(key) != 65 or key[0] != 4:
        return "Header"
    if wanted is not None and key != wanted:
        return "Key"
    parts = [strict(part) for part in tokens[0].split(b".")]
    if len(parts) != 3:
        return "Token(Why::Signature)" if b"." in tokens[0] else "Token(Why::Malformed)"
    if parts[0] is None:
        return "Token(Why::Malformed)"
    if parts[1] is not None and len(parts[1]) > room:
        return "Room"
    if None in parts or not ecdsa_verify(key, tokens[0].rpartition(b".")[0], parts[2]):
        return "Token(Why::Signature)"
    try:
        header = json.loads(parts[0], object_pairs_hook=unique)
    except ValueError:
        return "Token(Why::Header)"
    if header.get("alg") != "ES256":
        return "Token(Why::Algorithm)"
    if "crit" in header:
        return "Token(Why::Critical)"
    if header.get("typ", "JWT").upper() != "JWT":
        return "Token(Why::Typ)"
    try:
        claims = json.loads(parts[1])
    except ValueError:
        return "Token(Why::Payload)"
    if not all(is_time(claims.get(name, 0)) for name in ("exp", "nbf", "iat")):
        return "Token(Why::Claim)"
    if "exp" not in claims:
        return "Token(Why::NoExpiry)"
    if now >= claims["exp"]:
        return "Token(Why::Expired)"
    if now < claims.get("nbf", 0):
        return "Token(Why::TooEarly)"
    named = claims.get("aud")
    if audience.decode() not in (named if isinstance(named, list) else [named]):
        return "Token(Why::Audience)"
    return "Expiry" if claims["exp"] > now + DAY else (key, parts[1], claims["exp"])


# ---- The cases

RFC = {name: unbase(text) for name, text in VECTORS["rfc8291"].items()}
VAPID = VECTORS["rfc8292"]
FIELD = f"vapid t={VAPID['t']}, k={VAPID['k']}".encode()
PUSH = b"https://push.example.net"
TIME = VAPID["exp"] - 3600
# Two secrets that everybody knows: the bytes 1 to 32, and 33 to 64.
ONE, TWO = bytes(range(1, 33)), bytes(range(33, 65))


def change(data, at, by=1):
    return data[:at] + bytes([data[at] ^ by]) + data[at + 1:]


def seal_cases():
    a, s, u, t, text = (RFC[name] for name in ("as_private", "salt", "ua_public", "auth_secret", "plaintext"))
    size = len(text) + 103
    yield "The example of RFC 8291, with exactly the room that it needs.", (a, s, u, t, text, 0, size), None
    yield "With padding, and more room.", (a, s, u, t, text, 7, 200), None
    yield "An empty text.", (a, s, u, t, b"", 0, 103), None
    yield "An empty text with padding.", (a, s, u, t, b"", 20, 140), None
    yield "A text that ends with the delimiter and zeros.", (ONE, s, u, t, b"\x02\x00\x00", 2, 120), None
    yield "One block and a bit, with another secret and salt.", (TWO, change(s, 0), u, t, bytes(range(40)), 0, 160), None
    yield "One byte of room too few.", (a, s, u, t, text, 0, size - 1), "Room"
    yield "No room.", (a, s, u, t, b"", 0, 0), "Room"
    yield "The secret 0.", (bytes(32), s, u, t, text, 0, 200), "Secret"
    yield "The secret n.", (N.to_bytes(32, "big"), s, u, t, text, 0, 200), "Secret"
    yield "The secret n - 1.", ((N - 1).to_bytes(32, "big"), s, u, t, text, 0, 200), None
    yield "A key that is not on the curve.", (a, s, change(u, 64), t, text, 0, 200), "Key"
    yield "A key that begins with 2.", (a, s, b"\x02" + u[1:], t, text, 0, 200), "Key"
    yield "The key with zeros for the point at infinity.", (a, s, b"\x04" + bytes(64), t, text, 0, 200), "Key"
    yield "A text above the limit.", (a, s, u, t, bytes(200), 3794, 4200), "Long"


def open_cases():
    p, t, right, text = (RFC[name] for name in ("ua_private", "auth_secret", "body", "plaintext"))
    a, s, u = RFC["as_private"], RFC["salt"], RFC["ua_public"]
    room = len(right) - 102

    def made(plain, rs=4096, idlen=None):
        return body(a, s, u, t, plain, rs, idlen)

    yield "The example of RFC 8291, with exactly the room that it needs.", (p, t, right, room), None
    yield "With more room.", (p, t, right, 100), None
    yield "With padding.", (p, t, made(text + b"\x02" + bytes(9)), 60), None
    yield "An empty text.", (p, t, made(b"\x02"), 1), None
    yield "An empty text with padding.", (p, t, made(b"\x02" + bytes(5)), 6), None
    yield "A text that ends with the delimiter and zeros.", (p, t, made(b"\x02\x00\x02\x00"), 10), None
    yield "The smallest record size.", (p, t, made(b"\x07\x02", 18), 10), None
    yield "A record that is one byte longer than its size.", (p, t, made(b"\x07\x07\x02", 18), 10), "Header"
    yield "The record size 17.", (p, t, made(b"\x02", 17), 10), "Header"
    yield "The highest record size.", (p, t, made(b"\x07\x02", 2**32 - 1), 10), None
    yield "Nothing.", (p, t, b"", 10), "Header"
    yield "Only a header.", (p, t, right[:86], 10), "Header"
    yield "No byte for the delimiter.", (p, t, made(b""), 10), "Header"
    yield "An idlen of 64.", (p, t, made(b"\x07\x02", idlen=64), 10), "Header"
    yield "The one record of RFC 8188 section 3.1, without a key in its header.", (
        p, t, unbase(VECTORS["rfc8188_one"]["body"]), 60), "Header"
    yield "The two records of RFC 8188 section 3.2.", (p, t, unbase(VECTORS["rfc8188_two"]["body"]), 60), "Header"
    yield "One byte of room too few.", (p, t, right, room - 1), "Room"
    yield "Without the last byte.", (p, t, right[:-1], 60), "Sealed"
    yield "With one byte more.", (p, t, right + b"\x00", 60), "Sealed"
    yield "Another salt.", (p, t, change(right, 0), 60), "Sealed"
    yield "Another ciphertext.", (p, t, change(right, 86), 60), "Sealed"
    yield "Another tag.", (p, t, change(right, len(right) - 1, 128), 60), "Sealed"
    yield "Another sender's key on the curve.", (p, t, right[:21] + public_of(ONE) + right[86:], 60), "Sealed"
    yield "A sender's key that is not on the curve.", (p, t, change(right, 85), 60), "Key"
    yield "A sender's key that begins with 3.", (p, t, change(right, 21, 7), 60), "Key"
    yield "Another authentication secret.", (p, change(t, 15), right, 60), "Sealed"
    yield "Another receiver.", (ONE, t, right, 60), "Sealed"
    yield "The secret 0.", (bytes(32), t, right, 60), "Secret"
    yield "The delimiter 1, of a record that is not the last.", (p, t, made(b"\x07\x01\x00"), 60), "Sealed"
    yield "Only zeros.", (p, t, made(bytes(4)), 60), "Sealed"
    yield "No delimiter before the padding.", (p, t, made(b"\x07\x00"), 60), "Sealed"
    yield "Bytes behind the delimiter.", (p, t, made(b"\x02\x07\x00"), 60), "Sealed"
    # The two keys in the key info in the wrong order.
    own = public_of(a)
    _, key, nonce = derive(s, message_ikm(shared(a, u), t, own, u))
    yield "The keys in the wrong order.", (p, t, right[:86] + protect(key, nonce, text + b"\x02"), 60), "Sealed"


def large_cases():
    yield 3993, 0
    yield 3992, 1
    yield 0, 3993
    yield 3994, 0
    yield 3993, 1


def vapid_cases():
    mail = b"mailto:push@example.com"
    yield "The audience, the expiry and the subject of RFC 8292.", (
        ONE, PUSH + b"/p/JzLQ3raZJfFBR0aqvOMsLrt54w4rJUsV", mail, TIME, TIME + 3600, 400), None
    yield "24 hours, and no subject.", (ONE, PUSH, b"", TIME, TIME + DAY, 300), None
    yield "24 hours and a second.", (ONE, PUSH, b"", TIME, TIME + DAY + 1, 300), "Expiry"
    yield "An expiry that is now.", (ONE, PUSH, b"", TIME, TIME, 300), "Expiry"
    yield "An expiry before now.", (ONE, PUSH, b"", TIME, TIME - 1, 300), "Expiry"
    yield "One second.", (TWO, PUSH, b"", 0, 1, 300), None
    yield "The highest expiry.", (TWO, PUSH, b"", 10**11 - 2, 10**11 - 1, 300), None
    yield "An expiry above it.", (TWO, PUSH, b"", 10**11 - 1, 10**11, 300), "Expiry"
    yield "Times in milliseconds.", (TWO, PUSH, b"", 1800000000000, 1800043200000, 300), "Expiry"
    yield "The time and the expiry at the end of their type.", (TWO, PUSH, b"", 2**64 - 2, 2**64 - 1, 300), "Expiry"
    yield "A port and a query.", (ONE, b"https://push.example.net:8443?a=b", b"https://example.com/contact", 5, 6, 400), None
    yield "No https.", (ONE, b"http://push.example.net/", mail, 5, 6, 400), "Audience"
    yield "No endpoint.", (ONE, b"", mail, 5, 6, 400), "Audience"
    yield "A subject with a quote.", (ONE, PUSH, b'mailto:a","aud":"x', 5, 6, 400), "Subject"
    yield "A subject with a backslash.", (ONE, PUSH, b"mailto:a\\", 5, 6, 400), "Subject"
    yield "A subject with a line feed.", (ONE, PUSH, b"mailto:a\n", 5, 6, 400), "Subject"
    yield "A subject with a space.", (ONE, PUSH, b"mailto: a", 5, 6, 400), "Subject"
    yield "A subject with a byte above ASCII.", (ONE, PUSH, b"mailto:\xc3\xa9", 5, 6, 400), "Subject"
    yield "A subject that is a plain address.", (ONE, PUSH, b"push@example.com", 5, 6, 400), "Subject"
    yield "The secret 0.", (bytes(32), PUSH, mail, 5, 6, 400), "Secret"
    whole = len(vapid(ONE, PUSH, mail, 5, 6))
    yield "Exactly the room that it needs.", (ONE, PUSH, mail, 5, 6, whole), None
    yield "One byte of room too few.", (ONE, PUSH, mail, 5, 6, whole - 1), "Room"
    free = 1024 - len(claims_of(PUSH, 6, b"mailto:"))
    yield "The longest claims.", (ONE, PUSH, b"mailto:" + b"a" * free, 5, 6, 1589), None
    yield "One byte more.", (ONE, PUSH, b"mailto:" + b"a" * (free + 1), 5, 6, 1700), "Long"


def check_cases():
    key, other = unbase(VAPID["k"]), public_of(ONE)
    token, shown = VAPID["t"].encode(), VAPID["k"].encode()
    end = VAPID["exp"]
    size = len(unbase(VAPID["t"].split(".")[1]))

    def signed(claims, header=HEADER):
        return value_of(ONE, claims if isinstance(claims, bytes) else json.dumps(claims, separators=(",", ":")).encode(), header)

    push = PUSH.decode()
    yield "The example of RFC 8292, an hour before its expiry.", (FIELD, PUSH, None, TIME, size), None
    yield "With the key of the subscription.", (FIELD, PUSH, key, TIME, 100), None
    yield "With another key.", (FIELD, PUSH, other, TIME, 100), "Key"
    yield "One byte of room too few.", (FIELD, PUSH, None, TIME, size - 1), "Room"
    yield "24 hours before the expiry.", (FIELD, PUSH, None, end - DAY, 100), None
    yield "A second earlier.", (FIELD, PUSH, None, end - DAY - 1, 100), "Expiry"
    yield "The last second.", (FIELD, PUSH, None, end - 1, 100), None
    yield "The expiry itself.", (FIELD, PUSH, None, end, 100), "Token(Why::Expired)"
    yield "Another audience.", (FIELD, b"https://push.example.org", None, TIME, 100), "Token(Why::Audience)"
    yield "The audience with a slash.", (FIELD, PUSH + b"/", None, TIME, 100), "Token(Why::Audience)"
    yield "The other order, capital names, blanks and unknown parameters.", (
        b"VAPID  K=" + shown + b" ,\tx=1,,T=" + token + b"\t, tt=2", PUSH, None, TIME, 100), None
    yield "Two tokens.", (FIELD + b", t=" + token, PUSH, None, TIME, 100), "Header"
    yield "Two keys.", (b"vapid k=" + shown + b"," + FIELD[6:], PUSH, None, TIME, 100), "Header"
    yield "No token.", (b"vapid k=" + shown, PUSH, None, TIME, 100), "Header"
    yield "No key.", (b"vapid t=" + token, PUSH, None, TIME, 100), "Header"
    yield "Another scheme.", (b"Bearer" + FIELD[5:], PUSH, None, TIME, 100), "Header"
    yield "No field.", (b"", PUSH, None, TIME, 100), "Header"
    yield "A quoted string in which a token stands.", (b'vapid x="a, t=b", ' + FIELD[6:], PUSH, None, TIME, 100), "Header"
    yield "A key with the sign for padding.", (FIELD + b"=", PUSH, None, TIME, 100), "Header"
    yield "A key without its last character.", (FIELD[:-1], PUSH, None, TIME, 100), "Header"
    yield "A key without the byte 4.", (b"vapid t=" + token + b", k=" + rebase(key[1:]), PUSH, None, TIME, 100), "Header"
    yield "A compressed key.", (b"vapid t=" + token + b", k=" + rebase(b"\x03" + key[1:33]), PUSH, None, TIME, 100), "Header"
    yield "A key that is not on the curve.", (
        b"vapid t=" + token + b", k=" + rebase(change(key, 64)), PUSH, None, TIME, 100), "Token(Why::Signature)"
    yield "The key of somebody else.", (b"vapid t=" + token + b", k=" + rebase(other), PUSH, None, TIME, 100), "Token(Why::Signature)"
    yield "Another signature.", (
        b"vapid t=" + token[:-1] + b"Q, k=" + shown, PUSH, None, TIME, 100), "Token(Why::Signature)"
    yield "A token without dots.", (b"vapid t=abcd, k=" + shown, PUSH, None, TIME, 100), "Token(Why::Malformed)"
    yield "An empty token.", (b"vapid t=, k=" + shown, PUSH, None, TIME, 100), "Token(Why::Malformed)"
    yield "No aud.", (signed({"exp": 50}), PUSH, None, 5, 100), "Token(Why::Audience)"
    yield "No exp.", (signed({"aud": push}), PUSH, None, 5, 100), "Token(Why::NoExpiry)"
    yield "An aud with two names.", (signed({"aud": ["https://a.example", push], "exp": 50}), PUSH, None, 5, 100), None
    yield "An nbf to come.", (signed({"aud": push, "exp": 50, "nbf": 6}), PUSH, None, 5, 100), "Token(Why::TooEarly)"
    yield "An exp that is a text.", (signed({"aud": push, "exp": "50"}), PUSH, None, 5, 100), "Token(Why::Claim)"
    yield "No JSON.", (signed(b"{"), PUSH, None, 5, 100), "Token(Why::Payload)"
    yield "Another algorithm in the header.", (
        signed({"aud": push, "exp": 50}, b'{"alg":"none"}'), PUSH, None, 5, 100), "Token(Why::Algorithm)"
    yield "A header without typ.", (signed({"aud": push, "exp": 50}, b'{"alg":"ES256"}'), PUSH, None, 5, 100), None
    yield "A header with crit.", (
        signed({"aud": push, "exp": 50}, b'{"alg":"ES256","crit":["x"]}'), PUSH, None, 5, 100), "Token(Why::Critical)"


ORIGINS = [
    (b"https://push.example.net/p/abc", True), (b"https://push.example.net", True), (b"https://push.example.net?x", True),
    (b"https://push.example.net#x", True), (b"https://push.example.net:1/x", True), (b"https://push.example.net:65535/", True),
    (b"https://push.example.net:65536/", False), (b"https://push.example.net:443/", False), (b"https://push.example.net:080/", False),
    (b"https://push.example.net:/", False), (b"https://push.example.net:8a/", False), (b"https://push.example.net:100000/", False),
    (b"https://10.0.0.1/x", True), (b"https://[::1]/x", False), (b"https://a@push.example.net/", False),
    (b"https://a:b@push.example.net/", False), (b"https://Push.example.net/", False), (b"HTTPS://push.example.net/", False),
    (b"https:/push.example.net/", False), (b"https:///x", False), (b"https://", False), (b"https://a..b/", False),
    (b"https://.a/", False), (b"https://a./", False), (b"https://a\\b/", False), (b"https://a%2eb/", False),
    (b"https://a b/", False), (b"https://\xc3\xa9/", False), (b"https://a\"b/", False), (b" https://a/", False),
    (b"https://a/\"\\\n", True), (b"wss://a/", False),
]


def literal(data):
    return 'b"' + "".join(chr(b) if 32 <= b < 127 and b not in (34, 92) else f"\\x{b:02x}" for b in data) + '"'


def array(data):
    return "&[" + ", ".join(map(str, data)) + "]"


def cases():
    lines = ["//! Generated by webpush/tests/reference.py. The secret keys here are known to everybody: never use them.", "",
             "use super::{checks_check, checks_large, checks_open, checks_origin, checks_seal, checks_vapid};",
             "use stack_jwt::Refusal as Why;", "use stack_webpush::Refusal;", ""]
    rows, reached = [], set()

    def agree(title, outcome, found):
        refused = isinstance(found, (set, str))
        if refused != (outcome is not None) or (refused and outcome not in found):
            raise ValueError(f"{title}: expected {outcome}, and the model says {found}.")
        reached.add(outcome)

    for title, (a, s, u, t, text, padding, room), outcome in seal_cases():
        found = seal(a, s, u, t, text, padding)
        if not isinstance(found, set) and len(found) > room:
            found = {"Room"}
        agree("seal: " + title, outcome, found)
        said = f"Err(Refusal::{outcome})" if outcome else f"Ok({array(found)})"
        rows.append((title, f"checks_seal({array(a)}, {array(s)}, {array(u)}, {array(t)}, {literal(text)}, {padding}, {room}, {said})"))
    for title, (p, t, data, room), outcome in open_cases():
        found = open_(p, t, data)
        if found != "Header" and room < len(data) - 102:
            found = {"Room"}
        agree("open: " + title, outcome, found)
        said = f"Err(Refusal::{outcome})" if outcome else f"Ok({literal(found)})"
        rows.append((title, f"checks_open({array(p)}, {array(t)}, {array(data)}, {room}, {said})"))
    for size, padding in large_cases():
        found = seal(RFC["as_private"], RFC["salt"], RFC["ua_public"], RFC["auth_secret"], b"\x5a" * size, padding)
        digest = "None" if isinstance(found, set) else f"Some({array(hashlib.sha256(found).digest())})"
        if (len(found) == 4096) != (size + padding == 3993):
            raise ValueError("The model has another limit.")
        rows.append((f"{size} bytes with {padding} of padding.", f"checks_large({size}, {padding}, {digest})"))
    for title, (secret, endpoint, subject, now, expires, room), outcome in vapid_cases():
        found = vapid(secret, endpoint, subject, now, expires)
        if not isinstance(found, set):
            if check(found, origin(endpoint), public_of(secret), now, 1024)[2] != expires:
                raise ValueError(f"{title}: the model does not accept its own field.")
            if len(found) > room:
                found = {"Room"}
        agree("vapid: " + title, outcome, found)
        said = f"Err(Refusal::{outcome})" if outcome else f"Ok({literal(found)})"
        rows.append((title, f"checks_vapid({array(secret)}, {literal(endpoint)}, {literal(subject)}, {now}, {expires}, {room}, {said})"))
    for title, (field, audience, wanted, now, room), outcome in check_cases():
        found = check(field, audience, wanted, now, room)
        agree("check: " + title, outcome, found)
        said = f"Err(Refusal::{outcome})" if outcome else f"Ok(({array(found[0])}, {literal(found[1])}, {found[2]}))"
        key = "None" if wanted is None else f"Some({array(wanted)})"
        rows.append((title, f"checks_check({literal(field)}, {literal(audience)}, {key}, {now}, {room}, {said})"))
    for url, good in ORIGINS:
        found = origin(url)
        if (found is not None) != good:
            raise ValueError(f"The model takes {url} for {found}.")
        rows.append((None, f"checks_origin({literal(url)}, {'None' if found is None else f'Some({literal(found)})'})"))
    for name in ("Long", "Room", "Secret", "Key", "Header", "Sealed", "Audience", "Subject", "Expiry"):
        if name not in reached:
            raise ValueError(f"No case for {name}.")
    if len(rows) > 250:
        raise ValueError("Too many cases for an exit code.")
    functions = []
    for start in range(0, len(rows), 10):
        functions.append(f"part_{start // 10 + 1}")
        lines += [f"fn {functions[-1]}() -> u8 {{"]
        for number, (title, call) in enumerate(rows[start:start + 10], start + 3):
            lines += [f"    // {title}"] * (title is not None)
            lines += [f"    if !{call} {{ return {number}; }}"]
        lines += ["    0", "}", ""]
    lines += ["pub(super) fn run() -> u8 {"]
    for name in functions:
        lines += [f"    let failed = {name}();", "    if failed != 0 {", "        return failed;", "    }"]
    return "\n".join([*lines, "    0", "}", ""]), len(rows)


def check_model():
    """Every value that the three RFCs print, from the inputs that they print."""
    v = RFC
    if public_of(v["as_private"]) != v["as_public"] or public_of(v["ua_private"]) != v["ua_public"]:
        raise ValueError("The keys of RFC 8291 do not fit.")
    ecdh = shared(v["as_private"], v["ua_public"])
    if not ecdh == v["ecdh_secret"] == shared(v["ua_private"], v["as_public"]):
        raise ValueError("Another shared secret than in RFC 8291.")
    if mac(v["auth_secret"], ecdh) != v["prk_key"] or b"WebPush: info\x00" + v["ua_public"] + v["as_public"] != v["key_info"]:
        raise ValueError("Another PRK_key or key_info than in RFC 8291.")
    if message_ikm(ecdh, v["auth_secret"], v["ua_public"], v["as_public"]) != v["ikm"]:
        raise ValueError("Another IKM than in RFC 8291.")
    if derive(v["salt"], v["ikm"]) != (v["prk"], v["cek"], v["nonce"]):
        raise ValueError("Another PRK, CEK or NONCE than in RFC 8291.")
    if protect(v["cek"], v["nonce"], v["record"]) != v["ciphertext"] or v["header"] + v["ciphertext"] != v["body"]:
        raise ValueError("Another ciphertext than in RFC 8291.")
    one, two = ({name: unbase(text) for name, text in VECTORS[row].items() if name != "text"} for row in ("rfc8188_one", "rfc8188_two"))
    if derive(one["salt"], one["ikm"]) != (one["prk"], one["cek"], one["nonce"]):
        raise ValueError("Another PRK, CEK or NONCE than in RFC 8188.")
    if one["body"] != one["salt"] + b"\x00\x00\x10\x00\x00" + protect(one["cek"], one["nonce"], one["record"]):
        raise ValueError("Another body than in RFC 8188 section 3.1.")
    _, key, nonce = derive(two["body"][:16], two["ikm"])
    text = b"I am the walrus"
    last = nonce[:-1] + bytes([nonce[-1] ^ 1])
    if two["body"][23:] != protect(key, nonce, text[:7] + b"\x01\x00") + protect(key, last, text[7:] + b"\x02"):
        raise ValueError("Another body than in RFC 8188 section 3.2.")
    claims = claims_of(VAPID["aud"].encode(), VAPID["exp"], VAPID["sub"].encode())
    start = rebase(VAPID["header"].encode()) + b"." + rebase(claims) + b"."
    if HEADER != VAPID["header"].encode() or not VAPID["t"].encode().startswith(start):
        raise ValueError("Another token than in RFC 8292.")
    if unbase(VAPID["k"]) != b"\x04" + unbase(VAPID["jwk_x"]) + unbase(VAPID["jwk_y"]):
        raise ValueError("The key of RFC 8292 is not the one of its JWK.")
    lemmas = HERE.parent / "lemmas"
    numbers = re.findall(r"\d+", (lemmas / "Examples.antt").read_text(encoding="utf-8").replace("\n", " "))
    told = " " + " ".join(numbers) + " "
    for name in ("as_public", "ua_public", "salt", "auth_secret", "ecdh_secret", "ikm", "prk", "cek", "nonce", "ciphertext"):
        if " " + " ".join(map(str, v[name])) + " " not in told:
            raise ValueError("lemmas/Examples.antt has another " + name)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    options = cli.parse_args()
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale webpush cases. Review the output of --emit")
    print(f"Checked the examples of the three RFCs and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
