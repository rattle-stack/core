"""Check signed tokens against a model of our own and generate the Rattle cases.

The model reads a token with Python's base64 and string functions and takes HMAC-SHA-256 from hmac and
hashlib. For Ed25519 and P-256 it uses the models in ed25519/tests/reference.py and p256/tests/reference.py,
which add points with the addition laws of the curves. The tokens that `sign_es256` has to make come from the
model in p256sign/tests/reference.py, which makes the nonce by RFC 6979. It needs no other package and no network.

Three tokens come from others, and nothing else does: A1 and A3 are the examples of RFC 7515 appendix A.1 and
A.3, and A4 is the one of RFC 8037 appendix A.4.
"""

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent


def model(name):
    """The model of another library."""
    spec = importlib.util.spec_from_file_location(name + "_model", HERE.parents[1] / name / "tests/reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ed25519, p256, p256sign = model("ed25519"), model("p256"), model("p256sign")


# ---- The model

def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def decode(text):
    """The bytes of a text, or None if it is not the one text for them."""
    if not re.fullmatch(rb"[A-Za-z0-9_-]*", text, re.ASCII) or len(text) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    return data if encode(data) == text else None


def joined(header, payload, signature):
    return b".".join((encode(header), encode(payload), encode(signature)))


def mac(key, header, payload):
    return hmac.new(key, encode(header) + b"." + encode(payload), hashlib.sha256).digest()


def sign_hs256(key, header, payload):
    return joined(header, payload, mac(key, header, payload)) if len(key) >= 32 else None


def sign_ed25519(seed, header, payload):
    return joined(header, payload, ed25519.sign(seed, encode(header) + b"." + encode(payload)))


def ecdsa(secret, text):
    """The signature r || s by FIPS 186-5 section 6.4.1. The nonce comes from a hash of the secret and the text.
    This is for test keys: it takes care of nothing else."""
    e = p256.number(hashlib.sha256(text).digest())
    k = 1 + p256.number(hashlib.sha512(secret.to_bytes(32, "big") + text).digest()) % (p256.N - 1)
    r = p256.multiply(k, p256.G)[0] % p256.N
    s = pow(k, -1, p256.N) * (e + r * secret) % p256.N
    if not r or not s:
        raise ValueError("Another nonce is needed.")
    return p256.pair(r, s)


def sign_es256(secret, header, payload):
    return joined(header, payload, ecdsa(secret, encode(header) + b"." + encode(payload)))


def made_es256(secret, header, payload):
    """The token of `sign_es256`, whose nonce is the one of RFC 6979. None if the 32 bytes are no secret."""
    signature = p256sign.sign_digest(secret, hashlib.sha256(encode(header) + b"." + encode(payload)).digest())
    return signature and joined(header, payload, signature)


def check(right, header, token):
    """The payload of a token that is right, or None."""
    parts = token.split(b".")
    if len(parts) != 3:
        return None
    found, payload, signature = map(decode, parts)
    if found != header or payload is None or signature is None:
        return None
    return payload if right(parts[0] + b"." + parts[1], signature) else None


def verify_hs256(key, header, token):
    return check(lambda text, signature: len(key) >= 32
                 and signature == hmac.new(key, text, hashlib.sha256).digest(), header, token)


def verify_ed25519(public, header, token):
    return check(lambda text, signature: len(signature) == 64 and ed25519.verify(public, text, signature),
                 header, token)


def verify_es256(public, header, token):
    return check(lambda text, signature: len(signature) == 64
                 and p256.verify_digest(public, hashlib.sha256(text).digest(), signature), header, token)


# ---- The tokens of the RFCs

A1_KEY = decode(b"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")
A1_HEADER = b'{"typ":"JWT",\r\n "alg":"HS256"}'
A1_PAYLOAD = b'{"iss":"joe",\r\n "exp":1300819380,\r\n "http://example.com/is_root":true}'
A1 = (b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
      b".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
      b".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
A3_SECRET = p256.number(decode(b"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"))
A3_PUBLIC = decode(b"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU") + decode(b"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
A3_HEADER = b'{"alg":"ES256"}'
A3 = (b"eyJhbGciOiJFUzI1NiJ9"
      b".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
      b".DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
A4_SEED = decode(b"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
A4_PUBLIC = decode(b"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
A4_HEADER = b'{"alg":"EdDSA"}'
A4_PAYLOAD = b"Example of Ed25519 signing"
A4 = (b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
      b".hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg")

# TEST KEYS. Anyone can read these. Never sign anything that matters with them.
KEY = hashlib.sha256(b"RattleStack jws TEST KEY 1, not a secret").digest()
SEED = hashlib.sha256(b"RattleStack jws TEST KEY 2, not a secret").digest()
PUBLIC = ed25519.public_key(SEED)
SECRET = p256.number(hashlib.sha256(b"RattleStack jws TEST KEY 3, not a secret").digest()) % p256.N
POINT = p256.pair(*p256.multiply(SECRET, p256.G))

HS256_JWT = b'{"alg":"HS256","typ":"JWT"}'
EDDSA_JWT = b'{"alg":"EdDSA","typ":"JWT"}'
ES256_JWT = b'{"alg":"ES256","typ":"JWT"}'
CLAIMS = b'{"sub":"42"}'


def loose(text):
    """Set the lowest unused bit of the last character. The bytes stay the same for a lenient reader."""
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    if len(text) % 4 == 0:
        raise ValueError("This text has no unused bits.")
    return text[:-1] + bytes([alphabet[alphabet.index(text[-1]) + 1]])


def flip(data, place):
    return data[:place] + bytes([data[place] ^ 1]) + data[place + 1:]


def broken(token):
    """Names and tokens that are all wrong, made from a right one whose parts have unused bits."""
    head, body, tail = token.split(b".")
    dot = b"."
    return (
        ("no signature", dot.join((head, body, b""))),
        ("no third part", dot.join((head, body))),
        ("one part", head),
        ("nothing", b""),
        ("four parts", token + b".e30"),
        ("a dot at the end", token + b"."),
        ("a dot at the start", b"." + token),
        ("five parts, as an encrypted token has", dot.join((head, b"", b"", body, tail))),
        ("padding after the signature", token + b"="),
        ("padding after the payload", dot.join((head, body + b"=", tail))),
        ("an unused bit in the signature", dot.join((head, body, loose(tail)))),
        ("a newline at the end", token + b"\n"),
        ("a space at the start", b" " + token),
        ("a space in the payload", dot.join((head, body[:3] + b" " + body[3:], tail))),
        ("a signature that is a character short", token[:-1]),
        ("a signature that is a character long", token + b"A"),
        ("a signature cut to 16 bytes", dot.join((head, body, encode(decode(tail)[:16])))),
        ("a bit changed in the first byte of the signature", dot.join((head, body, encode(flip(decode(tail), 0))))),
        ("a bit changed in the last byte of the signature", dot.join((head, body, encode(flip(decode(tail), len(decode(tail)) - 1))))),
        ("another payload", dot.join((head, encode(b'{"sub":"43"}'), tail))),
        ("the payload and the header swapped", dot.join((body, head, tail))),
    )


def verifying():
    """For each algorithm: name, key, expected header, token, and whether it is right."""
    none = b'{"alg":"none"}'
    good = sign_hs256(KEY, HS256_JWT, CLAIMS)
    hs = [("RFC 7515 appendix A.1", A1_KEY, A1_HEADER, A1, True),
          ("the same with its line breaks left out of the expected header", A1_KEY, b'{"typ":"JWT","alg":"HS256"}', A1, False),
          ("a token with the usual header", KEY, HS256_JWT, good, True),
          ("an empty payload", KEY, HS256_JWT, sign_hs256(KEY, HS256_JWT, b""), True),
          ("a payload that is no JSON", KEY, HS256_JWT, sign_hs256(KEY, HS256_JWT, bytes(range(240, 256))), True),
          ("an empty header, if that is what the caller expects", KEY, b"", sign_hs256(KEY, b"", CLAIMS), True),
          ("another key", flip(KEY, 31), HS256_JWT, good, False),
          ("a key of 31 bytes", KEY[:31], HS256_JWT, joined(HS256_JWT, CLAIMS, mac(KEY[:31], HS256_JWT, CLAIMS)), False),
          ("the members in another order", KEY, HS256_JWT, sign_hs256(KEY, b'{"typ":"JWT","alg":"HS256"}', CLAIMS), False),
          ("a key id in the header", KEY, HS256_JWT, sign_hs256(KEY, b'{"alg":"HS256","typ":"JWT","kid":"1"}', CLAIMS), False),
          ("the algorithm none", KEY, HS256_JWT, joined(none, CLAIMS, b""), False),
          ("the algorithm none with a right MAC", KEY, HS256_JWT, sign_hs256(KEY, none, CLAIMS), False),
          ("the algorithm none, which the caller expects", KEY, none, joined(none, CLAIMS, b""), False),
          ("a token that Ed25519 signed", KEY, HS256_JWT, sign_ed25519(SEED, EDDSA_JWT, CLAIMS), False),
          ("a token that Ed25519 signed with the header of HS256", KEY, HS256_JWT, sign_ed25519(SEED, HS256_JWT, CLAIMS), False),
          ("a token that ES256 signed", KEY, HS256_JWT, sign_es256(SECRET, ES256_JWT, CLAIMS), False),
          ("a token that ES256 signed with the header of HS256", KEY, HS256_JWT, sign_es256(SECRET, HS256_JWT, CLAIMS), False),
          ("an unused bit in the payload, with a right MAC", KEY, HS256_JWT, resigned(HS256_JWT, loose(encode(b"ab"))), False),
          ("padding in the payload, with a right MAC", KEY, HS256_JWT, resigned(HS256_JWT, b"YWI="), False),
          ("a payload of one character, with a right MAC", KEY, HS256_JWT, resigned(HS256_JWT, b"A"), False),
          ("the standard alphabet in the payload, with a right MAC", KEY, HS256_JWT, resigned(HS256_JWT, b"+/+/"), False)]
    hs += [(name, KEY, HS256_JWT, token, False) for name, token in broken(sign_hs256(KEY, HS256_JWT, b"a token"))]
    good = sign_ed25519(SEED, EDDSA_JWT, CLAIMS)
    ed = [("RFC 8037 appendix A.4", A4_PUBLIC, A4_HEADER, A4, True),
          ("a token with the usual header", PUBLIC, EDDSA_JWT, good, True),
          ("an empty payload", PUBLIC, EDDSA_JWT, sign_ed25519(SEED, EDDSA_JWT, b""), True),
          ("another key", A4_PUBLIC, EDDSA_JWT, good, False),
          ("another header", PUBLIC, A4_HEADER, good, False),
          ("the algorithm none", PUBLIC, EDDSA_JWT, joined(none, CLAIMS, b""), False),
          ("HS256 with the public key as its key", PUBLIC, EDDSA_JWT, sign_hs256(PUBLIC, HS256_JWT, CLAIMS), False),
          ("HS256 with the public key as its key, which the caller expects", PUBLIC, HS256_JWT, sign_hs256(PUBLIC, HS256_JWT, CLAIMS), False),
          ("HS256 with the public key as its key and the header of EdDSA", PUBLIC, EDDSA_JWT, sign_hs256(PUBLIC, EDDSA_JWT, CLAIMS), False),
          ("a token that ES256 signed", PUBLIC, EDDSA_JWT, sign_es256(SECRET, ES256_JWT, CLAIMS), False),
          ("a token that ES256 signed, whose header the caller expects", PUBLIC, ES256_JWT, sign_es256(SECRET, ES256_JWT, CLAIMS), False),
          ("the first half of a P-256 key as the key", POINT[:32], ES256_JWT, sign_es256(SECRET, ES256_JWT, CLAIMS), False)]
    ed += [(name, PUBLIC, EDDSA_JWT, token, False) for name, token in broken(sign_ed25519(SEED, EDDSA_JWT, b"a token"))]
    return hs, ed, ecdsa_tokens()


def ecdsa_tokens():
    """The same for ES256."""
    none = b'{"alg":"none"}'
    good = sign_es256(SECRET, ES256_JWT, CLAIMS)
    head, body, tail = good.split(b".")
    signature = decode(tail)
    r, s = p256.number(signature[:32]), p256.number(signature[32:])

    def signed(data):
        return b".".join((head, body, encode(data)))

    top = 2**256 - 1
    x, y = POINT[:32], POINT[32:]
    rows = [("RFC 7515 appendix A.3", A3_PUBLIC, A3_HEADER, A3, True),
            ("a token with the usual header", POINT, ES256_JWT, good, True),
            ("an empty payload", POINT, ES256_JWT, sign_es256(SECRET, ES256_JWT, b""), True),
            ("n - s in place of s, which ECDSA accepts too", POINT, ES256_JWT, signed(p256.pair(r, p256.N - s)), True),
            ("another key", A3_PUBLIC, ES256_JWT, good, False),
            ("another header", POINT, A3_HEADER, good, False),
            ("the algorithm none", POINT, ES256_JWT, joined(none, CLAIMS, b""), False),
            ("the algorithm none, which the caller expects", POINT, none, joined(none, CLAIMS, b""), False),
            ("HS256 with the public key as its key", POINT, ES256_JWT, sign_hs256(POINT, HS256_JWT, CLAIMS), False),
            ("HS256 with the public key as its key, which the caller expects", POINT, HS256_JWT, sign_hs256(POINT, HS256_JWT, CLAIMS), False),
            ("HS256 with the public key as its key and the header of ES256", POINT, ES256_JWT, sign_hs256(POINT, ES256_JWT, CLAIMS), False),
            ("a token that Ed25519 signed", POINT, ES256_JWT, sign_ed25519(SEED, EDDSA_JWT, CLAIMS), False),
            ("a token that Ed25519 signed, whose header the caller expects", POINT, EDDSA_JWT, sign_ed25519(SEED, EDDSA_JWT, CLAIMS), False),
            ("a token that Ed25519 signed with the header of ES256", POINT, ES256_JWT, sign_ed25519(SEED, ES256_JWT, CLAIMS), False),
            ("the signature in DER", POINT, ES256_JWT, signed(p256.encode_der(signature)), False),
            ("s before r", POINT, ES256_JWT, signed(p256.pair(s, r)), False),
            ("r is 0", POINT, ES256_JWT, signed(p256.pair(0, s)), False),
            ("s is 0", POINT, ES256_JWT, signed(p256.pair(r, 0)), False),
            ("r and s are 0", POINT, ES256_JWT, signed(bytes(64)), False),
            ("r is n", POINT, ES256_JWT, signed(p256.pair(p256.N, s)), False),
            ("s is n", POINT, ES256_JWT, signed(p256.pair(r, p256.N)), False),
            ("r and s are 2^256 - 1", POINT, ES256_JWT, signed(p256.pair(top, top)), False),
            ("a zero byte before r and before s", POINT, ES256_JWT, signed(b"\0" + signature[:32] + b"\0" + signature[32:]), False),
            ("the key with y before x", y + x, ES256_JWT, good, False),
            ("a key that is not on the curve", flip(POINT, 63), ES256_JWT, good, False),
            ("a key of 64 zero bytes", bytes(64), ES256_JWT, good, False)]
    return rows + [(name, POINT, ES256_JWT, token, False) for name, token in broken(sign_es256(SECRET, ES256_JWT, b"a token"))]


def signing_es256():
    """Name, secret, header and payload, also at the borders: where a block of SHA-256 or a group of base64url ends, and
    secrets that are out of range."""
    key, n = p256sign.octets(SECRET), p256.N
    rows = [("the key, header and payload of RFC 7515 appendix A.3", p256sign.octets(A3_SECRET), A3_HEADER, A1_PAYLOAD),
            ("the usual header", key, ES256_JWT, CLAIMS), ("nothing", key, b"", b""),
            ("no payload", key, ES256_JWT, b""), ("no header", key, b"", CLAIMS),
            ("a header of 28 bytes", key, b'{"alg":"ES256","typ":"JWT"} ', CLAIMS),
            ("a header of 29 bytes", key, b'{"alg":"ES256","typ":"JWT"}  ', CLAIMS),
            ("bytes that are no text", key, ES256_JWT, bytes(range(226, 256)) + bytes(range(10)))]
    # The signing input is the 20 characters of the header {"alg":"ES256"}, a dot and the text of the payload.
    rows += [(f"a payload of {size} bytes, so that SHA-256 reads {21 + len(encode(bytes(size)))} bytes", key, A3_HEADER,
              bytes(7 * i % 256 for i in range(size))) for size in (1, 2, 3, 25, 26, 30, 31, 32, 33, 73, 74, 80, 81, 200)]
    rows += [(f"the secret {name}", p256sign.octets(value), ES256_JWT, CLAIMS) for name, value in (
        ("1", 1), ("n - 1", n - 1), ("0", 0), ("n", n), ("n + 1", n + 1), ("2^256 - 1", 2**256 - 1))]
    for name, secret, header, payload in rows:
        token = made_es256(secret, header, payload)
        if (token is None) != (not 0 < p256.number(secret) < n):
            raise ValueError(f"{name}: the model refuses the wrong secrets.")
        if token and verify_es256(p256sign.public_key(secret), header, token) != payload:
            raise ValueError(f"{name}: the model does not accept its own token.")
    return rows


def resigned(header, body):
    """A token with any text as its payload, and the MAC that is right for that text."""
    text = encode(header) + b"." + body
    return text + b"." + encode(hmac.new(KEY, text, hashlib.sha256).digest())


def texts():
    """Bytes, and their base64url text."""
    data = [b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", b"\xfb\xff\xbf", b"\xff\xff", b"\x00"]
    everything = base64.urlsafe_b64decode(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    return [(item, encode(item)) for item in data + [everything]]


BAD_TEXTS = (b"Z", b"Zg=", b"Zg==", b"Zh", b"Zm9=", b"Zm9v\n", b" Zm9", b"Zm9vY", b"+/+/", b"Zm.v", b"Zm\x009", b"Zm9\xff", b"Zm9vZh")


# ---- The cases

def literal(data):
    out = []
    for byte in data:
        if byte in (0x22, 0x5C):
            out.append("\\" + chr(byte))
        elif 32 <= byte < 127:
            out.append(chr(byte))
        else:
            out.append({9: "\\t", 10: "\\n", 13: "\\r"}.get(byte, f"\\x{byte:02x}"))
    return 'b"' + "".join(out) + '"'


def cases():
    lines = ["//! Generated by jws/tests/reference.py. The keys here are public: never use them.", "",
             "use super::{",
             "    decodes, encodes, reads_ed25519, reads_es256, reads_hs256, signs_ed25519, signs_es256, signs_hs256,", "};", ""]
    index = 0
    calls = {"texts": [], "hs256": [], "ed25519": [], "es256": [], "signing": []}

    def case(group, name, function, arguments):
        nonlocal index
        index += 1
        calls[group] += [f"    // {name[0].upper() + name[1:]}.", f"    if !{function}("]
        calls[group] += [f"        {argument}," for argument in arguments]
        calls[group] += [f"    ) {{ return {index}; }}"]

    for data, text in texts():
        case("texts", f"{len(data)} bytes", "encodes", (literal(data), literal(text)))
        if decode(text) != data:
            raise ValueError("The model does not read its own text.")
        case("texts", "and back", "decodes", (literal(text), "true", literal(data)))
    for text in BAD_TEXTS:
        if decode(text) is not None:
            raise ValueError(f"The model reads {text}.")
        case("texts", "not a text", "decodes", (literal(text), "false", 'b""'))
    hs, ed, es = verifying()
    for group, rows, model in (("hs256", hs, verify_hs256), ("ed25519", ed, verify_ed25519), ("es256", es, verify_es256)):
        for name, key, header, token, right in rows:
            payload = model(key, header, token)
            if (payload is not None) != right:
                raise ValueError(f"{group}, {name}: the model disagrees.")
            case(group, name, "reads_" + group,
                 (literal(key), literal(header), literal(token), str(right).lower(), literal(payload or b"")))
    for name, key, header, payload in (
            ("the payload of RFC 7515 appendix A.1", A1_KEY, A1_HEADER, A1_PAYLOAD),
            ("the usual header", KEY, HS256_JWT, CLAIMS), ("nothing", KEY, b"", b""),
            ("a key of 31 bytes", KEY[:31], HS256_JWT, CLAIMS), ("no key", b"", HS256_JWT, CLAIMS)):
        case("signing", name, "signs_hs256",
             (literal(key), literal(header), literal(payload), literal(sign_hs256(key, header, payload) or b"")))
    for name, seed, header, payload in (("the payload of RFC 8037 appendix A.4", A4_SEED, A4_HEADER, A4_PAYLOAD),
                                        ("the usual header", SEED, EDDSA_JWT, CLAIMS)):
        case("signing", name, "signs_ed25519",
             (literal(seed), literal(header), literal(payload), literal(sign_ed25519(seed, header, payload))))
    for name, secret, header, payload in signing_es256():
        case("signing", name, "signs_es256",
             (literal(secret), literal(header), literal(payload), literal(made_es256(secret, header, payload) or b"")))
    if index > 253:
        raise ValueError("Too many cases for an exit code.")
    titles = {"texts": "Base64url.",
              "hs256": "HS256: key, expected header, token, whether it is right, and its payload.",
              "ed25519": "Ed25519: public key, expected header, token, whether it is right, and its payload.",
              "es256": "ES256: public key, expected header, token, whether it is right, and its payload.",
              "signing": "Signing: key or seed, header, payload, and the token, or nothing if refused."}
    for group, rows in calls.items():
        lines += [f"/// {titles[group]}", f"fn {group}() -> u8 {{", *rows, "    0", "}", ""]
    lines += ["pub(super) fn run() -> u8 {"]
    for group in calls:
        lines += [f"    let failed = {group}();", "    if failed != 0 {", "        return failed;", "    }"]
    return "\n".join([*lines, "    0", "}", ""]), index


# ---- The definitions at work

def numbers(data):
    items = [str(byte) for byte in data] + ["[]"]
    return "\n".join("    " + " ∷ ".join(items[i:i + 20]) + (" ∷" if i + 20 < len(items) else "")
                     for i in range(0, len(items), 20))


def examples():
    lines = ["-- Generated by jws/tests/reference.py. The definitions at work on small texts and on the tokens of the",
             "-- RFCs. The checker computes both sides. It computes neither the Ed25519 nor the ECDSA equation here: the",
             "-- compiled tests do.", "",
             "from Rattle.stack_hmac.specs.Defs use hmac",
             "from Rattle.stack_jws.specs.Defs use Bytes, HS256, decode, encode, signing_input, token_of, valid",
             "from Rattle.stack_sha256.specs.Defs use",
             "    Ch, H0, K, Maj, T1, T2, add_words, compress, hash_padded, next_word, round, sha256, with_next, word_at,",
             "    Σ0, Σ1, σ0, σ1",
             "from RattleGenerated.Prelude use List, [], false, refl, true, ℕ, ◌∷◌, ◌≡◌",
             "from native.Bool use ltb",
             "from native.List use replicate",
             "from std.Bool use Bool, ◌&&◌", ""]
    for number, (data, text) in enumerate(texts()):
        if len(data) > 6:
            continue
        lines += [f"-- {literal(data)[1:]} is {literal(text)[1:]}, and back.",
                  f"pub encode-{number} :", "  encode (", numbers(data) + ")", "  ≡ (", numbers(text) + ")",
                  f"encode-{number} = refl", "",
                  f"pub decode-{number} :", "  decode (", numbers(text) + ")", "  ≡ (", numbers(data) + ")",
                  f"decode-{number} = refl", ""]
    for number, text in enumerate(BAD_TEXTS):
        lines += [f"-- {literal(text)[1:]} is not well formed.", f"pub refused-{number} :", "  valid (",
                  numbers(text) + ")", "  ≡ false", f"refused-{number} = refl", ""]
    for name, data in (("a1-key", A1_KEY), ("a1-header", A1_HEADER), ("a1-payload", A1_PAYLOAD), ("a1-token", A1),
                       ("a3-header", A3_HEADER), ("a3-signature", decode(A3.split(b".")[2])), ("a3-token", A3),
                       ("a4-header", A4_HEADER), ("a4-payload", A4_PAYLOAD), ("a4-signature", decode(A4.split(b".")[2])),
                       ("a4-token", A4)):
        lines += [f"abbrev pub {name} : List ℕ", f"{name} =", numbers(data), ""]
    lines += ["small : List ℕ → Bool", "small [] = true", "small (x ∷ rest) = ltb x 256 && small rest", "",
              "bytes : (list : List ℕ) → small list ≡ true → Bytes list", "unfolding small", "bytes [] _ = tt",
              "bytes (x ∷ rest) all = (grind only all, bytes rest (grind only all))", "",
              "-- The MAC of RFC 7515 appendix A.1, computed from the definition.", "a1-text :",
              "  token_of a1-header a1-payload (hmac a1-key (signing_input a1-header a1-payload)) ≡ a1-token",
              "unfolding hmac Ch H0 K Maj T1 T2 add_words compress hash_padded next_word round sha256 with_next word_at Σ0 Σ1 σ0 σ1 replicate",
              "a1-text = refl", "",
              "-- So the token is right for its key, header and payload.",
              "pub a1-right : HS256 a1-key a1-header a1-payload a1-token", "unfolding small",
              "a1-right = (omega, bytes a1-payload refl, sym a1-text)", "",
              "-- The token of RFC 7515 appendix A.3 has this header and signature, and the payload of appendix A.1.",
              "pub a3-text : token_of a3-header a1-payload a3-signature ≡ a3-token", "a3-text = refl", "",
              "-- The token of RFC 8037 appendix A.4 has this header, payload and signature.",
              "pub a4-text : token_of a4-header a4-payload a4-signature ≡ a4-token", "a4-text = refl", ""]
    lines.insert(lines.index("from std.Bool use Bool, ◌&&◌") + 1, "from std.Path use sym")
    return "\n".join(lines)


def check_model():
    if sign_hs256(A1_KEY, A1_HEADER, A1_PAYLOAD) != A1 or verify_hs256(A1_KEY, A1_HEADER, A1) != A1_PAYLOAD:
        raise ValueError("RFC 7515 appendix A.1 does not pass.")
    if ed25519.public_key(A4_SEED) != A4_PUBLIC or sign_ed25519(A4_SEED, A4_HEADER, A4_PAYLOAD) != A4:
        raise ValueError("RFC 8037 appendix A.4 does not pass.")
    if p256.pair(*p256.multiply(A3_SECRET, p256.G)) != A3_PUBLIC or verify_es256(A3_PUBLIC, A3_HEADER, A3) != A1_PAYLOAD:
        raise ValueError("RFC 7515 appendix A.3 does not pass.")
    # The signature of appendix A.3 has a random nonce. Ours for the same key and text is another one, and is right too.
    ours = made_es256(p256sign.octets(A3_SECRET), A3_HEADER, A1_PAYLOAD)
    if ours == A3 or ours.rsplit(b".", 1)[0] != A3.rsplit(b".", 1)[0] or verify_es256(A3_PUBLIC, A3_HEADER, ours) != A1_PAYLOAD:
        raise ValueError("The signer does not fit RFC 7515 appendix A.3.")
    for text, _, r, s in p256sign.PUBLISHED:
        if p256sign.sign_digest(p256sign.octets(p256sign.SECRET), hashlib.sha256(text).digest()) != p256.pair(r, s):
            raise ValueError("RFC 6979 appendix A.2.5 does not pass.")
    for data in (HS256_JWT, EDDSA_JWT, ES256_JWT, A1_HEADER, A3_HEADER, A4_HEADER, CLAIMS):
        json.loads(data)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    cli.add_argument("--emit-examples", action="store_true", help="print lemmas/Examples.antt")
    options = cli.parse_args()
    ed25519.check_model()
    p256.check_model(None)
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if options.emit_examples:
        print(examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale jws cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale jws examples. Review the output of --emit-examples")
    print(f"Checked 3 tokens of 2 RFCs and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
