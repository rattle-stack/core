"""Check signed tokens against a model of our own and generate the Rattle cases.

The model reads a token with Python's base64 and string functions and takes HMAC-SHA-256 from hmac and
hashlib. For Ed25519 it uses the model in ed25519/tests/reference.py, which adds points with the addition
law of the curve. It needs no other package and no network.

Two tokens come from others, and nothing else does: A1 is the example of RFC 7515 appendix A.1, and A4 is
the one of RFC 8037 appendix A.4.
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
spec = importlib.util.spec_from_file_location("ed25519_model", HERE.parents[1] / "ed25519/tests/reference.py")
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)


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


# ---- The tokens of the RFCs

A1_KEY = decode(b"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")
A1_HEADER = b'{"typ":"JWT",\r\n "alg":"HS256"}'
A1_PAYLOAD = b'{"iss":"joe",\r\n "exp":1300819380,\r\n "http://example.com/is_root":true}'
A1 = (b"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
      b".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
      b".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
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

HS256_JWT = b'{"alg":"HS256","typ":"JWT"}'
EDDSA_JWT = b'{"alg":"EdDSA","typ":"JWT"}'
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
          ("HS256 with the public key as its key and the header of EdDSA", PUBLIC, EDDSA_JWT, sign_hs256(PUBLIC, EDDSA_JWT, CLAIMS), False)]
    ed += [(name, PUBLIC, EDDSA_JWT, token, False) for name, token in broken(sign_ed25519(SEED, EDDSA_JWT, b"a token"))]
    return hs, ed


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
             "use super::{decodes, encodes, reads_ed25519, reads_hs256, signs_ed25519, signs_hs256};", ""]
    index = 0
    calls = {"texts": [], "hs256": [], "ed25519": [], "signing": []}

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
    hs, ed = verifying()
    for group, rows, model in (("hs256", hs, verify_hs256), ("ed25519", ed, verify_ed25519)):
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
    if index > 255:
        raise ValueError("Too many cases for an exit code.")
    titles = {"texts": "Base64url.",
              "hs256": "HS256: key, expected header, token, whether it is right, and its payload.",
              "ed25519": "Ed25519: public key, expected header, token, whether it is right, and its payload.",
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
    lines = ["-- Generated by jws/tests/reference.py. The definitions at work on small texts and on the tokens of the two",
             "-- RFCs. The checker computes both sides. It does not compute the Ed25519 equation here: the compiled tests",
             "-- do.", "",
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
              "-- The token of RFC 8037 appendix A.4 has this header, payload and signature.",
              "pub a4-text : token_of a4-header a4-payload a4-signature ≡ a4-token", "a4-text = refl", ""]
    lines.insert(lines.index("from std.Bool use Bool, ◌&&◌") + 1, "from std.Path use sym")
    return "\n".join(lines)


def check_model():
    if sign_hs256(A1_KEY, A1_HEADER, A1_PAYLOAD) != A1 or verify_hs256(A1_KEY, A1_HEADER, A1) != A1_PAYLOAD:
        raise ValueError("RFC 7515 appendix A.1 does not pass.")
    if ed25519.public_key(A4_SEED) != A4_PUBLIC or sign_ed25519(A4_SEED, A4_HEADER, A4_PAYLOAD) != A4:
        raise ValueError("RFC 8037 appendix A.4 does not pass.")
    for data in (HS256_JWT, EDDSA_JWT, A1_HEADER, A4_HEADER, CLAIMS):
        json.loads(data)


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
        cli.error("stale jws cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale jws examples. Review the output of --emit-examples")
    print(f"Checked the tokens of 2 RFCs and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
