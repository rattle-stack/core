"""Check JSON Web Keys against a model of our own and generate the Rattle cases.

The model reads JSON, base64url, Ed25519 and P-256 with the model in jwt/tests/reference.py, which uses Python's
json and base64 modules, and it takes SHA-256 from hashlib. It needs no other package and no network. Each case
also names the outcome that is expected by hand, and the model has to agree.

The documents of RFC 8037 appendix A.1, A.2 and A.3, the key set of RFC 7517 appendix A.1, the P-256 key of RFC
7515 appendix A.3, and the one in the examples of RFC 9449 with its thumbprint come from others. All else is made
here.
"""

import argparse
import hashlib
import importlib.util
import json
import random
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("jwt_model", HERE.parents[1] / "jwt/tests/reference.py")
jwt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(jwt)
encode, literal, p256 = jwt.encode, jwt.literal, jwt.p256


# ---- The model

def strings(members, name):
    """The one value of the name if it is a string. None if it is anything else or not there once."""
    values = jwt.one(members, name)
    return values[0] if len(values) == 1 and jwt.is_text(values[0]) else None


TYPES = {"Ed25519": ("OKP", ("EdDSA", "Ed25519")), "P-256": ("EC", ("ES256",))}


def of_type(members, curve):
    return strings(members, "kty") == TYPES[curve][0] and strings(members, "crv") == curve


def coordinate(members, name):
    text = strings(members, name)
    data = jwt.decode(text.encode()) if text is not None and text.isascii() else None
    return data if data is not None and len(data) == 32 else None


def usable(members, curve):
    """The bytes of the key, or the reason for a refusal."""
    names = [name for name, _ in members]
    if "d" in names:
        return "Private"
    if "use" in names and strings(members, "use") != "sig":
        return "Use"
    if "key_ops" in names:
        values = jwt.one(members, "key_ops")
        listed = values[0] if len(values) == 1 else None
        if not isinstance(listed, list) or isinstance(listed, jwt.Object):
            return "Operations"
        if not any(jwt.is_text(item) and item == "verify" for item in listed):
            return "Operations"
    if "alg" in names and strings(members, "alg") not in TYPES[curve][1]:
        return "Algorithm"
    x, y = coordinate(members, "x"), coordinate(members, "y")
    if curve == "Ed25519":
        return x if x is not None else "PublicKey"
    return x + y if x is not None and y is not None and p256.valid_key(x + y) else "PublicKey"


def read(document, curve="Ed25519"):
    members = jwt.read_object(document)
    if members is None:
        return "Malformed"
    return usable(members, curve) if of_type(members, curve) else "OtherType"


def find(document, kid, curve="Ed25519"):
    members = jwt.read_object(document)
    values = jwt.one(members, "keys") if members is not None else []
    if len(values) != 1 or not isinstance(values[0], list) or isinstance(values[0], jwt.Object):
        return "Malformed"
    found = [item for item in values[0]
             if isinstance(item, jwt.Object) and of_type(item, curve) and strings(item, "kid") is not None
             and jwt.readable(strings(item, "kid")) and strings(item, "kid").encode() == kid]
    if len(found) != 1:
        return "TwoKeys" if found else "NoKey"
    return usable(found[0], curve)


def thumbprint(key):
    """RFC 7638: the required members in the order of their names, without white space."""
    members = {"kty": "OKP", "x": encode(key).decode(), "crv": "Ed25519"}
    if len(key) == 64:
        members = {"kty": "EC", "y": encode(key[32:]).decode(), "x": encode(key[:32]).decode(), "crv": "P-256"}
    return hashlib.sha256(json.dumps(members, sort_keys=True, separators=(",", ":")).encode()).digest()


# ---- The documents of the RFCs

A1 = (b'{"kty":"OKP","crv":"Ed25519",\n"d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",\n'
      b'"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}')
A2 = b'{"kty":"OKP","crv":"Ed25519",\n"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}'
A2_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
A3 = b'{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}'
A3_HASH = bytes.fromhex("90facafea9b1556698540f70c0117a22ea37bd5cf3ed3c47093c1707282b4b89")
A3_TEXT = b"kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"

# RFC 7517 appendix A.1: a key of type EC and one of type RSA.
EC = ('{"kty":"EC","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",'
      '"y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM","use":"enc","kid":"1"}')
RSA = ('{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECP'
       'ebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgn'
       'Yb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-'
       'csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}')
# The same EC key without "use" and "kid".
EC_KEY = bytes.fromhex("30a0424cd21c2944838a2d75c92b37e76ea20d9f00893a3b4eee8a3c0aafec3e"
                       "e04b65e92456d9888b52b379bdfbd51ee869ef1f0fc65b6659695b6cce081723")
# RFC 7515 appendix A.3: the key with its private part.
EC_A3 = ('{"kty":"EC",\n"crv":"P-256",\n"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",\n'
         '"y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",\n"d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}')
# RFC 9449 section 4.2 has the key and section 6.1 has its thumbprint.
DPOP = ('{"kty":"EC","x":"l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",'
        '"y":"9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA","crv":"P-256"}')
DPOP_KEY = bytes.fromhex("97cb45ae1c7edf8b55de14480910d8f730a40e5a41845e3651051f595016045b"
                         "f551388dffce93fa3ae336d34e572e3496a31e6b7abfd4c356b53409dbc64430")
DPOP_TEXT = b"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"


# ---- Keys and sets of our own

KEYS = [hashlib.sha256(b"RattleStack jwk test key %d" % i).digest() for i in range(4)]


def key(data, **more):
    members = {"kty": "OKP", "crv": "Ed25519", "x": encode(data).decode(), **more}
    return json.dumps({name: value for name, value in members.items() if value is not None}, separators=(",", ":"))


def point(number):
    """A P-256 key of our own. Its secret number is public."""
    secret = p256.number(hashlib.sha256(b"RattleStack jwk P-256 test key %d" % number).digest()) % p256.N
    return p256.pair(*p256.multiply(secret, p256.G))


POINTS = [point(i) for i in range(3)]


def ec(data, **more):
    members = {"kty": "EC", "crv": "P-256", "x": encode(data[:32]).decode(), "y": encode(data[32:]).decode(), **more}
    return json.dumps({name: value for name, value in members.items() if value is not None}, separators=(",", ":"))


def jwks(*elements):
    return ('{"keys":[' + ",".join(elements) + "]}").encode()


def singles():
    """Single keys: name, document, outcome."""
    k = KEYS[0]
    x = encode(k).decode()
    front = '{"kty":"OKP","crv":"Ed25519",'
    # The last character holds four bits of the key and two that have to be zero.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    loose = x[:-1] + alphabet[alphabet.index(x[-1]) + 1]
    rows = [
        ("RFC 8037 appendix A.1, a private key", A1, "Private"),
        ("RFC 8037 appendix A.2, its public key", A2, A2_KEY),
        ("the text of RFC 8037 appendix A.3", A3, A2_KEY),
        ("a key of our own", key(k), k),
        ("another order, with white space", f' {{ "x" : "{x}" ,\r\n\t"crv":"Ed25519" , "kty":"OKP" }} ', k),
        ("escapes in names", f'{{"\\u006bty":"OKP","c\\u0072v":"Ed25519","\\u0078":"{x}"}}', k),
        ("escapes in values", f'{{"kty":"\\u004fKP","crv":"Ed2\\u00355\\u00319","x":"\\u{ord(x[0]):04x}{x[1:]}"}}', k),
        ("members that nobody knows, one of them twice", front + f'"x":"{x}","n":1,"n":[{{"d":1}}]}}', k),
        ("use sig", key(k, use="sig"), k),
        ("use sig with an escape", front + f'"x":"{x}","use":"s\\u0069g"}}', k),
        ("use enc", key(k, use="enc"), "Use"),
        ("use in capitals", key(k, use="SIG"), "Use"),
        ("use as a list", key(k, use=["sig"]), "Use"),
        ("use null", front + f'"x":"{x}","use":null}}', "Use"),
        ("use twice", front + f'"x":"{x}","use":"sig","use":"sig"}}', "Use"),
        ("use twice, once with an escape", front + f'"x":"{x}","use":"sig","\\u0075se":"enc"}}', "Use"),
        ("key_ops with verify", key(k, key_ops=["verify"]), k),
        ("key_ops with sign and verify", key(k, key_ops=["sign", "verify"]), k),
        ("key_ops with verify after a number", key(k, key_ops=[1, "verify"]), k),
        ("key_ops with an escape", front + f'"x":"{x}","key_ops":["v\\u0065rify"]}}', k),
        ("key_ops with sign", key(k, key_ops=["sign"]), "Operations"),
        ("key_ops with nothing", key(k, key_ops=[]), "Operations"),
        ("key_ops as a string", key(k, key_ops="verify"), "Operations"),
        ("key_ops as an object", key(k, key_ops={"verify": "verify"}), "Operations"),
        ("key_ops with a list in the list", key(k, key_ops=[["verify"]]), "Operations"),
        ("key_ops twice", front + f'"x":"{x}","key_ops":["verify"],"key_ops":["verify"]}}', "Operations"),
        ("alg EdDSA", key(k, alg="EdDSA"), k),
        ("alg Ed25519, the name in RFC 9864", key(k, alg="Ed25519"), k),
        ("alg eddsa", key(k, alg="eddsa"), "Algorithm"),
        ("alg Ed448", key(k, alg="Ed448"), "Algorithm"),
        ("alg none", key(k, alg="none"), "Algorithm"),
        ("alg HS256", key(k, alg="HS256"), "Algorithm"),
        ("alg as a list", key(k, alg=["EdDSA"]), "Algorithm"),
        ("alg twice, with both names", front + f'"x":"{x}","alg":"EdDSA","alg":"Ed25519"}}', "Algorithm"),
        ("use, key_ops and alg together", key(k, use="sig", key_ops=["verify"], alg="EdDSA", kid="a"), k),
        ("d null", front + f'"x":"{x}","d":null}}', "Private"),
        ("d with an escape", front + f'"x":"{x}","\\u0064":"{x}"}}', "Private"),
        ("d twice", front + f'"x":"{x}","d":"","d":""}}', "Private"),
        ("d further inside", front + f'"x":"{x}","y":{{"d":"{x}"}}}}', k),
        ("no x", front[:-1] + "}", "PublicKey"),
        ("x twice", front + f'"x":"{x}","x":"{x}"}}', "PublicKey"),
        ("x as a list", key(k, x=[x]), "PublicKey"),
        ("an empty x", key(b""), "PublicKey"),
        ("31 bytes", key(k[:31]), "PublicKey"),
        ("33 bytes", key(k + b"\0"), "PublicKey"),
        ("64 bytes", key(k + k), "PublicKey"),
        ("42 characters", key(k, x=x[:-1]), "PublicKey"),
        ("padding", key(k, x=x + "="), "PublicKey"),
        ("a last character with bits too many", key(k, x=loose), "PublicKey"),
        ("base64 with a plus", key(k, x="+" + x[1:]), "PublicKey"),
        ("base64 with a slash", key(k, x="/" + x[1:]), "PublicKey"),
        ("a space before x", key(k, x=" " + x), "PublicKey"),
        ("a space in place of a character", key(k, x=" " + x[1:]), "PublicKey"),
        ("half of a surrogate pair in x", front + f'"x":"\\ud800{x[1:]}"}}', "PublicKey"),
        ("32 zero bytes, which nothing here tells from a key", key(bytes(32)), bytes(32)),
        ("X25519", key(k, crv="X25519"), "OtherType"),
        ("Ed448", key(k, crv="Ed448"), "OtherType"),
        ("ed25519 in small letters", key(k, crv="ed25519"), "OtherType"),
        ("no crv", key(k, crv=None), "OtherType"),
        ("crv twice", f'{{"kty":"OKP","crv":"Ed25519","crv":"Ed25519","x":"{x}"}}', "OtherType"),
        ("kty EC", key(k, kty="EC"), "OtherType"),
        ("no kty", key(k, kty=None), "OtherType"),
        ("kty twice", f'{{"kty":"OKP","kty":"RSA","crv":"Ed25519","x":"{x}"}}', "OtherType"),
        ("an EC key", EC, "OtherType"),
        ("an RSA key", RSA, "OtherType"),
        ("no members", "{}", "OtherType"),
        ("a list", "[" + key(k) + "]", "Malformed"),
        ("a string", '"OKP"', "Malformed"),
        ("nothing", "", "Malformed"),
        ("a document that ends too early", key(k)[:-1], "Malformed"),
        ("a comma too many", key(k)[:-1] + ",}", "Malformed"),
        ("two keys", key(k) + key(k), "Malformed"),
        ("a set where a key is wanted", jwks(key(k)), "OtherType"),
    ]
    return [(name, text if isinstance(text, bytes) else text.encode(), outcome) for name, text, outcome in rows]


def sets():
    """Key sets: name, set, key id, outcome."""
    a, b, c, e = KEYS
    good = key(a, kid="a")
    other = key(b, kid="b", use="sig", alg="EdDSA")
    private = json.dumps({**json.loads(A1), "kid": "p"})
    rows = [
        ("the set of RFC 7517 appendix A.1", jwks(EC, RSA), b"1", "NoKey"),
        ("that set with a key for Ed25519", jwks(EC, RSA, good), b"a", a),
        ("the key id of an EC key and of one for Ed25519", jwks(EC, key(a, kid="1")), b"1", a),
        ("the key id of an RSA key and of one for Ed25519", jwks(key(a, kid="2011-04-29"), RSA), b"2011-04-29", a),
        ("one key", jwks(good), b"a", a),
        ("the first of two", jwks(good, other), b"a", a),
        ("the second of two", jwks(good, other), b"b", b),
        ("another key id", jwks(good, other), b"c", "NoKey"),
        ("a key id in capitals", jwks(good), b"A", "NoKey"),
        ("the start of a key id", jwks(key(a, kid="ab")), b"a", "NoKey"),
        ("an empty key id, where there is none", jwks(good), b"", "NoKey"),
        ("an empty key id", jwks(key(a, kid="")), b"", a),
        ("a key without a key id", jwks(key(a)), b"", "NoKey"),
        ("no keys", jwks(), b"a", "NoKey"),
        ("a key id twice", jwks(good, key(b, kid="a")), b"a", "TwoKeys"),
        ("the same key twice", jwks(good, good), b"a", "TwoKeys"),
        ("a key id three times", jwks(good, other, good, good), b"a", "TwoKeys"),
        ("a key id twice, and another is wanted", jwks(good, other, good), b"b", b),
        ("a key id twice, once with an escape", jwks(good, key(b, kid="a").replace('"a"', '"\\u0061"')), b"a", "TwoKeys"),
        ("a key id twice, and one of the keys is for encryption", jwks(good, key(b, kid="a", use="enc")), b"a", "TwoKeys"),
        ("a key id twice, and one of the keys has no x", jwks(key(a, kid="a", x=None), good), b"a", "TwoKeys"),
        ("a key id twice, and one of the keys is for X25519", jwks(key(b, kid="a", crv="X25519"), good), b"a", a),
        ("a key id with an escape in its name and value", jwks(good.replace('"kid":"a"', '"k\\u0069d":"\\u0061"')), b"a", a),
        ("a key id that is not ASCII", jwks(key(a, kid="\u00e9\U0001f511")), "\u00e9\U0001f511".encode(), a),
        ("a key id that is a number", jwks(key(a, kid=1)), b"1", "NoKey"),
        ("a key id that is no text", jwks(good.replace('"kid":"a"', '"kid":"\\ud800"')), b"\xed\xa0\x80", "NoKey"),
        ("two key ids in one key", jwks(good.replace('"kid":"a"', '"kid":"a","kid":"a"'), other), b"a", "NoKey"),
        ("a private key", jwks(good, private), b"p", "Private"),
        ("a private key that nobody asked for", jwks(good, private), b"a", a),
        ("a key for encryption", jwks(key(a, kid="a", use="enc")), b"a", "Use"),
        ("a key for signing only", jwks(key(a, kid="a", key_ops=["sign"])), b"a", "Operations"),
        ("a key for another algorithm", jwks(key(a, kid="a", alg="ES256")), b"a", "Algorithm"),
        ("a key with padding", jwks(key(a, kid="a", x=encode(a).decode() + "=")), b"a", "PublicKey"),
        ("a key that is too short", jwks(key(a[:31], kid="a")), b"a", "PublicKey"),
        ("elements that are no keys", jwks("1", "null", '"a"', "[" + good + "]", "{}", good), b"a", a),
        ("other members in the set", b'{"kid":"a","x":{"keys":[]},"keys" : [ ' + good.encode() + b' ] ,"y":1,"y":2}', b"a", a),
        ("keys with an escape", jwks(good).replace(b"keys", b"\\u006beys"), b"a", a),
        ("keys twice", b'{"keys":[' + good.encode() + b'],"keys":[' + good.encode() + b"]}", b"a", "Malformed"),
        ("keys twice, once with an escape", b'{"keys":[' + good.encode() + b'],"key\\u0073":[]}', b"a", "Malformed"),
        ("no member keys", b'{"Keys":[' + good.encode() + b"]}", b"a", "Malformed"),
        ("keys as an object", b'{"keys":' + good.encode() + b"}", b"a", "Malformed"),
        ("keys null", b'{"keys":null}', b"a", "Malformed"),
        ("a list of keys without the object", b"[" + good.encode() + b"]", b"a", "Malformed"),
        ("a key where a set is wanted", good.encode(), b"a", "Malformed"),
        ("nothing", b"", b"a", "Malformed"),
        ("no JSON", b"<html>", b"a", "Malformed"),
        ("a byte order mark", b"\xef\xbb\xbf" + jwks(good), b"a", "Malformed"),
        ("a set that ends too early", jwks(good)[:-1], b"a", "Malformed"),
        ("a comma after the last key", jwks(good).replace(b"}]", b"},]"), b"a", "Malformed"),
        ("a byte that is no UTF-8", jwks(good, '"!"').replace(b"!", b"\xff"), b"a", "Malformed"),
        ("128 levels", jwks(good, "[" * 126 + "]" * 126), b"a", a),
        ("129 levels", jwks(good, "[" * 127 + "]" * 127), b"a", "Malformed"),
    ]
    return rows


def mixed():
    """Sets of keys in random order. The outcome by hand comes from how each set was made, not from the model."""
    source = random.Random(7517)
    rows = []
    for number in range(40):
        names = [source.choice("abcd") for _ in range(source.randint(2, 7))]
        elements, usable_for = [], {}
        for index, name in enumerate(names):
            kind = source.choice(["good", "good", "good", "EC", "RSA", "X25519", "oct", "enc"])
            data = hashlib.sha256(b"mixed %d %d" % (number, index)).digest()
            if kind in ("good", "enc"):
                extra = {"use": "enc"} if kind == "enc" else source.choice([{}, {"use": "sig"}, {"alg": "EdDSA"}])
                text = key(data, kid=name, **extra)
                usable_for.setdefault(name, []).append("Use" if kind == "enc" else data)
            elif kind == "X25519":
                text = key(data, kid=name, crv="X25519")
            elif kind == "oct":
                text = json.dumps({"kty": "oct", "k": encode(data).decode(), "kid": name})
            else:
                text = json.dumps({"kty": kind, "x" if kind == "EC" else "n": encode(data).decode(), "kid": name})
            members = list(json.loads(text).items())
            source.shuffle(members)
            elements.append(json.dumps(dict(members)))
        wanted = source.choice(names)
        made = usable_for.get(wanted, [])
        outcome = made[0] if len(made) == 1 else "TwoKeys" if made else "NoKey"
        rows.append((f"mixed set {number + 1}", jwks(*elements), wanted.encode(), outcome))
    return rows


def ec_singles():
    """Single keys for P-256: name, document, outcome."""
    k = POINTS[0]
    x, y = encode(k[:32]).decode(), encode(k[32:]).decode()
    front = '{"kty":"EC","crv":"P-256",'
    minus = k[:32] + (p256.P - p256.number(k[32:])).to_bytes(32, "big")
    # A point whose x is small has a second form with x + p, which still fits in 32 bytes.
    small = next(v for v in range(2 ** 256 - p256.P) if p256.on_curve(v, root(v)))
    low, high = p256.pair(small, root(small)), p256.pair(small + p256.P, root(small))
    rows = [
        ("the EC key of RFC 7517 appendix A.1, which is for encryption", EC, "Use"),
        ("the same without use", EC.replace('"use":"enc",', ""), EC_KEY),
        ("RFC 7515 appendix A.3, a private key", EC_A3, "Private"),
        ("its public key", EC_A3.split(',\n"d"')[0] + "}", jwt.A3_PUBLIC),
        ("the key of RFC 9449", DPOP, DPOP_KEY),
        ("a key of our own, with use, key_ops and alg", ec(k, use="sig", key_ops=["verify"], alg="ES256", kid="a"), k),
        ("escapes in names and values", f'{{"kt\\u0079":"\\u0045C","crv":"P\\u002d256","x":"{x}","\\u0079":"{y}"}}', k),
        ("the other point with this x", ec(minus), minus),
        ("use enc", ec(k, use="enc"), "Use"),
        ("key_ops with sign", ec(k, key_ops=["sign"]), "Operations"),
        ("alg ES384", ec(k, alg="ES384"), "Algorithm"),
        ("alg EdDSA", ec(k, alg="EdDSA"), "Algorithm"),
        ("alg ECDH-ES", ec(k, alg="ECDH-ES"), "Algorithm"),
        ("alg twice", front + f'"x":"{x}","y":"{y}","alg":"ES256","alg":"ES256"}}', "Algorithm"),
        ("d null", front + f'"x":"{x}","y":"{y}","d":null}}', "Private"),
        ("no x", ec(k, x=None), "PublicKey"),
        ("no y", ec(k, y=None), "PublicKey"),
        ("y twice", front + f'"x":"{x}","y":"{y}","y":"{y}"}}', "PublicKey"),
        ("y as a list", ec(k, y=[y]), "PublicKey"),
        ("x and y swapped", ec(k[32:] + k[:32]), "PublicKey"),
        ("31 bytes in y", ec(k[:63]), "PublicKey"),
        ("33 bytes in y", ec(k + b"\0"), "PublicKey"),
        ("padding after y", ec(k, y=y + "="), "PublicKey"),
        ("both coordinates in x", ec(k, x=encode(k).decode(), y=None), "PublicKey"),
        ("a point that is not on the curve", ec(k[:63] + bytes([k[63] ^ 1])), "PublicKey"),
        ("zero bytes", ec(bytes(64)), "PublicKey"),
        ("a point with a small x", ec(low), low),
        ("the same point with x + p", ec(high), "PublicKey"),
        ("P-384", ec(k, crv="P-384"), "OtherType"),
        ("secp256k1", ec(k, crv="secp256k1"), "OtherType"),
        ("no crv", ec(k, crv=None), "OtherType"),
        ("kty OKP with the curve P-256", ec(k, kty="OKP"), "OtherType"),
        ("kty EC with the curve Ed25519", ec(k, crv="Ed25519"), "OtherType"),
        ("a key for Ed25519", key(KEYS[0]), "OtherType"),
        ("an RSA key", RSA, "OtherType"),
        ("a list", "[" + ec(k) + "]", "Malformed"),
    ]
    return [(name, text.encode(), outcome) for name, text, outcome in rows]


def root(x):
    """A square root of x^3 - 3x + b modulo p if there is one, and else some other number. p is 3 modulo 4."""
    b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
    return pow(x ** 3 - 3 * x + b, (p256.P + 1) // 4, p256.P)


def ec_sets():
    """Key sets with keys for P-256: name, set, key id, outcome."""
    a, b, c = POINTS
    good, other = ec(a, kid="a"), ec(b, kid="b", use="sig", alg="ES256")
    edwards = key(KEYS[0], kid="a")
    return [
        ("the set of RFC 7517 appendix A.1", jwks(EC, RSA), b"1", "Use"),
        ("the key id of its RSA key", jwks(EC, RSA), b"2011-04-29", "NoKey"),
        ("the second of two", jwks(good, other), b"b", b),
        ("another key id", jwks(good, other), b"c", "NoKey"),
        ("the key id of a key for Ed25519 too", jwks(edwards, good), b"a", a),
        ("the key id of a key for P-384 too", jwks(good, ec(b, kid="a", crv="P-384")), b"a", a),
        ("only a key for Ed25519", jwks(edwards), b"a", "NoKey"),
        ("a key id twice", jwks(good, edwards, ec(c, kid="a")), b"a", "TwoKeys"),
        ("a key id twice, and one of the keys is not on the curve", jwks(good, ec(bytes(64), kid="a")), b"a", "TwoKeys"),
        ("a key for another algorithm", jwks(ec(a, kid="a", alg="ES384"), other), b"a", "Algorithm"),
        ("a point that is not on the curve", jwks(ec(a[32:] + a[:32], kid="a"), other), b"a", "PublicKey"),
        ("a private key", jwks(ec(a, kid="a", d=encode(bytes(32)).decode())), b"a", "Private"),
        ("no set", good.encode(), b"a", "Malformed"),
    ]


def ec_tokens():
    """The same as `tokens` for ES256."""
    payload = b'{"iss":"https://login.example","aud":"api","exp":1000}'
    header = b'{"alg":"ES256","kid":"2027-01"}'
    public = ec(jwt.POINT, kid="2027-01", use="sig", alg="ES256")
    edwards = key(jwt.PUBLIC, kid="2027-01")
    good = jwt.es256(header, payload)
    return [
        ("the key id, the key and the signature are right", good, jwks(edwards, public, RSA), 999, True),
        ("the same a second later", good, jwks(edwards, public, RSA), 1000, False),
        ("another key under the same key id", good, jwks(ec(POINTS[0], kid="2027-01")), 999, False),
        ("only a key for Ed25519 under the key id", good, jwks(edwards), 999, False),
        ("a token that Ed25519 signed", jwt.eddsa(b'{"alg":"EdDSA","kid":"2027-01"}', payload), jwks(edwards, public), 999,
         False),
    ]


def tokens():
    """A token, a set, the time, and whether the token passes with the key from the set."""
    payload = b'{"iss":"https://login.example","aud":"api","exp":1000}'
    header = b'{"alg":"EdDSA","kid":"2027-01"}'
    public = key(jwt.PUBLIC, kid="2027-01", use="sig", alg="EdDSA")
    newer = key(jwt.PUBLIC, kid="2027-01", use="sig", alg="Ed25519")
    old = key(jwt.A4_PUBLIC, kid="2026-12", use="sig")
    wrong = key(jwt.A4_PUBLIC, kid="2027-01")
    good = jwt.eddsa(header, payload)
    return [
        ("the key id, the key and the signature are right", good, jwks(EC, old, public, RSA), 999, True),
        ("the same with a key that names Ed25519", good, jwks(newer), 999, True),
        ("the same a second later", good, jwks(EC, old, public, RSA), 1000, False),
        ("another key under the same key id", good, jwks(wrong), 999, False),
        ("a set without the key", good, jwks(EC, old, RSA), 999, False),
        ("two keys under the key id", good, jwks(public, wrong), 999, False),
        ("a token without a key id", jwt.eddsa(b'{"alg":"EdDSA"}', payload), jwks(public), 999, False),
        ("a token that names another key", jwt.eddsa(b'{"alg":"EdDSA","kid":"2026-12"}', payload), jwks(old, public), 999, False),
    ]


def passes(token, document, now, curve="Ed25519"):
    kid = jwt.key_id(token)
    found = find(document, kid, curve) if kid is not None and len(kid) <= 64 else None
    if not isinstance(found, bytes):
        return False
    expected = jwt.policy(issuer="https://login.example", audience="api")
    right, algorithm = (jwt.right_ed25519, "EdDSA") if curve == "Ed25519" else (jwt.right_es256, "ES256")
    answer, _ = jwt.verify(right, algorithm, found, token, expected, now)
    return not isinstance(answer, str)


# ---- The Rattle text

def cases():
    titles = {"singles": "Single keys: document, outcome.", "sets": "Key sets: set, key id, outcome.",
              "mixed": "Sets of keys of several types, in random order.",
              "ec_singles": "Single keys for P-256, in the same way.",
              "ec_sets": "Key sets with keys for P-256, in the same way.",
              "thumbprints": "Thumbprints: key, SHA-256.",
              "tokens": "Token, set, time, and whether the token passes with the key from the set.",
              "ec_tokens": "The same for ES256."}
    calls = {group: [] for group in titles}
    index = 0

    def case(group, name, function, arguments):
        nonlocal index
        index += 1
        calls[group] += [f"    // {name[0].upper() + name[1:]}.", f"    if !{function}("]
        calls[group] += [f"        {argument}," for argument in arguments]
        calls[group] += [f"    ) {{ return {index}; }}"]

    def result(name, found, outcome):
        if found != outcome:
            raise ValueError(f"{name}: the model says {found}.")
        return f"Err(Refusal::{found})" if isinstance(found, str) else f"Ok(*{literal(found)})"

    for name, document, outcome in singles():
        case("singles", name, "reads", (literal(document), result(name, read(document), outcome)))
    for group, rows in (("sets", sets()), ("mixed", mixed())):
        for name, document, kid, outcome in rows:
            case(group, name, "finds", (literal(document), literal(kid), result(name, find(document, kid), outcome)))
    for name, document, outcome in ec_singles():
        case("ec_singles", name, "reads_p256", (literal(document), result(name, read(document, "P-256"), outcome)))
    for name, document, kid, outcome in ec_sets():
        case("ec_sets", name, "finds_p256",
             (literal(document), literal(kid), result(name, find(document, kid, "P-256"), outcome)))
    case("thumbprints", "RFC 8037 appendix A.3", "prints", (literal(A2_KEY), "*" + literal(A3_HASH)))
    for data in (*KEYS, bytes(32), b"\xff" * 32):
        case("thumbprints", "a key of our own", "prints", (literal(data), "*" + literal(thumbprint(data))))
    case("thumbprints", "RFC 9449 section 6.1", "prints_p256", (literal(DPOP_KEY), "*" + literal(jwt.decode(DPOP_TEXT))))
    for data in (POINTS[0], b"\xff" * 64):
        case("thumbprints", "a key of our own for P-256", "prints_p256", (literal(data), "*" + literal(thumbprint(data))))
    for group, rows, function, curve in (("tokens", tokens(), "passes", "Ed25519"),
                                         ("ec_tokens", ec_tokens(), "passes_p256", "P-256")):
        for name, token, document, now, outcome in rows:
            if passes(token, document, now, curve) != outcome:
                raise ValueError(f"{name}: the model disagrees.")
            case(group, name, function, (literal(token), literal(document), now, str(outcome).lower()))
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines = ["//! Generated by jwk/tests/reference.py. The keys here are public: never use them.", "",
             "use super::{finds, finds_p256, passes, passes_p256, prints, prints_p256, reads, reads_p256};",
             "use stack_jwk::Refusal;", ""]
    for group, rows in calls.items():
        lines += [f"/// {titles[group]}", f"fn {group}() -> u8 {{", *rows, "    0", "}", ""]
    lines += ["pub(super) fn run() -> u8 {"]
    for group in calls:
        lines += [f"    let failed = {group}();", "    if failed != 0 {", "        return failed;", "    }"]
    return "\n".join([*lines, "    0", "}", ""]), index


def check_model():
    """The values that the RFCs give, which are written out above and not computed."""
    if read(A2) != A2_KEY or jwt.decode(json.loads(A1)["x"].encode()) != A2_KEY:
        raise ValueError("RFC 8037 appendix A.2 does not pass.")
    if jwt.ed25519.public_key(jwt.decode(json.loads(A1)["d"].encode())) != A2_KEY:
        raise ValueError("RFC 8037 appendix A.1 does not pass.")
    if hashlib.sha256(A3).digest() != A3_HASH or thumbprint(A2_KEY) != A3_HASH or encode(A3_HASH) != A3_TEXT:
        raise ValueError("RFC 8037 appendix A.3 does not pass.")
    if encode(thumbprint(DPOP_KEY)) != DPOP_TEXT:
        raise ValueError("RFC 9449 section 6.1 does not pass.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    options = cli.parse_args()
    jwt.ed25519.check_model()
    p256.check_model(None)
    jwt.check_model()
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale jwk cases. Review the output of --emit")
    print(f"Checked the documents of 4 RFCs and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
