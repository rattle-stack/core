"""Check JSON Web Keys against a model of our own and generate the Rattle cases.

The model reads JSON, base64url and Ed25519 with the model in jwt/tests/reference.py, which uses Python's json
and base64 modules, and it takes SHA-256 from hashlib. It needs no other package and no network. Each case
also names the outcome that is expected by hand, and the model has to agree.

The documents of RFC 8037 appendix A.1, A.2 and A.3 and the key set of RFC 7517 appendix A.1 come from others.
All else is made here.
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
encode, literal = jwt.encode, jwt.literal


# ---- The model

def strings(members, name):
    """The one value of the name if it is a string. None if it is anything else or not there once."""
    values = jwt.one(members, name)
    return values[0] if len(values) == 1 and jwt.is_text(values[0]) else None


def of_type(members):
    return strings(members, "kty") == "OKP" and strings(members, "crv") == "Ed25519"


def usable(members):
    """The 32 bytes, or the reason for a refusal."""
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
    if "alg" in names and strings(members, "alg") not in ("EdDSA", "Ed25519"):
        return "Algorithm"
    text = strings(members, "x")
    key = jwt.decode(text.encode()) if text is not None and text.isascii() else None
    return key if key is not None and len(key) == 32 else "PublicKey"


def read(document):
    members = jwt.read_object(document)
    if members is None:
        return "Malformed"
    return usable(members) if of_type(members) else "OtherType"


def find(document, kid):
    members = jwt.read_object(document)
    values = jwt.one(members, "keys") if members is not None else []
    if len(values) != 1 or not isinstance(values[0], list) or isinstance(values[0], jwt.Object):
        return "Malformed"
    found = [item for item in values[0]
             if isinstance(item, jwt.Object) and of_type(item) and strings(item, "kid") is not None
             and jwt.readable(strings(item, "kid")) and strings(item, "kid").encode() == kid]
    if len(found) != 1:
        return "TwoKeys" if found else "NoKey"
    return usable(found[0])


def thumbprint(key):
    """RFC 7638: the required members in the order of their names, without white space."""
    members = {"kty": "OKP", "x": encode(key).decode(), "crv": "Ed25519"}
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


# ---- Keys and sets of our own

KEYS = [hashlib.sha256(b"RattleStack jwk test key %d" % i).digest() for i in range(4)]


def key(data, **more):
    members = {"kty": "OKP", "crv": "Ed25519", "x": encode(data).decode(), **more}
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


def passes(token, document, now):
    kid = jwt.key_id(token)
    found = find(document, kid) if kid is not None and len(kid) <= 64 else None
    if not isinstance(found, bytes):
        return False
    expected = jwt.policy(issuer="https://login.example", audience="api")
    answer, _ = jwt.verify(jwt.right_ed25519, "EdDSA", found, token, expected, now)
    return not isinstance(answer, str)


# ---- The Rattle text

def cases():
    titles = {"singles": "Single keys: document, outcome.", "sets": "Key sets: set, key id, outcome.",
              "mixed": "Sets of keys of several types, in random order.",
              "thumbprints": "Thumbprints: key, SHA-256.",
              "tokens": "Token, set, time, and whether the token passes with the key from the set."}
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
    case("thumbprints", "RFC 8037 appendix A.3", "prints", (literal(A2_KEY), "*" + literal(A3_HASH)))
    for data in (*KEYS, bytes(32), b"\xff" * 32):
        case("thumbprints", "a key of our own", "prints", (literal(data), "*" + literal(thumbprint(data))))
    for name, token, document, now, outcome in tokens():
        if passes(token, document, now) != outcome:
            raise ValueError(f"{name}: the model disagrees.")
        case("tokens", name, "passes", (literal(token), literal(document), now, str(outcome).lower()))
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines = ["//! Generated by jwk/tests/reference.py. The keys here are public: never use them.", "",
             "use super::{finds, passes, prints, reads};", "use stack_jwk::Refusal;", ""]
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


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    options = cli.parse_args()
    jwt.ed25519.check_model()
    jwt.check_model()
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale jwk cases. Review the output of --emit")
    print(f"Checked the documents of 2 RFCs and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
