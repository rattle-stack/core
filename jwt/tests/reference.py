"""Check JSON Web Tokens against a model of our own and generate the Rattle cases.

The model reads JSON with Python's json module, which is told to keep every member and the text of every
number, and takes HMAC-SHA-256 from hmac and hashlib. For Ed25519 and P-256 it uses the models in
ed25519/tests/reference.py and p256/tests/reference.py. It needs no other package and no network. Each case also names the outcome that
is expected by hand, and the model has to agree.

Three tokens come from others, and nothing else does: A1 is the example of RFC 7519 section 3.1, which is also
in RFC 7515 appendix A.1, A3 is the one of RFC 7515 appendix A.3, and A4 is the one of RFC 8037 appendix A.4.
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


ed25519, p256 = model("ed25519"), model("p256")

TOP = 2**64 - 1


# ---- Base64url and signatures

def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def decode(text):
    """The bytes of a text, or None if it is not the one text for them."""
    if not re.fullmatch(rb"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(text + b"=" * (-len(text) % 4))
    return data if encode(data) == text else None


def mac(key, text):
    return hmac.new(key, text, hashlib.sha256).digest()


def hs256(header, payload, key=None):
    text = encode(header) + b"." + encode(payload)
    return text + b"." + encode(mac(KEY if key is None else key, text))


def eddsa(header, payload, seed=None):
    text = encode(header) + b"." + encode(payload)
    return text + b"." + encode(ed25519.sign(SEED if seed is None else seed, text))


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


def es256(header, payload, secret=None):
    text = encode(header) + b"." + encode(payload)
    return text + b"." + encode(ecdsa(SECRET if secret is None else secret, text))


def right_hs256(key, text, signature):
    return len(key) >= 32 and signature == mac(key, text)


def right_ed25519(public, text, signature):
    return len(signature) == 64 and ed25519.verify(public, text, signature)


def right_es256(public, text, signature):
    return len(signature) == 64 and p256.verify_digest(public, hashlib.sha256(text).digest(), signature)


# ---- JSON

class Number(str):
    """The text of a number."""


class Object(list):
    """All members, in order, as pairs."""


def constant(name):
    raise ValueError(name)


def depth(value):
    if isinstance(value, Object):
        return 1 + max((depth(item) for _, item in value), default=0)
    return 1 + max(map(depth, value), default=0) if isinstance(value, list) else 0


def read_object(data):
    """The members of a JSON object that nests at most 128 deep, or None."""
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=Object, parse_int=Number, parse_float=Number,
                           parse_constant=constant)
    except ValueError:
        return None
    return value if isinstance(value, Object) and depth(value) <= 128 else None


def readable(text):
    """Whether it is text. A lone half of a surrogate pair is not."""
    return not any(0xD800 <= ord(char) < 0xE000 for char in text)


def is_text(value):
    return isinstance(value, str) and not isinstance(value, Number)


def one(members, name):
    """The values of all members with the name."""
    return [value for found, value in members if found == name]


# ---- Tokens

def policy(issuer=None, audience=None, typ="JWT", typ_required=False, expiry_required=True, leeway=0):
    return issuer, audience, typ, typ_required, expiry_required, leeway


def media_type(name):
    name = "".join(chr(ord(char) + 32) if "A" <= char <= "Z" else char for char in name)
    return name if "/" in name else "application/" + name


def read_date(members, name):
    """The date, or None if there is none. Raises ValueError for anything else."""
    values = one(members, name)
    if not values:
        return None
    if len(values) > 1 or not isinstance(values[0], Number) or not re.fullmatch("0|[1-9][0-9]*", values[0]):
        raise ValueError(name)
    if len(values[0]) > 20 or int(values[0]) > TOP:
        raise ValueError(name)
    return int(values[0])


def check_header(header, algorithm, expected):
    _, _, typ, typ_required, _, _ = expected
    members = read_object(header)
    if members is None:
        return "Header"
    names = [name for name, _ in members]
    if not all(map(readable, names)) or len(set(names)) < len(names):
        return "Header"
    member = dict(members)
    if "kid" in member and not is_text(member["kid"]):
        return "Header"
    if not is_text(member.get("alg")) or member["alg"] != algorithm:
        return "Algorithm"
    if "crit" in member:
        return "Critical"
    def names(name, wanted):
        value = member.get(name)
        return is_text(value) and readable(value) and media_type(value) == media_type(wanted)

    if not names("typ", typ) and ("typ" in member or typ_required):
        return "Typ"
    # RFC 7519 section 7.2 step 8: the payload is a token itself.
    return "Typ" if names("cty", "JWT") else None


def check_claims(payload, expected, now):
    issuer, audience, _, _, expiry_required, leeway = expected
    members = read_object(payload)
    if members is None:
        return "Payload"
    for name in ("iss", "sub", "jti"):
        values = one(members, name)
        if len(values) > 1 or not all(map(is_text, values)):
            return "Claim"
    aud = one(members, "aud")
    if len(aud) > 1:
        return "Claim"
    listed = []
    if aud:
        if isinstance(aud[0], Object) or not (is_text(aud[0]) or isinstance(aud[0], list) and all(map(is_text, aud[0]))):
            return "Claim"
        listed = [aud[0]] if is_text(aud[0]) else aud[0]
    try:
        expires, not_before, issued_at = (read_date(members, name) for name in ("exp", "nbf", "iat"))
    except ValueError:
        return "Claim"
    if expires is None and expiry_required:
        return "NoExpiry"
    if expires is not None and now >= expires + leeway:
        return "Expired"
    if not_before is not None and now + leeway < not_before:
        return "TooEarly"
    if issuer is not None and one(members, "iss") != [issuer]:
        return "Issuer"
    if aud and audience is None or audience is not None and audience not in listed:
        return "Audience"
    return expires, not_before, issued_at


def verify(right, algorithm, key, token, expected, now):
    """A pair: the reason for a refusal or the three dates, and the payload if its signature is right."""
    header = decode(token.split(b".")[0]) if b"." in token else None
    if header is None or len(header) > 1024:
        return "Malformed", b""
    parts = token.split(b".")
    if len(parts) != 3:
        return "Signature", b""
    payload, signature = decode(parts[1]), decode(parts[2])
    if payload is None or signature is None or not right(key, parts[0] + b"." + parts[1], signature):
        return "Signature", b""
    return check_header(header, algorithm, expected) or check_claims(payload, expected, now), payload


def key_id(token):
    header = decode(token.split(b".")[0]) if b"." in token else None
    if header is None or len(header) > 1024:
        return None
    members = read_object(header)
    kid = one(members, "kid") if members is not None else []
    return kid[0].encode() if len(kid) == 1 and is_text(kid[0]) and readable(kid[0]) else None


# ---- The tokens of the RFCs, and keys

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
A4 = (b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
      b".hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg")

# TEST KEYS. Anyone can read these. Never sign anything that matters with them.
KEY = hashlib.sha256(b"RattleStack jwt TEST KEY 1, not a secret").digest()
SEED = hashlib.sha256(b"RattleStack jwt TEST KEY 2, not a secret").digest()
PUBLIC = ed25519.public_key(SEED)
SECRET = p256.number(hashlib.sha256(b"RattleStack jwt TEST KEY 3, not a secret").digest()) % p256.N
POINT = p256.pair(*p256.multiply(SECRET, p256.G))

HS = b'{"alg":"HS256","typ":"JWT"}'
ED = b'{"alg":"EdDSA","typ":"JWT"}'
ES = b'{"alg":"ES256","typ":"JWT"}'
LIVE = b'{"exp":1000}'
JOE = 1300819380


# ---- The cases, each with the outcome that is expected by hand

def headers():
    """Headers over a good payload, signed with the right key."""
    def padded(size):
        front, back = b'{"alg":"HS256","x":"', b'"}'
        return front + b"a" * (size - len(front) - len(back)) + back

    usual = policy()
    access = policy(typ="at+jwt", typ_required=True)
    return [
        ("members in another order, and a key id", b'{"kid":"1", "typ":"JWT" ,"alg":"HS256"}', usual, "Ok"),
        ("no typ", b'{"alg":"HS256"}', usual, "Ok"),
        ("white space all around", b' \t\r\n{ "alg" : "HS256" } \n', usual, "Ok"),
        ("members that nobody knows", b'{"alg":"HS256","x":[{"alg":"none"}],"y":null}', usual, "Ok"),
        ("alg with an escape in its name", b'{"\\u0061lg":"HS256"}', usual, "Ok"),
        ("HS256 with an escape", b'{"alg":"HS\\u003256"}', usual, "Ok"),
        ("alg twice", b'{"alg":"HS256","alg":"HS256"}', usual, "Header"),
        ("alg twice, first none", b'{"alg":"none","alg":"HS256"}', usual, "Header"),
        ("alg twice, last none", b'{"alg":"HS256","alg":"none"}', usual, "Header"),
        ("alg twice, once with an escape", b'{"alg":"HS256","\\u0061lg":"none"}', usual, "Header"),
        ("an unknown member twice", b'{"alg":"HS256","x":1,"x":1}', usual, "Header"),
        ("a name that is no text", b'{"alg":"HS256","\\ud800":1}', usual, "Header"),
        ("a list", b'["alg","HS256"]', usual, "Header"),
        ("a header that ends too early", b'{"alg":"HS256"', usual, "Header"),
        ("a comma too many", b'{"alg":"HS256",}', usual, "Header"),
        ("something after the object", b'{"alg":"HS256"}{}', usual, "Header"),
        ("a byte that is no UTF-8", b'{"alg":"HS256","x":"\xff"}', usual, "Header"),
        ("a byte order mark", b'\xef\xbb\xbf{"alg":"HS256"}', usual, "Header"),
        ("an empty header", b"", usual, "Header"),
        ("no members", b"{}", usual, "Algorithm"),
        ("the algorithm none", b'{"alg":"none"}', usual, "Algorithm"),
        ("the algorithm None", b'{"alg":"None"}', usual, "Algorithm"),
        ("hs256 in small letters", b'{"alg":"hs256"}', usual, "Algorithm"),
        ("Alg with a capital", b'{"Alg":"HS256"}', usual, "Algorithm"),
        ("HS512", b'{"alg":"HS512"}', usual, "Algorithm"),
        ("RS256", b'{"alg":"RS256"}', usual, "Algorithm"),
        ("EdDSA for HS256", ED, usual, "Algorithm"),
        ("ES256 for HS256", ES, usual, "Algorithm"),
        ("HS256 and a space", b'{"alg":"HS256 "}', usual, "Algorithm"),
        ("HS256 and a zero", b'{"alg":"HS256\\u0000"}', usual, "Algorithm"),
        ("alg null", b'{"alg":null}', usual, "Algorithm"),
        ("alg in a list", b'{"alg":["HS256"]}', usual, "Algorithm"),
        ("alg further inside", b'{"x":{"alg":"HS256"}}', usual, "Algorithm"),
        ("crit", b'{"alg":"HS256","crit":["exp"],"exp":1}', usual, "Critical"),
        ("crit with b64", b'{"alg":"HS256","b64":false,"crit":["b64"]}', usual, "Critical"),
        ("an empty crit", b'{"alg":"HS256","crit":[]}', usual, "Critical"),
        ("crit null, with an escape", b'{"alg":"HS256","cr\\u0069t":null}', usual, "Critical"),
        ("typ in small letters", b'{"alg":"HS256","typ":"jwt"}', usual, "Ok"),
        ("typ written out", b'{"alg":"HS256","typ":"application/JWT"}', usual, "Ok"),
        ("another typ", b'{"alg":"HS256","typ":"at+jwt"}', usual, "Typ"),
        ("another tree", b'{"alg":"HS256","typ":"text/jwt"}', usual, "Typ"),
        ("an empty typ", b'{"alg":"HS256","typ":""}', usual, "Typ"),
        ("typ null", b'{"alg":"HS256","typ":null}', usual, "Typ"),
        ("typ as a number", b'{"alg":"HS256","typ":1}', usual, "Typ"),
        ("the typ of an access token", b'{"alg":"HS256","typ":"at+JWT"}', access, "Ok"),
        ("the same written out", b'{"alg":"HS256","typ":"Application/at+jwt"}', access, "Ok"),
        ("JWT where an access token is wanted", HS, access, "Typ"),
        ("no typ where one is wanted", b'{"alg":"HS256"}', access, "Typ"),
        ("cty, which says that the payload is a token", b'{"alg":"HS256","cty":"JWT"}', usual, "Typ"),
        ("cty in small letters", b'{"alg":"HS256","cty":"jwt"}', usual, "Typ"),
        ("cty written out", b'{"alg":"HS256","cty":"Application/jwT"}', usual, "Typ"),
        ("cty with escapes", b'{"alg":"HS256","ct\\u0079":"\\u004aWT"}', usual, "Typ"),
        ("cty beside a good typ", b'{"alg":"HS256","typ":"at+jwt","cty":"JWT"}', access, "Typ"),
        ("another cty", b'{"alg":"HS256","cty":"json"}', usual, "Ok"),
        ("a cty of another tree", b'{"alg":"HS256","cty":"text/jwt"}', usual, "Ok"),
        ("a cty with a parameter, which is not read", b'{"alg":"HS256","cty":"application/jwt;x=1"}', usual, "Ok"),
        ("cty null, for which the RFC has no MUST", b'{"alg":"HS256","cty":null}', usual, "Ok"),
        ("a cty that is no text", b'{"alg":"HS256","cty":"\\ud800JWT"}', usual, "Ok"),
        ("a key id that is a number", b'{"alg":"HS256","kid":5}', usual, "Header"),
        ("a key id that is null", b'{"alg":"HS256","kid":null}', usual, "Header"),
        ("a key id in a list", b'{"alg":"HS256","kid":["1"]}', usual, "Header"),
        ("a key id as an object, with an escape in its name", b'{"alg":"HS256","\\u006bid":{}}', usual, "Header"),
        ("an empty key id", b'{"alg":"HS256","kid":""}', usual, "Ok"),
        ("a key id that is a string and no text", b'{"alg":"HS256","kid":"\\ud800"}', usual, "Ok"),
        ("a header of 1024 bytes", padded(1024), usual, "Ok"),
        ("a header of 1025 bytes", padded(1025), usual, "Malformed"),
    ]


def claims():
    """Payloads under the usual header: name, payload, policy, time, outcome."""
    usual, free = policy(), policy(expiry_required=False)
    late, joe, api = policy(leeway=60), policy(issuer="joe"), policy(audience="api")
    rows = [
        ("the last second", LIVE, usual, 999, "Ok"),
        ("the second of exp", LIVE, usual, 1000, "Expired"),
        ("the last second with leeway", LIVE, late, 1059, "Ok"),
        ("exp and the leeway", LIVE, late, 1060, "Expired"),
        ("the first second", b'{"exp":1000,"nbf":500}', usual, 500, "Ok"),
        ("a second before nbf", b'{"exp":1000,"nbf":500}', usual, 499, "TooEarly"),
        ("the first second with leeway", b'{"exp":1000,"nbf":500}', late, 440, "Ok"),
        ("a second before that", b'{"exp":1000,"nbf":500}', late, 439, "TooEarly"),
        ("nbf at 30, less than the leeway", b'{"exp":1000,"nbf":30}', late, 0, "Ok"),
        ("exp at zero", b'{"exp":0}', usual, 0, "Expired"),
        ("the largest exp", b'{"exp":18446744073709551615}', usual, TOP - 1, "Ok"),
        ("the largest exp and time", b'{"exp":18446744073709551615}', usual, TOP, "Expired"),
        ("the largest exp, time and leeway", b'{"exp":18446744073709551615}', policy(leeway=TOP), TOP, "Ok"),
        ("the largest nbf and time", b'{"nbf":18446744073709551615}', policy(expiry_required=False, leeway=TOP), TOP, "Ok"),
        ("the largest time and a small exp", b'{"exp":1}', policy(leeway=TOP), TOP, "Ok"),
        ("the largest time and exp zero", b'{"exp":0}', policy(leeway=TOP), TOP, "Expired"),
        ("iat in the future", b'{"exp":1000,"iat":5000}', usual, 1, "Ok"),
        ("no exp", b'{"sub":"42"}', usual, 1, "NoExpiry"),
        ("no exp, and none required", b'{"sub":"42"}', free, 1, "Ok"),
        ("exp is checked though none is required", LIVE, free, 1000, "Expired"),
        ("no claims, and none required", b"{}", free, 1, "Ok"),
        ("exp further inside", b'{"x":{"exp":1000}}', usual, 1, "NoExpiry"),
        ("exp with an escape", b'{"e\\u0078p":1000}', usual, 1000, "Expired"),
        ("exp twice", b'{"exp":1000,"exp":1000}', usual, 1, "Claim"),
        ("exp twice, once with an escape", b'{"exp":1,"\\u0065xp":1000}', usual, 1, "Claim"),
        ("another claim twice", b'{"exp":1000,"x":1,"x":2}', usual, 1, "Ok"),
        ("nested lists and objects", b'{"exp":1000,"x":{"exp":1,"iss":[{"exp":[]}]}}', usual, 1, "Ok"),
    ]
    for text in ("1000.0", "1e3", "-1000", '"1000"', "null", "true", "[1000]", "{}", "18446744073709551616", "9" * 60):
        rows.append((f"exp as {text[:30]}", b'{"exp":' + text.encode() + b"}", usual, 1, "Claim"))
    for name in ("nbf", "iat"):
        rows += [(f"{name} as a string", f'{{"exp":1000,"{name}":"1"}}'.encode(), usual, 1, "Claim"),
                 (f"{name} with a fraction", f'{{"exp":1000,"{name}":0.5}}'.encode(), usual, 1, "Claim"),
                 (f"{name} twice", f'{{"exp":1000,"{name}":0,"{name}":0}}'.encode(), usual, 1, "Claim")]
    for name in ("iss", "sub", "jti"):
        rows += [(f"{name} as a number", f'{{"exp":1000,"{name}":1}}'.encode(), usual, 1, "Claim"),
                 (f"{name} twice", f'{{"exp":1000,"{name}":"a","{name}":"a"}}'.encode(), usual, 1, "Claim")]
    for name, value, expected, outcome in (
            ("the issuer", '"joe"', joe, "Ok"), ("the issuer with an escape", '"j\\u006fe"', joe, "Ok"),
            ("another issuer", '"Joe"', joe, "Issuer"), ("an issuer that starts the same", '"joe2"', joe, "Issuer"),
            ("an issuer that nobody asked about", '"eve"', usual, "Ok")):
        rows.append((name, b'{"exp":1000,"iss":' + value.encode() + b"}", expected, 1, outcome))
    rows.append(("no issuer where one is wanted", LIVE, joe, 1, "Issuer"))
    for name, value, expected, outcome in (
            ("the audience", '"api"', api, "Ok"), ("a list with the audience", '["web","api"]', api, "Ok"),
            ("the audience with an escape, in a list", '[ "\\u0061pi" ]', api, "Ok"),
            ("another audience", '"web"', api, "Audience"), ("a list of others", '["web","api2"]', api, "Audience"),
            ("an empty list", "[]", api, "Audience"), ("an audience in capitals", '"API"', api, "Audience"),
            ("an audience where the policy has none", '"api"', usual, "Audience"),
            ("an empty list where the policy has none", "[]", usual, "Audience"),
            ("aud as a number", "1", api, "Claim"), ("aud null", "null", api, "Claim"),
            ("aud as an object", '{"api":"api"}', api, "Claim"),
            ("a number beside the audience", '["api",1]', api, "Claim"),
            ("a list in a list", '[["api"]]', api, "Claim")):
        rows.append((name, b'{"exp":1000,"aud":' + value.encode() + b"}", expected, 1, outcome))
    rows += [
        ("no audience where one is wanted", LIVE, api, 1, "Audience"),
        ("aud twice", b'{"exp":1000,"aud":"api","aud":"api"}', api, 1, "Claim"),
        ("no JSON", b"exp=1000", usual, 1, "Payload"),
        ("an empty payload", b"", usual, 1, "Payload"),
        ("a list as payload", b'[{"exp":1000}]', usual, 1, "Payload"),
        ("a string as payload", b'"exp"', usual, 1, "Payload"),
        ("a token as payload", hs256(HS, LIVE), usual, 1, "Payload"),
        ("two objects", LIVE + LIVE, usual, 1, "Payload"),
        ("a payload with a byte that is no UTF-8", b'{"exp":1000,"x":"\xc0\xaf"}', usual, 1, "Payload"),
        ("128 levels", b'{"exp":1000,"x":' + b"[" * 127 + b"]" * 127 + b"}", usual, 1, "Ok"),
        ("129 levels", b'{"exp":1000,"x":' + b"[" * 128 + b"]" * 128 + b"}", usual, 1, "Payload"),
    ]
    return rows


def tokens():
    """The rest: group, name, key, token, policy, time, outcome."""
    usual, joe = policy(), policy(issuer="joe")
    good = hs256(HS, LIVE)
    head, body, tail = good.split(b".")
    signed = eddsa(ED, LIVE)
    ed_head, _, ed_tail = signed.split(b".")
    unsigned = encode(b'{"alg":"none"}') + b"." + body + b"."
    rows = [
        ("hs256", "RFC 7519 section 3.1, a second before it expires", A1_KEY, A1, joe, JOE - 1, "Ok"),
        ("hs256", "the same a second later", A1_KEY, A1, joe, JOE, "Expired"),
        ("hs256", "the same for another issuer", A1_KEY, A1, policy(issuer="jo"), 1, "Issuer"),
        ("hs256", "the same with another key", KEY, A1, joe, 1, "Signature"),
        ("hs256", "a key of 31 bytes", KEY[:31], hs256(HS, LIVE, KEY[:31]), usual, 1, "Signature"),
        ("hs256", "the algorithm none without a signature", KEY, unsigned, usual, 1, "Signature"),
        ("hs256", "another payload", KEY, head + b"." + encode(b'{"exp":9000}') + b"." + tail, usual, 1, "Signature"),
        ("hs256", "another header", KEY, encode(b'{"alg":"HS256"}') + b"." + body + b"." + tail, usual, 1, "Signature"),
        ("hs256", "a wrong signature on a token that expired", KEY, head + b"." + body + b"." + tail[::-1], usual, 5000, "Signature"),
        ("hs256", "no signature", KEY, head + b"." + body + b".", usual, 1, "Signature"),
        ("hs256", "two parts", KEY, head + b"." + body, usual, 1, "Signature"),
        ("hs256", "five parts", KEY, good + b"..", usual, 1, "Signature"),
        ("hs256", "a token that Ed25519 signed", KEY, signed, usual, 1, "Signature"),
        ("hs256", "a token that ES256 signed", KEY, es256(ES, LIVE), usual, 1, "Signature"),
        ("hs256", "one part", KEY, head, usual, 1, "Malformed"),
        ("hs256", "nothing", KEY, b"", usual, 1, "Malformed"),
        ("hs256", "padding after the header", KEY, head + b"=." + body + b"." + tail, usual, 1, "Malformed"),
        ("hs256", "a space before the token", KEY, b" " + good, usual, 1, "Malformed"),
        ("ed25519", "a token with the key of RFC 8037 appendix A.4", A4_PUBLIC, eddsa(A4_HEADER, LIVE, A4_SEED), usual, 999, "Ok"),
        ("ed25519", "the token of RFC 8037 appendix A.4, whose payload is no JSON", A4_PUBLIC, A4, usual, 1, "Payload"),
        ("ed25519", "the usual header", PUBLIC, signed, usual, 999, "Ok"),
        ("ed25519", "the same a second later", PUBLIC, signed, usual, 1000, "Expired"),
        ("ed25519", "another key", A4_PUBLIC, signed, usual, 1, "Signature"),
        ("ed25519", "another payload", PUBLIC, ed_head + b"." + encode(b'{"exp":9000}') + b"." + ed_tail, usual, 1, "Signature"),
        ("ed25519", "HS256 with the public key as its key", PUBLIC, hs256(HS, LIVE, PUBLIC), usual, 1, "Signature"),
        ("ed25519", "a header that says HS256, signed with Ed25519", PUBLIC, eddsa(HS, LIVE), usual, 1, "Algorithm"),
        ("ed25519", "a header that says Ed25519", PUBLIC, eddsa(b'{"alg":"Ed25519"}', LIVE), usual, 1, "Algorithm"),
        ("ed25519", "alg twice", PUBLIC, eddsa(b'{"alg":"EdDSA","alg":"EdDSA"}', LIVE), usual, 1, "Header"),
        ("ed25519", "crit", PUBLIC, eddsa(b'{"alg":"EdDSA","crit":["exp"]}', LIVE), usual, 1, "Critical"),
        ("ed25519", "a key id that is a number", PUBLIC, eddsa(b'{"alg":"EdDSA","kid":5}', LIVE), usual, 1, "Header"),
        ("ed25519", "a token in a token", PUBLIC, eddsa(b'{"alg":"EdDSA","cty":"JWT"}', signed), usual, 1, "Typ"),
        ("ed25519", "no exp", PUBLIC, eddsa(ED, b"{}"), usual, 1, "NoExpiry"),
        ("ed25519", "a token that ES256 signed", PUBLIC, es256(ES, LIVE), usual, 1, "Signature"),
        ("ed25519", "a token that ES256 signed, whose header says EdDSA", PUBLIC, es256(ED, LIVE), usual, 1, "Signature"),
        ("ed25519", "a header that says ES256, signed with Ed25519", PUBLIC, eddsa(ES, LIVE), usual, 1, "Algorithm"),
    ] + ecdsa_tokens()
    rows += [("headers", name, KEY, hs256(header, LIVE), expected, 1, outcome)
             for name, header, expected, outcome in headers()]
    return rows + [("claims", name, KEY, hs256(HS, payload), expected, now, outcome)
                   for name, payload, expected, now, outcome in claims()]


def ecdsa_tokens():
    """The same for ES256."""
    usual, joe = policy(), policy(issuer="joe")
    good = es256(ES, LIVE)
    head, body, tail = good.split(b".")
    signature = decode(tail)
    r, s = p256.number(signature[:32]), p256.number(signature[32:])

    def signed(data):
        return b".".join((head, body, encode(data)))

    rows = [
        ("RFC 7515 appendix A.3, a second before it expires", A3_PUBLIC, A3, joe, JOE - 1, "Ok"),
        ("the same a second later", A3_PUBLIC, A3, joe, JOE, "Expired"),
        ("the same with another key", POINT, A3, joe, 1, "Signature"),
        ("the usual header", POINT, good, usual, 999, "Ok"),
        ("the same a second later", POINT, good, usual, 1000, "Expired"),
        ("a key id in the header", POINT, es256(b'{"kid":"1","typ":"JWT","alg":"ES256"}', LIVE), usual, 1, "Ok"),
        ("n - s in place of s, which ECDSA accepts too", POINT, signed(p256.pair(r, p256.N - s)), usual, 1, "Ok"),
        ("another payload", POINT, head + b"." + encode(b'{"exp":9000}') + b"." + tail, usual, 1, "Signature"),
        ("another header", POINT, encode(A3_HEADER) + b"." + body + b"." + tail, usual, 1, "Signature"),
        ("no signature", POINT, head + b"." + body + b".", usual, 1, "Signature"),
        ("the algorithm none without a signature", POINT, encode(b'{"alg":"none"}') + b"." + body + b".", usual, 1, "Signature"),
        ("the signature in DER", POINT, signed(p256.encode_der(signature)), usual, 1, "Signature"),
        ("r is 0", POINT, signed(p256.pair(0, s)), usual, 1, "Signature"),
        ("s is 0", POINT, signed(p256.pair(r, 0)), usual, 1, "Signature"),
        ("r is n", POINT, signed(p256.pair(p256.N, s)), usual, 1, "Signature"),
        ("s is n", POINT, signed(p256.pair(r, p256.N)), usual, 1, "Signature"),
        ("a key that is not on the curve", POINT[:63] + bytes([POINT[63] ^ 1]), good, usual, 1, "Signature"),
        ("HS256 with the public key as its key", POINT, hs256(HS, LIVE, POINT), usual, 1, "Signature"),
        ("HS256 with the public key as its key and a header that says ES256", POINT, hs256(ES, LIVE, POINT), usual, 1, "Signature"),
        ("a token that Ed25519 signed", POINT, eddsa(ED, LIVE), usual, 1, "Signature"),
        ("a token that Ed25519 signed, whose header says ES256", POINT, eddsa(ES, LIVE), usual, 1, "Signature"),
        ("no exp", POINT, es256(ES, b"{}"), usual, 1, "NoExpiry"),
        ("another issuer", POINT, es256(ES, b'{"exp":1000,"iss":"eve"}'), joe, 1, "Issuer"),
        ("a payload that is no JSON", POINT, es256(ES, b"exp"), usual, 1, "Payload"),
        ("one part", POINT, head, usual, 1, "Malformed"),
    ]
    rows += [(name, POINT, es256(header, LIVE), usual, 1, outcome) for name, header, outcome in (
        ("a header that says HS256, signed with ES256", HS, "Algorithm"),
        ("a header that says EdDSA, signed with ES256", ED, "Algorithm"),
        ("a header that says ES384", b'{"alg":"ES384"}', "Algorithm"),
        ("a header that says ES256K", b'{"alg":"ES256K"}', "Algorithm"),
        ("es256 in small letters", b'{"alg":"es256"}', "Algorithm"),
        ("the algorithm none, signed with ES256", b'{"alg":"none"}', "Algorithm"),
        ("alg twice", b'{"alg":"ES256","alg":"ES256"}', "Header"),
        ("crit", b'{"alg":"ES256","crit":["exp"]}', "Critical"),
        ("a key id that is a number", b'{"alg":"ES256","kid":5}', "Header"),
        ("cty", b'{"alg":"ES256","cty":"JWT"}', "Typ"),
        ("another typ", b'{"alg":"ES256","typ":"at+jwt"}', "Typ"))]
    return [("es256", *row) for row in rows]


KEY_IDS = (
    ("a key id", b'{"alg":"HS256","kid":"key-1"}', b"key-1"),
    ("a key id with escapes", b'{"\\u006bid":"\\u00e9\\n"}', b"\xc3\xa9\n"),
    ("an empty key id", b'{"kid":""}', b""),
    ("no key id", HS, None),
    ("two key ids", b'{"kid":"1","kid":"1"}', None),
    ("a number", b'{"kid":1}', None),
    ("a key id that is no text", b'{"kid":"\\udc00"}', None),
    ("a header that is no JSON", b"kid", None),
)


# ---- The Rattle text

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


def option(value, show=str):
    return "None" if value is None else f"Some({show(value)})"


def policy_text(expected):
    issuer, audience, typ, typ_required, expiry_required, leeway = expected
    return (f"&policy({literal((issuer or '').encode())}, {literal((audience or '').encode())}, "
            f"{literal(typ.encode())}, {str(typ_required).lower()}, {str(expiry_required).lower()}, {leeway})")


def cases():
    titles = {"hs256": "HS256: key, token, policy, time, outcome, and the payload if its signature is right.",
              "ed25519": "Ed25519, in the same way.", "es256": "ES256, in the same way.",
              "headers": "Headers, all with a right signature.",
              "claims": "Claims, all with a right signature and header.", "key_ids": "Key ids, before any check."}
    calls = {group: [] for group in titles}
    index = 0

    def case(group, name, function, arguments):
        nonlocal index
        index += 1
        calls[group] += [f"    // {name[0].upper() + name[1:]}.", f"    if !{function}("]
        calls[group] += [f"        {argument}," for argument in arguments]
        calls[group] += [f"    ) {{ return {index}; }}"]

    for group, name, key, token, expected, now, outcome in tokens():
        method, right, algorithm = {"ed25519": ("ed25519", right_ed25519, "EdDSA"), "es256": ("es256", right_es256, "ES256")
                                    }.get(group, ("hs256", right_hs256, "HS256"))
        found, payload = verify(right, algorithm, key, token, expected, now)
        if (found if isinstance(found, str) else "Ok") != outcome:
            raise ValueError(f"{group}, {name}: the model says {found}.")
        if isinstance(found, str):
            result = f"Err(Refusal::{found})"
        else:
            result = (f"Ok(Claims {{ length: {len(payload)}, expires: {option(found[0])}, "
                      f"not_before: {option(found[1])}, issued_at: {option(found[2])} }})")
        case(group, name, "reads_" + method,
             (literal(key), literal(token), policy_text(expected), now, result, literal(payload)))
    for name, header, expected in KEY_IDS:
        token = hs256(header, LIVE)
        if key_id(token) != expected:
            raise ValueError(f"{name}: the model disagrees.")
        case("key_ids", name, "finds_key",
             (literal(token), str(expected is not None).lower(), literal(expected or b"")))
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines = ["//! Generated by jwt/tests/reference.py. The keys here are public: never use them.", "",
             "use super::{finds_key, policy, reads_ed25519, reads_es256, reads_hs256};", "use stack_jwt::{Claims, Refusal};", ""]
    for group, rows in calls.items():
        lines += [f"/// {titles[group]}", f"fn {group}() -> u8 {{", *rows, "    0", "}", ""]
    lines += ["pub(super) fn run() -> u8 {"]
    for group in calls:
        lines += [f"    let failed = {group}();", "    if failed != 0 {", "        return failed;", "    }"]
    return "\n".join([*lines, "    0", "}", ""]), index


def check_model():
    if hs256(A1_HEADER, A1_PAYLOAD, A1_KEY) != A1:
        raise ValueError("RFC 7519 section 3.1 does not pass.")
    if ed25519.public_key(A4_SEED) != A4_PUBLIC or eddsa(A4_HEADER, b"Example of Ed25519 signing", A4_SEED) != A4:
        raise ValueError("RFC 8037 appendix A.4 does not pass.")
    if p256.pair(*p256.multiply(A3_SECRET, p256.G)) != A3_PUBLIC or A3.split(b".")[0] != encode(A3_HEADER):
        raise ValueError("RFC 7515 appendix A.3 does not pass.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    options = cli.parse_args()
    ed25519.check_model()
    p256.check_model(None)
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale jwt cases. Review the output of --emit")
    print(f"Checked 3 tokens of 3 RFCs and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
