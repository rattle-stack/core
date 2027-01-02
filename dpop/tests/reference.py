"""Check DPoP proofs against a model of our own and generate the Rattle cases.

The model reads JSON and tokens with the model of stack_jwt, keys with that of stack_jwk and origins with that of stack_weburl. Their
signatures are ES256 and Ed25519 in plain Python. What belongs to DPoP is written here: the order of the checks, the comparison of URLs,
the window, the hashes and the key that a token is tied to. Each case names the outcome that is expected by hand, and the model has to agree.

If a `node` is installed, its crypto module checks all signatures and thumbprints, and its class `URL` compares the URLs. It needs no other
package and no network.

vectors.json holds the examples of RFC 9449, and VECTORS.txt says where they come from. All other proofs are signed here with two keys that
everybody knows.
"""

import argparse
import hashlib
import importlib.util
import json
import random
import re
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
RFC = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))


def model(name):
    """The model of another library."""
    spec = importlib.util.spec_from_file_location(name + "_for_dpop", HERE.parents[1] / name / "tests/reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


jwt, jwk, weburl = model("jwt"), model("jwk"), model("weburl")
encode, decode = jwt.encode, jwt.decode
TOP = 2**64 - 1


def sha(data):
    return hashlib.sha256(data).digest()


# ---- URLs

def small(text):
    return bytes(byte + 32 if 65 <= byte <= 90 else byte for byte in text)


def bare(text):
    return re.split(rb"[?#]", text, maxsplit=1)[0]


def cut(text):
    """The text in front of the third slash, and the rest from there."""
    at = [found.start() for found in re.finditer(rb"/", text)]
    return (text[:at[2]], text[at[2]:]) if len(at) > 2 else (text, b"")


def origin(text):
    """Scheme, host and port, or None."""
    found = weburl.read(small(text).decode("latin-1")) if len(text) <= 267 else None
    if found is None or found[5] or found[6] is not None or found[7] is not None:
        return None
    return found[0], found[2], found[3]


def pieces(path):
    """The bytes and escapes of a path. An escape of a letter, a digit or one of -._~ is that character."""
    out = []
    for piece in re.findall(rb"%[0-9A-Fa-f]{2}|.", path or b"/", re.DOTALL):
        if len(piece) == 3:
            char = bytes([int(piece[1:], 16)])
            piece = char if re.fullmatch(rb"[A-Za-z0-9._~-]", char) else piece.upper()
        out.append(piece)
    return out


def same_url(home, target, said):
    front, path = cut(bare(said))
    return origin(front) is not None and origin(front) == origin(home) and pieces(path) == pieces(bare(target))


# ---- Proofs

def text_member(members, name):
    """The bytes that the one member with this name says, or None."""
    values = jwt.one(members, name)
    return values[0].encode() if len(values) == 1 and jwt.is_text(values[0]) and jwt.readable(values[0]) else None


CURVES = {"ES256": "P-256", "EdDSA": "Ed25519"}
ALLOWED = {"Either": ("ES256", "EdDSA"), "OnlyEs256": ("ES256",), "OnlyEdDsa": ("EdDSA",)}


def read_key(value, curve):
    """The bytes of the key, or the reason that stack_jwk gives."""
    if not isinstance(value, jwt.Object):
        return "Malformed"
    return jwk.usable(value, curve) if jwk.of_type(value, curve) else "OtherType"


def signer(header, allowed):
    members = jwt.read_object(header)
    if members is None:
        return "Header"
    alg = text_member(members, "alg")
    if alg is None or alg.decode() not in ALLOWED[allowed]:
        return "Algorithm"
    keys = jwt.one(members, "jwk")
    if len(keys) != 1:
        return "NoKey"
    key = read_key(keys[0], CURVES[alg.decode()])
    if isinstance(key, str):
        return f"BadKey({key})"
    if alg == b"EdDSA" and jwt.ed25519.has_small_order(key):
        return "WeakKey"
    return alg.decode(), key


def check(lines, method=b"POST", home=b"https://server.example.com", target=b"/token", time=0, past=300, future=5, allowed="Either",
          nonces=None, purpose="NewKey", token=None, jkt=None):
    """The thumbprint, what to remember and until when, or the name of the refusal."""
    if len(lines) != 1:
        return "Repeated" if lines else "Missing"
    line = lines[0]
    header = decode(line.split(b".")[0]) if b"." in line else None
    if header is None or len(header) > 1024:
        return "Malformed"
    found = signer(header, allowed)
    if isinstance(found, str):
        return found
    alg, key = found
    parts = line.split(b".")
    payload = decode(parts[1]) if len(parts) == 3 else None
    if payload is not None and decode(parts[2]) is not None and len(payload) > 4096:
        return "Jwt(NoRoom)"
    right = {"ES256": jwt.right_es256, "EdDSA": jwt.right_ed25519}[alg]
    dates, payload = jwt.verify(right, alg, key, line, jwt.policy(typ="dpop+jwt", typ_required=True, expiry_required=False, leeway=future), time)
    if isinstance(dates, str):
        return f"Jwt({dates})"
    members, issued = jwt.read_object(payload), dates[2]
    digest = jwk.thumbprint(key)
    jti = text_member(members, "jti")
    if jti is None:
        return "Jti"
    if text_member(members, "htm") != method:
        return "Method"
    url = text_member(members, "htu")
    if url is None or not same_url(home, target, url):
        return "Url"
    if nonces is not None and text_member(members, "nonce") not in nonces:
        return "Nonce"
    if issued is None:
        return "NoTime"
    if issued < time - past:
        return "Old"
    if issued > time + future:
        return "Early"
    if purpose == "AccessToken" and text_member(members, "ath") != encode(sha(token)):
        return "TokenHash"
    if purpose != "NewKey" and jkt != encode(digest):
        return "OtherKey"
    return encode(digest), sha(digest + jti), min(issued + past, TOP)


def binding(claims):
    members = jwt.read_object(claims)
    if members is None:
        return "Otherwise"
    cnf = jwt.one(members, "cnf")
    if not cnf:
        return "NotBound"
    jkt = text_member(cnf[0], "jkt") if len(cnf) == 1 and isinstance(cnf[0], jwt.Object) else None
    digest = decode(jkt) if jkt is not None else None
    return jkt if digest is not None and len(digest) == 32 else "Otherwise"


# ---- What the cases are made of. TEST KEYS: anyone can read these. Never sign anything that matters with them.

SECRET, POINT = jwt.SECRET, jwt.POINT
SEED, PUBLIC = jwt.SEED, jwt.PUBLIC
OTHER = jwt.p256.number(sha(b"RattleStack dpop TEST KEY, not a secret")) % jwt.p256.N
OTHER_POINT = jwt.p256.pair(*jwt.p256.multiply(OTHER, jwt.p256.G))
NOW = 1562262616
TOKEN = RFC["access_token"].encode()


def dump(value):
    return json.dumps(value, separators=(",", ":")).encode()


def ec(point=POINT, **more):
    return {"kty": "EC", "x": encode(point[:32]).decode(), "y": encode(point[32:]).decode(), "crv": "P-256", **more}


def okp(public=PUBLIC, **more):
    return {"kty": "OKP", "crv": "Ed25519", "x": encode(public).decode(), **more}


def head(alg="ES256", key=None, **more):
    return dump({"typ": "dpop+jwt", "alg": alg, "jwk": key if key is not None else okp() if alg == "EdDSA" else ec(), **more})


def body(leave=(), **more):
    claims = {"jti": "one", "htm": "POST", "htu": "https://server.example.com/token", "iat": NOW, **more}
    return dump({name: value for name, value in claims.items() if name not in leave})


def es(header=None, payload=None, secret=SECRET):
    return jwt.es256(head() if header is None else header, body() if payload is None else payload, secret)


def ed(header=None, payload=None, seed=SEED):
    return jwt.eddsa(head("EdDSA") if header is None else header, body() if payload is None else payload, seed)


ES_JKT, ED_JKT = encode(jwk.thumbprint(POINT)), encode(jwk.thumbprint(PUBLIC))
RFC_JKT = RFC["jkt"].encode()
FIRST, REFRESH, RESOURCE = (RFC[name].encode() for name in ("token_request", "refresh_request", "resource_request"))
AT_RESOURCE = dict(method=b"GET", home=b"https://resource.example.org", target=b"/protectedresource", time=NOW + 2, purpose="AccessToken",
                   token=TOKEN, jkt=RFC_JKT)


def url(said, **more):
    return es(payload=body(htu=said)), more


def padded(size, front, back):
    return front + b"a" * (size - len(front) - len(back)) + back


def changed(text, at):
    """Another base64url character in this place."""
    return text[:at] + (b"A" if text[at:at + 1] != b"A" else b"B") + text[at:][1:]


def small_key():
    return jwt.ed25519.encode(jwt.ed25519.small_points()[1])


def forged():
    """A signature for the neutral point, which needs no secret key: R = 1 * B and S = 1."""
    neutral = (1).to_bytes(32, "little")
    text = encode(head("EdDSA", okp(neutral))) + b"." + encode(body())
    return text + b"." + encode(jwt.ed25519.encode(jwt.ed25519.B) + (1).to_bytes(32, "little"))


def proofs():
    """Title, lines, what the server expects, and the outcome that we expect."""
    both = b'{"typ":"dpop+jwt","alg":"ES256","jwk":' + dump(ec()) + b',"jwk":' + dump(ec(OTHER_POINT)) + b"}"
    yield from [
        # The examples of the RFC.
        ("the token request of the RFC", [FIRST], {}, "Ok"),
        ("the same with the key that was known", [FIRST], dict(purpose="SameKey", jkt=RFC_JKT), "Ok"),
        ("the refresh request of the RFC", [REFRESH], dict(time=1562265296, purpose="SameKey", jkt=RFC_JKT), "Ok"),
        ("the resource request of the RFC", [RESOURCE], AT_RESOURCE, "Ok"),
        ("the token request at the resource", [FIRST], AT_RESOURCE, "Method"),
        ("the resource request with another token", [RESOURCE], dict(AT_RESOURCE, token=TOKEN + b"x"), "TokenHash"),
        ("the resource request with a token for another key", [RESOURCE], dict(AT_RESOURCE, jkt=ES_JKT), "OtherKey"),
        # Lines.
        ("no line", [], {}, "Missing"),
        ("the same line twice", [FIRST, FIRST], {}, "Repeated"),
        ("three lines", [FIRST, b"", b"x"], {}, "Repeated"),
        ("two proofs in one line", [FIRST + b", " + FIRST], {}, "Jwt(Signature)"),
        ("an empty line", [b""], {}, "Malformed"),
        ("a dot", [b"."], {}, "Header"),
        ("no dot", [FIRST.replace(b".", b"")], {}, "Malformed"),
        ("a space in front", [b" " + FIRST], {}, "Malformed"),
        ("a space behind", [FIRST + b" "], {}, "Jwt(Signature)"),
        ("padding behind the header", [FIRST.replace(b".", b"=.", 1)], {}, "Malformed"),
        ("a header of 1024 bytes", [es(padded(1024, b'{"typ":"dpop+jwt","alg":"ES256","jwk":' + dump(ec()) + b',"x":"', b'"}'))], {}, "Ok"),
        ("a header of 1025 bytes", [es(padded(1025, b'{"typ":"dpop+jwt","alg":"ES256","jwk":' + dump(ec()) + b',"x":"', b'"}'))], {}, "Malformed"),
        # The header.
        ("a header that is a list", [es(b"[]")], {}, "Header"),
        ("a header that is no JSON", [es(b"{")], {}, "Header"),
        ("EdDSA", [ed()], {}, "Ok"),
        ("ES256 alone", [es()], dict(allowed="OnlyEs256"), "Ok"),
        ("EdDSA alone", [ed()], dict(allowed="OnlyEdDsa"), "Ok"),
        ("EdDSA where only ES256 is allowed", [ed()], dict(allowed="OnlyEs256"), "Algorithm"),
        ("ES256 where only EdDSA is allowed", [es()], dict(allowed="OnlyEdDsa"), "Algorithm"),
        ("alg none", [es(head("none"))[:-86]], {}, "Algorithm"),
        ("alg HS256 with the key as the secret", [jwt.hs256(head("HS256", ec()), body(), dump(ec()))], {}, "Algorithm"),
        ("alg RS256", [es(head("RS256", ec()))], {}, "Algorithm"),
        ("alg Ed25519, the name of RFC 9864", [ed(head("Ed25519", okp()))], {}, "Algorithm"),
        ("alg es256", [es(head("es256", ec()))], {}, "Algorithm"),
        ("no alg", [es(dump({"typ": "dpop+jwt", "jwk": ec()}))], {}, "Algorithm"),
        ("no jwk, and a kid", [es(dump({"typ": "dpop+jwt", "alg": "ES256", "kid": "1"}))], {}, "NoKey"),
        ("two keys", [es(both)], {}, "NoKey"),
        ("a jwk that is a string", [es(head(key="key"))], {}, "BadKey(Malformed)"),
        ("a jwk that is null", [es(dump({"typ": "dpop+jwt", "alg": "ES256", "jwk": None}))], {}, "BadKey(Malformed)"),
        ("an Ed25519 key for ES256", [es(head(key=okp()))], {}, "BadKey(OtherType)"),
        ("a P-256 key for EdDSA", [ed(head("EdDSA", ec()))], {}, "BadKey(OtherType)"),
        ("a symmetric key", [es(head(key={"kty": "oct", "k": "AAAA"}))], {}, "BadKey(OtherType)"),
        ("an RSA key", [es(head(key={"kty": "RSA", "n": "AQAB", "e": "AQAB"}))], {}, "BadKey(OtherType)"),
        ("a private part", [es(head(key=ec(d=encode(SECRET.to_bytes(32, "big")).decode())))], {}, "BadKey(Private)"),
        ("a private part of another key", [es(head(key=ec(d=encode(OTHER.to_bytes(32, "big")).decode())), secret=OTHER)], {}, "BadKey(Private)"),
        ("a private part in an Ed25519 key", [ed(head("EdDSA", okp(d=encode(SEED).decode())))], {}, "BadKey(Private)"),
        ("a private part that is null", [es(head(key=ec(d=None)))], {}, "BadKey(Private)"),
        ("a point that is not on the curve", [es(head(key=ec(POINT[:63] + bytes([POINT[63] ^ 1]))))], {}, "BadKey(PublicKey)"),
        ("a key for encryption", [es(head(key=ec(use="enc")))], {}, "BadKey(Use)"),
        ("a key with other members", [es(head(key=ec(kid="1", use="sig", alg="ES256", ext=True)))], {}, "Ok"),
        ("a point of small order", [ed(head("EdDSA", okp(small_key())))], {}, "WeakKey"),
        ("a signature without a secret key", [forged()], {}, "WeakKey"),
        ("a point of small order, written with a number that is too large", [ed(head("EdDSA", okp(b"\xee" + b"\xff" * 30 + b"\x7f")))], {}, "Jwt(Signature)"),
        # The token.
        ("another secret key", [es(secret=OTHER)], {}, "Jwt(Signature)"),
        ("another secret key for EdDSA", [ed(seed=bytes(32))], {}, "Jwt(Signature)"),
        ("another signature", [changed(FIRST, len(FIRST) - 20)], {}, "Jwt(Signature)"),
        ("another payload", [changed(FIRST, FIRST.index(b".") + 20)], {}, "Jwt(Signature)"),
        ("no signature", [FIRST[:FIRST.rindex(b".") + 1]], {}, "Jwt(Signature)"),
        ("a header alone", [FIRST[:FIRST.index(b".") + 1]], {}, "Jwt(Signature)"),
        ("four parts", [FIRST + b".e30"], {}, "Jwt(Signature)"),
        ("no typ", [es(dump({"alg": "ES256", "jwk": ec()}))], {}, "Jwt(Typ)"),
        ("typ JWT", [es(head(typ="JWT"))], {}, "Jwt(Typ)"),
        ("typ at+jwt", [es(head(typ="at+jwt"))], {}, "Jwt(Typ)"),
        ("typ written out, with capital letters", [es(head(typ="application/DPoP+JWT"))], {}, "Ok"),
        ("crit", [es(head(crit=["exp"]))], {}, "Jwt(Critical)"),
        ("typ twice", [es(head()[:-1] + b',"typ":"dpop+jwt"}')], {}, "Jwt(Header)"),
        ("another name twice in the header", [es(head()[:-1] + b',"x":1,"x":2}')], {}, "Jwt(Header)"),
        ("another name twice in the claims", [es(payload=body()[:-1] + b',"x":1,"x":2}')], {}, "Ok"),
        ("a payload that is no object", [es(payload=b"[]")], {}, "Jwt(Payload)"),
        ("a payload of 4096 bytes", [es(payload=padded(4096, body()[:-1] + b',"x":"', b'"}'))], {}, "Ok"),
        ("a payload of 4097 bytes", [es(payload=padded(4097, body()[:-1] + b',"x":"', b'"}'))], {}, "Jwt(NoRoom)"),
        ("iat with a fraction", [es(payload=body()[:-1].replace(b'"iat":1562262616', b'"iat":1562262616.5') + b"}")], {}, "Jwt(Claim)"),
        ("iat in a string", [es(payload=body(iat=str(NOW)))], {}, "Jwt(Claim)"),
        ("iat with a fraction that is zero", [es(payload=body()[:-1].replace(b'"iat":1562262616', b'"iat":1562262616.0') + b"}")], {}, "Jwt(Claim)"),
        ("iat below zero", [es(payload=body(iat=-1))], {}, "Jwt(Claim)"),
        ("iat twice", [es(payload=body()[:-1] + b',"iat":1562262616}')], {}, "Jwt(Claim)"),
        ("jti twice", [es(payload=body()[:-1] + b',"jti":"two"}')], {}, "Jwt(Claim)"),
        ("jti that is a number", [es(payload=body(jti=1))], {}, "Jwt(Claim)"),
        ("an exp that is over", [es(payload=body(exp=NOW - 5))], {}, "Jwt(Expired)"),
        ("an exp that is just not over", [es(payload=body(exp=NOW - 4))], {}, "Ok"),
        ("an nbf that has not come", [es(payload=body(nbf=NOW + 6))], {}, "Jwt(TooEarly)"),
        ("an audience", [es(payload=body(aud="https://server.example.com"))], {}, "Jwt(Audience)"),
        # The claims.
        ("no jti", [es(payload=body(["jti"]))], {}, "Jti"),
        ("an empty jti", [es(payload=body(jti=""))], {}, "Ok"),
        ("a jti that is no text", [es(payload=body(jti="\ud800"))], {}, "Jti"),
        ("a jti of 3900 bytes", [es(payload=body(jti="j" * 3900))], {}, "Ok"),
        ("a jti with escapes", [es(payload=body().replace(b'"one"', b'"\\u006fn\\u0065"'))], {}, "Ok"),
        ("the same jti from another key", [ed()], {}, "Ok"),
        ("no htm", [es(payload=body(["htm"]))], {}, "Method"),
        ("htm post", [es(payload=body(htm="post"))], {}, "Method"),
        ("htm twice", [es(payload=body()[:-1] + b',"htm":"POST"}')], {}, "Method"),
        ("htm GET", [es(payload=body(htm="GET"))], {}, "Method"),
        ("htm with a space", [es(payload=body(htm="POST "))], {}, "Method"),
        ("another method and another URL", [es(payload=body(htm="GET", htu="https://evil.example/"))], {}, "Method"),
        ("another URL and another nonce", [es(payload=body(htu="https://evil.example/", nonce="n0"))], dict(nonces=[b"n2"]), "Url"),
        ("no htu", [es(payload=body(["htu"]))], {}, "Url"),
        ("htu twice", [es(payload=body()[:-1] + b',"htu":"https://server.example.com/token"}')], {}, "Url"),
        ("htu in a list", [es(payload=body(htu=["https://server.example.com/token"]))], {}, "Url"),
        ("no iat", [es(payload=body(["iat"]))], {}, "NoTime"),
        ("the last second", [es()], dict(time=NOW + 300), "Ok"),
        ("one second later", [es()], dict(time=NOW + 301), "Old"),
        ("as early as can be", [es()], dict(time=NOW - 5), "Ok"),
        ("one second earlier", [es()], dict(time=NOW - 6), "Early"),
        ("no window at all", [es()], dict(past=0, future=0), "Ok"),
        ("a time near zero", [es(payload=body(iat=0))], dict(time=5), "Ok"),
        ("the largest numbers", [es(payload=body(iat=TOP))], dict(time=TOP, past=TOP, future=TOP), "Ok"),
        ("milliseconds", [es(payload=body(iat=NOW * 1000))], {}, "Early"),
        # Nonces.
        ("the nonce", [es(payload=body(nonce="n2"))], dict(nonces=[b"n2"]), "Ok"),
        ("the older nonce", [es(payload=body(nonce="n1"))], dict(nonces=[b"n2", b"n1"]), "Ok"),
        ("another nonce", [es(payload=body(nonce="n0"))], dict(nonces=[b"n2", b"n1"]), "Nonce"),
        ("no nonce", [es()], dict(nonces=[b"n2"]), "Nonce"),
        ("an empty list of nonces", [es(payload=body(nonce=""))], dict(nonces=[]), "Nonce"),
        ("nonce twice", [es(payload=body(nonce="n2")[:-1] + b',"nonce":"n2"}')], dict(nonces=[b"n2"]), "Nonce"),
        ("the front of a nonce", [es(payload=body(nonce="n"))], dict(nonces=[b"n2"]), "Nonce"),
        ("a nonce that nobody asked for", [es(payload=body(nonce="n0"))], {}, "Ok"),
        ("a wrong nonce and an old proof", [es(payload=body(nonce="n0"))], dict(nonces=[b"n2"], time=NOW + 900), "Nonce"),
        # Access tokens and keys.
        ("no ath", [es()], dict(purpose="AccessToken", token=TOKEN, jkt=ES_JKT), "TokenHash"),
        ("ath", [es(payload=body(ath=RFC["ath"]))], dict(purpose="AccessToken", token=TOKEN, jkt=ES_JKT), "Ok"),
        ("ath with padding", [es(payload=body(ath=RFC["ath"] + "="))], dict(purpose="AccessToken", token=TOKEN, jkt=ES_JKT), "TokenHash"),
        ("ath in hexadecimal", [es(payload=body(ath=sha(TOKEN).hex()))], dict(purpose="AccessToken", token=TOKEN, jkt=ES_JKT), "TokenHash"),
        ("a stolen token with a proof of the thief", [es(payload=body(ath=RFC["ath"]), secret=SECRET)],
         dict(purpose="AccessToken", token=TOKEN, jkt=RFC_JKT), "OtherKey"),
        ("an empty thumbprint", [es(payload=body(ath=RFC["ath"]))], dict(purpose="AccessToken", token=TOKEN, jkt=b""), "OtherKey"),
        ("the known key", [ed()], dict(purpose="SameKey", jkt=ED_JKT), "Ok"),
        ("another key than the known one", [ed()], dict(purpose="SameKey", jkt=ES_JKT), "OtherKey"),
        ("an empty thumbprint for the known key", [es()], dict(purpose="SameKey", jkt=b""), "OtherKey"),
        ("another token and another key", [es(payload=body(ath="x"))], dict(purpose="AccessToken", token=TOKEN, jkt=RFC_JKT), "TokenHash"),
        ("an old proof with another ath", [es(payload=body(ath="x"))], dict(purpose="AccessToken", token=TOKEN, jkt=ES_JKT, time=NOW + 301), "Old"),
        ("an ath that nobody asked for", [es(payload=body(ath="x"))], {}, "Ok"),
    ]
    for title, said, outcome, more in URLS:
        token, more = url(said, **more)
        yield title, [token], more, outcome


HERE_PATH = dict(target=b"/a%2Fb/~c")
URLS = [
    ("a query and a fragment in htu", "https://server.example.com/token?a=b#c", "Ok", {}),
    ("a fragment with a question mark", "https://server.example.com/token#c?d", "Ok", {}),
    ("a query in the request", "https://server.example.com/token", "Ok", dict(target=b"/token?code=1")),
    ("another query", "https://server.example.com/token?x", "Ok", dict(target=b"/token?y")),
    ("capital letters in scheme and host", "HTTPS://Server.Example.COM/token", "Ok", {}),
    ("capital letters in our own origin", "https://server.example.com/token", "Ok", dict(home=b"https://SERVER.example.com")),
    ("the port 443", "https://server.example.com:443/token", "Ok", {}),
    ("another port", "https://server.example.com:8443/token", "Url", {}),
    ("our own port", "https://server.example.com:8443/token", "Ok", dict(home=b"https://server.example.com:8443")),
    ("an empty port", "https://server.example.com:/token", "Url", {}),
    ("http for https", "http://server.example.com/token", "Url", {}),
    ("http on port 443", "http://server.example.com:443/token", "Url", {}),
    ("another host", "https://evil.example/token", "Url", {}),
    ("the host in front of another", "https://server.example.com.evil.example/token", "Url", {}),
    ("the host as a user", "https://server.example.com@evil.example/token", "Url", {}),
    ("a user in front", "https://a@server.example.com/token", "Url", {}),
    ("another path", "https://server.example.com/tokens", "Url", {}),
    ("the front of the path", "https://server.example.com/tok", "Url", {}),
    ("a slash behind", "https://server.example.com/token/", "Url", {}),
    ("capital letters in the path", "https://server.example.com/Token", "Url", {}),
    ("an escaped letter", "https://server.example.com/%74oken", "Ok", {}),
    ("an escaped letter in the request", "https://server.example.com/token", "Ok", dict(target=b"/tok%65n")),
    ("an escaped slash in another case", "https://server.example.com/a%2fb/%7Ec", "Ok", HERE_PATH),
    ("a slash for an escaped one", "https://server.example.com/a/b/~c", "Url", HERE_PATH),
    ("an escape of an escape", "https://server.example.com/a%252Fb/~c", "Url", HERE_PATH),
    ("an escape that is put together", "https://server.example.com/a%%32Fb/~c", "Url", HERE_PATH),
    ("an escaped question mark", "https://server.example.com/token%3Fa", "Url", {}),
    ("half an escape", "https://server.example.com/token%2", "Url", {}),
    ("half an escape on both sides", "https://server.example.com/a%zz%", "Ok", dict(target=b"/a%zz%")),
    ("a slash for half an escape", "https://server.example.com/a/zz", "Url", dict(target=b"/a%zz")),
    ("a number sign in the request", "https://server.example.com/token", "Ok", dict(target=b"/token#/../admin")),
    ("a star as the target", "https://server.example.com/token", "Url", dict(target=b"*")),
    ("dots that are not taken away", "https://server.example.com/x/../token", "Url", {}),
    ("the same dots on both sides", "https://server.example.com/x/../token", "Ok", dict(target=b"/x/../token")),
    ("two slashes", "https://server.example.com//token", "Url", {}),
    ("no path for a slash", "https://server.example.com", "Ok", dict(target=b"/")),
    ("a slash for no path", "https://server.example.com/", "Ok", dict(target=b"")),
    ("no path and a query", "https://server.example.com?a/b", "Ok", dict(target=b"/")),
    ("the path alone", "/token", "Url", {}),
    ("no scheme", "//server.example.com/token", "Url", {}),
    ("a dot behind the host", "https://server.example.com./token", "Url", {}),
    ("a low line in our own host", "https://my_server.example.com/token", "Url", dict(home=b"https://my_server.example.com")),
    ("an empty htu", "", "Url", {}),
    ("an empty htu for a slash", "", "Url", dict(target=b"/")),
    ("two slashes and nothing else", "//", "Url", dict(target=b"")),
    ("a backslash", "https:\\\\server.example.com/token", "Url", {}),
    ("an at sign in the path", "https://server.example.com/@me", "Ok", dict(target=b"/@me")),
    ("a letter that is not ASCII", "https://server.example.com/\u00e9", "Url", dict(target=b"/%C3%A9")),
    ("a loopback address", "http://127.0.0.1:8080/token", "Ok", dict(home=b"http://127.0.0.1:8080")),
    ("another loopback address", "http://127.0.0.2:8080/token", "Url", dict(home=b"http://127.0.0.1:8080")),
    ("another IPv6 address", "https://[2001:db8::2]/token", "Url", dict(home=b"https://[2001:db8::1]")),
    ("the capital letters A and Z", "https://AZ.example/token", "Ok", dict(home=b"https://az.example")),
    ("localhost for the address", "http://localhost:8080/token", "Url", dict(home=b"http://127.0.0.1:8080")),
    ("an IPv6 address", "https://[2001:db8::1]/token", "Ok", dict(home=b"https://[2001:DB8::1]:443")),
    ("an origin of ours with a slash", "https://server.example.com/token", "Url", dict(home=b"https://server.example.com/")),
    ("an origin of ours without a scheme", "https://server.example.com/token", "Url", dict(home=b"server.example.com")),
    ("the whole URL as the target", "https://server.example.com/token", "Url", dict(target=b"https://server.example.com/token")),
    ("an origin that is too long", "https://" + "a" * 260 + "/token", "Url", dict(home=b"https://" + b"a" * 260)),
]

CNF = '{"cnf":{"jkt":"%s"}}'
BINDINGS = [
    ("the claims of the RFC", RFC["claims"], RFC["jkt"]),
    ("the introspection of the RFC", RFC["introspection"], RFC["jkt"]),
    ("no cnf", '{"sub":"me"}', "NotBound"),
    ("no members", "{}", "NotBound"),
    ("a jkt outside", '{"jkt":"%s"}' % RFC["jkt"], "NotBound"),
    ("an introspection answer for a token that is not active", '{"active":false}', "NotBound"),
    ("the token type DPoP without a key", '{"active":true,"token_type":"DPoP"}', "NotBound"),
    ("cnf with other members", '{"cnf":{"x5t#S256":"a","jkt":"%s"}}' % RFC["jkt"], RFC["jkt"]),
    ("cnf for a certificate", '{"cnf":{"x5t#S256":"%s"}}' % RFC["jkt"], "Otherwise"),
    ("cnf with escapes", '{"c\\u006ef":{"jkt":"\\u0030%s"}}' % RFC["jkt"][1:], RFC["jkt"]),
    ("cnf twice", '{"cnf":{"jkt":"%s"},"cnf":{}}' % RFC["jkt"], "Otherwise"),
    ("jkt twice", '{"cnf":{"jkt":"%s","jkt":"%s"}}' % (RFC["jkt"], RFC["jkt"]), "Otherwise"),
    ("an empty cnf", '{"cnf":{}}', "Otherwise"),
    ("cnf null", '{"cnf":null}', "Otherwise"),
    ("cnf that is a string", '{"cnf":"%s"}' % RFC["jkt"], "Otherwise"),
    ("jkt null", '{"cnf":{"jkt":null}}', "Otherwise"),
    ("an empty jkt", CNF % "", "Otherwise"),
    ("a jkt of 31 bytes", CNF % encode(bytes(31)).decode(), "Otherwise"),
    ("a jkt of 33 bytes", CNF % encode(bytes(33)).decode(), "Otherwise"),
    ("a jkt with padding", CNF % (RFC["jkt"] + "="), "Otherwise"),
    ("a jkt with a bit too many", CNF % (RFC["jkt"][:-1] + "J"), "Otherwise"),
    ("a jkt in hexadecimal", CNF % sha(b"").hex(), "Otherwise"),
    ("no JSON", "", "Otherwise"),
    ("a list", "[]", "Otherwise"),
]

# The example `protect`, for the RFC's request to a resource.
ANSWERS = [
    ("the RFC's request", [RESOURCE], RFC["claims"], {}, "None"),
    ("a bearer token", [RESOURCE], "{}", {}, "Some(Answer::InvalidToken)"),
    ("a token for another key", [RESOURCE], CNF % ES_JKT.decode(), {}, "Some(Answer::InvalidToken)"),
    ("a nonce is needed", [RESOURCE], RFC["claims"], dict(nonces=[b"n"]), "Some(Answer::NewNonce)"),
    ("no proof", [], RFC["claims"], {}, "Some(Answer::InvalidProof)"),
    ("an old proof", [RESOURCE], RFC["claims"], dict(time=NOW + 3600), "Some(Answer::InvalidProof)"),
]

# The example `token_request`, for the RFC's token request.
TOKENS = [
    ("a first token", None, {}, "None"),
    ("a refresh token of the same key", RFC_JKT, {}, "None"),
    ("a refresh token of another key", ES_JKT, {}, "Some(Answer::InvalidToken)"),
    ("a refresh token, and a nonce is needed", RFC_JKT, dict(nonces=[b"n"]), "Some(Answer::NewNonce)"),
    ("a refresh token of another key, and the proof is old", ES_JKT, dict(time=NOW + 3600), "Some(Answer::InvalidProof)"),
]


# ---- Node

NODE = r"""
const crypto = require('crypto');
const { tokens, urls } = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const plain = path => path.replace(/%[0-9a-f]{2}/gi, it => { const c = String.fromCharCode(parseInt(it.slice(1), 16)); return /[A-Za-z0-9._~-]/.test(c) ? c : it.toUpperCase(); });
const verify = ([jwk, text, signature, alg]) => {
  let key;
  try { key = crypto.createPublicKey({ key: jwk, format: 'jwk' }); } catch { return [false, null]; }
  const names = { ES256: ['crv', 'kty', 'x', 'y'], EdDSA: ['crv', 'kty', 'x'] }[alg];
  const print = crypto.createHash('sha256').update(JSON.stringify(Object.fromEntries(names.map(name => [name, jwk[name]])))).digest('base64url');
  const bytes = Buffer.from(signature, 'base64url');
  return [alg === 'ES256' ? crypto.verify('sha256', Buffer.from(text), { key, dsaEncoding: 'ieee-p1363' }, bytes) : crypto.verify(null, Buffer.from(text), key, bytes), print];
};
const compare = ([home, target, said]) => {
  try {
    const a = new URL(said), b = new URL(home + target);
    return a.origin === b.origin && plain(a.pathname) === plain(b.pathname);
  } catch { return null; }
};
console.log(JSON.stringify({ tokens: tokens.map(verify), urls: urls.map(compare) }));
"""

# Why two URLs are not the same here that are for Node.
OTHER_URLS = [
    ("a dot segment", lambda text: re.search(r"/(?:\.|%2e){1,2}(?:[/?#]|$)", text, re.I)),
    ("a backslash, white space, or too many or too few slashes behind the scheme", lambda text: re.search(r"[\\\t\n ]|^https?:(?!//[^/])", text, re.I)),
    ("a user in front", lambda text: re.match(r"[^/]*//[^/?#]*@", text)),
    ("a port that is empty, or has a zero in front", lambda text: re.match(r"[^/]*//[^/?#]*:(?:0\d*)?(?:[/?#]|$)", text)),
    ("a byte that Node escapes", lambda text: re.search(r'["<>`{}^\x80-\xff]', text)),
]


def random_urls(rng, count):
    homes = ["https://server.example.com", "https://server.example.com:8443", "http://127.0.0.1:8080", "http://server.example.com", "https://[::1]"]
    parts = ["/", "/", "/token", "/a", "a", "%61", "%2F", "%2f", "%7E", "~", "%25", "%", "/..", "/%2e", "//", "@", "A", "%41", ":", "'", "{", "\\", " ", "\xe9", "."]
    for _ in range(count):
        home = rng.choice(homes)
        target = "/" + "".join(rng.choice(parts) for _ in range(rng.randint(0, 3)))
        said = target if rng.random() < 0.5 else "/" + "".join(rng.choice(parts) for _ in range(rng.randint(0, 3)))
        for _ in range(rng.randint(0, 2)):
            old, new = rng.choice([("a", "%61"), ("%2F", "%2f"), ("~", "%7e"), ("A", "%41"), ("%2e", "."), ("\\", "/"), ("/token", "/Token")])
            said = said.replace(old, new, 1) if rng.random() < 0.5 else said.replace(new, old, 1)
        front = home if rng.random() < 0.6 else rng.choice([home.upper(), home + ":443", home + ":80", home + ":", rng.choice(homes), home.replace("://", "://u@"),
                                                          home.replace("//", "/"), home.replace("example", "other")])
        yield home, target + rng.choice(["", "", "?q", "?a#b"]), front + said + rng.choice(["", "", "?q=/", "#f", "#f?g"])


def compare(rows, count):
    """The signatures and thumbprints of all tokens, and the URLs, with Node."""
    program = shutil.which("node")
    rng = random.Random(9449)
    tokens, ours = [], []
    lines = [line for _, lines, _, _ in rows for line in lines]
    for number in range(40):
        payload = body(jti=str(rng.random()), iat=NOW + number)
        lines += [es(payload=payload), ed(payload=payload), es(payload=payload, secret=OTHER), changed(es(payload=payload), 420), changed(ed(payload=payload), 380)]
    for line in dict.fromkeys(lines):
        parts = line.split(b".")
        header = decode(parts[0]) if len(parts) == 3 else None
        found = signer(header, "Either") if header is not None else ""
        if isinstance(found, str) or decode(parts[1]) is None or decode(parts[2]) is None:
            continue
        alg, key = found
        text, signature = parts[0] + b"." + parts[1], decode(parts[2])
        tokens.append([json.loads(header)["jwk"], text.decode(), parts[2].decode(), alg])
        ours.append([{"ES256": jwt.right_es256, "EdDSA": jwt.right_ed25519}[alg](key, text, signature), encode(jwk.thumbprint(key)).decode()])
    urls = list(random_urls(rng, count))
    mine = [same_url(*(text.encode("latin-1") for text in row)) for row in urls]
    if not program:
        return f"No node here, so {len(tokens)} signatures and {len(urls):,} URLs were not compared with it."
    version = subprocess.run([program, "--version"], capture_output=True, text=True, check=True).stdout.strip()
    done = subprocess.run([program, "-e", NODE], input=json.dumps({"tokens": tokens, "urls": urls}), capture_output=True, text=True, check=True, encoding="utf-8")
    theirs = json.loads(done.stdout)
    for token, one, other in zip(tokens, ours, theirs["tokens"]):
        if one != other:
            raise ValueError(f"The model says {one} and Node says {other}: {token}")
    only = {}
    for row, one, other in zip(urls, mine, theirs["urls"]):
        # Node takes a blank away at the end of a URL and not in front of a question mark.
        if one and other is not True and not re.search(r" (?:[?#]|$)", row[1] + "\n" + row[2], re.M):
            raise ValueError(f"The same here, and for Node {other}: {row}")
        if other and not one:
            reasons = [title for title, test in OTHER_URLS if test(row[2]) or test(row[0] + row[1])]
            if not reasons:
                raise ValueError(f"The same for Node and not here: {row}")
            only[reasons[0]] = only.get(reasons[0], 0) + 1
    good = sum(one for one, _ in ours)
    return (f"Node {version}: the same answer for {len(tokens)} signatures, {good} of them right, and the same thumbprints. Of {len(urls):,} pairs of URLs, "
            f"{sum(mine):,} are the same here and for Node, and {sum(only.values()):,} only for Node:\n"
            + "\n".join(f"  {number:5}  {title}" for title, number in sorted(only.items(), key=lambda item: -item[1])))


# ---- The Rattle cases

def literal(data):
    out = ""
    for byte in data.encode() if isinstance(data, str) else data:
        char = chr(byte)
        out += "\\" + char if char in '"\\' else "\\n" if char == "\n" else char if 32 <= byte < 127 else f"\\x{byte:02x}"
    return f'b"{out}"'


def expected(more):
    purpose = {"NewKey": "Purpose::NewKey", "SameKey": f"Purpose::SameKey({literal(more.get('jkt', b''))})",
               "AccessToken": f"Purpose::AccessToken(Bound {{ token: {literal(more.get('token', b''))}, jkt: {literal(more.get('jkt', b''))} }})"}[more.get("purpose", "NewKey")]
    fields = [f"{rust}: {literal(more[name])}, " for name, rust in (("method", "method"), ("home", "origin"), ("target", "target")) if name in more]
    fields += [f"{name}: {more[name]}, " for name in ("past", "future") if name in more]
    if "allowed" in more:
        fields.append(f"allowed: Allowed::{more['allowed']}, ")
    if more.get("nonces") is not None:
        fields.append(f"nonce: Nonces::OneOf(&[{', '.join(map(literal, more['nonces']))}]), ")
    base = f"server({more.get('time', NOW)}, {purpose})"
    return f"Expected {{ {''.join(fields)}..{base} }}" if fields else base


def refusal(name):
    inner = re.fullmatch(r"(\w+)\((\w+)\)", name)
    if not inner:
        return f"Refusal::{name}"
    return f"Refusal::{inner.group(1)}({'Key' if inner.group(1) == 'BadKey' else 'Token'}::{inner.group(2)})"


def cases(rows):
    lines = ["//! Generated by dpop/tests/reference.py. The secret keys here are known to everybody: never use them.", "",
             "use super::{Answer, accepts, bearer, refuses, resource, server, tokens};",
             "use stack_dpop::{Allowed, Binding, Bound, Expected, Nonces, Purpose, Refusal, binding};", "use stack_jwk::Refusal as Key;",
             "use stack_jwt::Refusal as Token;", ""]
    tests, reached = [], set()
    for title, given, more, outcome in rows:
        found = check(given, **dict(dict(time=NOW), **more))
        if (found if isinstance(found, str) else "Ok") != outcome:
            raise ValueError(f"{title}: the model says {found}.")
        reached.add(outcome.split("(")[0])
        start = f"&[{', '.join(map(literal, given))}], {expected(more)}, "
        call = f"refuses({start}{refusal(outcome)})" if outcome != "Ok" else f"accepts({start}{literal(found[0])}, {literal(found[1])}, {found[2]})"
        tests.append((title, call))
    missing = {"Ok", "Missing", "Repeated", "Malformed", "Header", "Algorithm", "NoKey", "BadKey", "WeakKey", "Jwt", "Jti", "Method", "Url", "Nonce", "NoTime", "Old",
               "Early", "TokenHash", "OtherKey"} - reached
    if missing:
        raise ValueError(f"No case for {missing}.")
    for title, claims, outcome in BINDINGS:
        found = binding(claims.encode())
        if (found if isinstance(found, str) else found.decode()) != outcome:
            raise ValueError(f"{title}: the model says {found}.")
        answer = f"Binding::{outcome}" if outcome in ("NotBound", "Otherwise") else f"Binding::ToKey(*{literal(outcome)})"
        tests.append((title, f"(binding({literal(claims)}) == {answer} && bearer({literal(claims)}) == {str(outcome == 'NotBound').lower()})"))
    for title, given, claims, more, answer in ANSWERS:
        merged = {name: value for name, value in dict(AT_RESOURCE, **more).items() if name not in ("purpose", "token", "jkt")}
        tests.append((title, f"resource(&[{', '.join(map(literal, given))}], {literal(claims)}, {expected(merged)}, {answer})"))
    for title, tied, more, answer in TOKENS:
        thumbprint = f"Some({literal(tied)})" if tied else "None"
        tests.append((title, f"tokens(&[{literal(FIRST)}], {thumbprint}, {expected(more)}, {answer})"))
    groups = [tests[at:at + 10] for at in range(0, len(tests), 10)]
    for number, group in enumerate(groups, 1):
        lines.append(f"fn group_{number}() -> bool {{")
        for title, call in group:
            lines += [f"    // {title[0].upper() + title[1:]}.", f"    if !{call} {{ return false; }}"]
        lines += ["    true", "}", ""]
    lines.append("pub(super) fn all() -> u8 {")
    lines += [f"    if !group_{number}() {{ return {number}; }}" for number in range(1, len(groups) + 1)]
    return "\n".join([*lines, "    0", "}", ""]), len(tests), len(groups)


def check_model():
    if encode(sha(TOKEN)).decode() != RFC["ath"]:
        raise ValueError("The model has another hash for the RFC's access token.")
    found = check([FIRST], time=NOW)
    if isinstance(found, str) or found[0] != RFC_JKT:
        raise ValueError(f"The model has another answer for the RFC's first proof: {found}.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    options = cli.parse_args()
    check_model()
    rows = list(proofs())
    text, count, groups = cases(rows)
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale dpop cases. Review the output of --emit")
    print(f"Checked the examples of RFC 9449 and {count} generated cases in {groups} groups. All are current.")
    print(compare(rows, 40000))


if __name__ == "__main__":
    main()
