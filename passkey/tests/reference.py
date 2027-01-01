"""Check passkey logins against a model of our own and generate the Rattle cases.

The model reads JSON with Python's json module, which is told to keep every member, and takes SHA-256 from
hashlib. For signatures it uses the models in p256/tests/reference.py and ed25519/tests/reference.py. It needs
no other package and no network. Each case also names the outcome that is expected by hand, and the model has
to agree.

vectors.json holds the ceremonies of section 16 of Web Authentication Level 3, and VECTORS.txt says more about
them. All other logins are made here, with test keys.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name + "_model", HERE.parents[1] / name / "tests/reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


p256, ed25519 = load("p256"), load("ed25519")


def sha256(data):
    return hashlib.sha256(data).digest()


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


# ---- JSON

class Object(list):
    """All members, in order, as pairs."""


def constant(name):
    raise ValueError(name)


def depth(value):
    if isinstance(value, Object):
        return 1 + max((depth(item) for _, item in value), default=0)
    return 1 + max(map(depth, value), default=0) if isinstance(value, list) else 0


def read_object(data):
    """The members of a JSON object that nests at most 128 deep, or None. One byte order mark may be first."""
    try:
        text = data.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
        value = json.loads(text, object_pairs_hook=Object, parse_constant=constant)
    except ValueError:
        return None
    return value if isinstance(value, Object) and depth(value) <= 128 else None


# ---- The model

def policy(rp_id="example.org", origin="https://example.org", verified=False, top=None):
    return rp_id, origin, verified, top


def right_signature(key, message, signature):
    kind, public = key
    if kind == "P256":
        pair = p256.decode_der(signature)
        return pair is not None and p256.verify_digest(public, sha256(message), pair)
    return len(signature) == 64 and ed25519.verify(public, message, signature)


def client_fault(expected, challenge, client_data):
    _, origin, _, top = expected
    members = read_object(client_data)
    if members is None:
        return "ClientData"

    def values(name):
        return [value for found, value in members if found == name]

    if values("type") != ["webauthn.get"]:
        return "WrongType"
    if values("challenge") != [encode(challenge).decode()]:
        return "Challenge"
    if values("origin") != [origin]:
        return "Origin"
    cross = values("crossOrigin")
    if len(cross) > 1 or cross and cross[0] is not False and not (cross[0] is True and top is not None):
        return "CrossOrigin"
    if values("topOrigin") not in ([], [top] if top is not None else []):
        return "TopOrigin"
    return None


def authenticator_fault(expected, data):
    rp_id, _, verified, _ = expected
    if len(data) < 37 or data[32] & 0x40 or bool(data[32] & 0x80) != (len(data) > 37):
        return "AuthenticatorData"
    if data[:32] != sha256(rp_id.encode()):
        return "RpId"
    if not data[32] & 1:
        return "NotPresent"
    if verified and not data[32] & 4:
        return "NotVerified"
    if data[32] & 0x18 == 0x10:
        return "BackupState"
    return None


def verify(key, expected, challenge, stored, data, client_data, signature):
    """A pair: "Ok" or the reason for a refusal, and the login if there is one to tell."""
    if len(data) > 1024 or len(challenge) > 768:
        return "TooLong", None
    if not right_signature(key, data + sha256(client_data), signature):
        return "Signature", None
    fault = client_fault(expected, challenge, client_data) or authenticator_fault(expected, data)
    if fault:
        return fault, None
    count = int.from_bytes(data[33:37], "big")
    login = count, bool(data[32] & 4), bool(data[32] & 8), bool(data[32] & 16)
    return "Ok" if count > stored or count == stored == 0 else "SignCount", login


P256_HEAD = bytes.fromhex("a5010203262001215820")
ED25519_HEAD = bytes.fromhex("a4010103272006215820")


def write_cose(key):
    kind, public = key
    if kind == "P256":
        return P256_HEAD + public[:32] + bytes.fromhex("225820") + public[32:]
    return ED25519_HEAD + public


def read_cose(data):
    """Take the bytes from where a key has them, write the key again, and keep it if the text is the same."""
    for key in (("P256", data[10:42] + data[45:]), ("Ed25519", data[10:])):
        if len(key[1]) == (64 if key[0] == "P256" else 32) and write_cose(key) == data:
            if key[0] == "Ed25519" or p256.valid_key(key[1]):
                return key
    return None


# ---- Test keys

# TEST KEYS. Anyone can read these. Never sign anything that matters with them.
SECRET = int.from_bytes(sha256(b"RattleStack passkey TEST KEY 1, not a secret"), "big") % (p256.N - 1) + 1
SEED = sha256(b"RattleStack passkey TEST KEY 2, not a secret")
P256_KEY = "P256", p256.pair(*p256.multiply(SECRET, p256.G))
ED25519_KEY = "Ed25519", ed25519.public_key(SEED)


def sign_p256(message, secret=SECRET):
    """r || s. The number used once comes from a hash of the secret and the message."""
    e = int.from_bytes(sha256(message), "big")
    k = int.from_bytes(sha256(b"nonce" + secret.to_bytes(32, "big") + message), "big") % (p256.N - 1) + 1
    r = p256.multiply(k, p256.G)[0] % p256.N
    return p256.pair(r, pow(k, -1, p256.N) * (e + r * secret) % p256.N)


def sign(key, data, client_data):
    message = data + sha256(client_data)
    return p256.encode_der(sign_p256(message)) if key is P256_KEY else ed25519.sign(SEED, message)


# ---- The cases, each with the outcome that is expected by hand

CHALLENGE = sha256(b"RattleStack passkey test challenge")
TEXT = encode(CHALLENGE).decode()
ORIGIN = "https://example.org"
TOP = "https://example.com"
CLIENT = f'{{"type":"webauthn.get","challenge":"{TEXT}","origin":"{ORIGIN}","crossOrigin":false}}'


def authenticator(flags=0x01, count=0, rest=b"", rp_id="example.org"):
    return sha256(rp_id.encode()) + bytes([flags]) + count.to_bytes(4, "big") + rest


def vectors():
    """The ceremonies of the standard: name, key, policy, challenge, count, data, client data, signature, outcome."""
    rows = []
    for row in json.loads((HERE / "vectors.json").read_text(encoding="utf-8")):
        name = f"section {row['section']}, {row['title']}"
        cose, challenge, data, client_data, signature = (
            bytes.fromhex(row[part])
            for part in ("public_key", "challenge", "authenticatorData", "clientDataJSON", "signature"))
        key = read_cose(cose)
        secret = bytes.fromhex(row["private_key"])
        public = (p256.pair(*p256.multiply(int.from_bytes(secret, "big"), p256.G)) if key[0] == "P256"
                  else ed25519.public_key(secret))
        if public != key[1]:
            raise ValueError(f"{name}: the keys do not belong together.")
        usual = policy(top=TOP if row["section"] in ("16.4", "16.5") else None)
        given = challenge, 0, data, client_data
        rows.append((name, key, usual, *given, signature, "Ok"))
        strict = policy(verified=True, top=usual[3])
        rows.append(("the same where the user has to be verified", key, strict, *given, signature,
                     "Ok" if data[32] & 4 else "NotVerified"))
        if usual[3]:
            rows.append(("the same without a top origin in the policy", key, policy(), *given, signature, "CrossOrigin"))
        if row["section"] == "16.5":
            rows.append(("the same with another top origin", key, policy(top=ORIGIN), *given, signature, "TopOrigin"))
        if row["section"] in ("16.2", "16.11"):
            rows += [
                ("the same for another challenge", key, usual, challenge[:-1] + b"\0", 0, data, client_data, signature, "Challenge"),
                ("the same for another origin", key, policy(origin="https://login.example.org"), *given, signature, "Origin"),
                ("the same for another RP ID", key, policy(rp_id="login.example.org"), *given, signature, "RpId"),
                ("the same with a stored count of 1", key, usual, challenge, 1, data, client_data, signature, "SignCount"),
                ("the same with a count that was not signed", key, usual, challenge, 0, data[:-1] + b"\1", client_data, signature, "Signature"),
                ("the same with client data that was not signed", key, usual, challenge, 0, data, client_data + b" ", signature, "Signature"),
            ]
    return rows


def clients():
    """Client data over good authenticator data, signed with the right key: name, text, policy, outcome."""
    def members(**changes):
        """The usual members with some replaced. None leaves one out."""
        usual = {"type": '"webauthn.get"', "challenge": f'"{TEXT}"', "origin": f'"{ORIGIN}"', **changes}
        return "{" + ",".join(f'"{name}":{value}' for name, value in usual.items() if value is not None) + "}"

    def more(text):
        return members()[:-1] + "," + text + "}"

    usual, framed = policy(), policy(top=TOP)
    rows = [
        ("the members in the order of section 5.8.1.1", CLIENT, usual, "Ok"),
        ("without crossOrigin", members(), usual, "Ok"),
        ("another order and white space", f' {{ "origin" : "{ORIGIN}" ,\n"challenge":"{TEXT}","type":"webauthn.get"}}\t', usual, "Ok"),
        ("escapes in names and values", members(type=None)[:-1] + ',"\\u0074ype":"webauthn\\u002eget"}', usual, "Ok"),
        ("an origin with escaped slashes", members(origin='"https:\\/\\/example.org"'), usual, "Ok"),
        ("members that nobody knows, one of them twice", more('"x":[{"type":"webauthn.create"}],"y":1,"y":2'), usual, "Ok"),
        ("tokenBinding", more('"tokenBinding":{"status":"supported"}'), usual, "Ok"),
        ("a byte order mark", b"\xef\xbb\xbf" + CLIENT.encode(), usual, "Ok"),
        ("two byte order marks", b"\xef\xbb\xbf" * 2 + CLIENT.encode(), usual, "ClientData"),
        ("half a byte order mark", b"\xef\xbb" + CLIENT.encode(), usual, "ClientData"),
        ("nothing", "", usual, "ClientData"),
        ("a list", f'[{CLIENT}]', usual, "ClientData"),
        ("an object that ends too early", CLIENT[:-1], usual, "ClientData"),
        ("something after the object", CLIENT + "{}", usual, "ClientData"),
        ("a comma too many", CLIENT[:-1] + ",}", usual, "ClientData"),
        ("a byte that is no UTF-8", CLIENT[:-1].encode() + b',"x":"\xff"}', usual, "ClientData"),
        ("128 levels", more('"x":' + "[" * 127 + "]" * 127), usual, "Ok"),
        ("129 levels", more('"x":' + "[" * 128 + "]" * 128), usual, "ClientData"),
        ("the type of a registration", members(type='"webauthn.create"'), usual, "WrongType"),
        ("the type in capitals", members(type='"WebAuthn.Get"'), usual, "WrongType"),
        ("a type that goes on", members(type='"webauthn.get "'), usual, "WrongType"),
        ("no type", members(type=None), usual, "WrongType"),
        ("type null", members(type="null"), usual, "WrongType"),
        ("type in a list", members(type='["webauthn.get"]'), usual, "WrongType"),
        ("type twice", more('"type":"webauthn.get"'), usual, "WrongType"),
        ("type twice, once with an escape", more('"typ\\u0065":"webauthn.create"'), usual, "WrongType"),
        ("type further inside", members(type=None)[:-1] + ',"x":{"type":"webauthn.get"}}', usual, "WrongType"),
        ("another challenge", members(challenge=f'"{encode(sha256(CHALLENGE)).decode()}"'), usual, "Challenge"),
        ("the challenge with padding", members(challenge=f'"{TEXT}="'), usual, "Challenge"),
        ("the challenge less its last character", members(challenge=f'"{TEXT[:-1]}"'), usual, "Challenge"),
        ("the challenge in hexadecimal", members(challenge=f'"{CHALLENGE.hex()}"'), usual, "Challenge"),
        ("the challenge in the other base64", members(challenge=f'"{base64.b64encode(CHALLENGE).decode()}"'), usual, "Challenge"),
        ("an empty challenge", members(challenge='""'), usual, "Challenge"),
        ("no challenge", members(challenge=None), usual, "Challenge"),
        ("challenge twice", more(f'"challenge":"{TEXT}"'), usual, "Challenge"),
        ("challenge twice, the other one first", '{"challenge":"AAAA",' + members()[1:], usual, "Challenge"),
        ("the origin without TLS", members(origin='"http://example.org"'), usual, "Origin"),
        ("the origin with a slash", members(origin='"https://example.org/"'), usual, "Origin"),
        ("the origin with a port", members(origin='"https://example.org:443"'), usual, "Origin"),
        ("an origin that starts the same", members(origin='"https://example.org.example.net"'), usual, "Origin"),
        ("a subdomain", members(origin='"https://login.example.org"'), usual, "Origin"),
        ("the origin in capitals", members(origin='"https://EXAMPLE.org"'), usual, "Origin"),
        ("an origin with a zero byte after it", members(origin='"https://example.org\\u0000"'), usual, "Origin"),
        ("no origin", members(origin=None), usual, "Origin"),
        ("origin null", members(origin="null"), usual, "Origin"),
        ("origin in a list", members(origin=f'["{ORIGIN}"]'), usual, "Origin"),
        ("origin twice", more(f'"origin":"{ORIGIN}"'), usual, "Origin"),
        ("origin twice, the other one last", more('"origin":"https://example.net"'), usual, "Origin"),
        ("crossOrigin true", more('"crossOrigin":true'), usual, "CrossOrigin"),
        ("crossOrigin true, and allowed", more('"crossOrigin":true'), framed, "Ok"),
        ("crossOrigin false where true is allowed", CLIENT, framed, "Ok"),
        ("crossOrigin as a string", more('"crossOrigin":"false"'), usual, "CrossOrigin"),
        ("crossOrigin null", more('"crossOrigin":null'), framed, "CrossOrigin"),
        ("crossOrigin 0", more('"crossOrigin":0'), usual, "CrossOrigin"),
        ("crossOrigin 1", more('"crossOrigin":1'), framed, "CrossOrigin"),
        ("crossOrigin false twice", more('"crossOrigin":false,"crossOrigin":false'), usual, "CrossOrigin"),
        ("crossOrigin false and then true", more('"crossOrigin":false,"cross\\u004frigin":true'), framed, "CrossOrigin"),
        ("a top origin", more(f'"crossOrigin":true,"topOrigin":"{TOP}"'), framed, "Ok"),
        ("another top origin", more('"crossOrigin":true,"topOrigin":"https://example.net"'), framed, "TopOrigin"),
        ("a top origin and no crossOrigin", more(f'"topOrigin":"{TOP}"'), usual, "TopOrigin"),
        ("a top origin equal to the origin", more(f'"topOrigin":"{ORIGIN}"'), usual, "TopOrigin"),
        ("topOrigin null", more('"topOrigin":null'), framed, "TopOrigin"),
        ("topOrigin null where the policy has none", more('"topOrigin":null'), usual, "TopOrigin"),
        ("topOrigin twice", more(f'"topOrigin":"{TOP}","topOrigin":"{TOP}"'), framed, "TopOrigin"),
        ("two things wrong", members(type='"webauthn.create"', origin='"https://example.net"'), usual, "WrongType"),
    ]
    return [(name, text if isinstance(text, bytes) else text.encode(), expected, outcome)
            for name, text, expected, outcome in rows]


def authenticators():
    """Authenticator data under good client data: name, data, policy, stored count, outcome."""
    usual, strict = policy(), policy(verified=True)
    top = 2**32 - 1
    return [
        ("the user is present", authenticator(), usual, 0, "Ok"),
        ("the user is verified", authenticator(0x05), strict, 0, "Ok"),
        ("the user is not verified", authenticator(0x01), strict, 0, "NotVerified"),
        ("the user is not present", authenticator(0x00), usual, 0, "NotPresent"),
        ("the user is verified and not present", authenticator(0x04), strict, 0, "NotPresent"),
        ("all flags but UP", authenticator(0xbe, 0, b"\xa0"), usual, 0, "NotPresent"),
        ("eligible for backup", authenticator(0x0d), strict, 0, "Ok"),
        ("backed up", authenticator(0x1d), strict, 0, "Ok"),
        ("backed up and not eligible", authenticator(0x15), strict, 0, "BackupState"),
        ("the two reserved flags", authenticator(0x23), usual, 0, "Ok"),
        ("another RP ID", authenticator(rp_id="example.com"), usual, 0, "RpId"),
        ("the RP ID in capitals", authenticator(rp_id="EXAMPLE.ORG"), usual, 0, "RpId"),
        ("nothing", b"", usual, 0, "AuthenticatorData"),
        ("36 bytes", authenticator()[:-1], usual, 0, "AuthenticatorData"),
        ("38 bytes without the flag for extensions", authenticator(rest=b"\xa0"), usual, 0, "AuthenticatorData"),
        ("37 bytes with the flag for extensions", authenticator(0x81), usual, 0, "AuthenticatorData"),
        ("an extension", authenticator(0x81, 0, b"\xa1\x63foo\xf5"), usual, 0, "Ok"),
        ("extension data that is no CBOR", authenticator(0x81, 0, b"\xff"), usual, 0, "Ok"),
        ("attested credential data", authenticator(0x41, 0, bytes(18) + write_cose(ED25519_KEY)), usual, 0, "AuthenticatorData"),
        ("the flag for it and nothing else", authenticator(0x41), usual, 0, "AuthenticatorData"),
        ("both flags", authenticator(0xc1, 0, bytes(18) + write_cose(ED25519_KEY) + b"\xa0"), usual, 0, "AuthenticatorData"),
        ("1024 bytes", authenticator(0x81, 0, bytes(987)), usual, 0, "Ok"),
        ("1025 bytes", authenticator(0x81, 0, bytes(988)), usual, 0, "TooLong"),
        ("a first count", authenticator(count=1), usual, 0, "Ok"),
        ("one more", authenticator(count=8), usual, 7, "Ok"),
        ("the same count", authenticator(count=7), usual, 7, "SignCount"),
        ("a smaller count", authenticator(0x1d, 6), strict, 7, "SignCount"),
        ("a count that went back to zero", authenticator(), usual, 7, "SignCount"),
        ("every byte of the count", authenticator(count=0x01020304), usual, 0x01020303, "Ok"),
        ("every byte of the count, one less", authenticator(count=0x01020303), usual, 0x01020304, "SignCount"),
        ("the largest count", authenticator(count=top), usual, top - 1, "Ok"),
        ("the largest count twice", authenticator(count=top), usual, top, "SignCount"),
        ("a wrong RP ID and a smaller count", authenticator(count=1, rp_id="example.com"), usual, 7, "RpId"),
    ]


def signatures():
    """Good data with other keys and signatures: name, key, signature, outcome."""
    data, client_data = authenticator(), CLIENT.encode()
    message = data + sha256(client_data)
    good, pair = sign(P256_KEY, data, client_data), sign_p256(message)
    r, s = pair[:32], pair[32:]
    mirrored = r + (p256.N - int.from_bytes(s, "big")).to_bytes(32, "big")
    ed = sign(ED25519_KEY, data, client_data)
    other = p256.encode_der(sign_p256(sha256(data) + sha256(client_data)))
    zero = p256.encode_der(bytes(64))
    return [
        ("ES256", P256_KEY, good, "Ok"),
        ("ES256 with the other s", P256_KEY, p256.encode_der(mirrored), "Ok"),
        ("ES256 without DER", P256_KEY, pair, "Signature"),
        ("ES256 with a byte after it", P256_KEY, good + b"\0", "Signature"),
        ("ES256 without its last byte", P256_KEY, good[:-1], "Signature"),
        ("ES256 over other bytes", P256_KEY, other, "Signature"),
        ("ES256 with one bit changed", P256_KEY, good[:-1] + bytes([good[-1] ^ 1]), "Signature"),
        ("ES256 with r and s zero", P256_KEY, zero, "Signature"),
        ("ES256 with no signature", P256_KEY, b"", "Signature"),
        ("ES256 with another key", ("P256", p256.pair(*p256.G)), good, "Signature"),
        ("a key that is not on the curve", ("P256", bytes(64)), good, "Signature"),
        ("EdDSA", ED25519_KEY, ed, "Ok"),
        ("EdDSA with one bit changed", ED25519_KEY, ed[:-1] + bytes([ed[-1] ^ 1]), "Signature"),
        ("EdDSA with 63 bytes", ED25519_KEY, ed[:-1], "Signature"),
        ("EdDSA with 65 bytes", ED25519_KEY, ed + b"\0", "Signature"),
        ("EdDSA with no signature", ED25519_KEY, b"", "Signature"),
        ("EdDSA with the signature of the other key", ED25519_KEY, good, "Signature"),
        ("ES256 with the signature of the other key", P256_KEY, ed, "Signature"),
        ("an Ed25519 key that is no point", ("Ed25519", b"\xff" * 32), ed, "Signature"),
    ]


def challenges():
    """Challenges of other lengths: name, challenge, outcome."""
    long = b"".join(sha256(bytes([i])) for i in range(25))
    return [("a challenge of 16 bytes", long[:16], "Ok"), ("a challenge of 17 bytes", long[:17], "Ok"),
            ("no challenge at all, which a server must not send", b"", "Ok"),
            ("a challenge of 768 bytes", long[:768], "Ok"), ("a challenge of 769 bytes", long[:769], "TooLong")]


def logins():
    """All logins, by group."""
    data, client_data = authenticator(), CLIENT.encode()
    groups = {"vectors": vectors()}
    # The two keys take turns.
    keys = P256_KEY, ED25519_KEY
    groups["clients"] = [
        (name, key, expected, CHALLENGE, 0, data, text, sign(key, data, text), outcome)
        for i, (name, text, expected, outcome) in enumerate(clients()) for key in [keys[i % 2]]]
    groups["authenticators"] = [
        (name, key, expected, CHALLENGE, stored, other, client_data, sign(key, other, client_data), outcome)
        for i, (name, other, expected, stored, outcome) in enumerate(authenticators()) for key in [keys[i % 2]]]
    groups["signatures"] = [
        (name, key, policy(), CHALLENGE, 0, data, client_data, signature, outcome)
        for name, key, signature, outcome in signatures()]
    groups["challenges"] = []
    for name, challenge, outcome in challenges():
        text = CLIENT.replace(TEXT, encode(challenge).decode()).encode()
        groups["challenges"].append(
            (name, ED25519_KEY, policy(), challenge, 0, data, text, sign(ED25519_KEY, data, text), outcome))
    return groups


def cose_keys():
    """Texts of public keys: name, text, whether there is a key in it."""
    ec, ed = write_cose(P256_KEY), write_cose(ED25519_KEY)
    # Section 6.5.1.1 of the standard.
    example = bytes.fromhex("a501020326200121582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"
                            "2258201e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c")
    x, y = ec[10:42], ec[45:]
    return [
        ("the example of section 6.5.1.1", example, True),
        ("a key on P-256", ec, True),
        ("an Ed25519 key", ed, True),
        ("nothing", b"", False),
        ("a byte too few on P-256", ec[:-1], False),
        ("a byte too many on P-256", ec + b"\0", False),
        ("a byte too few on Ed25519", ed[:-1], False),
        ("a byte too many on Ed25519", ed + b"\0", False),
        ("a point that is not on the curve", ec[:-1] + bytes([ec[-1] ^ 1]), False),
        ("a coordinate that is p", P256_HEAD + p256.P.to_bytes(32, "big") + b"\x22\x58\x20" + y, False),
        ("the algorithm ESP256", ec.replace(b"\x03\x26", b"\x03\x28", 1), False),
        ("the algorithm EdDSA on P-256", ec.replace(b"\x03\x26", b"\x03\x27", 1), False),
        ("the algorithm ES256 on Ed25519", ed.replace(b"\x03\x27", b"\x03\x26", 1), False),
        ("another curve", ec.replace(b"\x20\x01", b"\x20\x02", 1), False),
        ("X25519", ed.replace(b"\x20\x06", b"\x20\x04", 1), False),
        ("the compressed form", b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20" + x + b"\x22\xf5", False),
        ("no algorithm", b"\xa4\x01\x02\x20\x01\x21\x58\x20" + x + b"\x22\x58\x20" + y, False),
        ("another order", b"\xa5\x03\x26\x01\x02\x20\x01\x21\x58\x20" + x + b"\x22\x58\x20" + y, False),
        ("a length in two bytes", b"\xa5\x01\x02\x03\x26\x20\x01\x21\x59\x00\x20" + x + b"\x22\x58\x20" + y, False),
        ("y under another label", ec[:42] + b"\x23" + ec[43:], False),
    ]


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


def boolean(value):
    return str(value).lower()


def key_text(key):
    return f"PublicKey::{key[0]}(*{literal(key[1])})"


def policy_text(expected):
    rp_id, origin, verified, top = expected
    return (f"&policy({literal(rp_id.encode())}, {literal(origin.encode())}, {boolean(verified)}, "
            f"{literal((top or '').encode())})")


def login_text(login):
    count, *flags = login
    return f"login({count}, {', '.join(map(boolean, flags))})"


def listed(data):
    rows = ["    " + " ∷ ".join(map(str, data[i:i + 20])) for i in range(0, len(data), 20)]
    return " ∷\n".join(rows) + " ∷ []"


def vector_text():
    """The ceremony of section 16.2 as lists of numbers, for the lemmas."""
    row = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))[0]
    key = read_cose(bytes.fromhex(row["public_key"]))[1]
    data, client_data = bytes.fromhex(row["authenticatorData"]), bytes.fromhex(row["clientDataJSON"])
    signature = bytes.fromhex(row["signature"])
    pair, client_hash = p256.decode_der(signature), sha256(client_data)
    digest = sha256(data + client_hash)
    lists = [
        ("credential_key", "credentialPublicKey, a COSE_Key", bytes.fromhex(row["public_key"])),
        ("key", "x and y", key), ("challenge", "challenge", bytes.fromhex(row["challenge"])),
        ("auth_data", "authenticatorData", data), ("client_data", "clientDataJSON", client_data),
        ("signature", "signature", signature), ("pair", "r and s", pair),
        ("client_hash", "The SHA-256 hash of client_data", client_hash),
        ("digest", "The SHA-256 hash of auth_data and client_hash", digest)]
    lines = ["-- Generated by passkey/tests/reference.py. The ceremony of section 16.2, \"ES256 Credential with No",
             "-- Attestation\", of Web Authentication Level 3.", "", "from Prim.Native.Nat use ℕ",
             "from std.List use List, [], ◌∷◌", ""]
    for name, title, data in lists:
        lines += [f"-- {title}.", f"abbrev pub {name} : List ℕ", f"{name} =", listed(data), ""]
    numbers = zip("xyers", (key[:32], key[32:], digest, pair[:32], pair[32:]))
    lines += ["-- The numbers in them."]
    for name, data in numbers:
        lines += [f"abbrev pub {name} : ℕ", f"{name} = {int.from_bytes(data, 'big')}", ""]
    return "\n".join(lines)


TITLES = {
    "vectors": "The ceremonies of section 16 of the standard.",
    "clients": "Client data, with a right signature.",
    "authenticators": "Authenticator data, with a right signature.",
    "signatures": "Signatures and keys.",
    "challenges": "Lengths of the challenge.",
    "cose_keys": "Public keys in COSE.",
}


def cases():
    calls = {group: [] for group in TITLES}
    index = 0

    def case(group, name, function, arguments):
        nonlocal index
        index += 1
        calls[group] += [f"    // {name[0].upper() + name[1:]}.", f"    if !{function}("]
        calls[group] += [f"        {argument}," for argument in arguments]
        calls[group] += [f"    ) {{ return {index}; }}"]

    seen = set()
    for group, rows in logins().items():
        for name, key, expected, challenge, stored, data, client_data, signature, outcome in rows:
            found, login = verify(key, expected, challenge, stored, data, client_data, signature)
            if found != outcome:
                raise ValueError(f"{group}, {name}: the model says {found}.")
            seen.add(found)
            result = (f"Ok({login_text(login)})" if found == "Ok"
                      else f"Err(Refusal::SignCount({login_text(login)}))" if login else f"Err(Refusal::{found})")
            case(group, name, "answers", ("&" + key_text(key), policy_text(expected), literal(challenge), str(stored),
                                          literal(data), literal(client_data), literal(signature), result))
    if len(seen) != 15:
        raise ValueError(f"Not every outcome has a case: {sorted(seen)}")
    for name, text, there in cose_keys():
        key = read_cose(text)
        if (key is not None) != there:
            raise ValueError(f"{name}: the model disagrees.")
        case("cose_keys", name, "reads_key", (literal(text), f"Some({key_text(key)})" if key else "None"))
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines = ["//! Generated by passkey/tests/reference.py. The keys here are public: never use them.", "",
             "use super::{answers, login, policy, reads_key};", "use stack_passkey::{PublicKey, Refusal};", ""]
    for group, rows in calls.items():
        lines += [f"/// {TITLES[group]}", f"fn {group}() -> u8 {{", *rows, "    0", "}", ""]
    lines += ["pub(super) fn run() -> u8 {"]
    for group in calls:
        lines += [f"    let failed = {group}();", "    if failed != 0 {", "        return failed;", "    }"]
    return "\n".join([*lines, "    0", "}", ""]), index


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    cli.add_argument("--emit-vector", action="store_true", help="print the vector for the lemmas")
    options = cli.parse_args()
    if options.emit_vector:
        print(vector_text(), end="")
        return
    ed25519.check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale passkey cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Vector.antt").read_text(encoding="utf-8") != vector_text():
        cli.error("stale vector for the lemmas. Review the output of --emit-vector")
    print(f"Checked {count} cases, with the ceremonies of the standard among them. All are current.")


if __name__ == "__main__":
    main()
