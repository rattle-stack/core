"""Check registrations of passkeys against a model of our own and generate the Rattle cases.

The model reads JSON with Python's json module, which is told to keep every member, and takes SHA-256 from
hashlib. It reads CBOR with a small general decoder, writes the value again in the canonical form, and compares
the two texts. So it does not look for the fixed bytes that the library looks for. The curves come from
p256/tests/reference.py and ed25519/tests/reference.py. It needs no other package and no network. Each case also
names the outcome that is expected by hand, and the model has to agree.

vectors.json holds the ceremonies of section 16 of Web Authentication Level 3, and VECTORS.txt says more about
them. All other registrations are made here, with test keys.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import re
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


def read_json(data):
    """The members of a JSON object that nests at most 128 deep, or None. One byte order mark may be first."""
    try:
        text = data.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
        value = json.loads(text, object_pairs_hook=Object, parse_constant=constant)
    except ValueError:
        return None
    return value if isinstance(value, Object) and depth(value) <= 128 else None


# ---- CBOR, as much of it as attestation objects have

class Pairs(tuple):
    """The pairs of a map, in the order of the text."""


def read_item(data, at=0):
    """One item and where it ends. ValueError if there is none."""
    def take(size):
        nonlocal at
        if at + size > len(data):
            raise ValueError("too short")
        at += size
        return data[at - size:at]

    first = take(1)[0]
    kind, small = first >> 5, first & 31
    if small < 24:
        number = small
    elif small < 28:
        number = int.from_bytes(take(1 << small - 24), "big")
    else:
        raise ValueError("no definite length")
    if kind == 0:
        return number, at
    if kind == 1:
        return -1 - number, at
    if kind == 2:
        return take(number), at
    if kind == 3:
        return take(number).decode("utf-8"), at
    if kind in (4, 5):
        items = []
        for _ in range(number * (kind - 3)):
            item, at = read_item(data, at)
            items.append(item)
        return (items if kind == 4 else Pairs(zip(items[::2], items[1::2]))), at
    if kind == 7 and small in (20, 21, 22):
        return {20: False, 21: True, 22: None}[small], at
    raise ValueError("unknown item")


def head(kind, number):
    for size, limit in enumerate((24, 1 << 8, 1 << 16, 1 << 32, 1 << 64)):
        if number < limit:
            return bytes([kind << 5 | number]) if size == 0 else (
                bytes([kind << 5 | 23 + size]) + number.to_bytes(1 << size - 1, "big"))


def write_item(value):
    """The CTAP2 canonical form: the shortest heads, and the keys of a map by kind, then length, then bytes."""
    if value is None or isinstance(value, bool):
        return {False: b"\xf4", True: b"\xf5", None: b"\xf6"}[value]
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, Pairs):
        rows = sorted(((write_item(key), write_item(item)) for key, item in value),
                      key=lambda row: (row[0][0] >> 5, len(row[0]), row[0]))
        return head(5, len(rows)) + b"".join(key + item for key, item in rows)
    return head(4, len(value)) + b"".join(map(write_item, value))


def canonical(data):
    """The item at the start of a text and what follows it, if the item is in the canonical form. Or None."""
    try:
        value, end = read_item(data)
    except ValueError:
        return None
    return (value, data[end:]) if write_item(value) == data[:end] else None


# ---- The model

BOTH, ES256, ED25519 = (True, True), (True, False), (False, True)


def policy(rp_id="example.org", origin="https://example.org", verified=False, top=None):
    return rp_id, origin, verified, top


def client_fault(expected, challenge, client_data):
    _, origin, _, top = expected
    members = read_json(client_data)
    if members is None:
        return "ClientData"

    def values(name):
        return [value for found, value in members if found == name]

    if values("type") != ["webauthn.create"]:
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


def is_name(value):
    """Whether a value may be the name of a format by section 8.1."""
    return isinstance(value, str) and re.fullmatch(r"[!#-\[\]-~]{1,32}", value) is not None


def read_object(data):
    """The authenticator data, or a reason."""
    name = canonical(data[5:]) if data[:5] == b"\xa3\x63fmt" else None
    if name and is_name(name[0]) and name[0] != "none":
        return "Format"
    found = canonical(data)
    if found is None or found[1] or not isinstance(found[0], Pairs):
        return "AttestationObject"
    members = dict((key, value) for key, value in found[0] if isinstance(key, str))
    if len(found[0]) != 3 or set(members) != {"fmt", "attStmt", "authData"}:
        return "AttestationObject"
    inner = members["authData"]
    if members["fmt"] != "none" or members["attStmt"] != Pairs() or not isinstance(inner, bytes):
        return "AttestationObject"
    return inner if 24 <= len(inner) < 65536 else "AttestationObject"


def read_key(data):
    """A public key at the start of a text and what follows it, or None."""
    found = canonical(data)
    if found is None or not isinstance(found[0], Pairs) or not all(type(key) is int for key, _ in found[0]):
        return None
    members, rest = dict(found[0]), found[1]
    if len(members) != len(found[0]):
        return None
    if not all(type(members.get(label)) is int for label in (1, 3, -1)):
        return None
    points = [members.get(label) for label in (-2, -3)]
    if members == {1: 2, 3: -7, -1: 1, -2: points[0], -3: points[1]}:
        if all(isinstance(point, bytes) and len(point) == 32 for point in points) and p256.valid_key(b"".join(points)):
            return ("P256", b"".join(points)), rest
    if members == {1: 1, 3: -8, -1: 6, -2: points[0]} and isinstance(points[0], bytes) and len(points[0]) == 32:
        return ("Ed25519", points[0]), rest
    return None


def verify(expected, algorithms, challenge, client_data, attestation_object):
    """A pair: "Ok" or the reason for a refusal, and the registration if it is right."""
    if len(challenge) > 768:
        return "TooLong", None
    fault = client_fault(expected, challenge, client_data)
    if fault:
        return fault, None
    data = read_object(attestation_object)
    if isinstance(data, str):
        return data, None
    flags = data[32] if len(data) > 32 else 0
    size = int.from_bytes(data[53:55], "big")
    if len(data) < 55 or not flags & 0x40 or len(data) < 55 + size:
        return "AuthenticatorData", None
    if size > 1023:
        return "CredentialId", None
    found = read_key(data[55 + size:])
    if found is None:
        return "PublicKey", None
    key, rest = found
    if bool(flags & 0x80) != bool(rest):
        return "Extensions", None
    if not algorithms[key[0] == "Ed25519"]:
        return "Algorithm", None
    rp_id, _, verified, _ = expected
    if data[:32] != sha256(rp_id.encode()):
        return "RpId", None
    if not flags & 1:
        return "NotPresent", None
    if verified and not flags & 4:
        return "NotVerified", None
    if flags & 0x18 == 0x10:
        return "BackupState", None
    if key[0] == "Ed25519" and ed25519.has_small_order(key[1]):
        return "WeakKey", None
    count = int.from_bytes(data[33:37], "big")
    return "Ok", (key, data[55:55 + size], data[37:53], count, bool(flags & 4), bool(flags & 8), bool(flags & 16))


# ---- Test keys

# TEST KEYS. Anyone can read these. Never use them for anything that matters.
SECRET = int.from_bytes(sha256(b"RattleStack enroll TEST KEY 1, not a secret"), "big") % (p256.N - 1) + 1
SEED = sha256(b"RattleStack enroll TEST KEY 2, not a secret")
X, Y = (number.to_bytes(32, "big") for number in p256.multiply(SECRET, p256.G))
ED = ed25519.public_key(SEED)


def ec_key(**changes):
    return write_item(Pairs({1: 2, 3: -7, -1: 1, -2: X, -3: Y, **{int(k[1:]) * (-1 if k[0] == "m" else 1): v
                                                               for k, v in changes.items()}}.items()))


EC_KEY = ec_key()
ED_KEY = write_item(Pairs({1: 1, 3: -8, -1: 6, -2: ED}.items()))


# ---- The cases, each with the outcome that is expected by hand

CHALLENGE = sha256(b"RattleStack enroll test challenge")
TEXT = encode(CHALLENGE).decode()
ORIGIN = "https://example.org"
TOP = "https://example.com"
CLIENT = f'{{"type":"webauthn.create","challenge":"{TEXT}","origin":"{ORIGIN}","crossOrigin":false}}'
ID = sha256(b"RattleStack enroll test credential")[:20]
AAGUID = sha256(b"RattleStack enroll test model")[:16]


def authenticator(key=ED_KEY, flags=0x41, count=0, identity=ID, size=None, rest=b"", rp_id="example.org"):
    size = len(identity) if size is None else size
    return (sha256(rp_id.encode()) + bytes([flags]) + count.to_bytes(4, "big") + AAGUID + size.to_bytes(2, "big")
            + identity + key + rest)


def attestation(data, form="none", statement=Pairs()):
    return write_item(Pairs((("fmt", form), ("attStmt", statement), ("authData", data))))


def vectors():
    """The ceremonies of the standard: name, policy, algorithms, challenge, client data, object, outcome."""
    rows = []
    for row in json.loads((HERE / "vectors.json").read_text(encoding="utf-8")):
        name = f"section {row['section']}, {row['title']}"
        challenge, client_data, whole, identity, aaguid, secret = (
            bytes.fromhex(row[part]) for part in (
                "challenge", "clientDataJSON", "attestationObject", "credential_id", "aaguid", "private_key"))
        members = dict(read_item(whole)[0])
        data, form = members["authData"], members["fmt"]
        if write_item(read_item(whole)[0]) != whole or data[37:55 + len(identity)] != (
                aaguid + len(identity).to_bytes(2, "big") + identity):
            raise ValueError(f"{name}: the model reads other values.")
        key = read_key(data[55 + len(identity):])[0]
        public = (p256.pair(*p256.multiply(int.from_bytes(secret, "big"), p256.G)) if key[0] == "P256"
                  else ed25519.public_key(secret))
        if public != key[1]:
            raise ValueError(f"{name}: the keys do not belong together.")
        usual = policy(top=TOP if row["section"] in ("16.4", "16.5") else None)
        rows.append((name, usual, BOTH, challenge, client_data, whole, "Ok" if form == "none" else "Format"))
        if form != "none":
            # Section 5.1.3: this is what a browser does when the server asks for no attestation.
            whole = attestation(data)
            rows.append(("the same with its statement replaced, as a browser does for the attestation none", usual, BOTH,
                         challenge, client_data, whole, "Ok"))
        rows.append(("the same where the user has to be verified", policy(verified=True, top=usual[3]), BOTH, challenge,
                     client_data, whole, "Ok" if data[32] & 4 else "NotVerified"))
        if usual[3]:
            rows.append(("the same without a top origin in the policy", policy(), BOTH, challenge, client_data, whole,
                         "CrossOrigin"))
        if row["section"] == "16.5":
            rows.append(("the same with another top origin", policy(top=ORIGIN), BOTH, challenge, client_data, whole,
                         "TopOrigin"))
        if row["section"] in ("16.2", "16.11"):
            own, other = (ES256, ED25519) if key[0] == "P256" else (ED25519, ES256)
            rows += [
                ("the same with one algorithm", usual, own, challenge, client_data, whole, "Ok"),
                ("the same with only the other algorithm", usual, other, challenge, client_data, whole, "Algorithm"),
                ("the same for another challenge", usual, BOTH, challenge[:-1] + b"\0", client_data, whole, "Challenge"),
                ("the same for another origin", policy(origin="https://login.example.org"), BOTH, challenge, client_data,
                 whole, "Origin"),
                ("the same for another RP ID", policy(rp_id="login.example.org"), BOTH, challenge, client_data, whole,
                 "RpId"),
                ("the same with the client data of the login", usual, BOTH, bytes.fromhex(row["authentication"]["challenge"]),
                 bytes.fromhex(row["authentication"]["clientDataJSON"]), whole, "WrongType"),
            ]
    return rows


def clients():
    """Client data beside a good attestation object: name, text, policy, outcome."""
    def members(**changes):
        """The usual members with some replaced. None leaves one out."""
        usual = {"type": '"webauthn.create"', "challenge": f'"{TEXT}"', "origin": f'"{ORIGIN}"', **changes}
        return "{" + ",".join(f'"{name}":{value}' for name, value in usual.items() if value is not None) + "}"

    def more(text):
        return members()[:-1] + "," + text + "}"

    usual, framed = policy(), policy(top=TOP)
    rows = [
        ("the members in the order of section 5.8.1.1", CLIENT, usual, "Ok"),
        ("without crossOrigin", members(), usual, "Ok"),
        ("another order and white space", f' {{ "origin" : "{ORIGIN}" ,\n"challenge":"{TEXT}","type":"webauthn.create"}}\t', usual, "Ok"),
        ("escapes in names and values", members(type=None)[:-1] + ',"\\u0074ype":"webauthn\\u002ecreate"}', usual, "Ok"),
        ("an origin with escaped slashes", members(origin='"https:\\/\\/example.org"'), usual, "Ok"),
        ("members that nobody knows, one of them twice", more('"x":[{"type":"webauthn.get"}],"y":1,"y":2'), usual, "Ok"),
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
        ("the type of a login", members(type='"webauthn.get"'), usual, "WrongType"),
        ("the type in capitals", members(type='"WebAuthn.Create"'), usual, "WrongType"),
        ("a type that goes on", members(type='"webauthn.create "'), usual, "WrongType"),
        ("no type", members(type=None), usual, "WrongType"),
        ("type null", members(type="null"), usual, "WrongType"),
        ("type in a list", members(type='["webauthn.create"]'), usual, "WrongType"),
        ("type twice", more('"type":"webauthn.create"'), usual, "WrongType"),
        ("type twice, once with an escape", more('"typ\\u0065":"webauthn.get"'), usual, "WrongType"),
        ("type further inside", members(type=None)[:-1] + ',"x":{"type":"webauthn.create"}}', usual, "WrongType"),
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
        ("two things wrong", members(type='"webauthn.get"', origin='"https://example.net"'), usual, "WrongType"),
    ]
    return [(name, text if isinstance(text, bytes) else text.encode(), expected, outcome)
            for name, text, expected, outcome in rows]


def objects():
    """Attestation objects with good client data: name, object, outcome."""
    data = authenticator()
    good = attestation(data)
    long = authenticator(EC_KEY)
    fmt, statement, inner = b"\x63fmt\x64none", b"\x67attStmt\xa0", b"\x68authData" + write_item(data)
    edge, over = authenticator(identity=bytes(158)), authenticator(identity=bytes(159))
    if (len(edge), len(over)) != (255, 256):
        raise ValueError("The head changes its length between 255 and 256 bytes.")
    self_signed = Pairs((("alg", -8), ("sig", bytes(64))))
    return [
        ("a good one", good, "Ok"),
        ("255 bytes of authenticator data", attestation(edge), "Ok"),
        ("256 bytes of authenticator data", attestation(over), "Ok"),
        ("65535 bytes of authenticator data",
         attestation(authenticator(flags=0xc1, rest=b"\xa0" * (65535 - len(data)))), "Ok"),
        ("65536 bytes of authenticator data",
         attestation(authenticator(flags=0xc1, rest=b"\xa0" * (65536 - len(data)))), "AttestationObject"),
        ("nothing", b"", "AttestationObject"),
        ("the head and nothing else", good[:28], "AttestationObject"),
        ("a byte too few", good[:-1], "AttestationObject"),
        ("a byte too many", good + b"\0", "AttestationObject"),
        ("the format packed with self attestation", attestation(data, "packed", self_signed), "Format"),
        ("the format packed with an empty statement", attestation(data, "packed"), "Format"),
        ("the format None", attestation(data, "None"), "Format"),
        ("a format whose name has 23 bytes", attestation(data, "a" * 23), "Format"),
        ("a format whose name has 24 bytes", attestation(data, "a" * 24), "Format"),
        ("a format whose name has 32 bytes", attestation(data, "!#[]~" + "a" * 27), "Format"),
        ("a name of 33 bytes, which no format may have", attestation(data, "a" * 33), "AttestationObject"),
        ("an empty name", attestation(data, ""), "AttestationObject"),
        ("a name with a space", attestation(data, "pack ed"), "AttestationObject"),
        ("a name with a quotation mark", attestation(data, 'pack"ed'), "AttestationObject"),
        ("a name with a backslash", attestation(data, "pack\\ed"), "AttestationObject"),
        ("a name that is not in ASCII", attestation(data, "pack\u00e9d"), "AttestationObject"),
        ("the format 1, which is no text", b"\xa3\x63fmt\x01" + statement + inner, "AttestationObject"),
        ("the format none as bytes", b"\xa3\x63fmt\x44none" + statement + inner, "AttestationObject"),
        ("the format none with its length in a byte of its own", b"\xa3\x63fmt\x78\x04none" + statement + inner,
         "AttestationObject"),
        ("the format packed with its length in a byte of its own", b"\xa3\x63fmt\x78\x06packed" + statement + inner,
         "AttestationObject"),
        ("an end after the name fmt", good[:5], "AttestationObject"),
        ("an end inside the format none", good[:8], "AttestationObject"),
        ("an end inside the format packed", attestation(data, "packed")[:11], "AttestationObject"),
        ("an end after the format packed", attestation(data, "packed")[:12], "Format"),
        ("the format none with a statement", attestation(data, "none", self_signed), "AttestationObject"),
        ("the format none with a list as its statement", attestation(data, "none", []), "AttestationObject"),
        ("the order of section 6.5.4", b"\xa3" + inner + fmt + statement, "AttestationObject"),
        ("the statement first", b"\xa3" + statement + fmt + inner, "AttestationObject"),
        ("no statement", b"\xa2" + fmt + inner, "AttestationObject"),
        ("another member", b"\xa4" + fmt + statement + inner + b"\x69largeBlob\xf6", "AttestationObject"),
        ("the format twice", b"\xa4" + fmt + fmt + statement + inner, "AttestationObject"),
        ("a map of no fixed length", b"\xbf" + fmt + statement + inner + b"\xff", "AttestationObject"),
        ("the names of CTAP2, 1 to 3", b"\xa3\x01\x64none\x02" + write_item(data) + b"\x03\xa0", "AttestationObject"),
        ("authenticator data as text", good.replace(b"authData\x58", b"authData\x78"), "AttestationObject"),
        ("a length in two bytes where one is enough", good.replace(b"authData\x58", b"authData\x59\x00"),
         "AttestationObject"),
        ("a length in four bytes", good.replace(b"authData\x58", b"authData\x5a\0\0\0"), "AttestationObject"),
        ("a length that is one too large", good.replace(b"authData\x58\x75", b"authData\x58\x76"),
         "AttestationObject"),
        ("23 bytes of authenticator data", attestation(bytes(23)), "AttestationObject"),
        ("24 bytes of authenticator data", attestation(bytes(24)), "AuthenticatorData"),
        ("a key on P-256", attestation(long), "Ok"),
    ]


def authenticators():
    """Authenticator data in a good object: name, data, policy, algorithms, outcome."""
    usual, strict = policy(), policy(verified=True)
    extension = b"\xa1\x63foo\xf5"
    key = EC_KEY
    return [
        ("the user is verified", authenticator(flags=0x45), strict, BOTH, "Ok"),
        ("the user is not verified", authenticator(), strict, BOTH, "NotVerified"),
        ("the user is not present", authenticator(flags=0x40), usual, BOTH, "NotPresent"),
        ("the user is verified and not present", authenticator(flags=0x44), strict, BOTH, "NotPresent"),
        ("eligible for backup", authenticator(key, 0x4d), strict, BOTH, "Ok"),
        ("backed up", authenticator(key, 0x5d), strict, BOTH, "Ok"),
        ("backed up and not eligible", authenticator(key, 0x55), strict, BOTH, "BackupState"),
        ("the two reserved flags", authenticator(flags=0x63), usual, BOTH, "Ok"),
        ("every byte of the count", authenticator(count=0x01020304), usual, BOTH, "Ok"),
        ("the largest count", authenticator(count=2**32 - 1), usual, BOTH, "Ok"),
        ("another RP ID", authenticator(rp_id="example.com"), usual, BOTH, "RpId"),
        ("the data of a login", authenticator()[:37], usual, BOTH, "AuthenticatorData"),
        ("the data of a login with its flag", sha256(b"example.org") + b"\x01" + bytes(4), usual, BOTH, "AuthenticatorData"),
        ("everything but the flag for the credential", authenticator(flags=0x01), usual, BOTH, "AuthenticatorData"),
        ("54 bytes", authenticator()[:54], usual, BOTH, "AuthenticatorData"),
        ("55 bytes and an empty id", authenticator(b"", identity=b""), usual, BOTH, "PublicKey"),
        ("an id that ends too early", authenticator(b"", size=21), usual, BOTH, "AuthenticatorData"),
        ("an id and no key", authenticator(b""), usual, BOTH, "PublicKey"),
        ("an empty id", authenticator(identity=b""), usual, BOTH, "Ok"),
        ("an id of one byte", authenticator(identity=b"1"), usual, BOTH, "Ok"),
        ("an id of 15 bytes", authenticator(identity=ID[:15]), usual, BOTH, "Ok"),
        ("an id of 1023 bytes", authenticator(identity=bytes(range(256)) * 3 + bytes(range(255))), usual, BOTH, "Ok"),
        ("an id of 1024 bytes", authenticator(identity=bytes(range(256)) * 4), usual, BOTH, "CredentialId"),
        ("a length of the id that takes a byte of the key", authenticator(size=21), usual, BOTH, "PublicKey"),
        ("an extension after an Ed25519 key", authenticator(flags=0xc1, rest=extension), usual, BOTH, "Ok"),
        ("an extension after a key on P-256", authenticator(key, 0xc1, rest=extension), usual, BOTH, "Ok"),
        ("extension data that is no CBOR", authenticator(key, 0xc1, rest=b"\xff"), usual, BOTH, "Ok"),
        ("an extension without the flag", authenticator(rest=extension), usual, BOTH, "Extensions"),
        ("the flag without an extension", authenticator(flags=0xc1), usual, BOTH, "Extensions"),
        ("a byte after a key on P-256", authenticator(key, rest=b"\0"), usual, BOTH, "Extensions"),
        ("a key on P-256 where only Ed25519 is allowed", authenticator(key), usual, ED25519, "Algorithm"),
        ("an Ed25519 key where only ES256 is allowed", authenticator(), usual, ES256, "Algorithm"),
        ("no algorithm allowed", authenticator(), usual, (False, False), "Algorithm"),
        ("a point that is not on the curve", authenticator(ec_key(m3=Y[:-1] + bytes([Y[-1] ^ 1]))), usual, BOTH, "PublicKey"),
        ("a byte too few of a key on P-256", authenticator(key[:-1]), usual, BOTH, "PublicKey"),
        ("a byte too few of an Ed25519 key", authenticator(ED_KEY[:-1]), usual, BOTH, "PublicKey"),
        ("a key for ES384", authenticator(ec_key(p3=-35, m1=2, m2=X + X[:16], m3=Y + Y[:16])), usual, BOTH, "PublicKey"),
        ("a key for EdDSA on P-256", authenticator(ec_key(p3=-8)), usual, BOTH, "PublicKey"),
        ("a key for RS256", authenticator(write_item(Pairs({1: 3, 3: -257, -1: bytes(256), -2: b"\1\0\1"}.items()))), usual,
         BOTH, "PublicKey"),
        ("a compressed point", authenticator(ec_key(m3=True)), usual, BOTH, "PublicKey"),
        ("a key with a key id", authenticator(ec_key(p2=b"1")), usual, BOTH, "PublicKey"),
        ("the members of a key in another order", authenticator(b"\xa4\x03\x27\x01\x01\x20\x06\x21\x58\x20" + ED), usual, BOTH,
         "PublicKey"),
    ]


def weak_keys():
    """Ed25519 keys that nobody made from a seed, in a good object: name, data, policy, algorithms, outcome."""
    def key(public):
        return write_item(Pairs({1: 1, 3: -8, -1: 6, -2: public}.items()))

    usual, strict = policy(), policy(verified=True)
    points = [ed25519.encode(point) for point in ed25519.small_points()]
    if len(set(points)) != 8 or sum(public[31] >> 7 for public in points) != 3:
        raise ValueError("These are not the eight points of small order, three of them with the sign of x set.")
    top = 2**255
    others = [("y = p", ed25519.P), ("y = p and the sign of x", ed25519.P + top), ("y = p + 1", ed25519.P + 1),
              ("y = p + 1 and the sign of x", ed25519.P + 1 + top), ("y = 1 and the sign of x", 1 + top),
              ("y = p - 1 and the sign of x", ed25519.P - 1 + top)]
    weak = key(points[1])
    return [(f"{n} times a point of order 8 as the key, for which anyone can sign", authenticator(key(public)), usual, BOTH,
             "WeakKey") for n, public in enumerate(points)] + [
        # These are no points, so they have no small order, and no login with them is ever right.
        *((f"an Ed25519 key with {name}, which is no point", authenticator(key(number.to_bytes(32, "little"))), usual, BOTH,
           "Ok") for name, number in others),
        ("an Ed25519 key that is the sum of a good one and a point of order 8",
         authenticator(key(ed25519.encode(ed25519.add(ed25519.decode(ED), ed25519.small_order())))), usual, BOTH, "Ok"),
        ("a key of small order where only Ed25519 is allowed", authenticator(weak), usual, ED25519, "WeakKey"),
        ("a key of small order where only ES256 is allowed", authenticator(weak), usual, ES256, "Algorithm"),
        ("a key of small order and an extension", authenticator(weak, 0xc1, rest=b"\xa1\x63foo\xf5"), usual, BOTH, "WeakKey"),
        ("a key of small order and a verified user", authenticator(weak, 0x45), strict, BOTH, "WeakKey"),
        ("a key of small order and a user who is not verified", authenticator(weak), strict, BOTH, "NotVerified"),
        ("a key of small order and another RP ID", authenticator(weak, rp_id="example.com"), usual, BOTH, "RpId"),
    ]


def challenges():
    """Challenges of other lengths: name, challenge, outcome."""
    long = b"".join(sha256(bytes([i])) for i in range(25))
    return [("a challenge of 16 bytes", long[:16], "Ok"), ("a challenge of 17 bytes", long[:17], "Ok"),
            ("no challenge at all, which a server must not send", b"", "Ok"),
            ("a challenge of 768 bytes", long[:768], "Ok"), ("a challenge of 769 bytes", long[:769], "TooLong")]


def registrations():
    """All registrations, by group."""
    client_data, good = CLIENT.encode(), attestation(authenticator())
    return {
        "vectors": vectors(),
        "clients": [(name, expected, BOTH, CHALLENGE, text, good, outcome)
                    for name, text, expected, outcome in clients()],
        "objects": [(name, policy(), BOTH, CHALLENGE, client_data, whole, outcome) for name, whole, outcome in objects()],
        "authenticators": [(name, expected, algorithms, CHALLENGE, client_data, attestation(data), outcome)
                           for name, data, expected, algorithms, outcome in authenticators()],
        "weak_keys": [(name, expected, algorithms, CHALLENGE, client_data, attestation(data), outcome)
                      for name, data, expected, algorithms, outcome in weak_keys()],
        "challenges": [(name, policy(), BOTH, challenge, CLIENT.replace(TEXT, encode(challenge).decode()).encode(), good,
                        outcome) for name, challenge, outcome in challenges()],
    }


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


def algorithms_text(algorithms):
    return f"Algorithms {{ es256: {boolean(algorithms[0])}, ed25519: {boolean(algorithms[1])} }}"


def registration_text(found):
    key, identity, aaguid, count, *flags = found
    return (f"Ok(registration({key_text(key)}, {literal(identity)}, {literal(aaguid)}, {count}, "
            f"{', '.join(map(boolean, flags))}))")


def listed(data):
    rows = ["    " + " ∷ ".join(map(str, data[i:i + 20])) for i in range(0, len(data), 20)]
    return " ∷\n".join(rows) + " ∷ []"


def vector_text():
    """The registration of section 16.2 as lists of numbers, for the lemmas."""
    row = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))[0]
    data = dict(read_item(bytes.fromhex(row["attestationObject"]))[0])["authData"]
    identity = bytes.fromhex(row["credential_id"])
    lists = [
        ("challenge", "challenge", bytes.fromhex(row["challenge"])),
        ("client_data", "clientDataJSON", bytes.fromhex(row["clientDataJSON"])),
        ("object", "attestationObject", bytes.fromhex(row["attestationObject"])),
        ("auth_data", "authData in it", data), ("credential_id", "credential_id", identity),
        ("aaguid", "aaguid", bytes.fromhex(row["aaguid"])),
        ("key", "x and y", read_key(data[55 + len(identity):])[0][1])]
    lines = ["-- Generated by enroll/tests/reference.py. The registration of section 16.2, \"ES256 Credential with No",
             "-- Attestation\", of Web Authentication Level 3.", "", "from Prim.Native.Nat use ℕ",
             "from std.List use List, [], ◌∷◌", ""]
    for name, title, inner in lists:
        lines += [f"-- {title}.", f"abbrev pub {name} : List ℕ", f"{name} =", listed(inner), ""]
    return "\n".join(lines[:-1]) + "\n"


TITLES = {
    "vectors": "The ceremonies of section 16 of the standard.",
    "clients": "Client data.",
    "objects": "Attestation objects.",
    "authenticators": "Authenticator data.",
    "weak_keys": "Ed25519 keys of small order, and other keys that nobody made from a seed.",
    "challenges": "Lengths of the challenge.",
    "logins": "Ceremonies of the standard from the registration to the login.",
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
    for group, rows in registrations().items():
        for name, expected, algorithms, challenge, client_data, whole, outcome in rows:
            result, found = verify(expected, algorithms, challenge, client_data, whole)
            if result != outcome:
                raise ValueError(f"{group}, {name}: the model says {result}.")
            seen.add(result)
            if len(whole) > 60000:
                continue  # Too long for the Rattle text, so only the model has the two at the upper limit.
            case(group, name, "answers", (
                policy_text(expected), algorithms_text(algorithms), literal(challenge), literal(client_data),
                literal(whole), registration_text(found) if found else f"Err(Refusal::{result})"))
    if len(seen) != 20:
        raise ValueError(f"Not every outcome has a case: {sorted(seen)}")
    for row in json.loads((HERE / "vectors.json").read_text(encoding="utf-8")):
        if row["section"] in ("16.2", "16.11"):
            data = dict(read_item(bytes.fromhex(row["attestationObject"]))[0])["authData"]
            login = [bytes.fromhex(row["authentication"][part])
                     for part in ("challenge", "authenticatorData", "clientDataJSON", "signature")]
            case("logins", f"section {row['section']}, {row['title']}", "registers_and_logs_in", (
                literal(bytes.fromhex(row["challenge"])), literal(bytes.fromhex(row["clientDataJSON"])),
                literal(attestation(data)), *map(literal, login)))
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines = ["//! Generated by enroll/tests/reference.py. The keys here are public: never use them.", "",
             "use super::{answers, policy, registers_and_logs_in, registration};",
             "use stack_enroll::{Algorithms, Refusal};", "use stack_passkey::PublicKey;", ""]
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
        cli.error("stale enroll cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Vector.antt").read_text(encoding="utf-8") != vector_text():
        cli.error("stale vector for the lemmas. Review the output of --emit-vector")
    print(f"Checked {count} cases, with the ceremonies of the standard among them. All are current.")


if __name__ == "__main__":
    main()
