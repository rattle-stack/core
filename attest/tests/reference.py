"""Check registrations with self attestation against a model of our own and generate the Rattle cases.

The steps that do not depend on the format come from the model of enroll/tests/reference.py, which reads JSON with
Python's json module and CBOR with a small general decoder. This file adds the statement of the format packed: it
decodes the whole object, writes it again in the canonical form of CTAP2, and compares the two texts. So it does not
go through the pairs as the library does. Signatures come from the models in p256/tests and ed25519/tests. It needs
no other package and no network. Each case also names the outcome that is expected by hand, and the model has to
agree.

The ceremonies of section 16 of Web Authentication Level 3 are those in enroll/tests/vectors.json, and VECTORS.txt says
more about them. Only section 16.3 has self attestation. All other right registrations are made here, with test keys.
"""

import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name + "_model", HERE.parents[1] / name / "tests/reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


enroll, passkey = load("enroll"), load("passkey")
p256, ed25519 = enroll.p256, enroll.ed25519
Pairs, write_item, sha256 = enroll.Pairs, enroll.write_item, enroll.sha256
BOTH, ES256, ED25519 = enroll.BOTH, enroll.ES256, enroll.ED25519
ROWS = json.loads((HERE.parents[1] / "enroll/tests/vectors.json").read_text(encoding="utf-8"))


# ---- The model

NUMBERS = {"P256": -7, "Ed25519": -8}


def members(value):
    """The members of a map by their names, or None for anything else and for a map that has a name twice."""
    if not isinstance(value, Pairs):
        return None
    found = {(type(key), key): item for key, item in value if not isinstance(key, (Pairs, list))}
    return {key: item for (_, key), item in found.items()} if len(found) == len(value) else None


def read_object(data):
    """The algorithm, the signature and the authenticator data, or a reason."""
    found = enroll.canonical(data)
    parts = members(found[0]) if found and not found[1] else None
    if parts is None:
        return "AttestationObject"
    form, statement = parts.get("fmt"), members(parts.get("attStmt"))
    if isinstance(form, str) and form != "packed":
        return "Format"
    if form == "packed" and statement is not None and "x5c" in statement:
        return "Certificates"
    if form != "packed" or set(parts) != {"fmt", "attStmt", "authData"} or not isinstance(parts["authData"], bytes):
        return "AttestationObject"
    if statement is None or set(statement) != {"alg", "sig"}:
        return "AttestationObject"
    if type(statement["alg"]) is not int or not isinstance(statement["sig"], bytes):
        return "AttestationObject"
    return statement["alg"], statement["sig"], parts["authData"]


def verify(expected, algorithms, challenge, client_data, attestation_object):
    """A pair: "Ok" or the reason for a refusal, and the registration if it is right."""
    parts = read_object(attestation_object)
    if isinstance(parts, str):
        return parts, None
    number, signature, data = parts
    if len(data) > 2048:
        return "DataTooLong", None
    if len(data) < 55:
        return "Common(AuthenticatorData)", None
    step, found = enroll.verify(expected, algorithms, challenge, client_data, enroll.attestation(data))
    if step != "Ok":
        return f"Common({step})", None
    if number != NUMBERS[found[0][0]]:
        return "OtherAlgorithm", None
    if found[0][0] == "Ed25519" and ed25519.has_small_order(found[0][1]):
        return "WeakKey", None
    if not passkey.right_signature(found[0], data + sha256(client_data), signature):
        return "Signature", None
    return "Ok", found


# ---- Making registrations with the test keys of enroll/tests

CLIENT = enroll.CLIENT.encode()
DATA = {-7: enroll.authenticator(enroll.EC_KEY), -8: enroll.authenticator()}


def sign(number, data, client_data=CLIENT, secret=enroll.SECRET, seed=enroll.SEED):
    message = data + sha256(client_data)
    if number == -7:
        return p256.encode_der(passkey.sign_p256(message, secret))
    return ed25519.sign(seed, message)


def packed(number, signature, data):
    return enroll.attestation(data, "packed", Pairs((("alg", number), ("sig", signature))))


def attest(number, data, client_data=CLIENT):
    return packed(number, sign(number, data, client_data), data)


# ---- The cases, each with the outcome that is expected by hand

def common(outcome):
    return outcome if outcome == "Ok" else f"Common({outcome})"


def vectors():
    """The ceremonies of the standard: name, policy, algorithms, challenge, client data, object, outcome."""
    rows = []
    usual = enroll.policy()
    for row in ROWS:
        name = f"section {row['section']}, {row['title']}"
        challenge, client_data, whole, secret = (
            bytes.fromhex(row[part]) for part in ("challenge", "clientDataJSON", "attestationObject", "private_key"))
        value = enroll.read_item(whole)[0]
        parts = dict(value)
        statement, data = dict(parts["attStmt"]), parts["authData"]
        if write_item(value) != whole:
            raise ValueError(f"{name}: the model reads other values.")
        outcome = {"16.3": "Ok", "16.7": "Certificates", "16.11": "Certificates"}.get(row["section"], "Format")
        rows.append((name, usual, BOTH, challenge, client_data, whole, outcome))
        if row["section"] == "16.3":
            number, signature = statement["alg"], statement["sig"]
            login = row["authentication"]
            count = bytearray(data)
            count[36] ^= 1
            rows += [
                ("the same where the user has to be verified", enroll.policy(verified=True), BOTH, challenge, client_data,
                 whole, "Ok"),
                ("the same with one algorithm", usual, ES256, challenge, client_data, whole, "Ok"),
                ("the same with only the other algorithm", usual, ED25519, challenge, client_data, whole, "Common(Algorithm)"),
                ("the same for another challenge", usual, BOTH, challenge[:-1] + b"\0", client_data, whole,
                 "Common(Challenge)"),
                ("the same for another origin", enroll.policy(origin="https://login.example.org"), BOTH, challenge,
                 client_data, whole, "Common(Origin)"),
                ("the same for another RP ID", enroll.policy(rp_id="login.example.org"), BOTH, challenge, client_data, whole,
                 "Common(RpId)"),
                ("the same with the client data of the login", usual, BOTH, bytes.fromhex(login["challenge"]),
                 bytes.fromhex(login["clientDataJSON"]), whole, "Common(WrongType)"),
                ("the same with the signature of the login", usual, BOTH, challenge, client_data,
                 packed(number, bytes.fromhex(login["signature"]), data), "Signature"),
                ("the same with a space after the client data", usual, BOTH, challenge, client_data + b" ", whole,
                 "Signature"),
                ("the same with another sign count", usual, BOTH, challenge, client_data,
                 packed(number, signature, bytes(count)), "Signature"),
                ("the same with the algorithm -8", usual, BOTH, challenge, client_data, packed(-8, signature, data),
                 "OtherAlgorithm"),
                ("the same with the format none and no statement", usual, BOTH, challenge, client_data,
                 enroll.attestation(data), "Format"),
            ]
        if outcome == "Certificates":
            # The signature is by the key of the certificate, and for ES256 in both.
            alone = packed(statement["alg"], statement["sig"], data)
            rows.append(("the same without its certificates", usual, BOTH, challenge, client_data, alone,
                         "Signature" if row["section"] == "16.7" else "OtherAlgorithm"))
        if row["section"] == "16.11":
            # Not a vector of the standard: section 16 has no self attestation with Ed25519.
            own = packed(-8, ed25519.sign(secret, data + sha256(client_data)), data)
            rows.append(("its authenticator data and client data, signed here with its private key", usual, BOTH, challenge,
                         client_data, own, "Ok"))
    return rows


def objects():
    """Attestation objects with good client data: name, object, outcome."""
    rows = []
    for number, title in ((-7, "ES256"), (-8, "EdDSA")):
        data = DATA[number]
        rows += [
            (f"{title}, a good one", attest(number, data), "Ok"),
            (f"{title}, a signature over other authenticator data", packed(number, sign(number, data[:-1]), data), "Signature"),
            (f"{title}, a signature over other client data", packed(number, sign(number, data, CLIENT + b" "), data), "Signature"),
            (f"{title}, a signature by another key",
             packed(number, sign(number, data, secret=passkey.SECRET, seed=passkey.SEED), data), "Signature"),
            (f"{title}, no signature", packed(number, b"", data), "Signature"),
            (f"{title}, the other algorithm in the statement", packed(-15 - number, sign(number, data), data), "OtherAlgorithm"),
            (f"{title}, the other algorithm and its signature", attest(-15 - number, data), "OtherAlgorithm"),
        ]
    data, signature = DATA[-8], sign(-8, DATA[-8])
    good = attest(-8, data)
    alg, sig = b"\x63alg\x27", b"\x63sig" + write_item(signature)
    fmt, head, inner = b"\x63fmt\x66packed", b"\x67attStmt", b"\x68authData" + write_item(data)
    statement = head + b"\xa2" + alg + sig
    chain = Pairs((("alg", -8), ("sig", signature), ("x5c", [b"\x30\x00"])))

    def other(changed):
        return b"\xa3" + fmt + head + changed + inner

    def extended(size):
        return attest(-8, enroll.authenticator(flags=0xc1, rest=b"\xa0" * (size - len(data))))

    if b"\xa3" + fmt + statement + inner != good:
        raise ValueError("The parts do not make up the object.")
    return rows + [
        # The algorithm.
        ("the algorithm -7 as a number above zero", packed(7, signature, data), "OtherAlgorithm"),
        ("the algorithm 0", packed(0, signature, data), "OtherAlgorithm"),
        ("the algorithm -19, which is Ed25519 in RFC 9864", packed(-19, signature, data), "OtherAlgorithm"),
        ("the algorithm -257, RS256", packed(-257, signature, data), "OtherAlgorithm"),
        ("the algorithm -2^63", packed(-2**63, signature, data), "OtherAlgorithm"),
        ("the algorithm -2^64", packed(-2**64, signature, data), "OtherAlgorithm"),
        ("the algorithm 2^64 - 1", packed(2**64 - 1, signature, data), "OtherAlgorithm"),
        ("the algorithm as text", packed("-8", signature, data), "AttestationObject"),
        ("the algorithm null", packed(None, signature, data), "AttestationObject"),
        ("the algorithm with its number in a byte of its own", other(b"\xa2\x63alg\x38\x07" + sig), "AttestationObject"),
        # Certificates.
        ("a statement with x5c", enroll.attestation(data, "packed", chain), "Certificates"),
        ("a statement with an empty x5c", other(b"\xa3" + alg + sig + b"\x63x5c\x80"), "Certificates"),
        ("a statement with x5c null", other(b"\xa3" + alg + sig + b"\x63x5c\xf6"), "Certificates"),
        ("a statement with x5c alone", other(b"\xa1\x63x5c\x80"), "Certificates"),
        ("a statement with x5c out of order", other(b"\xa3\x63x5c\x80" + alg + sig), "AttestationObject"),
        # The statement.
        ("an empty statement", other(b"\xa0"), "AttestationObject"),
        ("a statement without sig", other(b"\xa1" + alg), "AttestationObject"),
        ("a statement without alg", other(b"\xa1" + sig), "AttestationObject"),
        ("a statement with another member", other(b"\xa3" + alg + sig + b"\x63ver\xf6"), "AttestationObject"),
        ("a statement with ecdaaKeyId, of an older version", other(b"\xa3" + alg + sig + b"\x6aecdaaKeyId\x40"),
         "AttestationObject"),
        ("a statement with sig before alg", other(b"\xa2" + sig + alg), "AttestationObject"),
        ("a statement with alg twice", other(b"\xa3" + alg + alg + sig), "AttestationObject"),
        ("a statement with sig twice", other(b"\xa3" + alg + sig + sig), "AttestationObject"),
        ("a statement that is a list", other(b"\x82" + alg[4:] + sig[4:]), "AttestationObject"),
        ("a statement as a byte string", other(write_item(b"\xa2" + alg + sig)), "AttestationObject"),
        ("a statement of no fixed length", other(b"\xbf" + alg + sig + b"\xff"), "AttestationObject"),
        ("the signature as text", other(b"\xa2" + alg + b"\x63sig\x61a"), "AttestationObject"),
        ("the signature in a list", other(b"\xa2" + alg + b"\x63sig\x81" + sig[4:]), "AttestationObject"),
        ("the length of the signature in two bytes", other(b"\xa2" + alg + b"\x63sig\x59\x00" + sig[5:]),
         "AttestationObject"),
        ("the names of COSE in place of alg and sig", other(b"\xa2\x01\x27\x02" + sig[4:]), "AttestationObject"),
        # The object.
        ("nothing", b"", "AttestationObject"),
        ("an empty map", b"\xa0", "AttestationObject"),
        ("a byte too few", good[:-1], "AttestationObject"),
        ("a byte too many", good + b"\0", "AttestationObject"),
        ("the order of section 6.5.4", b"\xa3" + inner + fmt + statement, "AttestationObject"),
        ("the statement first", b"\xa3" + statement + fmt + inner, "AttestationObject"),
        ("no authenticator data", b"\xa2" + fmt + statement, "AttestationObject"),
        ("no statement", b"\xa2" + fmt + inner, "AttestationObject"),
        ("no format", b"\xa2" + statement + inner, "AttestationObject"),
        ("another member", b"\xa4" + fmt + statement + inner + b"\x69largeBlob\xf6", "AttestationObject"),
        ("another member and x5c", b"\xa4" + fmt + head + write_item(chain) + inner + b"\x69largeBlob\xf6", "Certificates"),
        ("the format twice", b"\xa4" + fmt + fmt + statement + inner, "AttestationObject"),
        ("a map of no fixed length", b"\xbf" + fmt + statement + inner + b"\xff", "AttestationObject"),
        ("the length of a name in a byte of its own", good.replace(fmt, b"\x78\x03fmt\x66packed"), "AttestationObject"),
        ("the length of the format in a byte of its own", good.replace(fmt, b"\x63fmt\x78\x06packed"), "AttestationObject"),
        ("the length of the authenticator data in two bytes", good.replace(b"authData\x58", b"authData\x59\x00"),
         "AttestationObject"),
        ("authenticator data as text", good.replace(b"authData\x58", b"authData\x78"), "AttestationObject"),
        ("the format none", enroll.attestation(data), "Format"),
        ("the format none with this statement", good.replace(fmt, b"\x63fmt\x64none"), "Format"),
        ("the format Packed", good.replace(fmt, b"\x63fmt\x66Packed"), "Format"),
        ("the format packed2", good.replace(fmt, b"\x63fmt\x67packed2"), "Format"),
        ("an empty format", good.replace(fmt, b"\x63fmt\x60"), "Format"),
        ("another format and a byte too few", good.replace(fmt, b"\x63fmt\x66Packed")[:-1], "AttestationObject"),
        ("the format as bytes", good.replace(fmt, b"\x63fmt\x46packed"), "AttestationObject"),
        ("the format null", good.replace(fmt, b"\x63fmt\xf6"), "AttestationObject"),
        # Lengths.
        ("no byte of authenticator data", packed(-8, signature, b""), "Common(AuthenticatorData)"),
        ("23 bytes of authenticator data", packed(-8, signature, data[:23]), "Common(AuthenticatorData)"),
        ("24 bytes of authenticator data", packed(-8, signature, data[:24]), "Common(AuthenticatorData)"),
        ("54 bytes of authenticator data", packed(-8, signature, data[:54]), "Common(AuthenticatorData)"),
        ("255 bytes of authenticator data", extended(255), "Ok"),
        ("256 bytes of authenticator data", extended(256), "Ok"),
        ("2048 bytes of authenticator data", extended(2048), "Ok"),
        ("2049 bytes of authenticator data", extended(2049), "DataTooLong"),
    ]


def signatures():
    """Signatures in other forms: name, object, outcome."""
    data = DATA[-7]
    good, pair = sign(-7, data), passkey.sign_p256(data + sha256(CLIENT), enroll.SECRET)
    r, s = pair[:32], pair[32:]
    first, second = p256.integer(int.from_bytes(r, "big")), p256.integer(int.from_bytes(s, "big"))
    mirrored = p256.pair(int.from_bytes(r, "big"), p256.N - int.from_bytes(s, "big"))

    def body(*parts):
        whole = b"".join(parts)
        return b"\x30" + bytes([len(whole)]) + whole

    def padded(integer):
        return b"\x02" + bytes([integer[1] + 1]) + b"\0" + integer[2:]

    if body(first, second) != good:
        raise ValueError("The parts do not make up the signature.")
    es = [
        ("ES256 with the other s", p256.encode_der(mirrored), "Ok"),
        ("ES256 as r and s without DER", pair, "Signature"),
        ("ES256 with a byte after it", good + b"\0", "Signature"),
        ("ES256 with a byte inside after s", body(first, second, b"\0"), "Signature"),
        ("ES256 without its last byte", good[:-1], "Signature"),
        ("ES256 with a zero byte before r", body(padded(first), second), "Signature"),
        ("ES256 with a zero byte before s", body(first, padded(second)), "Signature"),
        ("ES256 with its length in a byte of its own", b"\x30\x81" + good[1:], "Signature"),
        ("ES256 of no fixed length", b"\x30\x80" + first + second + b"\0\0", "Signature"),
        ("ES256 as a set", b"\x31" + good[1:], "Signature"),
        ("ES256 with r as a byte string", body(b"\x04" + first[1:], second), "Signature"),
        ("ES256 with r alone", body(first), "Signature"),
        ("ES256 with three numbers", body(first, second, second), "Signature"),
        ("ES256 with r and s in the other order", body(second, first), "Signature"),
        ("ES256 with r and s zero", p256.encode_der(bytes(64)), "Signature"),
        ("ES256 with one bit changed", good[:-1] + bytes([good[-1] ^ 1]), "Signature"),
        ("ES256 with the signature of the other key", sign(-8, data), "Signature"),
    ]
    ed_data = DATA[-8]
    ed = sign(-8, ed_data)
    s = int.from_bytes(ed[32:], "little")
    eds = [
        ("EdDSA with one bit changed", ed[:-1] + bytes([ed[-1] ^ 1]), "Signature"),
        ("EdDSA with 63 bytes", ed[:-1], "Signature"),
        ("EdDSA with 65 bytes", ed + b"\0", "Signature"),
        ("EdDSA with s + L", ed[:32] + (s + ed25519.L).to_bytes(32, "little"), "Signature"),
        ("EdDSA with the signature of the other key", sign(-7, ed_data), "Signature"),
    ]
    return ([(name, packed(-7, signature, data), outcome) for name, signature, outcome in es]
            + [(name, packed(-8, signature, ed_data), outcome) for name, signature, outcome in eds]
            + weak_keys())


def weak_keys():
    """Ed25519 keys that nobody made from a seed: name, object, outcome."""
    def holder(public):
        return enroll.authenticator(write_item(Pairs({1: 1, 3: -8, -1: 6, -2: public}.items())))

    # R is the neutral point and s is 0. For a key of small order this is right for every message.
    anyone = b"\1" + bytes(63)
    rows = []
    points = [ed25519.encode(point) for point in ed25519.small_points()]
    if len(set(points)) != 8:
        raise ValueError("These are not the eight points of small order.")
    for n, public in enumerate(points):
        data = holder(public)
        if not ed25519.verify(public, data + sha256(CLIENT), anyone):
            raise ValueError("This signature should be right for a key of small order.")
        rows.append((f"EdDSA with {n} times a point of order 8 as the key, and a right signature that anyone can write",
                     packed(-8, anyone, data), "WeakKey"))
    data = holder(points[1])
    return rows + [
        ("a key of small order and a signature that is not right", packed(-8, b"\xff" * 64, data), "WeakKey"),
        ("a key of small order and the other algorithm", packed(-7, anyone, data), "OtherAlgorithm"),
        ("EdDSA with a key that is no point", packed(-8, sign(-8, data), holder(b"\xff" * 32)), "Signature"),
        ("the neutral point with y = p + 1 as the key, which is no encoding",
         packed(-8, anyone, holder((ed25519.P + 1).to_bytes(32, "little"))), "Signature"),
        ("the neutral point with the sign of x set as the key, which is no encoding",
         packed(-8, anyone, holder(b"\1" + bytes(30) + b"\x80")), "Signature"),
    ]


def clients():
    """Client data that the key has signed: name, text, policy, outcome."""
    chosen = {
        "without crossOrigin", "another order and white space", "a byte order mark", "nothing", "a list", "type twice",
        "the type of a login", "another challenge", "the origin without TLS", "crossOrigin true",
        "crossOrigin true, and allowed", "a top origin", "another top origin", "a top origin and no crossOrigin",
    }
    rows = [(name, text, expected, common(outcome)) for name, text, expected, outcome in enroll.clients() if name in chosen]
    if len(rows) != len(chosen):
        raise ValueError("The names of the client data have changed.")
    return rows


def authenticators():
    """The authenticator data of enroll/tests, signed by the key in it: name, object, policy, algorithms, outcome."""
    rows = []
    for name, data, expected, algorithms, outcome in enroll.authenticators():
        number = -7 if enroll.EC_KEY[:10] in data else -8
        rows.append((name, attest(number, data), expected, algorithms, common(outcome)))
    return rows


def challenges():
    """Challenges of other lengths: name, challenge, client data, outcome."""
    return [(name, challenge, enroll.CLIENT.replace(enroll.TEXT, enroll.encode(challenge).decode()).encode(), common(outcome))
            for name, challenge, outcome in enroll.challenges()]


def registrations():
    """All registrations, by group."""
    usual, challenge = enroll.policy(), enroll.CHALLENGE
    return {
        "vectors": vectors(),
        "objects": [(name, usual, BOTH, challenge, CLIENT, whole, outcome) for name, whole, outcome in objects()],
        "signatures": [(name, usual, BOTH, challenge, CLIENT, whole, outcome) for name, whole, outcome in signatures()],
        "clients": [(name, expected, BOTH, challenge, text, attest(-8, DATA[-8], text), outcome)
                    for name, text, expected, outcome in clients()],
        "authenticators": [(name, expected, algorithms, challenge, CLIENT, whole, outcome)
                           for name, whole, expected, algorithms, outcome in authenticators()],
        "challenges": [(name, usual, BOTH, one, text, attest(-8, DATA[-8], text), outcome)
                       for name, one, text, outcome in challenges()],
    }


# ---- The Rattle text

literal = enroll.literal


def refusal_text(result):
    if result.startswith("Common("):
        return f"Refusal::Common(Step::{result[7:-1]})"
    return f"Refusal::{result}"


def vector_text():
    """The registration of section 16.3 as lists of numbers, for the lemmas."""
    row = next(row for row in ROWS if row["section"] == "16.3")
    whole, client_data = bytes.fromhex(row["attestationObject"]), bytes.fromhex(row["clientDataJSON"])
    _, signature, data = read_object(whole)
    identity = bytes.fromhex(row["credential_id"])
    key = enroll.read_key(data[55 + len(identity):])[0][1]
    pair, client_hash = p256.decode_der(signature), sha256(client_data)
    digest = sha256(data + client_hash)
    lists = [
        ("challenge", "challenge", bytes.fromhex(row["challenge"])), ("client_data", "clientDataJSON", client_data),
        ("object", "attestationObject", whole), ("auth_data", "authData in it", data),
        ("signature", "sig in its statement", signature), ("credential_id", "credential_id", identity),
        ("aaguid", "aaguid", bytes.fromhex(row["aaguid"])), ("key", "x and y", key), ("pair", "r and s", pair),
        ("client_hash", "The SHA-256 hash of client_data", client_hash),
        ("digest", "The SHA-256 hash of auth_data and client_hash", digest)]
    lines = ["-- Generated by attest/tests/reference.py. The registration of section 16.3, \"ES256 Credential with Self",
             "-- Attestation\", of Web Authentication Level 3.", "", "from Prim.Native.Nat use ℕ",
             "from std.List use List, [], ◌∷◌", ""]
    for name, title, inner in lists:
        lines += [f"-- {title}.", f"abbrev pub {name} : List ℕ", f"{name} =", enroll.listed(inner), ""]
    lines += ["-- The numbers in them."]
    for name, inner in zip("xyers", (key[:32], key[32:], digest, pair[:32], pair[32:])):
        lines += [f"abbrev pub {name} : ℕ", f"{name} = {int.from_bytes(inner, 'big')}", ""]
    return "\n".join(lines[:-1]) + "\n"


TITLES = {
    "vectors": "The ceremonies of section 16 of the standard. Only section 16.3 has self attestation.",
    "objects": "Attestation objects.",
    "signatures": "Signatures in other forms.",
    "clients": "Client data.",
    "authenticators": "Authenticator data.",
    "challenges": "Lengths of the challenge.",
    "logins": "The ceremony of section 16.3 from the registration to the login.",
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
            case(group, name, "answers", (
                enroll.policy_text(expected), enroll.algorithms_text(algorithms), literal(challenge), literal(client_data),
                literal(whole), enroll.registration_text(found) if found else f"Err({refusal_text(result)})"))
    # Ok, seven reasons of this library, and those of stack_enroll but Format and AttestationObject.
    if len(seen) != 24:
        raise ValueError(f"Not every outcome has a case: {len(seen)}, {sorted(seen)}")
    for row in ROWS:
        if row["section"] == "16.3":
            login = [bytes.fromhex(row["authentication"][part])
                     for part in ("challenge", "authenticatorData", "clientDataJSON", "signature")]
            case("logins", f"section {row['section']}, {row['title']}", "registers_and_logs_in", (
                literal(bytes.fromhex(row["challenge"])), literal(bytes.fromhex(row["clientDataJSON"])),
                literal(bytes.fromhex(row["attestationObject"])), *map(literal, login)))
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines = ["//! Generated by attest/tests/reference.py. The keys here are public: never use them.", "",
             "use super::{answers, policy, registers_and_logs_in, registration};", "use stack_attest::Refusal;",
             "use stack_enroll::{Algorithms, Refusal as Step};", "use stack_passkey::PublicKey;", ""]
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
        cli.error("stale attest cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Vector.antt").read_text(encoding="utf-8") != vector_text():
        cli.error("stale vector for the lemmas. Review the output of --emit-vector")
    print(f"Checked {count} cases, with the ceremonies of the standard among them. All are current.")


if __name__ == "__main__":
    main()
