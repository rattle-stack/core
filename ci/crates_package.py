"""Build the package that Open Rattle's `cargo rattle` and `crates.bzl` read.

The package is named `rattlestack`. Open Rattle requires every crate of a package to carry the
package's name as a prefix, so `stack_bytes` becomes `rattlestack_bytes`, and so on. Nothing else
in the sources changes: the files are Core's own, with those crate names replaced.

The archive is `rattlestack-VERSION.zip` with one folder, `rattlestack-VERSION`, which holds
`Rattle.json` and one folder per crate.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
from zipfile import ZIP_STORED, ZipFile, ZipInfo

from package import ROOT, TARGETS, files

NAME = "rattlestack"
FOLDERS = ("src/", "specs/", "lemmas/", "proofs/")
OLD = re.compile(r"\bstack_(%s)\b" % "|".join(sorted(TARGETS)))
COMMIT = re.compile(r"[0-9a-f]{40}")
README = """# rattlestack {version}

Small Rattle libraries that carry contracts and proofs. Building a program that uses one proves
it again from this source.

| Crate | What it does | Uses |
| --- | --- | --- |
{rows}

Each crate is [RattleStack Core](https://github.com/rattle-stack/core)'s library of the same
name, release {version}. Core names its crates `stack_NAME`; this package names them
`rattlestack_NAME`, as Open Rattle's package rules ask. The contracts and proofs are the same.

Apache-2.0. Not affiliated with Anthropic.
"""
ABOUT = {
    "aead": "ChaCha20-Poly1305 authenticated encryption of RFC 8439, with a proved round trip",
    "aesgcm": "AES-256-GCM and AES-128-GCM without tables: encryption with a tag, by FIPS 197 and NIST SP 800-38D",
    "age": "Reads and writes age files for X25519 keys: the identity, the recipient, the header and each chunk of the payload",
    "agepass": "Headers of age files with a passphrase: what one call writes, the other opens with the same passphrase",
    "argon2": "Argon2id password hashing, proved equal to RFC 9106, in memory that the caller owns",
    "ascii": "Decimal and hex digit values, and a decimal accumulator that reports overflow",
    "attest": "Check the registration of a passkey with self attestation on a server, by the WebAuthn standard",
    "base32": "Base32 encoding and decoding with a proved round trip, and a lenient reader for typed secrets",
    "base64": "Base64 (RFC 4648) encode and decode with padding, with both round trips proved",
    "binary": "16- and 32-bit big- and little-endian reads and writes at a cursor in a byte slice",
    "bits": "Bit fields on 32-bit words: align up and down, get, set, clear, toggle, masks, extract and insert",
    "blake2b": "BLAKE2b of RFC 7693, with or without a key, whole or in pieces",
    "blake2s": "BLAKE2s of RFC 7693, with or without a key, whole or in pieces",
    "botauth": "Web Bot Auth, which bot or agent sent an HTTP request, with Ed25519",
    "bytes": "Join two bytes into a 16-bit word and split one, in either byte order",
    "calendar": "Gregorian dates: leap years, month lengths, day numbers and back, weekdays",
    "cbor": "strict reader and writer for deterministic CBOR (RFC 8949)",
    "chacha20": "The ChaCha20 stream cipher of RFC 8439, with a lemma that decryption gives the message back",
    "checkpoint": "Signed notes and transparency log checkpoints, and a proved check that an entry is in the log",
    "checksum": "Adler-32, Fletcher-16 and the Internet checksum, each equal to its definition, in one piece or several",
    "codeflow": "Checks redirect URIs and PKCE for an OAuth authorization server, and makes the verifier and the challenge for a client",
    "cose": "Signed messages in the form COSE_Sign1 of RFC 9052, with Ed25519 and ECDSA on P-256",
    "crc": "CRC-32 (bitwise and nibble table) and CRC-16/CCITT-FALSE, each equal to its bit-by-bit definition",
    "cwt": "Checks and makes CBOR Web Tokens with Ed25519 or ES256: signature, dates, issuer and audience, by RFC 8392",
    "digest": "The HTTP headers Content-Digest and Repr-Digest of RFC 9530, with SHA-256 and SHA-512",
    "dpop": "Checks a DPoP proof (RFC 9449) on the server: that the sender has the key that an access token is tied to",
    "ed25519": "Ed25519 public keys, signatures and verification, proved equal to the procedure of RFC 8032",
    "enroll": "Check the registration of a passkey on a server, with the attestation format none, by the WebAuthn standard",
    "frames": "Frames with a two-byte length prefix: write a header, read a frame that may be incomplete",
    "hex": "Hexadecimal text to bytes and back, with the round trip proved",
    "hkdf": "HKDF-SHA-256 of RFC 5869, extract and expand",
    "hkdf512": "HKDF of RFC 5869 with SHA-512 and SHA-384, extract and expand",
    "hmac": "HMAC-SHA-256 of RFC 2104, with a check that compares whole tags",
    "hmac512": "HMAC-SHA-512 and HMAC-SHA-384 of RFC 2104, with a check that compares whole tags",
    "hpke": "Hybrid public key encryption in base and PSK mode, proved equal to RFC 9180, for X25519 and ChaCha20-Poly1305",
    "hpkep256": "Hybrid public key encryption in base and PSK mode, proved equal to RFC 9180, for P-256 with AES-128-GCM or ChaCha20-Poly1305",
    "httpsig": "HTTP Message Signatures of RFC 9421 with Ed25519, for requests from bots and agents",
    "inverse": "Modular inverses for 32- and 64-bit numbers, proved correct, complete and unique",
    "ipaddr": "Reads and writes IPv4 and IPv6 addresses and networks, and tells which are globally reachable by the IANA registries",
    "json": "A strict JSON reader that copies nothing: it accepts exactly the texts of RFC 8259, up to 128 levels",
    "jwk": "Find the Ed25519 or P-256 public key for a token in the key set that a login server publishes",
    "jws": "Signed tokens in the compact form of RFC 7515, the outer layer of JSON Web Tokens, with HS256, Ed25519 and ES256",
    "jwt": "JSON Web Tokens signed with HS256, Ed25519 or ES256: the signature, the header and the registered claims",
    "linear": "2D and 3D binary32 vectors: dot, cross, squared norm and normalize",
    "localgate": "Decides whether a request from a browser may reach a local server, by Host, Origin and Sec-Fetch-Site, against DNS rebinding",
    "math": "Reciprocal square root for binary32 and binary64",
    "matrix": "2x2 binary32 matrices: apply, multiply, transpose and determinant",
    "mcpmeta": "From the 401 answer of an OAuth resource or MCP server to the right authorization server, with the checks of RFC 9728, 8414 and 9207",
    "merkle": "Merkle tree proofs of RFC 9162: an accepted proof means that the entry is in the log, or gives two strings with the same SHA-256",
    "minisig": "minisign keys and signature files, read, verified and written",
    "mldsa": "Check ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures, the post-quantum standard FIPS 204",
    "mlkem": "Make, lock and open shared keys with ML-KEM-768, the post-quantum standard FIPS 203",
    "numbers": "Number theory above gcd: lemmas on Bezout's identity, modular inverses and lcm, with proved gcd and lcm functions",
    "otp": "One-time login codes: HOTP (RFC 4226) and TOTP (RFC 6238), with a check that never accepts a counter twice",
    "p256": "Check ECDSA signatures on the curve P-256 with SHA-256",
    "p256ct": "Multiplication of P-256 points by a secret number, and the group law",
    "p256dh": "ECDH key agreement on P-256",
    "p256sign": "ECDSA signatures on P-256 with SHA-256 and the nonce of RFC 6979",
    "paseto": "PASETO version 4 tokens, signed or encrypted, with a footer and an implicit assertion",
    "passkey": "Check a passkey login on the server: the signature, the challenge, the origin and the sign count",
    "phc": "The string that a login server stores for a password, as the Argon2 reference program writes it",
    "poly1305": "The Poly1305 one-time authenticator of RFC 8439, whole or in blocks",
    "queue": "A first-in, first-out byte queue in a caller-owned buffer",
    "rle": "Run-length encoding for byte streams: write and read runs, push and pull bytes",
    "scrypt": "PBKDF2-HMAC-SHA-256 and scrypt, proved equal to RFC 8018 and RFC 7914, in memory that the caller owns",
    "sha256": "SHA-256 of a message, whole or in pieces, proved equal to FIPS 180-4",
    "sha3": "SHA3-256, SHA3-512, SHAKE128 and SHAKE256 of a message, proved equal to FIPS 202",
    "sha512": "SHA-512 and SHA-384 of a message, whole or in pieces, proved equal to FIPS 180-4",
    "shamir": "Shamir's secret sharing over GF(2^8): any k shares give the secret back, and fewer fit every secret",
    "siphash": "SipHash-2-4 and SipHash-1-3, proved equal to the published definition",
    "slip": "SLIP framing (RFC 1055): stuff, frame and unframe bytes; a frame end never appears inside a frame",
    "spans": "Clip, take and split ranges given as offsets and sizes",
    "sshsig": "SSH signatures, as ssh-keygen -Y and git make them, checked and made, for ssh-ed25519 keys",
    "tagcmp": "Compare two authentication tags without an early exit",
    "text": "Find a byte, consume a prefix and decode one UTF-8 scalar from a byte slice",
    "varint": "LEB128 variable-length integers for 32 and 64 bits, with the write-then-read round trip proved",
    "webhook": "Check the signature of a webhook from GitHub, from Stripe, or by the Standard Webhooks specification",
    "webpush": "Encrypted notifications to browsers (Web Push) and the VAPID token that names the sender",
    "weburl": "Reads absolute http and https URLs strictly, for servers that fetch an address from a user",
    "x25519": "X25519 key exchange, proved equal to the procedure of RFC 7748",
    "xwing": "Agree on a shared key with X-Wing, X25519 and ML-KEM-768 together, by version 11 of its Internet-Draft",
}


def rename(data: bytes) -> bytes:
    return OLD.sub(lambda m: f"{NAME}_{m[1]}", data.decode("utf-8")).encode("utf-8")


def manifest(version: str, commit: str) -> dict:
    crates = {}
    for name, uses in sorted(TARGETS.items()):
        crate = {"path": name}
        if uses:
            crate["deps"] = [f"{NAME}_{other}" for other in sorted(uses)]
        crates[f"{NAME}_{name}"] = crate
    return {"name": NAME, "version": version, "rattle": commit, "crates": crates}


def members(version: str, commit: str) -> dict[str, bytes]:
    source = files()
    out = {"Rattle.json": (json.dumps(manifest(version, commit), indent=2) + "\n").encode("utf-8")}
    for name in ("LICENSE", "NOTICE"):
        out[name] = source[name]
    rows = "\n".join(
        "| `%s_%s` | %s | %s |" % (NAME, name, ABOUT[name],
                                  ", ".join(f"`{NAME}_{other}`" for other in sorted(TARGETS[name])))
        for name in sorted(TARGETS))
    out["README.md"] = README.format(version=version, rows=rows).encode("utf-8")
    for path, data in source.items():
        crate, _, rest = path.partition("/")
        if crate in TARGETS and rest.startswith(FOLDERS):
            out[path] = rename(data)
    for name in TARGETS:
        if f"{name}/src/lib.rt" not in out:
            raise ValueError(f"Missing {name}/src/lib.rt")
    if set(ABOUT) != set(TARGETS):
        raise ValueError("Describe every crate, and only those")
    leftover = [path for path, data in out.items() if OLD.search(data.decode("utf-8"))]
    if leftover:
        raise ValueError(f"An old crate name is left in {leftover}")
    return dict(sorted(out.items()))


def package(destination: Path, commit: str) -> dict:
    if not COMMIT.fullmatch(commit):
        raise ValueError("Give the full commit of Open Rattle that proved the package")
    match = re.search(r'^module\(name = "rattlestack_core", version = "(\d+\.\d+\.\d+)"\)$',
                      (ROOT / "MODULE.bazel").read_text(encoding="utf-8"), re.M)
    if not match:
        raise ValueError("Set the Core module version")
    version = match[1]
    prefix = f"{NAME}-{version}"
    contents = members(version, commit)
    destination.mkdir(parents=True, exist_ok=False)
    path = destination / (prefix + ".zip")
    # Stored, not deflated: the bytes then do not depend on the machine's zlib.
    with ZipFile(path, "x", compression=ZIP_STORED) as archive:
        for name, data in contents.items():
            entry = ZipInfo(prefix + "/" + name)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(entry, data)
    with ZipFile(path) as archive:
        if archive.testzip() or archive.namelist() != [prefix + "/" + key for key in contents]:
            raise ValueError("Archive validation failed")
    raw = path.read_bytes()
    info = {"name": NAME, "version": version, "file": path.name, "sha256": sha256(raw).hexdigest(),
            "size": len(raw), "files": len(contents)}
    (destination / (path.name + ".sha256")).write_text(f"{info['sha256']}  {path.name}\n", encoding="ascii", newline="\n")
    print(json.dumps(info))
    return info


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new, unused directory")
    parser.add_argument("--rattle", required=True, help="full commit of openrattleorg/rattle that proved it")
    args = parser.parse_args()
    try:
        package(args.destination, args.rattle)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
