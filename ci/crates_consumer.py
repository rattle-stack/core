"""Write a program that uses the `rattlestack` package the way an Open Rattle user would.

The program lists the package archive in its `Rattle.json` and builds Core's own vector tests
against the crates of that archive. Building it proves every library from the archive,
and running the tests checks the code that came out.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from crates_package import NAME, rename
from package import ROOT

# Folder of the test, name of its executable, the library it checks.
TESTS = [
    ("ascii/tests", "ascii_vectors", "ascii"),
    ("binary/tests", "binary_vectors", "binary"),
    ("binary/tests/writer", "writer_vectors", "binary"),
    ("frames/tests", "frame_vectors", "frames"),
    ("inverse/tests", "inverse_vectors", "inverse"),
    ("linear/tests", "linear_vectors", "linear"),
    ("math/tests", "rsqrt_vectors", "math"),
    ("matrix/tests", "matrix_vectors", "matrix"),
    ("queue/tests", "queue_vectors", "queue"),
    ("rle/tests", "rle_vectors", "rle"),
    ("spans/tests", "spans_vectors", "spans"),
    ("text/tests", "text_vectors", "text"),
    ("text/tests/utf8", "utf8_vectors", "text"),
    ("calendar/tests", "calendar_vectors", "calendar"),
    ("checksum/tests", "checksum_vectors", "checksum"),
    ("slip/tests", "slip_vectors", "slip"),
    ("hex/tests", "hex_vectors", "hex"),
    ("crc/tests", "crc_vectors", "crc"),
    ("varint/tests", "varint_vectors", "varint"),
    ("numbers/tests", "numbers_vectors", "numbers"),
    ("bits/tests", "bits_vectors", "bits"),
    ("base64/tests", "base64_vectors", "base64"),
    ("sha256/tests", "sha256_vectors", "sha256"),
    ("chacha20/tests", "chacha20_vectors", "chacha20"),
    ("tagcmp/tests", "tagcmp_vectors", "tagcmp"),
    ("siphash/tests", "siphash_vectors", "siphash"),
    ("hmac/tests", "hmac_vectors", "hmac"),
    ("hkdf/tests", "hkdf_vectors", "hkdf"),
    ("poly1305/tests", "poly1305_vectors", "poly1305"),
    ("blake2s/tests", "blake2s_vectors", "blake2s"),
    ("aead/tests", "aead_vectors", "aead"),
    ("x25519/tests", "x25519_vectors", "x25519"),
    ("sha512/tests", "sha512_vectors", "sha512"),
    ("sha3/tests", "sha3_vectors", "sha3"),
    ("ed25519/tests", "ed25519_vectors", "ed25519"),
    ("blake2b/tests", "blake2b_vectors", "blake2b"),
    ("minisig/tests", "minisig_vectors", "minisig"),
    ("age/tests", "age_vectors", "age"),
    ("shamir/tests", "shamir_vectors", "shamir"),
    ("merkle/tests", "merkle_vectors", "merkle"),
    ("scrypt/tests", "scrypt_vectors", "scrypt"),
    ("otp/tests", "otp_vectors", "otp"),
    ("agepass/tests", "agepass_vectors", "agepass"),
    ("argon2/tests", "argon2_vectors", "argon2"),
    ("base32/tests", "base32_vectors", "base32"),
    ("checkpoint/tests", "checkpoint_vectors", "checkpoint"),
    ("hpke/tests", "hpke_vectors", "hpke"),
    ("sshsig/tests", "sshsig_vectors", "sshsig"),
    ("jws/tests", "jws_vectors", "jws"),
    ("json/tests", "json_vectors", "json"),
    ("phc/tests", "phc_vectors", "phc"),
    ("jwt/tests", "jwt_vectors", "jwt"),
    ("jwk/tests", "jwk_vectors", "jwk"),
    ("mldsa/tests", "mldsa_vectors", "mldsa"),
    ("p256/tests", "p256_vectors", "p256"),
    ("passkey/tests", "passkey_vectors", "passkey"),
    ("mlkem/tests", "mlkem_vectors", "mlkem"),
    ("xwing/tests", "xwing_vectors", "xwing"),
    ("enroll/tests", "enroll_vectors", "enroll"),
    ("webhook/tests", "webhook_vectors", "webhook"),
    ("paseto/tests", "paseto_vectors", "paseto"),
    ("aesgcm/tests", "aesgcm_vectors", "aesgcm"),
    ("cbor/tests", "cbor_vectors", "cbor"),
    ("hmac512/tests", "hmac512_vectors", "hmac512"),
    ("hkdf512/tests", "hkdf512_vectors", "hkdf512"),
    ("httpsig/tests", "httpsig_vectors", "httpsig"),
    ("cose/tests", "cose_vectors", "cose"),
    ("digest/tests", "digest_vectors", "digest"),
    ("botauth/tests", "botauth_vectors", "botauth"),
    ("p256ct/tests", "p256ct_vectors", "p256ct"),
    ("p256sign/tests", "p256sign_vectors", "p256sign"),
    ("p256dh/tests", "p256dh_vectors", "p256dh"),
    ("webpush/tests", "webpush_vectors", "webpush"),
    ("hpkep256/tests", "hpkep256_vectors", "hpkep256"),
    ("cwt/tests", "cwt_vectors", "cwt"),
    ("attest/tests", "attest_vectors", "attest"),
    ("ipaddr/tests", "ipaddr_vectors", "ipaddr"),
    ("weburl/tests", "weburl_vectors", "weburl"),
    ("codeflow/tests", "codeflow_vectors", "codeflow"),
    ("localgate/tests", "localgate_vectors", "localgate"),
    ("mcpmeta/tests", "mcpmeta_vectors", "mcpmeta"),
    ("dpop/tests", "dpop_vectors", "dpop"),
]
FOLDERS = ("src", "specs", "lemmas", "proofs")
MODULE = """bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "{rattle}",
)

crates = use_extension("@rattle//bazel:crates.bzl", "crates")
crates.from_file(file = "//:Rattle.json")
use_repo(crates, "{name}")
"""
BUILD = """load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "{target}",
    deps = [{deps}],
)
"""


def uses(folder: str) -> list[str]:
    """The libraries that a test names in its own BUILD.bazel."""
    found = re.findall(r'"//(\w+):stack_(\w+)"', (ROOT / folder / "BUILD.bazel").read_text(encoding="utf-8"))
    if not found or any(path != name for path, name in found):
        raise ValueError(f"Review the dependencies of {folder}")
    return [name for _, name in found]


def write(destination: Path, archive: Path, version: str, rattle: Path) -> list[str]:
    if not (rattle / "MODULE.bazel").is_file() or not (rattle / "bazel" / "crates.bzl").is_file():
        raise ValueError(f"{rattle} is not the rattle folder of an Open Rattle checkout")
    destination.mkdir(parents=True, exist_ok=False)
    (destination / "MODULE.bazel").write_text(MODULE.format(rattle=rattle.resolve().as_posix(), name=NAME), encoding="utf-8")
    (destination / "BUILD.bazel").write_text("", encoding="utf-8")
    (destination / ".bazelversion").write_bytes((rattle / ".bazelversion").read_bytes())
    package = {"version": version, "url": archive.resolve().as_uri(), "sha256": sha256(archive.read_bytes()).hexdigest()}
    (destination / "Rattle.json").write_text(json.dumps({"packages": {NAME: package}}, indent=2) + "\n", encoding="utf-8")
    targets = []
    for folder, target, _ in TESTS:
        out = destination / target
        copied = 0
        for part in FOLDERS:
            for path in sorted((ROOT / folder / part).rglob("*")):
                if path.is_file() and path.suffix in (".rt", ".antt"):
                    to = out / path.relative_to(ROOT / folder)
                    to.parent.mkdir(parents=True, exist_ok=True)
                    to.write_bytes(rename(path.read_bytes()))
                    copied += 1
        if not (out / "src" / "main.rt").is_file():
            raise ValueError(f"{folder} has no src/main.rt")
        (out / "BUILD.bazel").write_text(BUILD.format(
            target=target, deps=", ".join(f'"@{NAME}//{NAME}_{library}"' for library in uses(folder))), encoding="utf-8")
        targets.append(f"//{target}")
    return targets


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new, unused directory")
    parser.add_argument("--archive", type=Path, required=True, help="rattlestack-VERSION.zip")
    parser.add_argument("--rattle", type=Path, required=True, help="the rattle folder of an Open Rattle checkout")
    args = parser.parse_args()
    try:
        version = args.archive.name.removeprefix(NAME + "-").removesuffix(".zip")
        print(" ".join(write(args.destination, args.archive, version, args.rattle)))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
