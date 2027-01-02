"""Build matching Core ZIP and registry archives from the same source files."""

import argparse
import gzip
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import stat
import tarfile
from zipfile import ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
MODULE = "rattlestack_core"
TARGETS = {
    "aead": ["chacha20", "poly1305", "tagcmp"],
    "aesgcm": ["shamir", "tagcmp"],
    "age": ["aead", "base64", "hkdf", "hmac", "x25519"],
    "agepass": ["aead", "age", "base64", "chacha20", "hkdf", "hmac", "poly1305", "scrypt", "sha256"],
    "argon2": ["blake2b"],
    "ascii": [],
    "attest": ["cbor", "ed25519", "enroll", "json", "jws", "jwt", "p256", "passkey", "sha256"],
    "base32": [],
    "base64": [],
    "binary": ["bytes"],
    "bits": [],
    "blake2b": [],
    "blake2s": [],
    "botauth": ["ed25519", "httpsig", "json", "jwk", "jws", "jwt", "sha256"],
    "bytes": [],
    "calendar": [],
    "cbor": [],
    "chacha20": [],
    "checkpoint": ["base64", "ed25519", "hex", "merkle", "sha256"],
    "checksum": [],
    "codeflow": ["ipaddr", "jws", "sha256", "tagcmp", "weburl"],
    "cose": ["cbor", "ed25519", "p256", "p256ct", "p256sign", "sha256"],
    "crc": [],
    "cwt": ["cbor", "cose", "ed25519", "p256sign"],
    "digest": ["base64", "sha256", "sha512"],
    "dpop": ["ed25519", "ipaddr", "json", "jwk", "jws", "jwt", "sha256", "weburl"],
    "ed25519": ["sha512"],
    "enroll": ["ed25519", "json", "jws", "jwt", "p256", "passkey", "sha256"],
    "frames": ["binary"],
    "hex": [],
    "hkdf": ["hmac", "sha256"],
    "hkdf512": ["hmac512", "sha512"],
    "hmac": ["sha256", "tagcmp"],
    "hmac512": ["sha512", "tagcmp"],
    "hpke": ["aead", "chacha20", "hkdf", "hmac", "poly1305", "sha256", "x25519"],
    "hpkep256": ["aead", "aesgcm", "chacha20", "hkdf", "hmac", "hpke", "p256", "p256ct", "p256dh", "p256sign", "poly1305", "sha256", "shamir"],
    "httpsig": ["base64", "ed25519"],
    "inverse": ["numbers"],
    "ipaddr": ["hex"],
    "json": [],
    "jwk": ["json", "jws", "jwt", "p256", "sha256"],
    "jws": ["ed25519", "hmac", "p256", "p256ct", "p256sign", "sha256"],
    "jwt": ["hmac", "json", "jws"],
    "linear": ["math"],
    "localgate": [],
    "math": [],
    "matrix": ["linear"],
    "mcpmeta": ["hex", "json", "weburl"],
    "merkle": ["sha256", "tagcmp"],
    "minisig": ["base64", "blake2b", "ed25519", "scrypt", "tagcmp"],
    "mldsa": ["sha3"],
    "mlkem": ["sha3", "tagcmp"],
    "numbers": [],
    "otp": ["hmac", "sha256"],
    "p256": ["numbers", "sha256"],
    "p256ct": ["p256"],
    "p256dh": ["p256", "p256ct", "p256sign"],
    "p256sign": ["hmac", "p256", "p256ct", "sha256"],
    "paseto": ["blake2b", "chacha20", "ed25519", "jws", "tagcmp"],
    "passkey": ["ed25519", "json", "jws", "jwt", "p256", "sha256"],
    "phc": ["argon2", "blake2b", "tagcmp"],
    "poly1305": [],
    "queue": [],
    "rle": [],
    "scrypt": ["hmac", "sha256"],
    "sha256": [],
    "sha3": [],
    "sha512": [],
    "shamir": [],
    "siphash": [],
    "slip": [],
    "spans": [],
    "sshsig": ["base64", "ed25519", "sha256", "sha512"],
    "tagcmp": [],
    "text": [],
    "varint": [],
    "webhook": ["ascii", "base64", "hex", "hmac", "sha256", "tagcmp"],
    "webpush": ["aesgcm", "hkdf", "hmac", "json", "jws", "jwt", "p256", "p256ct", "p256dh", "p256sign", "sha256", "shamir"],
    "weburl": ["hex", "ipaddr"],
    "x25519": [],
    "xwing": ["mlkem", "sha3", "x25519"],
}


def files() -> dict[str, bytes]:
    paths = [ROOT / name for name in ("MODULE.bazel", "LICENSE", "NOTICE")]
    for name, uses in TARGETS.items():
        crate = ROOT / name
        rule = crate / "BUILD.bazel"
        text = rule.read_text(encoding="utf-8")
        if (f'name = "stack_{name}"' not in text or '"//visibility:public"' not in text
                or sorted(re.findall(r'"(//[^":]+:[^"]+)"', text.replace('"//visibility:public"', "")))
                != sorted(f"//{other}:stack_{other}" for other in uses)):
            raise ValueError(f"Review the catalog entry for {name}")
        paths.append(rule)
        for folder in ("src", "specs", "lemmas", "proofs"):
            paths.extend(p for p in (crate / folder).rglob("*") if p.is_file()
                         and p.suffix in (".rt", ".antt"))
    members = {}
    for path in sorted(paths, key=lambda p: p.relative_to(ROOT).as_posix()):
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(ROOT):
            raise ValueError(f"Invalid input {path}")
        members[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    # The archive declares the module and its one dependency, and nothing else. The checkout's
    # MODULE.bazel also says where Rattle is for a build beside a Rattle checkout; a consumer of the
    # archive has no use for that line, and registries accept only the plain declaration.
    match = re.search(rb'^module\(name = "' + MODULE.encode() + rb'", version = "\d+\.\d+\.\d+"\)$',
                      members["MODULE.bazel"], re.M)
    if not match or b'\nbazel_dep(name = "rattle")\n' not in members["MODULE.bazel"]:
        raise ValueError("Set the Core module version and its dependency on rattle")
    members["MODULE.bazel"] = match[0] + b'\n\nbazel_dep(name = "rattle")\n'
    for key in TARGETS:
        for file in ("src/lib.rt", "proofs/Lib.antt"):
            if f"{key}/{file}" not in members:
                raise ValueError(f"Missing {key}/{file}")
    return members


def registry_tarball(destination: Path, prefix: str, members: dict[str, bytes]) -> Path:
    """Create a portable source tarball without filesystem-specific metadata."""
    path = destination / (prefix + ".tar.gz")
    with path.open("xb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
                for name, data in sorted(members.items()):
                    info = tarfile.TarInfo(f"{prefix}/{name}")
                    info.mode = 0o644
                    info.size = len(data)
                    tar.addfile(info, BytesIO(data))
    # Preserve the original ZIP catalog and SHA256SUMS for existing pins.
    with (destination / (path.name + ".sha256")).open("x", encoding="ascii", newline="\n") as out:
        out.write(f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
    return path


def package(destination: Path):
    members = files()
    match = re.search(rb'^module\(name = "rattlestack_core", version = "(\d+\.\d+\.\d+)"\)$',
                      members["MODULE.bazel"], re.M)
    if not match:
        raise ValueError("Set the Core module version")
    version = match[1].decode()
    prefix = f"rattlestack-core-{version}"
    destination.mkdir(parents=True, exist_ok=False)
    path = destination / (prefix + ".zip")
    with ZipFile(path, "x", compression=ZIP_STORED) as archive:
        for name, contents in members.items():
            entry = ZipInfo(prefix + "/" + name)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            archive.writestr(entry, contents)
    with ZipFile(path) as archive:
        if archive.testzip() or archive.namelist() != [prefix + "/" + key for key in members]:
            raise ValueError("Archive validation failed")
        for key, data in members.items():
            if archive.read(prefix + "/" + key) != data:
                raise ValueError(f"Archive changed {key}")
    registry_tarball(destination, prefix, members)
    digest = sha256(path.read_bytes()).hexdigest()
    url = f"https://github.com/rattle-stack/core/releases/download/v{version}/{path.name}"
    catalog = {
        "schema": "rattlestack-core/1",
        "module": MODULE,
        "version": version,
        "url": url,
        "strip_prefix": prefix,
        "sha256": digest,
        "libraries": {
            name: {"crate": f"stack_{name}", "label": f"@{MODULE}//{name}:stack_{name}", "uses": uses}
            for name, uses in TARGETS.items()
        },
        "files": {k: sha256(v).hexdigest() for k, v in members.items()},
    }
    (destination / "core.json").write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8", newline="\n")
    (destination / "SHA256SUMS").write_text(f"{digest}  {path.name}\n", encoding="ascii", newline="\n")
    print(f"{len(members)} files · {path.name} · {digest}")
    return catalog


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new, unused directory")
    args = parser.parse_args()
    try:
        package(args.destination)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
