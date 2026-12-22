"""Build a deterministic, source-only Core archive and its Bazel import metadata."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import stat
from zipfile import ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
MODULE = "rattlestack_core"
TARGETS = {
    "binary": ["bytes"],
    "bytes": [],
    "linear": ["math"],
    "math": [],
    "spans": [],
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
    for path in sorted(paths):
        if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(ROOT):
            raise ValueError(f"Invalid input {path}")
        members[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    for key in TARGETS:
        for file in ("src/lib.rt", "proofs/Lib.antt"):
            if f"{key}/{file}" not in members:
                raise ValueError(f"Missing {key}/{file}")
    return members


def package(destination: Path):
    members = files()
    match = re.search(rb'version = "(\d+\.\d+\.\d+)"', members["MODULE.bazel"])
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
    (destination / "core.json").write_text(json.dumps(catalog, indent=2) + "\n", encoding="utf-8")
    (destination / "SHA256SUMS").write_text(f"{digest}  {path.name}\n", encoding="ascii")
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
