"""Validate matching Core artifacts and stage a local Bazel registry for a test."""
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import tarfile
from zipfile import ZipFile


def validate(dist: Path) -> tuple[dict, bytes, str]:
    """Compare each source file with the ZIP catalog. Never unpack a path to disk."""
    info = json.loads((dist / "core.json").read_text(encoding="utf-8"))
    prefix = info["strip_prefix"]
    zip_path = dist / (prefix + ".zip")
    source = dist / (prefix + ".tar.gz")
    if sha256(zip_path.read_bytes()).hexdigest() != info["sha256"]:
        raise ValueError("ZIP checksum mismatch")
    digest = sha256(source.read_bytes())
    checksum = (dist / (source.name + ".sha256")).read_text(encoding="ascii")
    if checksum != f"{digest.hexdigest()}  {source.name}\n":
        raise ValueError("Registry checksum mismatch")
    paths = sorted(f"{prefix}/{name}" for name in info["files"])
    with ZipFile(zip_path) as z, tarfile.open(source, mode="r:gz") as t:
        if z.namelist() != paths or t.getnames() != paths:
            raise ValueError("ZIP and registry members must match the catalog exactly")
        for entry in t:
            if (entry.type != tarfile.REGTYPE or entry.mode != 0o644 or entry.mtime
                    or entry.uid or entry.gid or entry.uname or entry.gname or entry.pax_headers):
                raise ValueError(f"Invalid source metadata for {entry.name}")
            data = z.read(entry.name)
            key = entry.name.removeprefix(prefix + "/")
            if sha256(data).hexdigest() != info["files"][key]:
                raise ValueError(f"Catalog mismatch for {entry.name}")
            if entry.size != len(data) or t.extractfile(entry).read() != data:
                raise ValueError(f"Registry content mismatch for {entry.name}")
        module = z.read(f"{prefix}/MODULE.bazel")
    return info, module, "sha256-" + b64encode(digest.digest()).decode("ascii")


def stage(dist: Path, registry: Path) -> dict:
    """Place an exact local copy of the release metadata under a fresh registry root."""
    info, module, integrity = validate(dist)
    name, version, prefix = info["module"], info["version"], info["strip_prefix"]
    registry.mkdir(exist_ok=False)
    entry = registry / "modules" / name / version
    entry.mkdir(parents=True)
    (registry / "bazel_registry.json").write_text("{}\n", encoding="ascii")
    (entry.parent / "metadata.json").write_text(json.dumps({
        "homepage": "https://github.com/rattle-stack/core",
        "versions": [version], "yanked_versions": {},
    }) + "\n", encoding="utf-8")
    (entry / "MODULE.bazel").write_bytes(module)
    (entry / "source.json").write_text(json.dumps({
        "url": (dist / f"{prefix}.tar.gz").resolve().as_uri(),
        "integrity": integrity, "strip_prefix": prefix,
    }) + "\n", encoding="utf-8")
    return info
