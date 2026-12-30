"""Exercise the release artifact from a separate, throwaway application module."""
import argparse
from functools import partial
from hashlib import sha256
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from threading import Thread

from package import ROOT, package
from registry import stage


def dependency_closure(libraries, start):
    """Return direct and transitive dependencies, keeping catalog edges direct."""
    seen, pending = set(), [start]
    while pending:
        name = pending.pop()
        if name not in seen:
            seen.add(name)
            pending.extend(libraries[name]["uses"])
    return seen


def run(output: Path | None = None) -> None:
    module = Path(os.environ["RATTLE_HOME"]).resolve() / "rattle"
    dest = Path(tempfile.mkdtemp(prefix="rattlestack-core-consumer-"))
    dist = output.resolve() if output else dest / "dist"
    info = package(dist)
    repeated = package(dest / "repeat")
    if repeated != info or any(
        path.read_bytes() != (dest / "repeat" / path.name).read_bytes() for path in dist.iterdir()
    ):
        raise ValueError("non-reproducible package")
    archive = dist / (info["strip_prefix"] + ".zip")
    consumer = dest / "consumer"
    # Reuse the reviewed positive and negative standalone examples.
    shutil.copytree(ROOT / "examples/standalone", consumer,
                    ignore=shutil.ignore_patterns("bazel-*", "MODULE.bazel", "MODULE.bazel.lock"))
    with (consumer / "MODULE.bazel").open("x", encoding="utf-8") as out:
        print('module(name = "consumer")', file=out)
        print('bazel_dep(name = "rattle")', file=out)
        print(f'bazel_dep(name = "rattlestack_core", version = "{info["version"]}")', file=out)
        print('archive_override(module_name = "rattlestack_core",', file=out)
        print(f'    urls = [{json.dumps(archive.as_uri())}], sha256 = "{info["sha256"]}",', file=out)
        print(f'    strip_prefix = "{info["strip_prefix"]}")', file=out)
    # The two consumers below build the same files from the ZIP and from the tarball. A cache of
    # their own lets the second reuse a proof only when every input byte is the same.
    cache = "--disk_cache=" + str(dest / "bazel-cache")
    flags = ["--override_module=rattle=" + str(module), "--noshow_progress"]
    bazel = ["bazel", "--ignore_all_rc_files"]
    libraries = info["libraries"]
    for name, entry in libraries.items():
        query = [*bazel, "query", *flags, "--noimplicit_deps", f'deps({entry["label"]})']
        output = subprocess.check_output(query, cwd=consumer, text=True)
        found = set(re.findall(r"//[a-z0-9_]+:stack_([a-z0-9_]+)$", output, re.M))
        expected = dependency_closure(libraries, name)
        if found != expected:
            sys.exit(f"{name} dependency closure {found} differs from {expected}")
        print(name, sorted(found), flush=True)
    subprocess.run([*bazel, "build", *flags, cache, "--jobs=3",
                    *(entry["label"] for entry in libraries.values())],
                   cwd=consumer, check=True)
    subprocess.run(["bash", "check.sh"], cwd=consumer, check=True)
    subprocess.run(["bash", "negative.sh"], cwd=consumer, check=True)
    print(f"All {len(libraries)} targets loaded from the release archive.", flush=True)
    check_registry(dist, dest, module, cache)


class RegistryHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        # Expected 404s from fallback lookups would swamp the test output.
        pass


def check_registry(dist: Path, dest: Path, module: Path, cache: str) -> None:
    """Load by name from a scratch Bazel registry. No Core path or archive override."""
    registry = dest / "registry"
    info = stage(dist, registry)
    consumer = dest / "registry-consumer"
    shutil.copytree(ROOT / "examples/standalone", consumer,
                    ignore=shutil.ignore_patterns("bazel-*", "MODULE.bazel", "MODULE.bazel.lock"))
    (consumer / "MODULE.bazel").write_text(
        'module(name = "registry_consumer")\n'
        'bazel_dep(name = "rattle")\n'
        f'bazel_dep(name = "rattlestack_core", version = "{info["version"]}")\n',
        encoding="utf-8",
    )
    # Bazel deliberately omits file:// registries from registryFileHashes.
    # Serve only the staged metadata and tarball, on an ephemeral loopback port.
    handler = partial(RegistryHandler, directory=str(registry))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        base = f"http://127.0.0.1:{server.server_port}"
        artifact = dist / (info["strip_prefix"] + ".tar.gz")
        shutil.copyfile(artifact, registry / artifact.name)
        entry = registry / "modules" / info["module"] / info["version"]
        data = json.loads((entry / "source.json").read_bytes())
        data["url"] = base + "/" + artifact.name
        (entry / "source.json").write_text(json.dumps(data) + "\n", encoding="utf-8")
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            check_locked_build(consumer, module, info, registry, base, cache)
        finally:
            server.shutdown()
            worker.join()


def check_locked_build(consumer: Path, module: Path, info: dict, registry: Path, base: str,
                       cache: str) -> None:
    flags = [f"--registry={base}", "--registry=https://bcr.bazel.build",
             "--override_module=rattle=" + str(module), "--noshow_progress"]
    bazel = ["bazel", "--ignore_all_rc_files"]
    targets = [v["label"] for v in info["libraries"].values()]
    cmd = [*bazel, "build", *flags, cache, "--jobs=" + os.environ.get("RATTLE_JOBS", "3"),
           "//:consumer", *targets]
    subprocess.run(cmd, cwd=consumer, check=True)
    lock = (consumer / "MODULE.bazel.lock").read_bytes()
    hashes = json.loads(lock)["registryFileHashes"]
    for filename in ("MODULE.bazel", "source.json"):
        relative = f"modules/{info['module']}/{info['version']}/{filename}"
        if hashes.get(f"{base}/{relative}") != sha256((registry / relative).read_bytes()).hexdigest():
            raise ValueError(f"Bazel did not pin the expected {relative}")
    subprocess.run([*cmd, "--lockfile_mode=error"], cwd=consumer, check=True)
    if (consumer / "MODULE.bazel.lock").read_bytes() != lock:
        raise ValueError("Locked registry replay changed the Bazel lock")
    print(f"Registry consumer and {len(targets)} library targets verified.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new directory for the verified distribution")
    run(parser.parse_args().output)
