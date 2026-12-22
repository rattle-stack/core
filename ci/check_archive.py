"""Exercise the release artifact from a separate, throwaway application module."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from package import ROOT, package


def run(output: Path | None = None) -> None:
    module = Path(os.environ["RATTLE_HOME"]).resolve() / "rattle"
    dest = Path(tempfile.mkdtemp(prefix="rattlestack-core-consumer-"))
    dist = output.resolve() if output else dest / "dist"
    info = package(dist)
    repeated = package(dest / "repeat")
    if repeated != info:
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
    flags = ["--override_module=rattle=" + str(module), "--noshow_progress"]
    bazel = ["bazel", "--ignore_all_rc_files"]
    libraries = info["libraries"]
    for name, entry in libraries.items():
        query = [*bazel, "query", *flags, "--noimplicit_deps", f'deps({entry["label"]})']
        output = subprocess.check_output(query, cwd=consumer, text=True)
        found = set(re.findall(r"//[a-z_]+:stack_([a-z_]+)$", output, re.M))
        expected = {name, *entry["uses"]}
        if found != expected:
            sys.exit(f"{name} dependency closure {found} differs from {expected}")
        print(name, sorted(found), flush=True)
    subprocess.run([*bazel, "build", *flags, "--jobs=3",
                    *(entry["label"] for entry in libraries.values())],
                   cwd=consumer, check=True)
    subprocess.run(["bash", "check.sh"], cwd=consumer, check=True)
    subprocess.run(["bash", "negative.sh"], cwd=consumer, check=True)
    print("All five targets loaded from the release archive.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new directory for the verified distribution")
    run(parser.parse_args().output)
