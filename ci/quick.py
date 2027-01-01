#!/usr/bin/env python3
"""Run every check that needs only Python, several at a time.

quick.py [LIBRARY...]

It runs each library's reference.py and the tests of the files in ci/. With names, such as
`quick.py hex calendar`, it runs the reference checks of those libraries only. None of this compiles
or proves Rattle code: it checks the expected values that the test programs are built from.
"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent


def run(command: list[str]) -> tuple[int, str, float]:
    start = time.monotonic()
    done = subprocess.run([sys.executable, "-B", *command], cwd=ROOT, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return done.returncode, done.stdout, time.monotonic() - start


def main() -> int:
    wanted = [name.strip("/") for name in sys.argv[1:]]
    places = [*ROOT.glob("*/tests/**/reference.py"), *ROOT.glob("examples/*/tests/reference.py")]
    found = sorted(path.relative_to(ROOT) for path in places if path.relative_to(ROOT).parts[0] != "scratch")
    missing = [name for name in wanted if not any(path.is_relative_to(name) for path in found)]
    if missing:
        print(f"No reference check in: {', '.join(missing)}", file=sys.stderr)
        return 2
    commands = [[str(path)] for path in found if not wanted or any(path.is_relative_to(name) for name in wanted)]
    if not wanted:
        commands.append(["-m", "unittest", "discover", "-s", "ci"])
    failed = 0
    with ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        for command, (code, output, seconds) in zip(commands, pool.map(run, commands)):
            print(f"{'ok  ' if code == 0 else 'FAIL'} {seconds:5.1f}s  python3 -B {' '.join(command)}")
            if code:
                failed += 1
                print(output)
    print(f"{len(commands) - failed} of {len(commands)} checks passed.")
    return int(failed > 0)


if __name__ == "__main__":
    sys.exit(main())
