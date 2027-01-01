#!/usr/bin/env python3
"""Look for secret-dependent jumps and memory addresses in compiled programs.

trace.py [--leaky] PROGRAM...

Each program holds the 32-byte marker below, once or more, where a secret would be. For every
secret in SECRETS this writes a copy of the program with the marker replaced, and runs it under
Valgrind's Lackey tool, which lists each instruction address and each memory address in order.
From the start of `main` the lists must be the same for every secret. A division in a library or in the program is
refused too, because on many processors its time depends on the numbers.

With --leaky the programs are controls, and each of them must be caught.

This is a test and not a proof. It covers the lengths and secrets that ran, on the machine code of
this build. It says nothing about caches shared with other programs, power use or speculation.
"""
import argparse
import hashlib
from itertools import zip_longest
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

MARKER = b"RATTLESTACK-TIMING-SECRET-BYTES!"
SECRETS = {
    "zeros": bytes(32),
    "ones": b"\xff" * 32,
    "first byte set": b"\x01" + bytes(31),
    "last byte set": bytes(31) + b"\x80",
    "random 1": hashlib.sha256(b"rattlestack 1").digest(),
    "random 2": hashlib.sha256(b"rattlestack 2").digest(),
}
STEP = re.compile(rb"^(I | [SLM]) +[0-9a-f]+,\d+$")


def plant(program: bytes, secret: bytes) -> bytes:
    """Replace every copy of the marker, and refuse a program that holds only part of one."""
    if MARKER not in program:
        raise ValueError("the marker is missing: the compiler moved it or folded it away")
    planted = program.replace(MARKER, secret)
    for start in range(0, len(MARKER), 8):
        piece = MARKER[start:start + 8]
        # A compiler may also store the eight bytes in the other order.
        if piece in planted or piece[::-1] in planted:
            raise ValueError("a piece of the marker is left in the code, so the secret is not whole")
    return planted


def allow_stack(program: bytes) -> bytes:
    """Let the program start under Valgrind.

    Rattle's startup code asks the kernel whether the stack may grow to its full size, by passing an
    address there to a system call and comparing the answer with EINVAL. Valgrind answers EFAULT for
    stack that is not in use yet, so the program would settle for a tiny stack and stop. This turns
    that one conditional jump into a plain one. It runs once, before `main`, in every copy alike.
    """
    probe = re.compile(rb"\x48\x83\xf8\xea\x0f\x84(.{4})", re.S)  # cmp $-22, %rax; je
    if len(probe.findall(program)) != 1:
        raise ValueError("the startup code has changed, so this script needs an update")
    return probe.sub(lambda found: b"\x48\x83\xf8\xea\x90\xe9" + found[1], program)


def trace(path: Path, main: int):
    """Yield the addresses that one run touches, in order, from the start of `main`.

    `main` is its address in the file. What runs before it never reads the secret, and is not the
    same every time: Rattle's startup code looks for the end of the strings above the stack, and on
    Linux it can walk through the kernel's 16 random bytes there until it meets a zero.
    """
    entry = int.from_bytes(path.read_bytes()[24:32], "little")
    start = None
    read, write = os.pipe()
    process = subprocess.Popen(
        ["valgrind", "--tool=lackey", "--trace-mem=yes", f"--log-fd={write}", str(path)],
        pass_fds=[write], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": os.environ["PATH"]})
    os.close(write)
    with open(read, "rb") as lines:
        for line in lines:
            if not STEP.match(line):
                continue
            step = line.split(b",")[0]
            if start is None:
                # The first instruction is the program's entry point.
                start = b"I  %08x" % (int(step.split()[1], 16) - entry + main)
            if start:
                if step != start:
                    continue
                start = b""
            yield step
    if process.wait() < 0:
        raise ValueError(f"the program stopped on signal {-process.returncode}")
    if start != b"":
        raise ValueError("the program never reached `main`")


def functions(path: Path):
    """The address range of every function, and the addresses of divisions in Rattle crates."""
    listing = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", "-C", path], text=True)
    names, divisions, current = [], {}, ""
    for line in listing.splitlines():
        if start := re.match(r"([0-9a-f]+) <(.+)>:$", line):
            current = start[2]
            names.append((int(start[1], 16), current))
        elif current.startswith(("stack_", "timing_")) and (step := re.match(r" *([0-9a-f]+):\s+i?div", line)):
            divisions[int(step[1], 16)] = current
    return names, divisions


def place(names, address: int) -> str:
    inside = [name for start, name in names if start <= address]
    return inside[-1] if inside else "unknown code"


def check(path: Path) -> list[str]:
    program = allow_stack(path.read_bytes())
    names, divisions = functions(path)
    mains = [address for address, name in names if re.fullmatch(r"timing_\w+::main", name)]
    if len(mains) != 1:
        raise ValueError(f"{path.name} has {len(mains)} functions named `main`")
    main = mains[0]
    problems, count = [], 0
    with tempfile.TemporaryDirectory(prefix="rattlestack-timing-") as folder:
        copies = {}
        for number, (label, secret) in enumerate(SECRETS.items()):
            # Names of one length keep the stack at the same address in every run.
            copies[label] = Path(folder, f"copy{number}")
            copies[label].write_bytes(plant(program, secret))
            copies[label].chmod(0o755)
        first, *others = copies
        visited, start = set(), None
        digest = hashlib.sha256()
        for step in trace(copies[first], main):
            digest.update(step)
            count += 1
            if step.startswith(b"I"):
                start = start or step
                visited.add(step)
        code = {int(step.split()[1], 16) for step in visited}
        base = int(start.split()[1], 16) - main
        for address, name in divisions.items():
            if address + base in code:
                problems.append(f"{name} divides at {address:x}")
        for label in others:
            other = hashlib.sha256()
            for step in trace(copies[label], main):
                other.update(step)
            if other.digest() != digest.digest():
                problems.append(f"secret {label!r}: " + explain(copies[first], copies[label], names, base, main))
    if not problems:
        print(f"{path.name}: {count} steps, the same for {len(SECRETS)} secrets")
    return problems


def explain(one: Path, two: Path, names, base: int, main: int) -> str:
    last = 0
    for left, right in zip_longest(trace(one, main), trace(two, main)):
        if left != right:
            kind = "a jump" if left is None or right is None or left[:1] == b"I" or right[:1] == b"I" else "an address"
            return f"{kind} depends on it in {place(names, last - base)}, after {last - base:x}"
        if left.startswith(b"I"):
            last = int(left.split()[1], 16)
    raise ValueError("two runs with the same secret differ, so the trace is not repeatable")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--leaky", action="store_true", help="require every program to be caught")
    parser.add_argument("programs", nargs="+", type=Path)
    args = parser.parse_args()
    failed = False
    for path in args.programs:
        problems = check(path)
        for problem in problems:
            print(f"{path.name}: {problem}", file=sys.stderr)
        failed |= bool(problems) != args.leaky
        if args.leaky:
            print(f"{path.name}: " + ("caught" if problems else "NOT caught"))
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
