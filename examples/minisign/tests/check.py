"""Run the built minisign_verify on real files and compare its exit code and output with what is expected.

check.py PROGRAM                      cases signed here with test keys, and Zig's published signature file
check.py PROGRAM --zig FILE           also the download that Zig's signature file is for
check.py PROGRAM --minisign MINISIGN  also files signed by the minisign program, whose verdict must agree

The proof covers every input. This covers what the proof takes as given: the compiler's output on a real
Linux, and that the definition is the format that people use.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

CORE = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(CORE / "minisig/tests"))
spec = importlib.util.spec_from_file_location("minisig_reference", CORE / "minisig/tests/reference.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)

count = 0


def run(program, arguments, file):
    done = subprocess.run([program, *arguments], stdin=file, capture_output=True, timeout=120)
    return done.returncode, done.stdout


def expect(what, got, code, output=b""):
    global count
    count += 1
    if got != (code, output):
        raise SystemExit(f"{what}: expected exit {code} with {output!r}, got exit {got[0]} with {got[1]!r}")


def flipped(source, target, place):
    """A copy of a file with one bit changed."""
    data = bytearray(source.read_bytes())
    data[place] ^= 1
    target.write_bytes(data)
    return target


def on_file(program, key, signature, path):
    with open(path, "rb") as file:
        return run(program, [key, signature], file)


def own_cases(program, folder):
    key = model.key_text(model.TEST_SEED, model.TEST_ID)
    other = model.key_text(model.OTHER_SEED, model.OTHER_ID)
    path = folder / "file"
    # Around BLAKE2b's block of 128 bytes and the program's buffer of 65536.
    for size in (0, 1, 127, 128, 129, 65535, 65536, 65537, 300000):
        data = bytes(i * 31 % 251 for i in range(size))
        path.write_bytes(data)
        signature = model.signature_text(model.TEST_SEED, model.TEST_ID, data, b"size %d" % size)
        expect(f"{size} bytes", on_file(program, key, signature, path), 0, b"size %d\n" % size)
        expect(f"{size} bytes, other key", on_file(program, other, signature, path), 1)
        if size:
            for place in (0, size // 2, size - 1):
                changed = flipped(path, folder / "changed", place)
                expect(f"{size} bytes, bit changed at {place}", on_file(program, key, signature, changed), 1)
        path.write_bytes(data + b"\0")
        expect(f"{size} bytes, one more", on_file(program, key, signature, path), 1)

    data = b"a file\n"
    path.write_bytes(data)
    signature = model.signature_text(model.TEST_SEED, model.TEST_ID, data, b"version 1")
    expect("changed comment", on_file(program, key, signature.replace(b"version 1", b"version 2"), path), 1)
    legacy = model.signature_text(model.TEST_SEED, model.TEST_ID, data, b"version 1", algorithm=b"Ed")
    expect("legacy algorithm", on_file(program, key, legacy, path), 1)
    expect("not a signature file", on_file(program, key, b"hello", path), 2)
    expect("not a key", on_file(program, b"hello", signature, path), 2)
    for arguments in ([], [key], [key, signature, b"more"]):
        with open(path, "rb") as file:
            expect(f"{len(arguments)} arguments", run(program, arguments, file), 2)

    # A pipe gives the input in uneven pieces.
    data = bytes(i % 253 for i in range(200000))
    signature = model.signature_text(model.TEST_SEED, model.TEST_ID, data, b"piped")
    feeder = "import sys, time\nd = bytes(i % 253 for i in range(200000)); at = 0\n" \
             "for n in (1, 126, 2, 70000, 5, 129866):\n" \
             "    sys.stdout.buffer.write(d[at:at + n]); sys.stdout.buffer.flush(); at += n; time.sleep(0.02)\n"
    with subprocess.Popen([sys.executable, "-c", feeder], stdout=subprocess.PIPE) as feed:
        expect("a slow pipe", run(program, [key, signature], feed.stdout), 0, b"piped\n")
    # Linux fails every write to this device, and every read of a folder.
    path.write_bytes(b"a file\n")
    text = model.signature_text(model.TEST_SEED, model.TEST_ID, b"a file\n", b"x")
    with open(path, "rb") as file, open("/dev/full", "wb") as full:
        done = subprocess.run([program, key, text], stdin=file, stdout=full, timeout=60)
    expect("a full device", (done.returncode, b""), 2)
    place = os.open(folder, os.O_RDONLY)
    expect("a folder", run(program, [key, text], place), 2)
    os.close(place)


def zig_cases(program, folder, path):
    comment = model.ZIG.split(b"\n")[2].removeprefix(b"trusted comment: ")
    start = time.perf_counter()
    expect("Zig's download", on_file(program, model.ZIG_KEY, model.ZIG, path), 0, comment + b"\n")
    took = time.perf_counter() - start
    size = path.stat().st_size
    for place in (0, size // 2, size - 1):
        changed = flipped(path, folder / "changed", place)
        expect(f"Zig's download, bit changed at {place}", on_file(program, model.ZIG_KEY, model.ZIG, changed), 1)
    renamed = model.ZIG.replace(b"file:zig-0.17.1", b"file:zig-0.17.2")
    if renamed == model.ZIG:
        raise SystemExit("Zig's trusted comment does not name the file")
    expect("Zig's download, renamed in the comment", on_file(program, model.ZIG_KEY, renamed, path), 1)
    print(f"Zig's download: {size} bytes in {took:.2f} s, {size / took / 1e6:.0f} MB/s. {comment.decode()}")


def minisign_cases(program, folder, minisign):
    def tool(*arguments):
        return subprocess.run([minisign, *arguments], capture_output=True, stdin=subprocess.DEVNULL, timeout=60)

    for number in range(3):
        public, secret = folder / f"{number}.pub", folder / f"{number}.key"
        made = tool("-G", "-W", "-p", str(public), "-s", str(secret))
        if made.returncode:
            raise SystemExit(f"minisign could not make a key: {made.stderr.decode()}")
        key = public.read_bytes().split(b"\n")[1]
        for size in (0, 1000, 200001):
            path = folder / f"{number}-{size}"
            path.write_bytes(bytes((i * i + number) % 256 for i in range(size)))
            if tool("-S", "-s", str(secret), "-m", str(path), "-t", f"key {number} size {size}").returncode:
                raise SystemExit("minisign could not sign")
            signature = Path(f"{path}.minisig").read_bytes()
            files = [(path, 0)] + ([(flipped(path, folder / f"{path.name}-changed", size // 3), 1)] if size else [])
            for file, code in files:
                theirs = tool("-V", "-P", key.decode(), "-m", str(file), "-x", f"{path}.minisig").returncode
                if (theirs == 0) != (code == 0):
                    raise SystemExit(f"minisign itself answers {theirs} for {file.name}")
                expect(f"minisign's {file.name}", on_file(program, key, signature, file), code,
                       b"key %d size %d\n" % (number, size) if code == 0 else b"")


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("program", type=Path)
    cli.add_argument("--zig", type=Path)
    cli.add_argument("--minisign")
    options = cli.parse_args()
    program = str(options.program.resolve())
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        own_cases(program, folder)
        if options.zig:
            zig_cases(program, folder, options.zig)
        if options.minisign:
            minisign_cases(program, folder, options.minisign)
    print(f"minisign_verify gave the expected exit code and output in {count} runs.")


if __name__ == "__main__":
    main()
