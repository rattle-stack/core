"""Run the built minisign_sign and compare the files that it writes with what is expected.

check.py PROGRAM                      every file must be the one that the Python model makes
check.py PROGRAM --minisign MINISIGN  also the one that the minisign program makes, for keys of its own,
                                      and minisign must accept it
check.py PROGRAM --verify VERIFY      also accepted by the built minisign_verify

Ed25519 has no random choice in it, so there is one right file for each key, comment and input. A refusal
must give no output at all.
"""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

CORE = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("minisig_reference", CORE / "minisig/tests/reference.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)

USUAL = b"signature from minisign secret key"
secret_text = model.secret_text
count = 0


def run(program, arguments, key, file, out=None):
    """Exit code and output, with the key file on descriptor 3. None for a key means that it is not open."""
    with tempfile.TemporaryFile() as held:
        if key is not None:
            held.write(key)
            held.seek(0)
        number = held.fileno()

        def place():
            if key is None:
                try:
                    os.close(3)
                except OSError:
                    pass
            else:
                os.dup2(number, 3)

        done = subprocess.run([program, *arguments], stdin=file, stdout=out or subprocess.PIPE,
                              stderr=subprocess.DEVNULL, preexec_fn=place, close_fds=False, timeout=120)
    return done.returncode, done.stdout or b""


def expect(what, got, code, output=b""):
    global count
    count += 1
    if got != (code, output):
        raise SystemExit(f"{what}: expected exit {code} with {output!r}, got exit {got[0]} with {got[1]!r}")


def signed(program, arguments, key, path):
    with open(path, "rb") as file:
        return run(program, arguments, key, file)


def own_cases(program, folder, verify):
    key = secret_text(model.TEST_SEED, model.TEST_ID)
    path = folder / "file"

    def right(data, comment):
        return model.signature_text(model.TEST_SEED, model.TEST_ID, data, comment, untrusted=USUAL)

    # Around BLAKE2b's block of 128 bytes and the program's buffer of 65536.
    for size in (0, 1, 127, 128, 129, 65535, 65536, 65537, 300000):
        data = bytes(i * 31 % 251 for i in range(size))
        path.write_bytes(data)
        comment = b"size %d" % size
        expect(f"{size} bytes", signed(program, [comment], key, path), 0, right(data, comment))
        if verify:
            with open(path, "rb") as file:
                done = subprocess.run([verify, model.key_text(model.TEST_SEED, model.TEST_ID), right(data, comment)],
                                      stdin=file, capture_output=True, timeout=120)
            expect(f"{size} bytes, minisign_verify", (done.returncode, done.stdout), 0, comment + b"\n")

    data = b"a file\n"
    path.write_bytes(data)
    for name, comment in (("an empty comment", b""), ("a tab", b"one\ttwo"), ("UTF-8", "caf\u00e9".encode()),
                          ("8192 bytes", b"x" * 8192)):
        expect(name, signed(program, [comment], key, path), 0, right(data, comment))
    for name, comment in (("a newline", b"one\ntwo"), ("a newline at the end", b"one\n"), ("an escape", b"\x1b[2J"),
                          ("DEL", b"\x7f"), ("8193 bytes", b"x" * 8193)):
        expect(f"a comment with {name}", signed(program, [comment], key, path), 1)
    for arguments in ([], [b"one", b"two"]):
        expect(f"{len(arguments)} arguments", signed(program, arguments, key, path), 2)

    seed, name = model.TEST_SEED, model.TEST_ID
    line = key.split(b"\n")[1]
    for what, text in (
        ("no newline at the end", key[:-1]),
        ("another first line", b"hello\n" + line + b"\n"),
        ("an empty first line", b"\n" + line + b"\n"),
        ("bytes in the salt", secret_text(seed, name, unused=bytes(range(48)))),
    ):
        expect(f"a key file with {what}", signed(program, [b"c"], text, path), 0, right(data, b"c"))
    for what, text in (
        ("nothing in it", b""),
        ("no first line", line + b"\n"),
        ("a third line", key + b"\n"),
        ("CRLF", key.replace(b"\n", b"\r\n")),
        ("a password", secret_text(seed, name, head=b"EdScB2")),
        ("another algorithm", secret_text(seed, name, head=b"SL\0\0B2")),
        ("the public key of another", secret_text(seed, name, point=model.ed25519.public_key(model.OTHER_SEED))),
        ("a character lost", key[:-2] + b"\n"),
        ("a public key in it", b"untrusted comment: x\n" + model.key_text(seed, name) + b"\n"),
    ):
        expect(f"a key file with {what}", signed(program, [b"c"], text, path), 2)
    expect("no key file", signed(program, [b"c"], None, path), 2)
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as full, open(path, "rb") as file:
            expect("a full device", run(program, [b"c"], key, file, full), 2)
    place = os.open(folder, os.O_RDONLY)
    expect("a folder", run(program, [b"c"], key, place), 2)
    os.close(place)


def minisign_cases(program, folder, minisign):
    def tool(*arguments):
        return subprocess.run([minisign, *arguments], capture_output=True, stdin=subprocess.DEVNULL, timeout=60)

    for number in range(3):
        public, secret = folder / f"{number}.pub", folder / f"{number}.key"
        if tool("-G", "-W", "-p", str(public), "-s", str(secret)).returncode:
            raise SystemExit("minisign could not make a key")
        for size in (0, 1000, 200001):
            path = folder / f"{number}-{size}"
            path.write_bytes(hashlib.shake_128(b"%d" % number).digest(size))
            comment = f"key {number} size {size}"
            if tool("-S", "-s", str(secret), "-m", str(path), "-t", comment).returncode:
                raise SystemExit("minisign could not sign")
            theirs = Path(f"{path}.minisig")
            ours = signed(program, [comment.encode()], secret.read_bytes(), path)
            expect(f"minisign's {path.name}", ours, 0, theirs.read_bytes())
            theirs.write_bytes(ours[1])
            if tool("-V", "-p", str(public), "-m", str(path)).returncode:
                raise SystemExit(f"minisign refuses the signature of {path.name}")


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument("program", type=Path)
    cli.add_argument("--minisign")
    cli.add_argument("--verify", type=Path)
    options = cli.parse_args()
    program = str(options.program.resolve())
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        own_cases(program, folder, options.verify and str(options.verify.resolve()))
        if options.minisign:
            minisign_cases(program, folder, options.minisign)
    print(f"minisign_sign did the right thing in all {count} runs.")


if __name__ == "__main__":
    main()
