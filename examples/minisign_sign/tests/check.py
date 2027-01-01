"""Run the built minisign_sign and compare the files that it writes with what is expected.

check.py PROGRAM                      every file must be the one that the Python model makes
check.py PROGRAM --minisign MINISIGN  also the one that the minisign program makes, for keys of its own,
                                      and minisign must accept it
check.py PROGRAM --verify VERIFY      also accepted by the built minisign_verify
check.py PROGRAM --large              also keys with a password at minisign's usual cost, which take 1 GiB,
                                      and too little memory for one. With --minisign, also a key that it makes.
                                      Needs Linux

Ed25519 has no random choice in it, so there is one right file for each key, comment and input. A refusal
must give no output at all, and the message of its exit code.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time

CORE = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("minisig_reference", CORE / "minisig/tests/reference.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)

USUAL = b"signature from minisign secret key"
NOT_SIGNED, FAILED, NO_PASSWORD, WRONG, COSTLY, NO_MEMORY = range(1, 7)
MESSAGES = {
    0: b"",
    NOT_SIGNED: b"This trusted comment cannot be signed: it is too long or has a control character.\n",
    FAILED: b"The arguments or the key file are wrong, or a read or a write failed.\n",
    NO_PASSWORD: b"The key has a password. Descriptor 4 has to give it, on one line.\n",
    WRONG: b"The password is wrong, or the key file is damaged.\n",
    COSTLY: b"The cost of the key's password is above 2^20, the limit of this program.\n",
    NO_MEMORY: b"There is not enough memory for the key's password. Most keys need 1 GiB.\n",
}
MOST = 2**20
secret_text = model.secret_text
count = 0


def run(program, arguments, key, file, out=None, password=None, limit=None):
    """Exit code, output and message, with the key file on descriptor 3 and the password file on descriptor 4.
    None for one of them means that it is not open. `limit` is for the program's memory, in bytes."""
    with tempfile.TemporaryFile() as held, tempfile.TemporaryFile() as secret:
        for target, content in ((held, key), (secret, password)):
            target.write(content or b"")
            target.seek(0)
        numbers = held.fileno(), secret.fileno()

        def place():
            # Out of the way first, since one of the two may have the number that the other needs.
            high = [fcntl.fcntl(number, fcntl.F_DUPFD_CLOEXEC, 10) for number in numbers]
            for wanted, number, content in zip((3, 4), high, (key, password)):
                if content is not None:
                    os.dup2(number, wanted)
                    continue
                try:
                    os.close(wanted)
                except OSError:
                    pass
            if limit:
                resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

        done = subprocess.run([program, *arguments], stdin=file, stdout=out or subprocess.PIPE,
                              stderr=subprocess.PIPE, preexec_fn=place, close_fds=False, timeout=600)
    return done.returncode, done.stdout or b"", done.stderr


def expect(what, got, code, output=b""):
    global count
    count += 1
    if got != (code, output, MESSAGES[code]):
        raise SystemExit(f"{what}: expected exit {code} with {output!r}, got exit {got[0]} with {got[1]!r} "
                         f"and the message {got[2]!r}")


def signed(program, arguments, key, path, **more):
    with open(path, "rb") as file:
        return run(program, arguments, key, file, **more)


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
            expect(f"{size} bytes, minisign_verify", (done.returncode, done.stdout, done.stderr), 0, comment + b"\n")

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
        ("a password and a memlimit of 0", secret_text(seed, name, head=b"EdScB2")),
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


def password_cases(program, folder):
    """Keys with a password, as the model makes them. They are cheap, unlike those that minisign makes."""
    path, data, password = folder / "file", b"a file\n", model.PASSWORD
    path.write_bytes(data)
    small = (32768, 16384)
    good = model.protected_text(password, *small)
    right = model.signature_text(model.TEST_SEED, model.TEST_ID, data, b"c", untrusted=USUAL)

    def check(what, key, given, code):
        expect(what, signed(program, [b"c"], key, path, password=given), code, right if code == 0 else b"")

    for what, secret in (("letters", password), ("UTF-8", "p\u00e4ssword".encode()), ("spaces at both ends", b" a b \t"),
                         ("one byte", b"x"), ("1000 bytes", b"x" * 1000),
                         ("every byte but the two line ends", bytes(c for c in range(256) if c not in (10, 13)))):
        key = model.protected_text(secret, *small)
        check(f"a password of {what}", key, secret + b"\n", 0)
        check(f"a password of {what}, without a newline", key, secret, 0)
        check(f"a password of {what}, and one byte more", key, secret + b"x\n", WRONG)
    for what, given in (("no file", None), ("an empty file", b""), ("only a newline", b"\n"), ("two lines", b"a\nb\n"),
                        ("two newlines", password + b"\n\n"), ("CRLF", password + b"\r\n"),
                        ("a newline first", b"\n" + password)):
        check(f"for the password, {what}", good, given, NO_PASSWORD)
    plain = secret_text(model.TEST_SEED, model.TEST_ID)
    check("a password for a key that has none", plain, b"two\nlines\n", 0)
    for limits in ((0, 1048576), (32768, 2**30), (1, 1024), (50000, 50001), (32799, 3000000)):
        check(f"the limits {limits}", model.protected_text(password, *limits), password, 0)

    # One wrong bit at every place. The model says what each one means.
    first, line = good[:-1].split(b"\n")
    body = model.base64.b64decode(line)
    codes = {"Opened": 0, "Damaged": FAILED, "WrongPassword": WRONG, "TooExpensive": COSTLY}
    for place in range(len(body)):
        changed = body[:place] + bytes([body[place] ^ 1]) + body[place + 1:]
        text = first + b"\n" + model.base64.b64encode(changed) + b"\n"
        answer = model.unlock(text, password, MOST, model.ANY)[0]
        check(f"bit 0 of byte {place} of the key", text, password, codes[answer])
    other = model.ed25519.public_key(model.OTHER_SEED)
    check("the public key of another, with a password", model.protected_text(password, *small, point=other), password,
          FAILED)
    for limits in ((2**26, 2**31), (2**64 - 1, 2**64 - 1), (2**26, 1024), (2**64 - 1, 1024)):
        start = time.monotonic()
        check(f"the limits {limits}", model.protected_text(password, *small, written=limits), password, COSTLY)
        if time.monotonic() - start > 5:
            raise SystemExit(f"the limits {limits}: refused only after 5 seconds")


def large_cases(program, folder, minisign):
    """The cost that minisign gives its keys."""
    path, data = folder / "file", b"a file\n"
    path.write_bytes(data)
    key, password = model.GO_SECRET, model.GO_PASSWORD
    answer, _, inside = model.unlock(key, password, MOST, model.ANY)
    if answer != "Opened":
        raise SystemExit("the model does not open the published key")
    right = model.signature_text(inside[1], inside[0], data, b"c", untrusted=USUAL)
    expect("the published key", signed(program, [b"c"], key, path, password=password + b"\n"), 0, right)
    expect("the published key, another password", signed(program, [b"c"], key, path, password=b"another"), WRONG)
    expect("the published key in 512 MiB", signed(program, [b"c"], key, path, password=password, limit=2**29),
           NO_MEMORY)
    if not minisign:
        return
    public, secret = folder / "protected.pub", folder / "protected.key"
    made = subprocess.run([minisign, "-G", "-p", str(public), "-s", str(secret)], input=b"a password\n" * 2,
                          capture_output=True, timeout=600)
    if made.returncode:
        raise SystemExit("minisign could not make a key with a password")
    code, text, said = signed(program, [b"c"], secret.read_bytes(), path, password=b"a password\n")
    Path(f"{path}.minisig").write_bytes(text)
    expect("minisign's key with a password", (code, text, said), 0, text)
    done = subprocess.run([minisign, "-V", "-p", str(public), "-m", str(path)], capture_output=True, timeout=60)
    if done.returncode:
        raise SystemExit("minisign refuses the signature that its key with a password made")
    expect("minisign's key, another password", signed(program, [b"c"], secret.read_bytes(), path, password=b"b"), WRONG)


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
    cli.add_argument("--large", action="store_true")
    options = cli.parse_args()
    program = str(options.program.resolve())
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        own_cases(program, folder, options.verify and str(options.verify.resolve()))
        password_cases(program, folder)
        if options.large:
            large_cases(program, folder, options.minisign)
        if options.minisign:
            minisign_cases(program, folder, options.minisign)
    print(f"minisign_sign did the right thing in all {count} runs.")


if __name__ == "__main__":
    main()
