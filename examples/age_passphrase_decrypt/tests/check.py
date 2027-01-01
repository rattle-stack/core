"""Run the built age_passphrase_decrypt and compare its exit code, output and message with what is expected.

check.py PROGRAM            files of the age test suite, and files that the Python model writes
check.py PROGRAM --large    also a file with the largest work factor, which takes 1 GiB, and too little memory
check.py PROGRAM --age AGE  also files made by `age -p`, which must agree on damaged ones

A refused file must give no output at all. The model is agepass/tests/reference.py.
"""
import fcntl, hashlib, importlib.util, os, pty, resource, subprocess, sys, tempfile, termios, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[2]
spec = importlib.util.spec_from_file_location("agepass_reference", CORE / "agepass/tests/reference.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
CHUNK = 65536
MOST = 20
WRONG, NO_PASSPHRASE, FAILED, NO_MEMORY, OTHER, COSTLY, DAMAGED = range(1, 8)
MESSAGES = {
    0: b"",
    WRONG: b"The passphrase is wrong, or the file's header is damaged.\n",
    NO_PASSPHRASE: b"Descriptor 3 has to give the passphrase, on one line.\n",
    FAILED: b"A read or a write failed.\n",
    NO_MEMORY: b"There is not enough memory for the file's work factor.\n",
    OTHER: b"This is not an age file for a passphrase, or it is armored.\n",
    COSTLY: b"The file's work factor is above 2^20, the limit of this program.\n",
    DAMAGED: b"The passphrase is right, but the file is damaged or cut short.\n",
}


def wrap_key(passphrase, salt, log_n):
    """The model's, with memory for the work factors that age uses."""
    return hashlib.scrypt(passphrase, salt=b"age-encryption.org/v1/scrypt" + salt, n=2**log_n, r=8, p=1, dklen=32,
                          maxmem=2**31 - 1)


model.wrap_key = wrap_key


def run(program, passphrase, data, output=subprocess.PIPE, limit=None):
    """The exit code, the output and the message. `passphrase` goes to descriptor 3, or nothing does if it is None."""
    with tempfile.TemporaryFile() as secret, tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        command, passed = ["sh", "-c", 'exec "$0" 3<&-', program], ()
        if passphrase is not None:
            secret.write(passphrase)
            secret.seek(0)
            command = ["sh", "-c", f'exec "$0" 3<&{secret.fileno()}', program]
            passed = (secret.fileno(),)
        less = (lambda: resource.setrlimit(resource.RLIMIT_AS, (limit, limit))) if limit else None
        done = subprocess.run(command, stdin=source, stdout=output, stderr=subprocess.PIPE, pass_fds=passed,
                              preexec_fn=less, timeout=600)
        return done.returncode, done.stdout, done.stderr


def seal_payload(file_key, nonce, text):
    stream = model.hkdf(file_key, nonce, b"payload")
    pieces = [text[i:i + CHUNK] for i in range(0, len(text), CHUNK)] or [b""]
    return [model.seal_box(stream, i.to_bytes(11, "big") + bytes([i == len(pieces) - 1]), p)
            for i, p in enumerate(pieces)]


def encrypt(passphrase, log_n, text):
    """The header with the nonce, and the chunks. The key and the nonce are fixed: never encrypt anything real like this."""
    key, salt, nonce = b"never use this!!", bytes(range(16)), bytes(range(16, 32))
    return model.write_header(passphrase, key, salt, log_n) + nonce, seal_payload(key, nonce, text)


def decrypt(passphrase, data, most=MOST):
    """The exit code that the program should give, and the text."""
    verdict = model.open_header(passphrase, most, data)
    if verdict[0] != "key":
        return {"refused": WRONG, "not passphrase": OTHER, "too costly": COSTLY}[verdict[0]], b""
    nonce, rest = data[verdict[2]:][:16], data[verdict[2] + 16:]
    if len(nonce) < 16:
        return DAMAGED, b""
    stream, text, count = model.hkdf(verdict[1], nonce, b"payload"), b"", 0
    while True:
        last = len(rest) <= CHUNK + 16
        piece = model.open_box(stream, count.to_bytes(11, "big") + bytes([last]), rest[:CHUNK + 16])
        if piece is None or (piece == b"" and count > 0):
            return DAMAGED, b""
        text, rest, count = text + piece, rest[CHUNK + 16:], count + 1
        if last:
            return 0, text


def with_terminal(command, passphrase):
    """Run age, which asks for a passphrase on its terminal. Type it each time that it asks. The exit code."""
    ours, theirs = pty.openpty()

    def take_terminal():
        os.setsid()
        fcntl.ioctl(theirs, termios.TIOCSCTTY, 0)

    child = subprocess.Popen(command, stdin=theirs, stdout=theirs, stderr=theirs, preexec_fn=take_terminal)
    os.close(theirs)
    shown = b""
    while True:
        try:
            more = os.read(ours, 1024)
        except OSError:  # Linux says so when the other end is closed.
            break
        if not more:
            break
        shown += more
        if shown.rstrip().endswith(b":"):
            os.write(ours, passphrase + b"\n")
            shown = b""
    os.close(ours)
    return child.wait(timeout=600)


def age_cases(program, tool):
    """Files from `age -p`. Both programs must agree on each."""
    count = 0
    with tempfile.TemporaryDirectory() as folder:
        plain, sealed, back = (f"{folder}/{name}" for name in ("plain", "sealed", "back"))
        for size, passphrase in ((0, b"password"), (1000, "pässword with spaces".encode()), (65536, b"x"), (1_000_000, b"y" * 100)):
            text = os.urandom(size)
            Path(plain).write_bytes(text)
            if with_terminal([tool, "-p", "-o", sealed, plain], passphrase) != 0:
                raise SystemExit("age -p failed")
            whole = Path(sealed).read_bytes()
            damaged = [bytearray(whole) for _ in range(4)]
            for i, place in enumerate((40, 80, 120, len(whole) - 1)):
                damaged[i][place] ^= 1
            for data in (whole, whole[:-1], whole + b"x", *map(bytes, damaged)):
                Path(sealed).write_bytes(data)
                Path(back).unlink(missing_ok=True)
                theirs = with_terminal([tool, "-d", "-o", back, sealed], passphrase)
                code, out, _ = run(program, passphrase + b"\n", data)
                right = (code == 0) == (theirs == 0) == (data == whole)
                right = right and out == (text if code == 0 else b"")
                # Some versions of age make no file for an empty text.
                if not right or (code == 0 and (Path(back).read_bytes() if Path(back).exists() else b"") != text):
                    raise SystemExit(f"{size} bytes: age exits with {theirs} and this program with {code}")
                count += 1
            Path(sealed).unlink()
    return count


def main(program, large=False, tool=None):
    program = str(Path(program).resolve())
    count = 0

    def expect(name, passphrase, data, code, text=b"", **more):
        nonlocal count
        got = run(program, passphrase, data, **more)
        if got != (code, text, MESSAGES[code]):
            raise SystemExit(f"{name}: expected exit {code} and {len(text)} bytes, got exit {got[0]}, "
                             f"{len(got[1])} bytes and the message {got[2]!r}")
        count += 1

    files = sorted((CORE / "agepass/tests/vectors").iterdir())
    for path in files:
        fields, data = model.read_vector(path)
        passphrase = fields["passphrase"].encode()
        code, text = decrypt(passphrase, data)
        if (code == 0) != (fields["expect"] == "success"):
            raise SystemExit(f"{path.name}: the model says {code}")
        if code == 0 and hashlib.sha256(text).hexdigest() != fields["payload"]:
            raise SystemExit(f"{path.name}: the model gives another text")
        expect(path.name, passphrase + b"\n", data, code, text)
    _, data = model.read_vector(CORE / "age/tests/vectors/x25519")
    expect("a file for a recipient", b"password", data, OTHER)

    text = b"".join(hashlib.sha256(bytes([i % 256, i // 256])).digest() for i in range(6300))
    for size in (0, 1, 65535, 65536, 65537, 131072, 200000):
        head, boxes = encrypt(b"password", 10, text[:size])
        whole = head + b"".join(boxes)
        assert decrypt(b"password", whole) == (0, text[:size])
        expect(f"{size} bytes", b"password\n", whole, 0, text[:size])
        expect(f"{size} bytes and one more", b"password\n", whole + b"x", DAMAGED)
        expect(f"{size} bytes, one lost", b"password\n", whole[:-1], DAMAGED)
        expect(f"{size} bytes, another passphrase", b"Password\n", whole, WRONG)
        if len(boxes) > 1:
            expect(f"{size} bytes, the last chunk lost", b"password", head + b"".join(boxes[:-1]), DAMAGED)
            swapped = head + b"".join([boxes[1], boxes[0], *boxes[2:]])
            expect(f"{size} bytes, two chunks swapped", b"password", swapped, DAMAGED)
            expect(f"{size} bytes, the first chunk twice", b"password", head + boxes[0] + b"".join(boxes), DAMAGED)

    head, boxes = encrypt(b"password", 10, b"hello\n")
    whole = head + boxes[0]
    for i in range(len(whole)):
        # One wrong bit at every place.
        data = whole[:i] + bytes([whole[i] ^ 1]) + whole[i + 1:]
        code, out = decrypt(b"password", data)
        if code == 0:
            raise SystemExit(f"bit 0 of byte {i}: the model accepts it")
        expect(f"bit 0 of byte {i}", b"password", data, code)
    for size in (0, 1, 32, len(head) - 17, len(head) - 16, len(head) - 1, len(head), len(whole) - 1):
        expect(f"only {size} bytes", b"password", whole[:size], decrypt(b"password", whole[:size])[0])

    for name, passphrase in (("letters outside ASCII", "pässword".encode()), ("bytes that are no text", bytes(range(14, 256))),
                             ("spaces at both ends", b" a b \t"), ("1000 bytes", b"x" * 1000)):
        head, boxes = encrypt(passphrase, 4, b"hello\n")
        expect(name, passphrase, head + boxes[0], 0, b"hello\n")
        expect(name + ", with a newline", passphrase + b"\n", head + boxes[0], 0, b"hello\n")
    for name, passphrase in (
        ("an empty passphrase file", b""),
        ("only a newline", b"\n"),
        ("two newlines", b"password\n\n"),
        ("two lines", b"password\nmore\n"),
        ("CRLF", b"password\r\n"),
        ("a newline first", b"\npassword"),
    ):
        expect(name, passphrase, whole, NO_PASSPHRASE)
    expect("no passphrase file", None, whole, FAILED)

    for log_n in (1, 18):
        head, boxes = encrypt(b"password", log_n, b"hello\n")
        expect(f"work factor 2^{log_n}", b"password\n", head + boxes[0], 0, b"hello\n")
    for log_n in (b"21", b"22", b"63", b"64", b"1000", b"4294967314", b"18446744073709551634"):
        start = time.monotonic()
        expect(f"work factor 2^{log_n.decode()}", b"password", whole.replace(b" 10\n", b" " + log_n + b"\n", 1), COSTLY)
        if time.monotonic() - start > 5:
            raise SystemExit(f"work factor 2^{log_n.decode()}: refused only after 5 seconds")
    if large:
        head, boxes = encrypt(b"password", MOST, b"hello\n")
        expect(f"work factor 2^{MOST}", b"password\n", head + boxes[0], 0, b"hello\n")
        expect(f"work factor 2^{MOST} in 512 MiB", b"password\n", head + boxes[0], NO_MEMORY, limit=2**29)
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as full:
            code, _, said = run(program, b"password", whole, full)
            if (code, said) != (FAILED, MESSAGES[FAILED]):
                raise SystemExit(f"a full disk: expected exit {FAILED}, got {code}")
        count += 1
    if tool:
        count += age_cases(program, tool)
    print(f"age_passphrase_decrypt gave the right answer in all {count} runs, {len(files)} of them on files of the age test suite.")


if __name__ == "__main__":
    arguments = sys.argv[1:]
    program, options = arguments[:1], arguments[1:]
    large = "--large" in options
    if large:
        options.remove("--large")
    if program and not options:
        main(program[0], large)
    elif program and len(options) == 2 and options[0] == "--age":
        main(program[0], large, options[1])
    else:
        raise SystemExit(__doc__)
