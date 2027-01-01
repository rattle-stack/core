"""Run the built age_encrypt, and decrypt what it writes.

check.py PROGRAM            decrypt with the Python model in age/tests/reference.py
check.py PROGRAM --age AGE  also with the age program, for keys of its own (needs AGE-keygen)

A refused recipient must give no output at all.
"""
import importlib.util, os, subprocess, sys, tempfile
from pathlib import Path

CORE = Path(__file__).resolve().parents[3]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, CORE / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


age = load("age_reference", "age/tests/reference.py")
run = load("age_decrypt_check", "examples/age/tests/check.py").run
BASE = bytes([9]) + bytes(31)
DIGITS = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def bech32(name, data, constant=1):
    """BIP 173, written apart from the reader that the model has."""
    number = int.from_bytes(data, "big") << 4
    values = [number >> 5 * i & 31 for i in reversed(range(52))]

    def polymod(items):
        check = 1
        for v in items:
            top, check = check >> 25, (check & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                check ^= g if top >> i & 1 else 0
        return check

    start = [c >> 5 for c in name] + [0] + [c & 31 for c in name]
    end = polymod(start + values + [0] * 6) ^ constant
    return name + b"1" + bytes(DIGITS[v] for v in values + [end >> 5 * (5 - i) & 31 for i in range(6)])


def main(program, tool=None):
    program = str(Path(program).resolve())
    count, seen = 0, set()
    secret = bytes(range(1, 33))
    share = age.x25519(secret, BASE)
    to = bech32(b"age", share)
    stream = os.urandom(200_000)

    def refused(name, recipient, code):
        nonlocal count
        got = run(program, recipient, b"hello\n")
        if got != (code, b""):
            raise SystemExit(f"{name}: expected exit {code} and no output, got exit {got[0]} and {len(got[1])} bytes")
        count += 1

    for size in (0, 1, 15, 16, 17, 1000, 65535, 65536, 65537, 131072, 131073, 200_000):
        text = stream[:size]
        code, out = run(program, to + b"\n", text)
        chunks = max(1, (size + age.CHUNK - 1) // age.CHUNK)
        if code != 0 or len(out) != 168 + 16 + size + 16 * chunks:
            raise SystemExit(f"{size} bytes: exit {code} and {len(out)} bytes")
        if age.decrypt(secret, out) != ("success", text):
            raise SystemExit(f"{size} bytes: the model does not get the text back")
        seen |= {out[32:75], out[168:184]}
        count += 1
    if len(seen) != 24:
        raise SystemExit("an ephemeral share or a nonce came twice")

    for name, recipient in (
        ("no newline", to),
        ("a comment first", b"# my key\n" + to + b"\n"),
    ):
        code, out = run(program, recipient, b"hello\n")
        if code != 0 or age.decrypt(secret, out) != ("success", b"hello\n"):
            raise SystemExit(f"{name}: exit {code}")
        count += 1
    for i in range(4, len(to)):
        wrong = DIGITS[(DIGITS.index(to[i:i + 1]) + 1) % 32:][:1]
        refused(f"character {i} changed", to[:i] + wrong + to[i + 1:], 2)
    for name, recipient in (
        ("upper case", to.upper()),
        ("mixed case", to[:-1] + to[-1:].upper() if to[-1:].isalpha() else b"A" + to[1:]),
        ("an identity", bech32(b"age-secret-key-", secret).upper()),
        ("another prefix", bech32(b"agf", share)),
        ("the checksum of Bech32m", bech32(b"age", share, 0x2BC830A3)),
        ("two newlines", to + b"\n\n"),
        ("two recipients", to + b"\n" + to + b"\n"),
        ("CRLF", to + b"\r\n"),
        ("one character lost", to[:-1]),
        ("only a comment", b"# nothing\n"),
        ("an empty recipient file", b""),
        ("no recipient file", None),
    ):
        refused(name, recipient, 2)
    # Points of small order, for which the shared secret is zero.
    for name, point in (("the point 0", bytes(32)), ("the point 1", bytes([1]) + bytes(31)),
                        ("p - 1", (2**255 - 20).to_bytes(32, "little")), ("p", (2**255 - 19).to_bytes(32, "little"))):
        refused(name, bech32(b"age", point), 1)
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as full:
            if run(program, to, b"hello\n", full)[0] != 2:
                raise SystemExit("a full disk: expected exit 2")
        count += 1

    if tool:
        with tempfile.TemporaryDirectory() as folder:
            for i, size in enumerate((0, 1, 1000, 65535, 65536, 65537, 131072, 1_000_000)):
                path, text = f"{folder}/{i}", os.urandom(size)
                subprocess.run([tool + "-keygen", "-o", path], check=True, capture_output=True)
                recipient = subprocess.run([tool + "-keygen", "-y", path], check=True, capture_output=True).stdout
                code, out = run(program, recipient, text)
                opened = subprocess.run([tool, "-d", "-i", path], input=out, capture_output=True)
                if code != 0 or opened.returncode != 0 or opened.stdout != text:
                    raise SystemExit(f"{size} bytes: exit {code}, and age says {opened.stderr!r}")
                count += 1
    print(f"age_encrypt did the right thing in all {count} runs.")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        main(sys.argv[1])
    elif len(sys.argv) == 4 and sys.argv[2] == "--age":
        main(sys.argv[1], sys.argv[3])
    else:
        raise SystemExit(__doc__)
