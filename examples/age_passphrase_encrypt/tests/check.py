"""Run the built age_passphrase_encrypt, and decrypt what it writes.

check.py PROGRAM                    decrypt with the Python model in agepass/tests/reference.py
check.py PROGRAM --decrypt DECRYPT  also with the built age_passphrase_decrypt
check.py PROGRAM --age AGE          also with the age program

A run that fails must give no output at all. Each run takes 256 MiB.
"""
import importlib.util, os, subprocess, sys, tempfile
from pathlib import Path

CORE = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("decrypt_check", CORE / "examples/age_passphrase_decrypt/tests/check.py")
other = importlib.util.module_from_spec(spec)
spec.loader.exec_module(other)
model, run = other.model, other.run
NO_PASSPHRASE, FAILED = 2, 3
MESSAGES = {
    0: b"",
    NO_PASSPHRASE: b"Descriptor 3 has to give the passphrase, on one line.\n",
    FAILED: b"A read or a write failed.\n",
}


def main(program, opener=None, tool=None):
    program = str(Path(program).resolve())
    count, seen = 0, set()
    stream = os.urandom(200_000)

    def sealed(name, typed, passphrase, text):
        """Encrypt, and check the file with everything there is."""
        nonlocal count
        code, out, said = run(program, typed, text)
        chunks = max(1, (len(text) + other.CHUNK - 1) // other.CHUNK)
        if (code, said) != (0, b"") or len(out) != 150 + 16 + len(text) + 16 * chunks:
            raise SystemExit(f"{name}: exit {code}, {len(out)} bytes and the message {said!r}")
        verdict = model.open_header(passphrase, 18, out)
        if verdict[0] != "key" or verdict[2] != 150:
            raise SystemExit(f"{name}: the model says {verdict[0]}")
        # The file is the only one for its salt, file key and nonce.
        salt, nonce = model.unpadded(out.split(b" ")[2]), out[150:166]
        expected = model.write_header(passphrase, verdict[1], salt, 18) + nonce
        if out != expected + b"".join(other.seal_payload(verdict[1], nonce, text)):
            raise SystemExit(f"{name}: the model writes another file")
        seen.update((salt, verdict[1], nonce))
        count += 1
        if opener and run(opener, typed, out) != (0, text, b""):
            raise SystemExit(f"{name}: age_passphrase_decrypt does not get the text back")
        if tool:
            with tempfile.TemporaryDirectory() as folder:
                Path(f"{folder}/sealed").write_bytes(out)
                code = other.with_terminal([tool, "-d", "-o", f"{folder}/back", f"{folder}/sealed"], passphrase)
                # Some versions of age make no file for an empty text.
                back = Path(f"{folder}/back")
                if code != 0 or (back.read_bytes() if back.exists() else b"") != text:
                    raise SystemExit(f"{name}: age exits with {code}, or gives another text")

    for size in (0, 1, 15, 16, 17, 1000, 65535, 65536, 65537, 131072, 131073, 200_000):
        sealed(f"{size} bytes", b"password\n", b"password", stream[:size])
    for name, passphrase in (("no newline", b"password"), ("letters outside ASCII", "pässword".encode()),
                             ("spaces at both ends", b" a b "), ("1000 bytes", b"x" * 1000)):
        sealed(name, passphrase, passphrase, b"hello\n")
    if len(seen) != 3 * count:
        raise SystemExit("a salt, a file key or a nonce came twice")

    for name, passphrase, code in (
        ("an empty passphrase file", b"", NO_PASSPHRASE),
        ("only a newline", b"\n", NO_PASSPHRASE),
        ("two newlines", b"password\n\n", NO_PASSPHRASE),
        ("two lines", b"password\nmore\n", NO_PASSPHRASE),
        ("CRLF", b"password\r\n", NO_PASSPHRASE),
        ("no passphrase file", None, FAILED),
    ):
        got = run(program, passphrase, b"hello\n")
        if got != (code, b"", MESSAGES[code]):
            raise SystemExit(f"{name}: expected exit {code} and no output, got {got}")
        count += 1
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as full:
            code, _, said = run(program, b"password", b"hello\n", full)
            if (code, said) != (FAILED, MESSAGES[FAILED]):
                raise SystemExit(f"a full disk: expected exit {FAILED}, got {code}")
        count += 1
    print(f"age_passphrase_encrypt did the right thing in all {count} runs.")


if __name__ == "__main__":
    arguments = sys.argv[1:]
    options = dict(zip(arguments[1::2], arguments[2::2]))
    if len(arguments) % 2 == 0 or not set(options) <= {"--decrypt", "--age"}:
        raise SystemExit(__doc__)
    opener = options.get("--decrypt")
    main(arguments[0], opener and str(Path(opener).resolve()), options.get("--age"))
