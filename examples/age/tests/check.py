"""Run the built age_decrypt on real files and compare its exit code and output with what is expected.

check.py PROGRAM            the files below
check.py PROGRAM --age AGE  also files made by the age program, which must agree on damaged ones (needs AGE-keygen)

The files are those of the age test suite in age/tests/vectors and in vectors/ here, and files that this
script encrypts. A refused file must give no output at all.
"""
import base64, hashlib, hmac, importlib.util, os, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORE = HERE.parents[2]
spec = importlib.util.spec_from_file_location("age_reference", CORE / "age/tests/reference.py")
age = importlib.util.module_from_spec(spec)
spec.loader.exec_module(age)
BASE = bytes([9]) + bytes(31)


def run(program, key, data, output=subprocess.PIPE):
    """The exit code and the output. `key` goes to descriptor 3, or nothing does if it is None."""
    with tempfile.TemporaryFile() as keys, tempfile.TemporaryFile() as source:
        source.write(data)
        source.seek(0)
        command = ["sh", "-c", 'exec "$0" 3<&-', program]
        passed = ()
        if key is not None:
            keys.write(key)
            keys.seek(0)
            command = ["sh", "-c", f'exec "$0" 3<&{keys.fileno()}', program]
            passed = (keys.fileno(),)
        done = subprocess.run(command, stdin=source, stdout=output, stderr=subprocess.PIPE, pass_fds=passed, timeout=100)
        return done.returncode, done.stdout


def poly1305(key, data):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    total = 0
    for i in range(0, len(data), 16):
        total = (total + int.from_bytes(data[i:i + 16] + b"\x01", "little")) * r % (2**130 - 5)
    return ((total + int.from_bytes(key[16:], "little")) % 2**128).to_bytes(16, "little")


def seal(key, nonce, text):
    stream = b"".join(age.chacha(key, 1 + i, nonce) for i in range((len(text) + 63) // 64))
    sent = bytes(a ^ b for a, b in zip(text, stream))
    body = sent + bytes(-len(sent) % 16) + bytes(8) + len(sent).to_bytes(8, "little")
    return sent + poly1305(age.chacha(key, 0, nonce)[:32], body)


def encrypt(secret, text, chunks=None):
    """An age file with a fixed file key, share and nonce. Never encrypt anything real like this."""
    plain = lambda data: base64.b64encode(data).rstrip(b"=")
    key, share_secret, salt = b"never use this!!", bytes(range(1, 33)), bytes(range(16))
    share, to = age.x25519(share_secret, BASE), age.x25519(secret, BASE)
    wrap = age.hkdf(age.x25519(share_secret, to), share + to, b"age-encryption.org/v1/X25519")
    head = b"age-encryption.org/v1\n-> X25519 " + plain(share) + b"\n" + plain(seal(wrap, bytes(12), key)) + b"\n---"
    head += b" " + plain(hmac.digest(age.hkdf(key, b"", b"header"), head, "sha256")) + b"\n"
    stream = age.hkdf(key, salt, b"payload")
    pieces = [text[i:i + age.CHUNK] for i in range(0, len(text), age.CHUNK)] or [b""]
    boxes = [seal(stream, i.to_bytes(11, "big") + bytes([i == len(pieces) - 1]), p) for i, p in enumerate(pieces)]
    return head + salt, boxes


def age_cases(program, tool):
    """Files from the real age, with a key file from age-keygen. Both programs must agree on each."""
    count = 0
    with tempfile.TemporaryDirectory() as folder:
        keys = []
        for name in ("one", "two"):
            subprocess.run([tool + "-keygen", "-o", f"{folder}/{name}"], check=True, capture_output=True)
            to = subprocess.run([tool + "-keygen", "-y", f"{folder}/{name}"], check=True, capture_output=True).stdout
            keys.append((f"{folder}/{name}", to.decode().strip()))
        for size in (0, 1, 1000, 65536, 65537, 1_000_000):
            text = os.urandom(size)
            to = [a for _, key in keys for a in ("-r", key)]
            whole = subprocess.run([tool, *to], input=text, check=True, capture_output=True).stdout
            damaged = [bytearray(whole) for _ in range(4)]
            for i, place in enumerate((30, 150, len(whole) - 40, len(whole) - 1)):
                damaged[i][place] ^= 1
            for path, _ in keys:
                for data in (whole, whole[:-1], whole + b"x", *map(bytes, damaged)):
                    theirs = subprocess.run([tool, "-d", "-i", path], input=data, capture_output=True)
                    code, out = run(program, Path(path).read_bytes(), data)
                    agree = (code, out) == ((0, text) if theirs.returncode == 0 else (1, b""))
                    if not agree or (data == whole) != (code == 0):
                        raise SystemExit(f"{size} bytes: age exits with {theirs.returncode} and this program with {code}")
                    count += 1
    return count


def main(program, tool=None):
    program = str(Path(program).resolve())
    count = 0

    def expect(name, key, data, code, text=b""):
        nonlocal count
        got = run(program, key, data)
        if got != (code, text):
            raise SystemExit(f"{name}: expected exit {code} and {len(text)} bytes, got exit {got[0]} and {len(got[1])} bytes")
        count += 1

    files = sorted([*(CORE / "age/tests/vectors").iterdir(), *(HERE / "vectors").iterdir()])
    for path in files:
        fields, data = age.read_vector(path)
        want = dict(fields)
        identity = want["identity"].encode()
        code, out = run(program, identity + b"\n", data)
        if want["expect"] == "success":
            right = code == 0 and hashlib.sha256(out).hexdigest() == want["payload"]
        else:
            right = code == 1 and out == b""
        if not right:
            raise SystemExit(f"{path.name}: expected {want['expect']}, got exit {code} and {len(out)} bytes")
        count += 1

    identity = dict(age.read_vector(CORE / "age/tests/vectors/x25519")[0])["identity"].encode()
    secret = age.identity(identity)
    text = b"".join(hashlib.sha256(bytes([i % 256, i // 256])).digest() for i in range(6300))
    for size in (0, 1, 65535, 65536, 65537, 131072, 200000):
        head, boxes = encrypt(secret, text[:size])
        expect(f"{size} bytes", identity, head + b"".join(boxes), 0, text[:size])
        expect(f"{size} bytes and one more", identity, head + b"".join(boxes) + b"x", 1)
        expect(f"{size} bytes, one lost", identity, (head + b"".join(boxes))[:-1], 1)
        if len(boxes) > 1:
            expect(f"{size} bytes, the last chunk lost", identity, head + b"".join(boxes[:-1]), 1)
            expect(f"{size} bytes, two chunks swapped", identity, head + b"".join([boxes[1], boxes[0], *boxes[2:]]), 1)
            expect(f"{size} bytes, the first chunk twice", identity, head + boxes[0] + b"".join(boxes), 1)

    head, boxes = encrypt(secret, b"hello\n")
    whole = head + b"".join(boxes)
    for name, key, code in (
        ("a key without a newline", identity, 0),
        ("a file of age-keygen", b"# created: 2026-12-31T00:00:00Z\n# public key: age1\n" + identity + b"\n", 0),
        ("a lower case key", identity.lower(), 0),
        ("two newlines", identity + b"\n\n", 2),
        ("two keys", identity + b"\n" + identity + b"\n", 2),
        ("CRLF", identity + b"\r\n", 2),
        ("only a comment", b"# nothing\n", 2),
        ("a comment without an end", b"# " + identity, 2),
        ("an empty key file", b"", 2),
        ("no key file", None, 2),
    ):
        expect(name, key, whole, code, b"hello\n" if code == 0 else b"")
    other = b"AGE-SECRET-KEY-1" + identity[16:-1] + (b"Q" if identity[-1:] != b"Q" else b"P")
    expect("a key with a wrong checksum", other, whole, 2)
    expect("an empty file", identity, b"", 1)
    if os.path.exists("/dev/full"):
        with open("/dev/full", "wb") as full:
            if run(program, identity, whole, full)[0] != 2:
                raise SystemExit("a full disk: expected exit 2")
        count += 1
    if tool:
        count += age_cases(program, tool)
    print(f"age_decrypt gave the right answer in all {count} runs, {len(files)} of them on files of the age test suite.")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        main(sys.argv[1])
    elif len(sys.argv) == 4 and sys.argv[2] == "--age":
        main(sys.argv[1], sys.argv[3])
    else:
        raise SystemExit(__doc__)
