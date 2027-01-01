"""A model of the passphrase header of age v1, from c2sp.org/age, RFC 5869, 7914 and 8439. scrypt and HMAC are Python's.

python3 -B agepass/tests/reference.py           checks the model on vectors/, and that src/cases.rt is up to date.
python3 -B agepass/tests/reference.py --write   writes src/cases.rt again.

vectors/ has the files of C2SP/CCTV (age/testdata at commit 4448f2097b2daa812c91a26141f9f36c2096b9ca) whose names
start with `scrypt`. Their license is 0BSD, CC0-1.0 or the Unlicense.
"""
import base64, hashlib, hmac, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# The test binary has memory for this work factor.
MOST = 10


def unpadded(text):
    """Canonical Base64 without padding, or None."""
    if not re.fullmatch(rb"[A-Za-z0-9+/]*", text) or len(text) % 4 == 1:
        return None
    raw = base64.b64decode(text + b"=" * (-len(text) % 4))
    return raw if base64.b64encode(raw).rstrip(b"=") == text else None


def hkdf(ikm, salt, info):
    prk = hmac.digest(salt or bytes(32), ikm, "sha256")
    return hmac.digest(prk, info + b"\x01", "sha256")


def chacha(key, counter, nonce):
    start = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, *struct.unpack("<8L", key), counter, *struct.unpack("<3L", nonce)]
    s = start[:]
    def quarter(a, b, c, d):
        for x, y, z, n in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):
            s[x] = s[x] + s[y] & 0xffffffff
            v = s[z] ^ s[x]
            s[z] = (v << n | v >> 32 - n) & 0xffffffff
    for _ in range(10):
        for i in range(4): quarter(i, i + 4, i + 8, i + 12)
        for i in range(4): quarter(i, (i + 1) % 4 + 4, (i + 2) % 4 + 8, (i + 3) % 4 + 12)
    return struct.pack("<16L", *(a + b & 0xffffffff for a, b in zip(s, start)))


def poly(key, nonce, sent):
    one = chacha(key, 0, nonce)
    r = int.from_bytes(one[:16], "little") & 0x0ffffffc0ffffffc0ffffffc0fffffff
    data = sent + bytes(-len(sent) % 16) + struct.pack("<QQ", 0, len(sent))
    acc = 0
    for i in range(0, len(data), 16):
        acc = (acc + int.from_bytes(data[i:i + 16], "little") + (1 << 128)) * r % (2**130 - 5)
    return ((acc + int.from_bytes(one[16:32], "little")) % 2**128).to_bytes(16, "little")


def stream(key, nonce, text):
    blocks = b"".join(chacha(key, 1 + i, nonce) for i in range((len(text) + 63) // 64))
    return bytes(a ^ b for a, b in zip(text, blocks))


def open_box(key, nonce, box):
    """ChaCha20-Poly1305 without additional data. None if the tag is wrong or missing."""
    if len(box) < 16 or poly(key, nonce, box[:-16]) != box[-16:]:
        return None
    return stream(key, nonce, box[:-16])


def seal_box(key, nonce, text):
    sent = stream(key, nonce, text)
    return sent + poly(key, nonce, sent)


def wrap_key(passphrase, salt, log_n):
    return hashlib.scrypt(passphrase, salt=b"age-encryption.org/v1/scrypt" + salt, n=2**log_n, r=8, p=1, dklen=32,
                          maxmem=2**28)


def open_header(passphrase, most, data):
    """("key", file key, size), ("not passphrase",), ("too costly", log_n) or ("refused",)."""
    found = re.match(rb"age-encryption\.org/v1\n-> scrypt ([^ \n]*) ([1-9][0-9]*)\n([^\n]*)\n--- ([^\n]*)\n", data)
    if not found:
        return ("not passphrase",)
    salt, body, mac = (unpadded(found[i]) for i in (1, 3, 4))
    if salt is None or body is None or mac is None or (len(salt), len(body), len(mac)) != (16, 32, 32):
        return ("not passphrase",)
    log_n = int(found[2])
    if log_n > most:
        return ("too costly", min(log_n, 1000))
    key = open_box(wrap_key(passphrase, salt, log_n), bytes(12), body)
    signed = data[:found.end() - 45]
    if key is None or hmac.digest(hkdf(key, b"", b"header"), signed, "sha256") != mac:
        return ("refused",)
    return ("key", key, found.end())


def write_header(passphrase, file_key, salt, log_n):
    text = lambda raw: base64.b64encode(raw).rstrip(b"=")
    body = seal_box(wrap_key(passphrase, salt, log_n), bytes(12), file_key)
    start = b"age-encryption.org/v1\n-> scrypt %s %d\n%s\n---" % (text(salt), log_n, text(body))
    return start + b" " + text(hmac.digest(hkdf(file_key, b"", b"header"), start, "sha256")) + b"\n"


def payload_hash(key, rest):
    """The SHA-256 of a payload that is one chunk."""
    text = open_box(hkdf(key, rest[:16], b"payload"), bytes(11) + b"\x01", rest[16:])
    return hashlib.sha256(text).hexdigest()


def read_vector(path):
    head, _, data = path.read_bytes().partition(b"\n\n")
    return dict(reversed([line.split(": ", 1) for line in head.decode().split("\n")])), data


# What the model says for each file of the suite. The suite itself only tells three verdicts apart.
NAMED = {"scrypt": "key", "scrypt_bad_tag": "refused", "scrypt_no_match": "refused", "scrypt_work_factor_wrong": "refused",
         "scrypt_work_factor_23": "too costly", "scrypt_work_factor_overflow": "too costly"}


def cases():
    show = lambda data: "&[" + ", ".join(map(str, data)) + "]"
    rows, number = [], 0

    def add(name, call):
        nonlocal number
        number += 1
        rows.append(f"    // {name}\n    if !{call} {{\n        return {number};\n    }}\n")

    def reads(name, passphrase, most, data):
        verdict = open_header(passphrase, most, data)
        start = f"memory, {show(passphrase)}, {most}, {show(data)}"
        add(f"{name}: {verdict[0]}", {
            "key": lambda: f"opens({start}, {show(verdict[1])}, {verdict[2]})",
            "not passphrase": lambda: f"is_not_passphrase({start})",
            "too costly": lambda: f"is_too_costly({start}, {verdict[1]})",
            "refused": lambda: f"is_refused({start})"}[verdict[0]]())
        return verdict

    files = sorted((HERE / "vectors").iterdir())
    for path in files:
        fields, data = read_vector(path)
        passphrase = fields["passphrase"].encode()
        verdict = reads(path.name, passphrase, MOST, data)
        assert verdict[0] == NAMED.get(path.name, "not passphrase"), (path.name, verdict)
        # A header of another type is "no match" in the suite, and a large work factor a header failure.
        want = {"key": "success", "refused": "no match", "too costly": "header failure",
                "not passphrase": "no match" if path.name == "scrypt_uppercase" else "header failure"}
        assert fields["expect"] == want[verdict[0]], (path.name, verdict)
        if verdict[0] == "key":
            assert verdict[1].hex() == fields["file key"]
            assert payload_hash(verdict[1], data[verdict[2]:]) == fields["payload"]
            assert write_header(passphrase, verdict[1], unpadded(data.split(b" ")[2]), 10) == data[:verdict[2]]

    for log_n, passphrase in ((1, b""), (2, b"a"), (4, "pässword".encode()), (9, bytes(range(1, 101))), (10, b"correct horse")):
        salt = hashlib.sha256(b"salt %d" % log_n).digest()[:16]
        file_key = hashlib.sha256(b"file key %d" % log_n).digest()[:16]
        text = write_header(passphrase, file_key, salt, log_n)
        assert open_header(passphrase, MOST, text + b"more") == ("key", file_key, len(text))
        add(f"written with log N = {log_n}",
            f"writes(memory, {show(passphrase)}, {show(file_key)}, {show(salt)}, {log_n}, {show(text)})")

    text = write_header(b"password", b"never use this!!", bytes(range(16)), 4)
    reads("nothing after the header", b"password", 4, text)
    reads("a limit below the work factor", b"password", 3, text)
    reads("a byte short", b"password", 4, text[:-1])
    reads("no bytes", b"password", 4, b"")
    other = bytearray(text)
    other[-10] = ord("A") if other[-10] != ord("A") else ord("B")
    assert reads("another MAC", b"password", 4, bytes(other))[0] == "refused"
    reads("a salt with its padding", b"password", 4, text.replace(b" 4\n", b"== 4\n"))
    reads("a line end of two bytes", b"password", 4, text.replace(b"\n", b"\r\n"))
    # Without a limit, the memory is what is missing. The model has no memory to run out of.
    for log_n in (64, 999, 1000):
        large = text.replace(b" 4\n", b" %d\n" % log_n)
        add(f"log N = {log_n} without a limit", f"is_too_costly(memory, {show(b'password')}, 4294967295, {show(large)}, {log_n})")
    return len(files), number, """//! Generated by agepass/tests/reference.py. The first cases are the files in vectors/. Every passphrase and key here
//! is public: never use them.

use super::{is_not_passphrase, is_refused, is_too_costly, opens, writes};

pub(super) fn run(memory: &mut [u32]) -> u8 {
""" + "".join(rows) + "    0\n}\n"


if __name__ == "__main__":
    count, number, text = cases()
    target = HERE / "src/cases.rt"
    if sys.argv[1:] == ["--write"]:
        target.write_text(text)
    assert target.read_text() == text, "src/cases.rt is not what this script writes"
    print(f"The model agrees with {count} files of the age test suite, and the {number} cases in src/cases.rt are up to date.")
