"""Check SSH signatures against a model of our own and generate the Rattle cases.

The model is written from OpenSSH's PROTOCOL.sshsig. It uses Python's base64 and hashlib, and for Ed25519 the
model in ed25519/tests/reference.py. It needs no other package, no network and no ssh-keygen.

vectors/openssh.json holds what the real programs did: the files that ssh-keygen wrote for our keys, a commit
that git signed, and whether ssh-keygen accepted each case below. record.py made it. This script compares it
with two models: `verify` is this library, and `openssh_verify` is ssh-keygen. They differ on purpose in the
cases named in STRICTER and LOOSER, and nowhere else.
"""

import argparse
import base64
import binascii
import hashlib
import importlib.util
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("ed25519_model", HERE.parents[1] / "ed25519/tests/reference.py")
ed25519 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ed25519)

BEGIN = b"-----BEGIN SSH SIGNATURE-----"
END = b"-----END SSH SIGNATURE-----"
SPACE = b"\t\n\v\f\r "
NAME = b"ssh-ed25519"

# THROWAWAY TEST KEYS. Anyone can read these seeds. Never sign anything that matters with them.
SEED = hashlib.sha256(b"RattleStack sshsig THROWAWAY TEST KEY 1, not a secret").digest()
OTHER_SEED = hashlib.sha256(b"RattleStack sshsig THROWAWAY TEST KEY 2, not a secret").digest()
MESSAGE = b"An SSH signature.\n"

# The example of PROTOCOL.sshsig. Its blob has no field for the hash algorithm, so it does not fit the format
# that the document describes, and ssh-keygen refuses it too.
DOCUMENT = b"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgJKxoLBJBivUPNTUJUSslQTt2hD
jozKvHarKeN8uYFqgAAAADZm9vAAAAAAAAAFMAAAALc3NoLWVkMjU1MTkAAABAKNC4IEbt
Tq0Fb56xhtuE1/lK9H9RZJfON4o6hE9R4ZGFX98gy0+fFJ/1d2/RxnZky0Y7GojwrZkrHT
FgCqVWAQ==
-----END SSH SIGNATURE-----
"""


# ---- Writing

def string(data):
    return len(data).to_bytes(4, "big") + data


def key_blob(point):
    return string(NAME) + string(point)


def signed_data(namespace, algorithm, digest, reserved=b""):
    return b"SSHSIG" + string(namespace) + string(reserved) + string(algorithm) + string(digest)


def make_blob(point, namespace, algorithm, signature, version=1, reserved=b"", kind=NAME):
    return (b"SSHSIG" + version.to_bytes(4, "big") + string(key_blob(point)) + string(namespace) + string(reserved)
            + string(algorithm) + string(string(kind) + string(signature)))


def armor(blob, width=70, newline=b"\n"):
    text = base64.b64encode(blob)
    lines = [BEGIN, *(text[i:i + width] for i in range(0, len(text), width)), END]
    return b"".join(line + newline for line in lines)


def make(seed, namespace, message, algorithm=b"sha512", **options):
    """A blob, signed. `field` is what the blob says if it is not what was signed."""
    signed_reserved = options.pop("signed_reserved", b"")
    field = options.pop("field", namespace)
    data = signed_data(namespace, algorithm, hashlib.new(algorithm.decode(), message).digest(), signed_reserved)
    written = options.pop("written", algorithm)
    return make_blob(ed25519.public_key(seed), field, written, ed25519.sign(seed, data), **options)


def sign(seed, namespace, message):
    return armor(make(seed, namespace, message)) if 1 <= len(namespace) <= 256 else b""


# ---- This library

def unbase64(text):
    """The bytes of a text in the one right form of Base64, or None."""
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data if base64.b64encode(data) == text else None


def verify(point, namespace, message, file):
    found = re.fullmatch(re.escape(BEGIN) + rb"\r?\n(.*)\n" + re.escape(END) + rb"(?:\r?\n)?", file, re.DOTALL)
    if found is None or not 1 <= len(namespace) <= 256:
        return False
    blob = unbase64(bytes(c for c in found[1] if c not in SPACE))
    if blob is None or len(blob) < 64:
        return False
    for algorithm in (b"sha512", b"sha256"):
        if blob == make_blob(point, namespace, algorithm, blob[-64:]):
            data = signed_data(namespace, algorithm, hashlib.new(algorithm.decode(), message).digest())
            return ed25519.verify(point, data, blob[-64:])
    return False


def parse_key(line):
    """The key of a public key line, or None."""
    found = re.fullmatch(rb"ssh-ed25519 ([^ \n]{68})(?: [^\n]*)?\n?", line)
    blob = None if found is None else unbase64(found[1])
    return blob[-32:] if blob is not None and blob == key_blob(blob[-32:]) else None


# ---- ssh-keygen, from sshsig.c, sshbuf-getput-basic.c, sshbuf-misc.c, base64.c, ssh-ed25519.c and sshkey.c

class Refused(Exception):
    pass


def need(fact):
    if not fact:
        raise Refused


class Reader:
    def __init__(self, data):
        self.data = data

    def take(self, count):
        need(count <= len(self.data))
        out, self.data = self.data[:count], self.data[count:]
        return out

    def string(self):
        return self.take(int.from_bytes(self.take(4), "big"))

    def text(self):
        """A string for C: one NUL at its end is dropped, and another is refused."""
        data = self.string()
        need(b"\0" not in data[:-1])
        return data.removesuffix(b"\0")


def openssh_unbase64(text):
    text = bytes(c for c in text if c not in SPACE)
    data = unbase64(text)
    need(data is not None)
    return data


def openssh_verify(point, namespace, message, file):
    try:
        need(namespace != b"" and file.startswith(BEGIN))
        rest = file[len(BEGIN):]
        need(rest.startswith((b"\n", b"\r\n")))
        rest = rest[1 if rest.startswith(b"\n") else 2:]
        need(b"\n" + END in rest)
        body = rest[:rest.index(b"\n" + END)]
        need(b"\0" not in body[:-1])
        blob = Reader(openssh_unbase64(body.removesuffix(b"\0")))
        need(blob.take(6) == b"SSHSIG" and int.from_bytes(blob.take(4), "big") <= 1)
        key = Reader(blob.string())
        need(key.text() == NAME)
        found = key.string()
        need(len(found) == 32 and not key.data)
        field, _reserved, algorithm = blob.text(), blob.string(), blob.text()
        signature = Reader(blob.string())
        need(not blob.data and field == namespace and algorithm in (b"sha256", b"sha512"))
        need(signature.text() == NAME)
        value = signature.string()
        need(len(value) == 64 and not signature.data and found == point)
        data = signed_data(namespace, algorithm, hashlib.new(algorithm.decode(), message).digest())
        # OpenSSH 10.3 takes S modulo the order if its top three bits are 0 (ed25519.c). Later source refuses an
        # S above the order, as RFC 8032 does.
        need(value[63] < 32)
        s = int.from_bytes(value[32:], "little") % ed25519.L
        return ed25519.verify(point, data, value[:32] + s.to_bytes(32, "little"), factor=1)
    except Refused:
        return False


def openssh_key(line):
    """The key that ssh-keygen reads from a .pub file with this one line, or None."""
    try:
        fields = line.split(b"\n")[0].lstrip(b" \t")
        found = re.match(rb"ssh-ed25519[ \t]+([^ \t]+)", fields)
        need(found is not None)
        key = Reader(openssh_unbase64(found[1]))
        need(key.text() == NAME)
        point = key.string()
        need(len(point) == 32 and not key.data)
        return point
    except Refused:
        return None


# ---- The cases

def torsion(seed, namespace, message):
    """A signature whose R has a point of order 2 added. Only the signer can make it."""
    point = ed25519.public_key(seed)
    data = signed_data(namespace, b"sha512", hashlib.sha512(message).digest())
    signature = ed25519.sign(seed, data, shift=(0, ed25519.P - 1))
    return make_blob(point, namespace, b"sha512", signature)


def raise_s(blob):
    """S + L instead of S."""
    s = int.from_bytes(blob[-32:], "little") + ed25519.L
    return blob[:-32] + s.to_bytes(32, "little")


def flip(data, place):
    return data[:place] + bytes([data[place] ^ 1]) + data[place + 1:]


def files():
    """Name, namespace, message, file. All are checked with the key of SEED."""
    good = make(SEED, b"git", MESSAGE)
    text = armor(good)
    lines = text.split(b"\n")
    plain = base64.b64encode(good)
    spare = plain[:-2] + bytes([plain[-2] + 1]) + b"="
    wrap = lambda body: BEGIN + b"\n" + body + b"\n" + END + b"\n"
    of = lambda **options: armor(make(SEED, b"git", MESSAGE, **options))
    return (
        ("genuine, for git", b"git", MESSAGE, text),
        ("genuine, for a file", b"file", MESSAGE, sign(SEED, b"file", MESSAGE)),
        ("genuine, with sha256", b"file", MESSAGE, armor(make(SEED, b"file", MESSAGE, b"sha256"))),
        ("genuine, of the empty message", b"file", b"", sign(SEED, b"file", b"")),
        ("a namespace with a length of 256", b"n" * 256, MESSAGE, sign(SEED, b"n" * 256, MESSAGE)),
        ("a namespace with a length of 257", b"n" * 257, MESSAGE, armor(make(SEED, b"n" * 257, MESSAGE))),
        ("no newline at the end", b"git", MESSAGE, text[:-1]),
        ("CRLF", b"git", MESSAGE, armor(good, newline=b"\r\n")),
        ("CRLF, none at the end", b"git", MESSAGE, armor(good, newline=b"\r\n")[:-2]),
        ("lines of 76", b"git", MESSAGE, armor(good, 76)),
        ("lines of 1", b"git", MESSAGE, armor(good, 1)),
        ("one line", b"git", MESSAGE, wrap(plain)),
        ("empty lines", b"git", MESSAGE, wrap(b"\n\n" + plain[:80] + b"\n\n\n" + plain[80:] + b"\n")),
        ("spaces and tabs", b"git", MESSAGE, wrap(b" \t" + plain[:81] + b" \t \v\f" + plain[81:] + b"  ")),
        ("a space in the padding", b"git", MESSAGE, wrap(plain[:-1] + b" =")),
        ("CR at the end", b"git", MESSAGE, text + b"\r"),
        ("an empty line at the end", b"git", MESSAGE, text + b"\n"),
        ("text after the footer", b"git", MESSAGE, text + b"more\n"),
        ("text in the line of the footer", b"git", MESSAGE, text[:-1] + b"more\n"),
        ("two signatures, the first is right", b"git", MESSAGE, text + sign(SEED, b"file", MESSAGE)),
        ("two signatures, the second is right", b"git", MESSAGE, sign(SEED, b"file", MESSAGE) + text),
        ("an empty line before the header", b"git", MESSAGE, b"\n" + text),
        ("text before the header", b"git", MESSAGE, b"text\n" + text),
        ("a space after the header", b"git", MESSAGE, text.replace(BEGIN, BEGIN + b" ")),
        ("no header", b"git", MESSAGE, text[len(BEGIN) + 1:]),
        ("no newline after the header", b"git", MESSAGE, text.replace(BEGIN + b"\n", BEGIN)),
        ("no footer", b"git", MESSAGE, text[:-len(END) - 1]),
        ("no newline before the footer", b"git", MESSAGE, text.replace(b"\n" + END, END)),
        ("a space before the footer", b"git", MESSAGE, text.replace(END, b" " + END)),
        ("another kind of armor", b"git", MESSAGE, text.replace(b"SSH SIGNATURE", b"PGP SIGNATURE")),
        ("header and footer alone", b"git", MESSAGE, BEGIN + b"\n" + END + b"\n"),
        ("an empty file", b"git", MESSAGE, b""),
        ("the document's example", b"foo", MESSAGE, DOCUMENT),
        ("no padding", b"git", MESSAGE, wrap(plain[:-1])),
        ("text after the padding", b"git", MESSAGE, wrap(plain + plain[:4])),
        ("unused bits that are set", b"git", MESSAGE, wrap(spare)),
        ("a character outside the alphabet", b"git", MESSAGE, wrap(plain[:30] + b"*" + plain[31:])),
        ("a NUL after the Base64", b"git", MESSAGE, wrap(plain + b"\0")),
        ("another message", b"git", MESSAGE + b"\n", text),
        ("another namespace", b"file", MESSAGE, text),
        ("a longer namespace", b"gits", MESSAGE, text),
        ("the empty namespace", b"", MESSAGE, armor(make(SEED, b"", MESSAGE))),
        ("another key", b"git", MESSAGE, sign(OTHER_SEED, b"git", MESSAGE)),
        ("another key's signature", b"git", MESSAGE, armor(good[:-64] + make(OTHER_SEED, b"git", MESSAGE)[-64:])),
        ("another namespace in the blob than was signed", b"git", MESSAGE,
         armor(make(SEED, b"file", MESSAGE, field=b"git"))),
        ("a NUL after the namespace in the blob", b"git", MESSAGE, of(field=b"git\0")),
        ("version 0", b"git", MESSAGE, of(version=0)),
        ("version 2", b"git", MESSAGE, of(version=2)),
        ("another magic", b"git", MESSAGE, armor(b"SSHSIH" + good[6:])),
        ("a reserved field that is not signed", b"git", MESSAGE, of(reserved=b"tag")),
        ("a reserved field that is signed", b"git", MESSAGE, of(reserved=b"tag", signed_reserved=b"tag")),
        ("signed with sha256, says sha512", b"git", MESSAGE, armor(make(SEED, b"git", MESSAGE, b"sha256", written=b"sha512"))),
        ("sha384", b"git", MESSAGE, armor(make(SEED, b"git", MESSAGE, b"sha384"))),
        ("a NUL after the hash algorithm", b"git", MESSAGE, of(written=b"sha512\0")),
        ("another signature type", b"git", MESSAGE, of(kind=b"ssh-ed25518")),
        ("one byte after the blob", b"git", MESSAGE, armor(good + b"\0")),
        ("one byte less", b"git", MESSAGE, armor(good[:-1])),
        ("a changed R", b"git", MESSAGE, armor(flip(good, len(good) - 64))),
        ("a changed S", b"git", MESSAGE, armor(flip(good, len(good) - 32))),
        ("S above the order", b"git", MESSAGE, armor(raise_s(good))),
        ("R with a point of small order", b"git", MESSAGE, armor(torsion(SEED, b"git", MESSAGE))),
    )


# Where this library refuses what ssh-keygen accepts, and the other way round.
STRICTER = {
    "a namespace with a length of 257", "CR at the end", "an empty line at the end", "text after the footer",
    "text in the line of the footer", "two signatures, the first is right", "a NUL after the Base64",
    "a NUL after the namespace in the blob", "version 0", "a reserved field that is not signed",
    "a NUL after the hash algorithm", "S above the order",
}
LOOSER = {"R with a point of small order"}


def key_lines():
    """Name and line. The ones that hold a key hold the key of SEED."""
    data = base64.b64encode(key_blob(ed25519.public_key(SEED)))
    line = NAME + b" " + data
    short = base64.b64encode(key_blob(ed25519.public_key(SEED)[:31]))
    return (
        ("with a comment", line + b" someone@example.com\n"),
        ("without a comment", line + b"\n"),
        ("without a newline", line),
        ("a comment and no newline", line + b" two words"),
        ("a space and no comment", line + b" \n"),
        ("CRLF after a comment", line + b" someone@example.com\r\n"),
        ("CRLF without a comment", line + b"\r\n"),
        ("two spaces", NAME + b"  " + data + b"\n"),
        ("a tab after the type", NAME + b"\t" + data + b"\n"),
        ("a tab before the comment", line + b"\tcomment\n"),
        ("a space before the type", b" " + line + b"\n"),
        ("a second line", line + b"\nmore\n"),
        ("options before the type", b"no-pty " + line + b"\n"),
        ("the Base64 alone", data + b"\n"),
        ("no Base64", NAME + b" \n"),
        ("another type before it", b"ssh-rsa " + data + b"\n"),
        ("another type inside", NAME + b" " + base64.b64encode(string(b"ssh-ed25518") + key_blob(bytes(32))[15:]) + b"\n"),
        ("a key of 31 bytes", NAME + b" " + short + b"\n"),
        ("one byte after the key", NAME + b" " + base64.b64encode(key_blob(ed25519.public_key(SEED)) + b"\0") + b"\n"),
        ("four characters less", line[:-4] + b"\n"),
        ("a character outside the alphabet", line[:40] + b"*" + line[41:] + b"\n"),
        ("the empty line", b""),
    )


KEY_STRICTER = {"CRLF without a comment", "two spaces", "a tab after the type", "a tab before the comment",
                "a space before the type", "a second line"}

# Namespace and message of the files that ssh-keygen wrote too.
SIGNED = (
    (b"git", MESSAGE), (b"file", MESSAGE), (b"file", b""), (b"f", b"\0\xff" * 200), (b"n" * 256, MESSAGE),
    # The Base64 of this one has 280 characters, so the last line is full.
    (b"n" * 40, MESSAGE),
)


def record():
    return json.loads((HERE / "vectors/openssh.json").read_text(encoding="utf-8"))


def commit():
    """What git signed, and the signature, from a commit object."""
    data = record()["commit"].encode()
    front, rest = data.split(b"gpgsig ", 1)
    lines, kept = rest.split(b"\n"), []
    while True:
        kept.append(lines.pop(0))
        if not lines[0].startswith(b" "):
            break
        lines[0] = lines[0][1:]
    return front + b"\n".join(lines), b"\n".join(kept) + b"\n"


# ---- Writing the cases

def literal(data):
    out = []
    for byte in data:
        if byte == 10:
            out.append("\\n")
        elif byte in (34, 92):
            out.append("\\" + chr(byte))
        elif 32 <= byte < 127:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return 'b"' + "".join(out) + '"'


def check_document():
    """The document's example has one string less than its format."""
    blob, count = Reader(unbase64(b"".join(DOCUMENT.split(b"\n")[1:-2]))), 0
    if blob.take(10) != b"SSHSIG\0\0\0\1":
        raise ValueError("The example starts in another way.")
    while blob.data:
        blob.string()
        count += 1
    if count != 4:
        raise ValueError("The example has another number of strings.")


def cases():
    line = NAME + b" " + base64.b64encode(key_blob(ed25519.public_key(SEED))) + b" someone@example.com\n"
    out = ["//! Generated by sshsig/tests/reference.py. The keys are throwaway test keys, and their seeds are public.",
           "", "use super::{check, reads_key, signs};", "",
           f"const KEY: &[u8] = {literal(line)};", "", "pub(super) fn run() -> u8 {"]
    count = 0

    def case(title, call):
        nonlocal count
        count += 1
        out.extend((f"    // {title[0].upper() + title[1:]}.", f"    if !{call} {{ return {count}; }}"))

    def checked(title, namespace, message, file):
        expected = str(verify(ed25519.public_key(SEED), namespace, message, file)).lower()
        case(title, f"check(\n        KEY,\n        {literal(namespace)},\n        {literal(message)},\n"
                    f"        {literal(file)},\n        {expected},\n    )")

    payload, signature = commit()
    checked("a commit that git signed", b"git", payload, signature)
    checked("the same commit with another word", b"git", payload.replace(b"signed", b"Signed"), signature)
    for title, namespace, message, file in files():
        checked(title, namespace, message, file)
    for title, text in key_lines():
        key = parse_key(text)
        case(f"a key line: {title}", f"reads_key({literal(text)}, {literal(key or b'')})")
    for namespace, message in (*SIGNED, (b"", MESSAGE), (b"n" * 257, MESSAGE)):
        shown = namespace.decode() if len(namespace) < 20 else f"{len(namespace)} bytes"
        case(f"signing {len(message)} bytes for the namespace: {shown or 'none'}",
             f"signs(\n        {literal(SEED)},\n        {literal(namespace)},\n        {literal(message)},\n"
             f"        {literal(sign(SEED, namespace, message))},\n    )")
    out.extend(("    0", "}"))
    return "\n".join(out) + "\n", count


def number_list(data):
    return " ∷ ".join(map(str, data)) + " ∷ []"


def examples():
    _, signature = commit()
    shown = []
    for name, title, file in (
        ("file", "A file that ssh-keygen wrote, for the namespace `file`.", record()["signed"][1].encode()),
        ("commit", "The signature of a commit by git.", signature),
    ):
        lines = file.split(b"\n")[1:-2]
        blob = unbase64(b"".join(lines))
        namespace = b"file" if name == "file" else b"git"
        joined = " ++ (10 ∷ ".join(f'bytes "{line.decode()}"' for line in lines) + ")" * (len(lines) - 1)
        shown.append(f'''-- {title}
abbrev pub {name}-body : List ℕ
{name}-body =
  {joined}

abbrev pub {name}-text : List ℕ
{name}-text =
  bytes "{BEGIN.decode()}" ++ (10 ∷ ({name}-body
    ++ (10 ∷ (bytes "{END.decode()}" ++ [ 10 ]))))

abbrev pub {name}-key : List ℕ
{name}-key = {number_list(blob[33:65])}

abbrev pub {name}-signature : List ℕ
{name}-signature = {number_list(blob[-64:])}

pub {name}-armored :
  Armored {name}-text (blob {name}-key (bytes "{namespace.decode()}") (bytes "sha512") {name}-signature)
{name}-armored = (10 ∷ [], {name}-body, 10 ∷ [], refl, inl refl, inr (inl refl), refl)

pub {name}-written :
  {name}-text ≡ text_of (blob {name}-key (bytes "{namespace.decode()}") (bytes "sha512") {name}-signature)
{name}-written = refl
''')
    return '''-- Generated by sshsig/tests/reference.py. The definitions of the blob and the armor hold for a file that
-- ssh-keygen wrote and for a commit that git signed, both with a throwaway test key. `text_of` gives the same
-- text. The checker computes both sides. It does not compute the Ed25519 equation here: the compiled tests do.

from Prim.Native.Nat use ℕ
from Rattle.stack_sshsig.specs.Defs use Armored, blob, text_of
from std.List use List, [], ◌++◌, ◌∷◌
from std.Logic use inl, inr
from std.Path use refl, ◌≡◌
from text.TextBytes use bytes

''' + "\n".join(shown)


def check_record():
    """Compare both models with what ssh-keygen and git did."""
    found = record()
    point, other = ed25519.public_key(SEED), set()
    for title, namespace, message, file in files():
        ours, theirs = verify(point, namespace, message, file), openssh_verify(point, namespace, message, file)
        if theirs != found["verified"][title]:
            raise ValueError(f"The model of ssh-keygen is wrong: {title}")
        if ours != (theirs and title not in STRICTER or title in LOOSER):
            raise ValueError(f"An undocumented difference from ssh-keygen: {title}")
        if ours != theirs:
            other.add(title)
    if other != STRICTER | LOOSER or len(found["verified"]) != len(files()):
        raise ValueError("The list of differences is stale.")
    for title, line in key_lines():
        ours, theirs = parse_key(line), openssh_key(line)
        if (theirs is not None) != found["keys"][title] or theirs not in (None, point):
            raise ValueError(f"The model of ssh-keygen's key reader is wrong: {title}")
        if ours != (None if title in KEY_STRICTER else theirs) or (ours is None and theirs is not None) != (title in KEY_STRICTER):
            raise ValueError(f"An undocumented difference in key lines: {title}")
    for (namespace, message), file in zip(SIGNED, found["signed"], strict=True):
        if sign(SEED, namespace, message) != file.encode():
            raise ValueError(f"ssh-keygen writes another file for {namespace}")
    payload, signature = commit()
    if not verify(point, b"git", payload, signature) or sign(SEED, b"git", payload) != signature:
        raise ValueError("The commit does not verify.")
    if found["public_key"].encode() != NAME + b" " + base64.b64encode(key_blob(point)) + b" someone@example.com\n":
        raise ValueError("The public key is another one.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    cli.add_argument("--emit-examples", action="store_true", help="print lemmas/Examples.antt")
    options = cli.parse_args()
    ed25519.check_model()
    check_document()
    check_record()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if options.emit_examples:
        print(examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale sshsig cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale sshsig examples. Review the output of --emit-examples")
    print(f"Checked {len(files())} files and {len(key_lines())} key lines against the answers of ssh-keygen, "
          f"{len(SIGNED)} files that it wrote, a commit by git and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
