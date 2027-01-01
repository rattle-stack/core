"""Check checkpoints and their signed notes against a model of our own and generate the Rattle cases.

The model reads the texts with Python's string functions and regular expressions, and takes SHA-256 from
hashlib. For Ed25519 it uses the model in ed25519/tests/reference.py, and for the trees the one in
merkle/tests/reference.py. It needs no other package and no network.

Two things here come from others, and nothing else does:
- vectors/gosumdb.json is a checkpoint of sum.golang.org, the record of one module version and its
  inclusion proof, all fetched by fetch.py. GO_KEY is that server's key, from Go's own source,
  src/cmd/go/internal/modfetch/key.go.
- EXAMPLE_KEY and EXAMPLE are the example of https://c2sp.org/signed-note.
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


def model(name):
    spec = importlib.util.spec_from_file_location(f"{name}_model", HERE.parents[1] / name / "tests/reference.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ed25519 = model("ed25519")
merkle = model("merkle")

GO_KEY = b"sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
GO_ORIGIN = b"go.sum database tree"
GO = json.loads((HERE / "vectors/gosumdb.json").read_text(encoding="utf-8"))
GO_NOTE = GO["note"].encode()
GO_RECORD = GO["record"].encode()
GO_PATH = bytes.fromhex("".join(GO["path"]))

EXAMPLE_KEY = b"example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k"
EXAMPLE_TEXT = b"This is an example message.\n"
EXAMPLE = (EXAMPLE_TEXT + "\n— example.com/foo Uw2QOkn8srV1yJGh2VYRlL1Tnagv1YEq6TfXppzi2ONncAlTgK7Ztg1ERYNZXsYjOBH3mFX"
           "mRKuwHjG1Yu72IneyaQM=\n".encode())

# TEST KEYS. Anyone can read these seeds. Never sign anything that matters with them.
TEST_SEED = hashlib.sha256(b"RattleStack checkpoint TEST KEY 1, not a secret").digest()
OTHER_SEED = hashlib.sha256(b"RattleStack checkpoint TEST KEY 2, not a secret").digest()
NAME = b"log.example/test"

# The characters with the Unicode property White_Space.
SPACES = (*range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000)


# ---- The model

def unbase64(text):
    """The bytes of a text in the one right form of Base64, or None."""
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data if base64.b64encode(data) == text else None


def good_name(name):
    try:
        text = name.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return text != "" and not any(ord(c) in SPACES or c == "+" for c in text)


def key_id(name, point, kind=1):
    return hashlib.sha256(name + b"\n" + bytes([kind]) + point).digest()[:4]


def parse_key(text):
    """Name, key id and point, or None."""
    pieces = text.split(b"+", 2)
    if len(pieces) != 3 or not good_name(pieces[0]) or not re.fullmatch(rb"[0-9a-f]{8}", pieces[1]):
        return None
    data = unbase64(pieces[2])
    if data is None or len(data) != 33 or data[0] != 1:
        return None
    found = bytes.fromhex(pieces[1].decode())
    return (pieces[0], found, data[1:]) if found == key_id(pieces[0], data[1:]) else None


def open_note(key, note):
    """The text of a note signed by the key, or None."""
    try:
        whole = note.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(c) < 32 and c != "\n" for c in whole) or not whole.endswith("\n") or "\n\n" not in whole:
        return None
    front, signatures = whole.rsplit("\n\n", 1)
    text, passed = (front + "\n").encode(), False
    for line in signatures[:-1].split("\n"):
        fields = line.split(" ")
        if len(fields) != 3 or fields[0] != "—" or not good_name(fields[1].encode()):
            return None
        data = unbase64(fields[2].encode())
        if data is None or len(data) < 5:
            return None
        if (fields[1].encode(), data[:4]) == key[:2]:
            if len(data) != 68 or not ed25519.verify(key[2], text, data[4:]):
                return None
            passed = True
    return text if passed else None


def parse_checkpoint(text):
    """Origin, size, root and extension lines, or None."""
    lines = text.split(b"\n")
    if len(lines) < 4 or lines.pop() != b"" or b"" in lines:
        return None
    root = unbase64(lines[2])
    if not re.fullmatch(rb"0|[1-9][0-9]*", lines[1]) or int(lines[1]) >= 2**64 or root is None or len(root) != 32:
        return None
    return lines[0], int(lines[1]), root, b"".join(line + b"\n" for line in lines[3:])


def verify_entry(key, origin, note, entry, index, path):
    text = open_note(key, note)
    found = None if text is None else parse_checkpoint(text)
    if found is None or found[0] != origin:
        return False
    return merkle.inclusion(merkle.leaf(entry), index, found[1], path, found[2])


# ---- Making keys and notes

def key_text(name, seed, kind=1, point=None, number=None):
    point = ed25519.public_key(seed) if point is None else point
    number = key_id(name, point, kind) if number is None else number
    return b"+".join((name, number.hex().encode(), base64.b64encode(bytes([kind]) + point)))


def line(name, number, signature):
    return "— ".encode() + name + b" " + base64.b64encode(number + signature) + b"\n"


def signed(text, name=NAME, seed=TEST_SEED):
    return line(name, key_id(name, ed25519.public_key(seed)), ed25519.sign(seed, text))


def swap(data, old, new):
    if data.count(old) != 1:
        raise ValueError(f"{old!r} is there {data.count(old)} times.")
    return data.replace(old, new)


def loose(text):
    """The same bytes in Base64 with an unused bit set."""
    letters = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    bare = text.rstrip(b"=")
    return bare[:-1] + bytes([letters[letters.index(bare[-1]) + 1]]) + text[len(bare):]


# ---- Cases

def key_cases():
    key = key_text(NAME, TEST_SEED)
    name, number, packed = key.split(b"+", 2)
    point = ed25519.public_key(TEST_SEED)
    yield "the key of sum.golang.org", GO_KEY, True
    yield "the example of the signed-note page", EXAMPLE_KEY, True
    yield "a test key", key, True
    yield "a name that is not ASCII", key_text("é—日本".encode(), TEST_SEED), True
    yield ("a name with characters next to the spaces",
           key_text("\u200b\u2027\u202a\u2030\u3001\u1681".encode(), TEST_SEED), True)
    yield "empty", b"", False
    yield "a name alone", name, False
    yield "no second plus", name + b"+" + number, False
    yield "an empty name", key_text(b"", TEST_SEED), False
    yield "a plus in the name", key_text(b"a+b", TEST_SEED), False
    yield "a name that is not UTF-8", key_text(b"a\xff", TEST_SEED), False
    yield "a name that stops inside a character", key_text(b"a\xe2\x80", TEST_SEED), False
    for space in SPACES:
        yield f"U+{space:04X} in the name", key_text(f"a{chr(space)}b".encode(), TEST_SEED), False
    yield "another name under the same key id", key.replace(b"log", b"lag"), False
    yield "another key id", key_text(NAME, TEST_SEED, number=bytes(4)), False
    yield "a key id in capitals", b"+".join((name, number.upper(), packed)), False
    yield "a key id a digit short", b"+".join((name, number[:-1], packed)), False
    yield "a key id a digit too long", b"+".join((name, number + b"0", packed)), False
    yield "signature type 0x04, with the key id for it", key_text(NAME, TEST_SEED, kind=4), False
    yield "a point a byte short", key_text(NAME, TEST_SEED, point=point[:-1]), False
    yield "a point a byte too long", key_text(NAME, TEST_SEED, point=point + b"\0"), False
    yield "Base64 without a letter", key[:-1], False
    yield "a newline at the end", key + b"\n", False


def note_cases():
    """Name, key, note, and whether it opens."""
    key = key_text(NAME, TEST_SEED)
    text = b"One line.\n"
    mine = signed(text)
    other = signed(text, b"other.example", OTHER_SEED)
    good = text + b"\n" + mine
    number = key_id(NAME, ed25519.public_key(TEST_SEED))
    body = ed25519.sign(TEST_SEED, text)
    odd = line(b"witness.example", b"\1\2\3\4", b"x")
    yield "the example of the signed-note page", EXAMPLE_KEY, EXAMPLE, True
    yield "a checkpoint of sum.golang.org", GO_KEY, GO_NOTE, True
    yield "one signature", key, good, True
    for name, body_text in (("an empty line in the text", b"One.\n\nTwo.\n"), ("only an empty line as text", b"\n"),
                            ("empty lines at the end of the text", b"One.\n\n\n"),
                            ("a text that is not ASCII", "Zażółć 日本 🙂\n".encode()),
                            ("a text that looks like a signature", b"One.\n\n" + mine)):
        yield name, key, body_text + b"\n" + signed(body_text), True
    yield "a line of another key before ours", key, text + b"\n" + other + mine, True
    yield "a line of another key after ours", key, good + other, True
    yield "a wrong signature of another key", key, good + line(b"other.example", b"abcd", bytes(64)), True
    yield "a line of another type, with one byte", key, good + odd, True
    yield "our name with another key id", key, good + line(NAME, b"abcd", bytes(64)), True
    yield "our key id with another name", key, good + line(b"other.example", number, bytes(64)), True
    yield "our line twice", key, good + mine, True
    yield "empty", key, b"", False
    yield "a newline", key, b"\n", False
    yield "no signature lines", key, text + b"\n", False
    yield "no empty line before the signature", key, text + mine, False
    yield "no text", key, b"\n" + signed(b""), False
    yield "only lines of other keys", key, text + b"\n" + other + odd, False
    yield "the key of someone else", key_text(NAME, OTHER_SEED), good, False
    yield "one letter of the text changed", key, good.replace(b"One", b"Ono"), False
    yield "a newline more in the text", key, text + b"\n\n" + mine, False
    yield "one bit of the signature changed", key, text + b"\n" + line(NAME, number, ed25519.flip(body, 300)), False
    yield "a right and then a wrong line of ours", key, good + line(NAME, number, ed25519.flip(body, 9)), False
    yield ("a wrong and then a right line of ours", key,
           text + b"\n" + line(NAME, number, ed25519.flip(body, 9)) + mine, False)
    yield "our signature a byte short", key, text + b"\n" + line(NAME, number, body[:-1]), False
    yield "our signature a byte too long", key, text + b"\n" + line(NAME, number, body + b"\0"), False
    yield ("a signature made without the last newline", key,
           text + b"\n" + line(NAME, number, ed25519.sign(TEST_SEED, text[:-1])), False)
    yield "no newline at the end", key, good[:-1], False
    yield "an empty line at the end", key, good + b"\n", False
    yield "something else after the signature", key, good + b"more\n", False
    yield "a hyphen for the dash", key, swap(good, "—".encode(), b"-"), False
    yield "two spaces after the name", key, swap(good, NAME + b" ", NAME + b"  "), False
    yield "a space at the end of the line", key, good[:-1] + b" \n", False
    yield "CRLF after the signature", key, good[:-1] + b"\r\n", False
    yield "a tab in the text", key, b"a\tb\n\n" + signed(b"a\tb\n"), False
    yield "a text that is not UTF-8", key, b"a\xff\n\n" + signed(b"a\xff\n"), False
    yield "a surrogate in the text", key, b"\xed\xa0\x80\n\n" + signed(b"\xed\xa0\x80\n"), False
    yield "a line of another key with four bytes", key, good + line(b"other.example", b"abcd", b""), False
    yield "a line of another key with a plus in the name", key, good + line(b"a+b", b"abcd", b"x"), False
    yield "a line of another key without a name", key, good + line(b"", b"abcd", b"x"), False
    yield "a line of another key with U+00A0 in the name", key, good + line("a\u00a0b".encode(), b"abcd", b"x"), False
    yield ("a line of another key with a loose end", key,
           good + "— a ".encode() + loose(base64.b64encode(b"abcde")) + b"\n", False)
    yield ("our line with a loose end", key,
           text + b"\n" + "— ".encode() + NAME + b" " + loose(base64.b64encode(number + body)) + b"\n", False)
    yield "our line without the padding", key, good.rstrip(b"=\n") + b"\n", False


def checkpoint_cases():
    """Name, text, and whether it is a checkpoint."""
    root = base64.b64encode(hashlib.sha256(b"").digest())
    yield "sum.golang.org", GO_NOTE.split(b"\n\n")[0] + b"\n", True
    yield "an empty log", b"a\n0\n" + root + b"\n", True
    yield "the largest size", b"a\n%d\n" % (2**64 - 1) + root + b"\n", True
    yield "one extension line", b"a\n10\n" + root + b"\nmore\n", True
    yield "two extension lines", b"a\n10\n" + root + b"\nmore\n \n", True
    yield "empty", b"", False
    yield "two lines", b"a\n1\n", False
    yield "no newline at the end", b"a\n1\n" + root, False
    yield "an empty origin", b"\n1\n" + root + b"\n", False
    yield "no size", b"a\n\n" + root + b"\n", False
    yield "a zero before the size", b"a\n01\n" + root + b"\n", False
    yield "two zeros as size", b"a\n00\n" + root + b"\n", False
    yield "a sign before the size", b"a\n+1\n" + root + b"\n", False
    yield "a space after the size", b"a\n1 \n" + root + b"\n", False
    yield "a letter in the size", b"a\n1a\n" + root + b"\n", False
    yield "the character before 0 in the size", b"a\n1/\n" + root + b"\n", False
    yield "the character after 9 in the size", b"a\n1:\n" + root + b"\n", False
    yield "size 2^64", b"a\n%d\n" % 2**64 + root + b"\n", False
    yield "size 2^64 + 4", b"a\n%d\n" % (2**64 + 4) + root + b"\n", False
    yield "size 10 * 2^64", b"a\n%d\n" % (10 * 2**64) + root + b"\n", False
    yield "a root that is a byte short", b"a\n1\n" + base64.b64encode(bytes(31)) + b"\n", False
    yield "a root that is a byte too long", b"a\n1\n" + base64.b64encode(bytes(33)) + b"\n", False
    yield "a root with a loose end", b"a\n1\n" + loose(root) + b"\n", False
    yield "an empty extension line", b"a\n1\n" + root + b"\n\n", False
    yield "an empty line between extension lines", b"a\n1\n" + root + b"\nb\n\nc\n", False
    yield "an extension line without its newline", b"a\n1\n" + root + b"\nb", False


def entry_cases():
    """Name, key, origin, note, entry, index, path and the answer."""
    key, origin = key_text(NAME, TEST_SEED), b"log.example/one"
    entries = [b"entry %d" % i for i in range(7)]

    def note(size, more=b"", origin=origin, root=None):
        root = merkle.mth(entries[:size]) if root is None else root
        text = b"%s\n%d\n%s\n%s" % (origin, size, base64.b64encode(root), more)
        return text + b"\n" + signed(text)

    def path(index, size=7):
        return b"".join(merkle.path(index, entries[:size]))

    go = GO_KEY, GO_ORIGIN, GO_NOTE, GO_RECORD, GO["index"], GO_PATH
    yield "rsc.io/quote v1.5.2 in sum.golang.org", *go, True
    yield "the same under the number after it", *go[:4], go[4] + 1, go[5], False
    yield "another hash in the record", *go[:3], swap(GO_RECORD, b"h1:w5", b"h1:w6"), *go[4:], False
    yield "the key name as origin", go[0], b"sum.golang.org", *go[2:], False
    yield "a path without its last hash", *go[:5], GO_PATH[:-32], False
    yield "a path with one bit changed", *go[:5], ed25519.flip(GO_PATH, 5000), False
    yield "another size in the checkpoint", *go[:2], swap(GO_NOTE, b"75511278", b"75511279"), *go[3:], False
    for index in range(7):
        yield f"entry {index} of 7", key, origin, note(7), entries[index], index, path(index), True
    yield "the only entry", key, origin, note(1), entries[0], 0, b"", True
    yield "an extension line", key, origin, note(7, b"more\n"), entries[3], 3, path(3), True
    yield "an empty log", key, origin, note(0), entries[0], 0, b"", False
    yield "another entry", key, origin, note(7), entries[2], 3, path(3), False
    yield "an index that is too large", key, origin, note(7), entries[6], 7, path(6), False
    yield "the largest index", key, origin, note(7), entries[6], 2**64 - 1, path(6), False
    yield "the path in an older tree", key, origin, note(7), entries[3], 3, path(3, 6), False
    yield "half a hash more", key, origin, note(7), entries[3], 3, path(3) + bytes(16), False
    yield "another log of the same key", key, origin, note(7, origin=b"log.example/two"), entries[3], 3, path(3), False
    yield "an origin that goes on", key, origin, note(7, origin=origin + b"1"), entries[3], 3, path(3), False
    yield "the key of someone else", key_text(NAME, OTHER_SEED), origin, note(7), entries[3], 3, path(3), False
    yield "another root, signed", key, origin, note(7, root=bytes(32)), entries[3], 3, path(3), False
    yield ("a signed text that is no checkpoint", key, origin,
           swap(EXAMPLE, EXAMPLE.split(b"\n\n")[1], signed(EXAMPLE_TEXT)), entries[3], 3, path(3), False)


# ---- The Rattle cases

def literal(data):
    out = []
    for byte in data:
        if byte in (0x22, 0x5C):
            out.append("\\" + chr(byte))
        elif 32 <= byte < 127:
            out.append(chr(byte))
        else:
            out.append({9: "\\t", 10: "\\n", 13: "\\r"}.get(byte, f"\\x{byte:02x}"))
    return 'b"' + "".join(out) + '"'


# The texts that many cases share.
SHARED = {GO_KEY: "GO_KEY", GO_NOTE: "GO_NOTE", GO_RECORD: "GO_RECORD", GO_PATH: "GO_PATH", GO_ORIGIN: "GO_ORIGIN",
          key_text(NAME, TEST_SEED): "TEST_KEY"}


def argument(data):
    return SHARED.get(data) or literal(data)


def cases():
    lines = ["//! Generated by checkpoint/tests/reference.py. The keys called test keys are public: never use them.",
             "", "use super::{opens, proves, reads_checkpoint, reads_key, refuses, refuses_checkpoint};", ""]
    lines += [f"const {name}: &[u8] = {literal(data)};" for data, name in SHARED.items()]
    lines += ["", "pub(super) fn run() -> u8 {"]
    index = 0

    def add(name, call):
        nonlocal index
        index += 1
        lines.extend((f"    // {name[0].upper() + name[1:]}.", f"    if !{call} {{ return {index}; }}"))

    def expect(name, found, expected):
        if found != expected:
            raise ValueError(f"{name}: the model says {found}.")

    lines.append("    // ---- Keys")
    for name, text, expected in key_cases():
        expect(name, parse_key(text) is not None, expected)
        add(name, f"reads_key({argument(text)}, {str(expected).lower()})")
    lines.append("    // ---- Signed notes")
    for name, key, note, expected in note_cases():
        text = open_note(parse_key(key), note)
        expect(name, text is not None, expected)
        add(name, f"opens({argument(key)}, {argument(note)}, {literal(text)})" if expected else
            f"refuses({argument(key)}, {argument(note)})")
    lines.append("    // ---- Checkpoints: text, origin, size, root and extension lines")
    for name, text, expected in checkpoint_cases():
        found = parse_checkpoint(text)
        expect(name, found is not None, expected)
        add(name, f"reads_checkpoint({literal(text)}, {literal(found[0])}, {found[1]}, {literal(found[2])}, "
            f"{literal(found[3])})" if expected else f"refuses_checkpoint({literal(text)})")
    lines.append("    // ---- Entries: key, origin, note, entry, index, path and answer")
    for name, key, origin, note, entry, number, path, expected in entry_cases():
        expect(name, verify_entry(parse_key(key), origin, note, entry, number, path), expected)
        add(name, f"proves({argument(key)}, {argument(origin)}, {argument(note)}, {argument(entry)}, {number}, "
            f"{argument(path)}, {str(expected).lower()})")
    if index > 255:
        raise ValueError("Too many cases for an exit code.")
    return "\n".join([*lines, "    0", "}", ""]), index


# ---- The definitions at work on real texts

def number_list(data, indent="    "):
    items = [str(byte) for byte in data]
    rows = [indent + " ∷ ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return " ∷\n".join(rows) + " ∷ []"


SHA = "Ch H0 K Maj T1 T2 add_words compress hash_padded next_word round sha256 with_next word_at Σ0 Σ1 σ0 σ1 replicate"


def key_example(name, title, text):
    key_name, number, point = parse_key(text)
    return f'''-- {title}
abbrev pub {name}-key : Key
{name}-key = record {{
  name = record {{ now = bytes "{key_name.decode()}" }};
  id = {" ∷ ".join(map(str, number))} ∷ [];
  point =
{number_list(point)};
}}

{name}-key_id : {name}-key.id ≡ key_id {name}-key.name.now {name}-key.point
unfolding {SHA}
{name}-key_id = refl

pub {name}-is_key : IsKey (bytes "{text.decode()}") {name}-key
{name}-is_key = record {{
  layout = refl;
  name = (omega, refl);
  utf8 = ascii {name}-key.name.now refl;
  id = {name}-key_id;
  point = (refl, small {name}-key.point refl);
}}
'''


def examples():
    origin, size, root, _ = parse_checkpoint(GO_NOTE.split(b"\n\n")[0] + b"\n")
    return f'''-- Generated by checkpoint/tests/reference.py. The definitions of a key and of a checkpoint hold for real
-- ones. The checker computes both sides, and the SHA-256 of the key ids too. It does not compute the
-- Ed25519 equation or the tree here: the compiled tests do.

from Prim.Native.Nat use ℕ, ◌<◌, ◌^◌
from Rattle.core.specs.Text.Utf8 use AreScalars, IsUtf8, encode_all
from Rattle.stack_base64.specs.Defs use Bytes
from Rattle.stack_checkpoint.specs.Defs use AllDigits, IsCheckpoint, IsKey, Lacks, key_id
from Rattle.stack_checkpoint.types use Checkpoint, Key
from Rattle.stack_sha256.specs.Defs use
    Ch, H0, K, Maj, T1, T2, add_words, compress, hash_padded, next_word, round, sha256, with_next, word_at,
    Σ0, Σ1, σ0, σ1
from native.Bool use eqb, leb, ltb
from native.List use replicate
from std.Bool use Bool, false, not, true, ◌&&◌
from std.List use List, [], ◌++◌, ◌∷◌
from std.Logic use inl
from std.Path use ap, refl, sym, ◌∙◌, ◌≡◌
from text.TextBytes use bytes

-- Tests that compute, and what they show.
abbrev every : (ℕ → Bool) → List ℕ → Bool
every test [] = true
every test (x ∷ rest) = test x && every test rest

small : (list : List ℕ) → every (λ x. ltb x 256) list ≡ true → Bytes list
small [] _ = tt
small (x ∷ rest) all = (grind only all, small rest (grind only all))

lacks : (list : List ℕ) → every (λ x. not (eqb x 10)) list ≡ true → Lacks 10 list
lacks [] _ = tt
lacks (x ∷ rest) all = ((λ is. grind only (all, is)), lacks rest (grind only all))

digits : (list : List ℕ) → every (λ x. leb 48 x && leb x 57) list ≡ true → AllDigits list
digits [] _ = tt
digits (x ∷ rest) all = ((grind only all, grind only all), digits rest (grind only all))

scalars : (list : List ℕ) → every (λ x. ltb x 128) list ≡ true → AreScalars list
scalars [] _ = tt
scalars (x ∷ rest) all = (inl (grind only all), scalars rest (grind only all))

spelled : (list : List ℕ) → every (λ x. ltb x 128) list ≡ true → list ≡ encode_all list
spelled [] _ = refl
spelled (x ∷ rest) all =
  let first : ltb x 128 ≡ true = grind only all in
  let later : rest ≡ encode_all rest = spelled rest (grind only all) in
  rw first (ap (λ l. x ∷ l) later)

ascii : (list : List ℕ) → every (λ x. ltb x 128) list ≡ true → IsUtf8 list
ascii list all = (list, scalars list all, spelled list all)

{key_example("go", "The key of sum.golang.org, from Go's source.", GO_KEY)}
{key_example("example", "The key in the example of https://c2sp.org/signed-note.", EXAMPLE_KEY)}
-- The text of a checkpoint of sum.golang.org, fetched on {GO["fetched"]}.
abbrev pub go-text : List ℕ
go-text =
  bytes "{origin.decode()}" ++ (10 ∷ (bytes "{size}"
    ++ (10 ∷ (bytes "{base64.b64encode(root).decode()}" ++ (10 ∷ [])))))

abbrev pub go-checkpoint : Checkpoint
go-checkpoint = record {{
  origin = record {{ now = bytes "{origin.decode()}" }};
  size = {size};
  root =
{number_list(root)};
  extensions = record {{ now = [] }};
}}

pub go-is_checkpoint : IsCheckpoint go-text go-checkpoint
go-is_checkpoint = record {{
  digits = bytes "{size}";
  layout = refl;
  origin = (omega, lacks go-checkpoint.origin.now refl);
  size = ((omega, digits (bytes "{size}") refl, (λ is. omega only is), refl), omega);
  root = (refl, small go-checkpoint.root refl);
  extensions = refl;
}}
'''


# ---- The model itself

def forbidden(a, b, c):
    """`specs.forbidden`, on the bytes of UTF-8."""
    return (9 <= a <= 13 or a in (32, 43) or (a == 194 and b in (133, 160)) or (a, b, c) == (225, 154, 128)
            or (a == 226 and b == 128 and (128 <= c <= 138 or c in (168, 169, 175)))
            or (a, b, c) in ((226, 129, 159), (227, 128, 128)))


def check_model():
    # The definition looks at bytes and the model at characters. They agree on every character there is.
    for code in range(0x110000):
        if 0xD800 <= code < 0xE000:
            continue
        data = chr(code).encode() + b"\0\0"
        plain = not any(forbidden(*data[i:i + 3]) for i in range(len(data) - 2))
        if plain != (code not in SPACES and code != 0x2B):
            raise ValueError(f"The definition of a key name is wrong for U+{code:04X}.")
    # The path of the real record leads to the root in the real checkpoint. fetch.py made the path from
    # tiles; this follows it.
    if not verify_entry(parse_key(GO_KEY), GO_ORIGIN, GO_NOTE, GO_RECORD, GO["index"], GO_PATH):
        raise ValueError("The record of sum.golang.org does not pass.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    cli.add_argument("--emit-examples", action="store_true", help="print lemmas/Examples.antt")
    options = cli.parse_args()
    ed25519.check_model()
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if options.emit_examples:
        print(examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale checkpoint cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale checkpoint examples. Review the output of --emit-examples")
    print(f"Checked a real checkpoint with the proof of one record, and {count} cases. All are current.")


if __name__ == "__main__":
    main()
