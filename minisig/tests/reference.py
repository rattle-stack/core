"""Check minisign signature files against a model of our own and generate the Rattle cases.

The model reads the two texts with Python's base64 and string functions and takes BLAKE2b from
hashlib. For Ed25519 it uses the model in ed25519/tests/reference.py, which adds points with the
addition law of the curve. It needs no other package and no network.

Three things here come from others, and nothing else does:
- ZIG_KEY is the public key that https://ziglang.org/download/ shows, and vectors/zig.minisig is the
  signature file of zig-0.17.1.tar.xz from that site. The tarball is not here, so only the
  signature of the trusted comment can be checked.
- KEY, HASHED and LEGACY are the public test vectors of https://github.com/jedisct1/rust-minisign-verify
  by minisign's author. Both sign the file `test`.
"""

import argparse
import base64
import binascii
import hashlib
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ed25519_model", HERE.parents[1] / "ed25519/tests/reference.py")
ed25519 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ed25519)

UNTRUSTED = b"untrusted comment: "
TRUSTED = b"trusted comment: "
LONGEST = 8192

ZIG_KEY = b"RWSGOq2NVecA2UPNdBUZykf1CCb147pkmdtYxgb3Ti+JO/wCYvhbAb/U"
ZIG = (HERE / "vectors/zig.minisig").read_bytes()
KEY = b"RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
HASHED = (b"untrusted comment: signature from minisign secret key\n"
          b"RUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\n"
          b"trusted comment: timestamp:1556193335\tfile:test\n"
          b"y/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==\n")
LEGACY = (b"untrusted comment: signature from minisign secret key\n"
          b"RWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\n"
          b"trusted comment: timestamp:1555779966\tfile:test\n"
          b"QtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==\n")

# TEST KEYS. Anyone can read these seeds. Never sign anything that matters with them.
TEST_SEED = hashlib.sha256(b"RattleStack minisig TEST KEY 1, not a secret").digest()
TEST_ID = b"TESTKEY1"
OTHER_SEED = hashlib.sha256(b"RattleStack minisig TEST KEY 2, not a secret").digest()
OTHER_ID = b"TESTKEY2"


# ---- Making keys and signature files

def key_text(seed, key_id):
    return base64.b64encode(b"Ed" + key_id + ed25519.public_key(seed))


def signature_text(seed, key_id, file, comment, algorithm=b"ED", untrusted=b"made by a test key", covered=None):
    """A signature file. With `covered`, the global signature is made for that comment instead."""
    message = hashlib.blake2b(file).digest() if algorithm == b"ED" else file
    signature = ed25519.sign(seed, message)
    overall = ed25519.sign(seed, signature + (comment if covered is None else covered))
    return b"".join((UNTRUSTED, untrusted, b"\n", base64.b64encode(algorithm + key_id + signature), b"\n",
                     TRUSTED, comment, b"\n", base64.b64encode(overall), b"\n"))


def secret_text(seed, key_id, first=b"untrusted comment: a test key", head=b"Ed\0\0B2", unused=bytes(48), point=None):
    """A secret key file without a password, as `minisign -G -W` writes it."""
    body = head + unused + key_id + seed + (point or ed25519.public_key(seed)) + bytes(32)
    return first + b"\n" + base64.b64encode(body) + b"\n"


# ---- Reading and checking them

def unpack(text, size):
    """The bytes, if the text is the one Base64 text of `size` bytes."""
    try:
        result = base64.b64decode(text, validate=True)
    except binascii.Error:
        return None
    return result if len(result) == size and base64.b64encode(result) == text else None


def parse_key(text):
    found = unpack(text, 42)
    return (found[2:10], found[10:]) if found is not None and found[:2] == b"Ed" else None


def parse_signature(text):
    lines = (text[:-1] if text.endswith(b"\n") else text).split(b"\n")
    if len(lines) != 4 or not lines[0].startswith(UNTRUSTED) or not lines[2].startswith(TRUSTED):
        return None
    comment = lines[2][len(TRUSTED):]
    if len(comment) > LONGEST or any(c != 9 and (c < 32 or c == 127) for c in comment):
        return None
    first, overall = unpack(lines[1], 74), unpack(lines[3], 64)
    if first is None or overall is None or first[:2] not in (b"Ed", b"ED"):
        return None
    return first[:2], first[2:10], first[10:], comment, overall


def answer(key, text, file):
    """The name of the answer and the trusted comment."""
    key, found = parse_key(key), parse_signature(text)
    if key is None:
        return "BadKey", b""
    if found is None:
        return "BadSignature", b""
    algorithm, key_id, signature, comment, overall = found
    good = (key_id == key[0] and algorithm == b"ED"
            and ed25519.verify(key[1], hashlib.blake2b(file).digest(), signature)
            and ed25519.verify(key[1], signature + comment, overall))
    return ("Verified", comment) if good else ("Refused", b"")


# ---- The cases

def swap(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"{old!r} is not in the text exactly once.")
    return text.replace(old, new)


def with_line(text, number, change):
    lines = text.split(b"\n")
    lines[number] = change(lines[number])
    return b"\n".join(lines)


def loose(line):
    """The last character before = or == raised by one: the same bytes to a loose decoder."""
    end = len(line.rstrip(b"="))
    changed = line[:end - 1] + bytes((line[end - 1] + 1,)) + line[end:]
    if base64.b64decode(changed) != base64.b64decode(line):
        raise ValueError("The change should not matter to a loose decoder.")
    return changed


def groups():
    """Title, then rows of a name, a key, a signature file, a file and the expected answer."""
    file = b"The quick brown fox jumps over the lazy dog.\n"
    comment = b"timestamp:1767139200\tfile:fox.txt\thashed"
    key, other = key_text(TEST_SEED, TEST_ID), key_text(OTHER_SEED, OTHER_ID)
    good = signature_text(TEST_SEED, TEST_ID, file, comment)
    legacy = signature_text(TEST_SEED, TEST_ID, file, comment, b"Ed")
    lines = good.split(b"\n")
    empty = signature_text(TEST_SEED, TEST_ID, b"", b"")

    def made(new, algorithm=b"ED"):
        return signature_text(TEST_SEED, TEST_ID, file, new, algorithm)

    longest = made(b"x" * LONGEST)
    return (
        ("Vectors by others", [
            ("genuine", KEY, HASHED, b"test", "Verified"),
            ("another file", KEY, HASHED, b"Test", "Refused"),
            ("the legacy algorithm", KEY, LEGACY, b"test", "Refused"),
            ("Zig's file and key are well formed, and the empty file is not Zig's tarball",
             ZIG_KEY, ZIG, b"", "Refused"),
        ]),
        ("Made with a test key", [
            ("genuine", key, good, file, "Verified"),
            ("no newline at the end", key, good[:-1], file, "Verified"),
            ("the untrusted comment can be changed by anyone",
             key, swap(good, b"made by a test key", b"\rsomething else\x1b"), file, "Verified"),
            ("the empty file and an empty trusted comment", key, empty, b"", "Verified"),
            ("a trusted comment in UTF-8", key, made("façade ✓".encode()), file, "Verified"),
        ]),
        ("Refused", [
            ("one bit of the file changed", key, good, bytes((file[0] ^ 1,)) + file[1:], "Refused"),
            ("one byte more in the file", key, good, file + b"\n", "Refused"),
            ("another key", other, good, file, "Refused"),
            ("another key under the same key id", key_text(OTHER_SEED, TEST_ID), good, file, "Refused"),
            ("the right key under another key id", key_text(TEST_SEED, OTHER_ID), good, file, "Refused"),
            ("another key id in the signature file",
             key, signature_text(TEST_SEED, OTHER_ID, file, comment), file, "Refused"),
            ("one letter of the trusted comment changed", key, swap(good, b"hashed", b"Hashed"), file, "Refused"),
            ("a trusted comment with a space more", key, swap(good, b"hashed", b"hashed "), file, "Refused"),
            ("a global signature for another comment",
             key, signature_text(TEST_SEED, TEST_ID, file, comment, covered=b"older"), file, "Refused"),
            ("the global signature of another file",
             key, b"\n".join((*lines[:3], made(b"x").split(b"\n")[3], b"")), file, "Refused"),
            ("the legacy algorithm", key, legacy, file, "Refused"),
            ("a legacy signature that is called hashed", key,
             with_line(legacy, 1, lambda l: base64.b64encode(b"ED" + base64.b64decode(l)[2:])), file, "Refused"),
        ]),
        ("Not a key", [
            ("empty", b"", good, file, "BadKey"),
            ("a newline at the end", key + b"\n", good, file, "BadKey"),
            ("a space before it", b" " + key, good, file, "BadKey"),
            ("one character less", key[:-1], good, file, "BadKey"),
            ("a group less", key[:-4], good, file, "BadKey"),
            ("a group more", key + b"AAAA", good, file, "BadKey"),
            ("the algorithm ED", base64.b64encode(b"ED" + base64.b64decode(key)[2:]), good, file, "BadKey"),
            ("the algorithm SL", base64.b64encode(b"SL" + base64.b64decode(key)[2:]), good, file, "BadKey"),
            ("a whole key file", b"untrusted comment: minisign public key\n" + key + b"\n", good, file, "BadKey"),
        ]),
        ("Not a signature file", [
            ("empty", key, b"", file, "BadSignature"),
            ("three lines", key, b"\n".join(lines[:3]) + b"\n", file, "BadSignature"),
            ("an empty line at the end", key, good + b"\n", file, "BadSignature"),
            ("a fifth line", key, good + b"more", file, "BadSignature"),
            ("an empty line at the start", key, b"\n" + good, file, "BadSignature"),
            ("CRLF at the end of each line", key, good.replace(b"\n", b"\r\n"), file, "BadSignature"),
            ("CR at the end of the trusted comment", key, swap(good, b"hashed", b"hashed\r"), file, "BadSignature"),
            ("a trusted comment that would control a terminal", key, made(b"\x1b[2J"), file, "BadSignature"),
            ("a trusted comment with DEL", key, made(b"a\x7f"), file, "BadSignature"),
            ("no untrusted comment", key, swap(good, b"untrusted comment: ", b"comment: "), file, "BadSignature"),
            ("no space after the colon", key, swap(good, b"\ntrusted comment: ", b"\ntrusted comment:"), file,
             "BadSignature"),
            ("comments in the wrong order", key, b"\n".join((lines[2], lines[1], lines[0], lines[3])), file,
             "BadSignature"),
            ("signature lines in the wrong order", key, b"\n".join((lines[0], lines[3], lines[2], lines[1])), file,
             "BadSignature"),
            ("a space after the signature", key, with_line(good, 1, lambda l: l + b" "), file, "BadSignature"),
            ("Base64 with an unused bit set, in the signature", key, with_line(good, 1, loose), file, "BadSignature"),
            ("Base64 with an unused bit set, in the global signature", key, with_line(good, 3, loose), file,
             "BadSignature"),
            ("Base64 without its padding", key, with_line(good, 3, lambda l: l.rstrip(b"=")), file, "BadSignature"),
            ("a signature that is a byte short", key,
             with_line(good, 1, lambda l: base64.b64encode(base64.b64decode(l)[:-1])), file, "BadSignature"),
            ("an unknown algorithm", key,
             with_line(good, 1, lambda l: base64.b64encode(b"SL" + base64.b64decode(l)[2:])), file, "BadSignature"),
        ]),
    ), (key, file, longest, made(b"x" * (LONGEST + 1)))


def signing():
    """Name, secret key file, file, trusted comment, and the signature file, or nothing for a refusal."""
    file = b"The quick brown fox jumps over the lazy dog.\n"
    key = secret_text(TEST_SEED, TEST_ID)

    def right(data, comment):
        return signature_text(TEST_SEED, TEST_ID, data, comment, untrusted=b"signature from minisign secret key")

    return (
        ("signed", key, file, b"version 1", right(file, b"version 1")),
        ("signed, with an empty file and comment", key[:-1], b"", b"", right(b"", b"")),
        ("a comment with a tab", key, file, b"a\tb", right(file, b"a\tb")),
        ("a comment with a newline", key, file, b"a\nb", b""),
        ("a key with a password", secret_text(TEST_SEED, TEST_ID, head=b"EdScB2"), file, b"", b""),
        ("a key with the public key of another",
         secret_text(TEST_SEED, TEST_ID, point=ed25519.public_key(OTHER_SEED)), file, b"", b""),
        ("a key without its first line", key.split(b"\n")[1] + b"\n", file, b"", b""),
        ("a key with a line more", key + b"\n", file, b"", b""),
    )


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


def cases():
    lines = ["//! Generated by minisig/tests/reference.py. The keys called test keys are public: never use them.", "",
             "use super::{Answer, check, signs};", "", "pub(super) fn run() -> u8 {",
             "    // Public key, signature file, file, answer, trusted comment."]
    index = 0
    for title, rows in groups()[0]:
        lines.append(f"    // {title}.")
        for name, key, text, file, expected in rows:
            found, comment = answer(key, text, file)
            if found != expected:
                raise ValueError(f"{title}, {name}: the model says {found}.")
            index += 1
            lines += [f"    // {name[0].upper() + name[1:]}.", "    if !check(",
                      f"        {literal(key)},", f"        {literal(text)},", f"        {literal(file)},",
                      f"        Answer::{expected},", f"        {literal(comment)},",
                      f"    ) {{ return {index}; }}"]
    lines.append("    // Signing: secret key file, file, trusted comment, and the signature file, or nothing if refused.")
    for name, key, file, comment, expected in signing():
        index += 1
        lines += [f"    // {name[0].upper() + name[1:]}.", "    if !signs(",
                  f"        {literal(key)},", f"        {literal(file)},", f"        {literal(comment)},",
                  f"        {literal(expected)},", f"    ) {{ return {index}; }}"]
    return "\n".join([*lines, "    0", "}", ""]), index


# ---- The definitions at work on real files

def number_list(data):
    items = [str(byte) for byte in data]
    rows = ["    " + " ∷ ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return " ∷\n".join(rows) + " ∷ []"


def text_of(data):
    """An AnTT expression for some text. Tabs are written as numbers."""
    pieces = data.split(b"\t")
    result = f'bytes "{pieces[-1].decode()}"'
    for piece in reversed(pieces[:-1]):
        result = f'bytes "{piece.decode()}" ++ (9 ∷ ({result}))'
    return result


def example(name, title, key, text):
    key_id, point = parse_key(key)
    algorithm, sig_id, signature, comment, overall = parse_signature(text)
    lines = text.split(b"\n")
    return f'''-- {title}
abbrev pub {name}-key-text : List ℕ
{name}-key-text = bytes "{key.decode()}"

abbrev pub {name}-one : List ℕ
{name}-one = bytes "{lines[0].decode()}"

abbrev pub {name}-two : List ℕ
{name}-two =
  bytes "{lines[1].decode()}"

abbrev pub {name}-three : List ℕ
{name}-three = bytes "{TRUSTED.decode()}" ++ ({text_of(comment)})

abbrev pub {name}-four : List ℕ
{name}-four = bytes "{lines[3].decode()}"

abbrev pub {name}-text : List ℕ
{name}-text = {name}-one ++ (10 ∷ ({name}-two ++ (10 ∷ ({name}-three ++ (10 ∷ ({name}-four ++ [ 10 ]))))))

abbrev pub {name}-key : Key
{name}-key = record {{
  id = {" ∷ ".join(map(str, key_id))} ∷ [];
  point =
{number_list(point)};
}}

abbrev pub {name}-signature : Signature
{name}-signature = record {{
  algorithm = bytes "{algorithm.decode()}";
  id = {" ∷ ".join(map(str, sig_id))} ∷ [];
  signature =
{number_list(signature)};
  comment = record {{ now = {text_of(comment)} }};
  global =
{number_list(overall)};
}}

pub {name}-is_key : IsKey {name}-key-text {name}-key
{name}-is_key = (refl, (refl, small {name}-key.id refl), (refl, small {name}-key.point refl))

pub {name}-is_signature : IsSignature {name}-text {name}-signature
{name}-is_signature =
  ((bytes "{lines[0][len(UNTRUSTED):].decode()}",
      ({name}-four ++ [ 10 ], refl, inr refl,
        lacks {name}-one refl, lacks {name}-two refl, lacks {name}-three refl, lacks {name}-four refl)),
    {"inl" if algorithm == b"Ed" else "inr"} refl,
    (refl, small {name}-signature.id refl), (refl, small {name}-signature.signature refl),
    (refl, small {name}-signature.global refl), printable {name}-signature.comment.now refl, omega)
'''


def examples():
    head = '''-- Generated by minisig/tests/reference.py. The definitions of the two formats hold for real keys and
-- signature files. The checker computes both sides. It does not compute the Ed25519 equation here: the
-- compiled tests do.

from Prim.Native.Nat use ℕ, ◌≤◌
from Rattle.stack_base64.specs.Defs use Bytes
from Rattle.stack_minisig.specs.Defs use IsKey, IsSignature, Lacks, Printable
from Rattle.stack_minisig.types use Key, Signature
from native.Bool use eqb, leb, ltb
from std.Bool use Bool, false, not, true, ◌&&◌, ◌||◌
from std.List use List, [], ◌++◌, ◌∷◌
from std.Logic use inl, inr
from std.Path use refl, ◌≡◌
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

printable : (list : List ℕ) → every (λ x. eqb x 9 || (leb 32 x && not (eqb x 127))) list ≡ true → Printable list
printable [] _ = tt
printable (x ∷ rest) all = (one x (grind only all), printable rest (grind only all))
  where
    one : (x : ℕ) → (eqb x 9 || (leb 32 x && not (eqb x 127))) ≡ true → (x ≡ 9) ⊎ ((32 ≤ x) × (x ≢ 127))
    one x ok = grind only ok
'''.replace("use inl, inr", "use inl, inr, ◌≢◌, ◌⊎◌")
    return "\n".join((
        head, example("zig", "The key and the signature file of zig-0.17.1.tar.xz.", ZIG_KEY, ZIG),
        example("hashed", "A test vector by minisign's author, for the file `test`.", KEY, HASHED)))


def check_model():
    _, _, signature, comment, overall = parse_signature(ZIG)
    key_id, point = parse_key(ZIG_KEY)
    if parse_signature(ZIG)[1] != key_id or not ed25519.verify(point, signature + comment, overall):
        raise ValueError("Zig's trusted comment does not pass.")
    if ed25519.verify(point, signature + swap(comment, b"hashed", b"Hashed"), overall):
        raise ValueError("A changed trusted comment passes.")
    # The legacy vector is right for its own algorithm, so it is refused for the algorithm alone.
    _, _, signature, comment, overall = parse_signature(LEGACY)
    point = parse_key(KEY)[1]
    if not ed25519.verify(point, b"test", signature) or not ed25519.verify(point, signature + comment, overall):
        raise ValueError("The legacy vector does not pass.")
    # These are too long for a case in Rattle.
    key, file, longest, too_long = groups()[1]
    if answer(key, longest, file)[0] != "Verified" or answer(key, too_long, file)[0] != "BadSignature":
        raise ValueError("The longest trusted comment is wrong.")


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
        cli.error("stale minisign cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale minisign examples. Review the output of --emit-examples")
    print(f"Checked 3 signature files made by others and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
