"""Generate the Base64 test cases from Python's base64 module and check a model against it.

The model here is strict: a text is well formed only if encoding its bytes gives the same text.
Python's own decoder also takes texts whose last character has spare bits set, such as "Zh==".
"""

import argparse
import base64
import binascii
from itertools import product
from pathlib import Path
import string

HERE = Path(__file__).resolve().parent
MAX = (1 << 64) - 1
FIRST_GENERATED = 7  # Cases 1 to 6 are written by hand in main.rt.

# The alphabet is spelled out here and compared with the standard library's below.
ALPHABET = (string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/").encode()

# Bytes next to each range of the alphabet, the padding character and the URL-safe pair.
NOT_SEXTETS = (0, 10, 32, 42, 44, 45, 46, 58, 61, 64, 91, 95, 96, 123, 127, 128, 255)

GROUPS = (
    b"\x00\x00\x00", b"\xff\xff\xff", b"Man", b"foo", b"bar", b"\x00\x00\x01", b"\x00\x01\x00",
    b"\x01\x00\x00", b"\x80\x00\x00", b"\x00\x80\x00", b"\x00\x00\x80", b"\xfb\xff\xbf",
    b"\x03\xf0\x3f", b"\xfc\x0f\xc0", b"\x69\xb7\x1d", b"\xd3\x5d\xb7", b"\xe3\xbe\xfb",
)

# One character of a good group replaced by a byte outside the alphabet.
NOT_GROUPS = (b"=AAA", b"A=AA", b"AA=A", b"AAA=", b"AA==", b"TW-u", b"TWF_", b" WFu", b"TWF\n", b"\x00\x00\x00\x00", b"TWFu"[:3] + b"\xff")

LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 57, 255, 256, 65535)

FILL = 0xAA  # What the output buffers hold before a call.

# Input bytes and the size of the output buffer. The first seven are RFC 4648 section 10.
ENCODES = (
    (b"", 0), (b"f", 4), (b"fo", 4), (b"foo", 4), (b"foob", 8), (b"fooba", 8), (b"foobar", 8),
    (b"", 3), (b"f", 6), (b"foob", 11),            # room to spare stays as it was
    (b"f", 3), (b"fo", 0), (b"foo", 3), (b"foob", 7), (b"foobar", 7),  # too short: nothing written
    (b"\x00", 4), (b"\xff", 4), (b"\x00\x00", 4), (b"\xff\xff", 4), (b"\xfb\xff\xbf", 4),
    (bytes.fromhex("14fb9c03d97e"), 8), (bytes.fromhex("14fb9c03d9"), 8), (bytes.fromhex("14fb9c03"), 8),
)

# Text and the size of the output buffer.
DECODES = (
    (b"", 0), (b"Zg==", 1), (b"Zm8=", 2), (b"Zm9v", 3), (b"Zm9vYg==", 4), (b"Zm9vYmE=", 5),
    (b"Zm9vYmFy", 6),
    (b"", 2), (b"Zg==", 3), (b"Zm9vYg==", 6),       # room to spare stays as it was
    (b"Zg==", 0), (b"Zm8=", 1), (b"Zm9v", 2), (b"Zm9vYmFy", 5),  # too short: nothing written
    (b"FPucA9l+", 6), (b"FPucA9k=", 5), (b"FPucAw==", 4), (b"////", 3), (b"AAAA", 3), (b"+/+/", 3),
    # Not well formed. The buffer is always long enough.
    (b"Z", 3), (b"Zg", 3), (b"Zg=", 3), (b"Zm9vY", 6), (b"Zm9vYg=", 6),   # no whole number of groups
    (b"Zm9*", 3), (b"Zm 9", 3), (b"Zm9vYmF\n", 6), (b"Zm-_", 3), (b"\xffm9v", 3),  # outside the alphabet
    (b"====", 3), (b"Z===", 3), (b"=g==", 3), (b"Z=9v", 3), (b"Zg=v", 3), (b"=m9v", 3),  # = out of place
    (b"Zg==Zm9v", 6), (b"Zm8=Zm9v", 6), (b"Zm9vZg==Zg==", 9),              # = before the last group
    (b"Zh==", 3), (b"Zm9=", 3), (b"Zm9vYh==", 6), (b"Zm9vYmF=", 6),        # spare bits not zero
)


def encode_sextet(value):
    """The model: ranges, not a table."""
    if value < 26:
        return value + 65
    if value < 52:
        return value + 71
    if value < 62:
        return value - 4
    return {62: 43, 63: 47}.get(value, 0)


def decode_sextet(byte):
    for value in range(64):
        if encode_sextet(value) == byte:
            return value, True
    return 0, False


def encode_group(a, b, c):
    word = a << 16 | b << 8 | c
    return tuple(encode_sextet(word >> shift & 63) for shift in (18, 12, 6, 0))


def decode_group(text):
    values = [decode_sextet(byte) for byte in text]
    if not all(ok for _, ok in values):
        return 0, 0, 0, False
    word = 0
    for value, _ in values:
        word = word << 6 | value
    return word >> 16, word >> 8 & 255, word & 255, True


def encoded_len(n):
    size = 4 * ((n + 2) // 3)
    return (size, True) if size <= MAX else (0, False)


def encode(data):
    """Whole groups, then one or two bytes with padding. Built on the model's own sextets."""
    text = bytearray()
    for i in range(0, len(data) - len(data) % 3, 3):
        text += bytes(encode_group(*data[i:i + 3]))
    tail = data[len(data) - len(data) % 3:]
    if len(tail) == 1:
        text += bytes(encode_group(tail[0], 0, 0)[:2]) + b"=="
    elif len(tail) == 2:
        text += bytes(encode_group(tail[0], tail[1], 0)[:3]) + b"="
    return bytes(text)


def decode(text):
    """The bytes of a well-formed text, or None. Strict: the text must be what encode gives."""
    if len(text) % 4:
        return None
    data = bytearray()
    for i in range(0, len(text), 4):
        group = text[i:i + 4]
        pad = 2 if group[2:] == b"==" else 1 if group[3:] == b"=" else 0
        if pad and i + 4 != len(text):
            return None
        a, b, c, ok = decode_group(group[:4 - pad] + b"A" * pad)
        if not ok:
            return None
        data += bytes((a, b, c)[:3 - pad])
    return bytes(data) if encode(bytes(data)) == text else None


def run_encode(data, size):
    """What stack_base64's encode leaves in a buffer of `size` bytes, and what it returns."""
    text = encode(data)
    if len(text) > size:
        return bytes([FILL]) * size, 0, False
    return text + bytes([FILL]) * (size - len(text)), len(text), True


def run_decode(text, size):
    data = decode(text)
    if data is None or len(data) > size:
        return bytes([FILL]) * size, 0, False
    return data + bytes([FILL]) * (size - len(data)), len(data), True


def array(data):
    return "[" + ", ".join(f"{byte:#04x}" for byte in data) + "]"


def literal(value):
    if isinstance(value, (bytes, tuple)):
        return "(" + ", ".join(literal(item) for item in value) + ")"
    if isinstance(value, bool):
        return str(value).lower()
    return str(value)


def size(value):
    """Lengths near the limit are written from usize::MAX, so they hold for any width."""
    quarter = MAX // 4
    names = {
        MAX: "usize::MAX", MAX - 1: "usize::MAX - 1", MAX - 2: "usize::MAX - 2",
        quarter * 3: "usize::MAX / 4 * 3", quarter * 3 - 1: "usize::MAX / 4 * 3 - 1",
        quarter * 3 + 1: "usize::MAX / 4 * 3 + 1", quarter * 4: "usize::MAX / 4 * 4",
    }
    return names.get(value, str(value))


def vectors():
    lines = [f"//! Generated by base64/tests/reference.py. Cases 1–{FIRST_GENERATED - 1} live in main.rt.",
             "", "use super::{", "    check_decode, check_decoded_len, check_encode, check_group, check_len, check_not_group,",
             "    check_not_sextet, check_sextet,", "};",
             "", "pub(super) fn run() -> u8 {"]
    index = FIRST_GENERATED - 1

    def case(text):
        nonlocal index
        index += 1
        lines.append(f"    if !{text} {{ return {index}; }}")

    lines.append("    // Every six-bit value and its character.")
    for value in range(64):
        case(f"check_sextet({value}, {ALPHABET[value]})")
    lines.append("    // Bytes outside the alphabet.")
    for byte in NOT_SEXTETS:
        case(f"check_not_sextet({byte})")
    lines.append("    // Three bytes and their four characters.")
    for group in GROUPS:
        case(f"check_group({literal(group)}, {literal(base64.b64encode(group))})")
    lines.append("    // Four bytes that are no group.")
    for text in NOT_GROUPS:
        case(f"check_not_group({literal(text)})")
    lines.append("    // Encoded lengths, and the first length that does not fit.")
    quarter = MAX // 4
    for n in (*LENGTHS, quarter * 3 - 1, quarter * 3, quarter * 3 + 1, MAX - 2, MAX - 1, MAX):
        expected, fits = encoded_len(n)
        case(f"check_len({size(n)}, {size(expected)}, {literal(fits)})")
    lines.append("    // Whole inputs into buffers filled with 0xaa.")
    for data, room in ENCODES:
        after, end, fits = run_encode(data, room)
        case(f"check_encode(&{array(data)}, &mut {array(bytes([FILL]) * room)}, &{array(after)}, {end}, {literal(fits)})")
    lines.append("    // Whole texts into buffers filled with 0xaa, and their lengths.")
    for text, room in DECODES:
        after, end, accepted = run_decode(text, room)
        case(f"check_decode(&{array(text)}, &mut {array(bytes([FILL]) * room)}, &{array(after)}, {end}, {literal(accepted)})")
    for text in dict.fromkeys(text for text, _ in DECODES):
        data = decode(text)
        case(f"check_decoded_len(&{array(text)}, {0 if data is None else len(data)}, {literal(data is not None)})")
    if index > 255:
        raise ValueError("An exit status has only eight bits.")
    return "\n".join([*lines, "    0", "}", ""])


def numbers(data):
    return "[ " + ", ".join(str(byte) for byte in data) + " ]" if data else "[]"


def examples():
    """lemmas/Examples.antt: the definitions computed on RFC 4648's test vectors and on bad texts."""
    lines = [
        "-- Generated by base64/tests/reference.py. The definitions at work on small texts:",
        "-- each line is checked by computing both sides. The first seven are the test vectors",
        "-- of RFC 4648 section 10.",
        "",
        "from Rattle.stack_base64.specs.Defs use decode, encode, valid",
        "from RattleGenerated.Prelude use false, true",
        "from std.List use [], ◌∷◌",
        "from std.Path use refl, ◌≡◌",
    ]
    for data in (b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"):
        text = base64.b64encode(data)
        name = data.decode() or "empty"
        lines += [
            "", f'-- "{data.decode()}" is "{text.decode()}", and back.',
            f"pub encode-{name} : encode {numbers(data)} ≡ {numbers(text)}", f"encode-{name} = refl",
            "", f"pub valid-{name} : valid {numbers(text)} ≡ true", f"valid-{name} = refl",
            "", f"pub decode-{name} : decode {numbers(text)} ≡ {numbers(data)}", f"decode-{name} = refl",
        ]
    bad = (
        ("short", b"Zg=", "has three characters, which is no whole group"),
        ("star", b"Zm9*", "has a character outside the alphabet"),
        ("url", b"Zm-_", "uses the URL-safe characters, which this alphabet does not have"),
        ("early", b"Zg==Zm9v", "has padding before the last group"),
        ("triple", b"Z===", "has three = in one group"),
        ("spare", b"Zh==", 'has spare bits set: "f" is "Zg==" and nothing else'),
    )
    for name, text, why in bad:
        if decode(text) is not None:
            raise ValueError(f"{text!r} is well formed.")
        lines += ["", f'-- "{text.decode()}" {why}.',
                  f"pub not_valid-{name} : valid {numbers(text)} ≡ false", f"not_valid-{name} = refl"]
    return "\n".join(lines) + "\n"


def survey():
    """Compare the model with the standard library on every sextet, byte and a grid of groups."""
    if ALPHABET != base64.b64encode(bytes.fromhex(
            "00108310518720928b30d38f41149351559761969b71d79f8218a39259a7a29aabb2dbafc31cb3d35db7e39ebbf3dfbf")):
        raise ValueError("The alphabet differs from the standard library's.")
    for value in range(256):
        expected = ALPHABET[value] if value < 64 else 0
        if encode_sextet(value) != expected:
            raise ValueError(f"encode_sextet({value})")
    for byte in range(256):
        expected = (ALPHABET.index(byte), True) if byte in ALPHABET else (0, False)
        if decode_sextet(byte) != expected:
            raise ValueError(f"decode_sextet({byte})")
    for byte in NOT_SEXTETS:
        if byte in ALPHABET:
            raise ValueError(f"{byte} is in the alphabet.")
    edges = (0, 1, 2, 3, 4, 15, 16, 17, 63, 64, 65, 127, 128, 191, 192, 251, 252, 253, 254, 255)
    groups = 0
    for a, b, c in product(edges, repeat=3):
        text = base64.b64encode(bytes((a, b, c)))
        if bytes(encode_group(a, b, c)) != text or decode_group(text) != (a, b, c, True):
            raise ValueError(f"group {a} {b} {c}")
        groups += 1
    for text in NOT_GROUPS:
        if len(text) != 4 or decode_group(text) != (0, 0, 0, False):
            raise ValueError(f"{text!r} should be rejected.")
    for n in range(300):
        if encoded_len(n) != (len(base64.b64encode(bytes(n))), True):
            raise ValueError(f"encoded_len({n})")
    # Whole inputs: every list of up to three bytes from the edges, and longer mixed ones.
    inputs = [bytes(item) for size in range(4) for item in product(edges, repeat=size)]
    inputs += [bytes((i * 37 + j * 11) % 256 for j in range(size)) for size in range(4, 40) for i in range(8)]
    for data in inputs:
        text = base64.b64encode(data)
        if encode(data) != text or decode(text) != data:
            raise ValueError(f"round trip of {data!r}")
    # Whole texts: every text of up to eight characters over a small set, against the library.
    # Eight letters up to five characters, then six letters up to eight (about two million).
    texts = 0
    for size in range(9):
        for item in product(b"AZgh9/=*" if size < 6 else b"AZh9=*", repeat=size):
            text = bytes(item)
            try:
                expected = base64.b64decode(text, validate=True)
            except binascii.Error:
                expected = None
            if expected is not None and base64.b64encode(expected) != text:
                expected = None  # Python takes it, but it is not what any bytes encode to.
            if decode(text) != expected:
                raise ValueError(f"decode({text!r})")
            texts += 1
    for text, _ in DECODES:
        try:
            expected = base64.b64decode(text, validate=True)
            expected = expected if base64.b64encode(expected) == text else None
        except binascii.Error:
            expected = None
        if decode(text) != expected:
            raise ValueError(f"decode({text!r})")
    return groups, len(inputs), texts


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    cli.add_argument("--emit-examples", action="store_true", help="print lemmas/Examples.antt")
    options = cli.parse_args()
    if options.emit:
        print(vectors(), end="")
        return
    if options.emit_examples:
        print(examples(), end="")
        return
    groups, inputs, texts = survey()
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale Base64 vectors. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale Base64 examples. Review the output of --emit-examples")
    print(f"Checked the generated cases, 256 sextets, 256 bytes, {groups} groups, {inputs} inputs "
          f"and {texts} texts against Python's base64.")


if __name__ == "__main__":
    main()
