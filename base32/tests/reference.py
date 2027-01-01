"""Generate the Base32 test cases and check a model against Python's base64 module.

The model here is strict: a text is well formed only if encoding its bytes gives the same text.
Python's own decoder also takes texts whose last character has unused bits set, such as "MZ======".
"""

import argparse
import base64
import binascii
from itertools import product
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX = (1 << 64) - 1
FIRST_GENERATED = 9  # Cases 1 to 8 are written by hand in main.rt.

# RFC 4648, tables 3 and 4.
BASE32 = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
BASE32HEX = b"0123456789ABCDEFGHIJKLMNOPQRSTUV"

# RFC 4648, section 10: the bytes, BASE32 and BASE32-HEX.
RFC = (
    (b"", b"", b""),
    (b"f", b"MY======", b"CO======"),
    (b"fo", b"MZXQ====", b"CPNG===="),
    (b"foo", b"MZXW6===", b"CPNMU==="),
    (b"foob", b"MZXW6YQ=", b"CPNMUOG="),
    (b"fooba", b"MZXW6YTB", b"CPNMUOJ1"),
    (b"foobar", b"MZXW6YTBOI======", b"CPNMUOJ1E8======"),
)

# The SHA-1 key of RFC 6238, appendix B, and the secret that an authenticator app shows for it.
KEY = b"12345678901234567890"
SECRET = b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

FILL = 0xAA  # What the output buffers hold before a call.

# The numbers that the test program uses for the functions.
PADDED, UNPADDED, HEX, HEX_UNPADDED, LENIENT = range(5)

LENGTHS = (0, 1, 2, 3, 4, 5, 6, 10, 20, 32, 255, 65535)

# Bytes next to each range of the alphabets, the separators, = and small letters.
NOT_BASE32 = (0, 10, 32, 45, 48, 49, 56, 61, 64, 91, 96, 97, 122, 128, 193, 255)
NOT_BASE32HEX = (0, 32, 45, 47, 58, 61, 64, 87, 97, 118, 176, 255)
NOT_TYPED = (0, 9, 10, 44, 46, 48, 49, 56, 64, 91, 95, 96, 123, 128, 160, 225, 255)


def alphabet(kind):
    return BASE32HEX if kind in (HEX, HEX_UNPADDED) else BASE32


def encode(kind, data):
    """One long number: the bits of the bytes, filled up with zero bits, and cut into fives."""
    count = (8 * len(data) + 4) // 5
    number = int.from_bytes(data, "big") << (5 * count - 8 * len(data))
    text = bytes(alphabet(kind)[number >> (5 * (count - 1 - i)) & 31] for i in range(count))
    return text + b"=" * (-count % 8) if kind in (PADDED, HEX) else text


def normalise(text):
    """Without spaces and hyphens, in capitals, and padded if there is no = at all."""
    tidy = bytes(c - 32 if 97 <= c <= 122 else c for c in text if c not in b" -")
    return tidy if b"=" in tidy else tidy + b"=" * (-len(tidy) % 8)


def decode(kind, text):
    """The bytes of a well-formed text, or None. Strict: the text must be what encode gives."""
    if kind == LENIENT:
        return decode(PADDED, normalise(text))
    body = text.rstrip(b"=") if kind in (PADDED, HEX) else text
    number = 0
    for c in body:
        if c not in alphabet(kind):
            return None
        number = number << 5 | alphabet(kind).index(c)
    size = 5 * len(body) // 8
    data = (number >> (5 * len(body) - 8 * size)).to_bytes(size, "big")
    return data if encode(kind, data) == text else None


def library(kind, text):
    """The same from Python's base64, which has no form without padding and is not strict."""
    if kind == LENIENT:
        text = text.replace(b" ", b"").replace(b"-", b"").upper()
        if b"=" not in text:
            text += b"=" * (-len(text) % 8)
        kind = PADDED
    elif kind in (UNPADDED, HEX_UNPADDED):
        if b"=" in text:
            return None
        text += b"=" * (-len(text) % 8)
    hexed = kind in (HEX, HEX_UNPADDED)
    try:
        data = (base64.b32hexdecode if hexed else base64.b32decode)(text)
    except (binascii.Error, ValueError):
        return None
    return data if (base64.b32hexencode if hexed else base64.b32encode)(data) == text else None


def mixed(size, seed=0):
    return bytes((i * 89 + seed * 41 + 7) % 256 for i in range(size))


def all_values(kind):
    """The 20 bytes whose text is the whole alphabet, in order."""
    return decode(kind, alphabet(kind))


def encodes():
    """The function, the bytes, and the size of the output buffer."""
    for data, text, _ in RFC:
        yield PADDED, data, len(text)
        yield UNPADDED, data, len(text.rstrip(b"="))
    for data, _, text in RFC[1:]:
        yield HEX, data, len(text)
        yield HEX_UNPADDED, data, len(text.rstrip(b"="))
    yield UNPADDED, all_values(UNPADDED), 32
    yield HEX_UNPADDED, all_values(HEX_UNPADDED), 32
    yield UNPADDED, KEY, 32
    yield PADDED, mixed(13), 24
    yield UNPADDED, mixed(13), 21
    yield PADDED, b"\xff" * 9, 16
    yield UNPADDED, b"\x00" * 4, 7
    # Room to spare stays as it was.
    yield PADDED, b"", 3
    yield PADDED, b"foob", 11
    yield UNPADDED, b"foob", 11
    # Too short: nothing is written.
    yield PADDED, b"f", 7
    yield PADDED, b"foobar", 15
    yield UNPADDED, b"f", 1
    yield UNPADDED, b"foobar", 9
    yield HEX, b"fo", 0


def decodes():
    """The function, the text, and the size of the output buffer."""
    for data, text, _ in RFC:
        yield PADDED, text, len(data)
        yield UNPADDED, text.rstrip(b"="), len(data)
    for data, _, text in RFC[1:]:
        yield HEX, text, len(data)
        yield HEX_UNPADDED, text.rstrip(b"="), len(data)
    yield UNPADDED, BASE32, 20
    yield HEX_UNPADDED, BASE32HEX, 20
    yield PADDED, encode(PADDED, mixed(13)), 13
    # Room to spare stays as it was, and with too little nothing is written.
    yield PADDED, b"MY======", 4
    yield UNPADDED, b"MZXW6", 5
    yield PADDED, b"MZXW6YTB", 4
    yield UNPADDED, b"MZXW6", 2
    yield HEX, b"CO======", 0
    # A wrong number of characters. The buffer is always long enough from here on.
    for text in (b"M", b"MZX", b"MZXW6Y", b"MZXW6YTBO", b"MZXW6YTBOIA"):
        yield UNPADDED, text, 9
    for text in (b"MY", b"MY=====", b"MY=======", b"M=======", b"MZX=====", b"MZXW6Y==", b"========",
                 b"MZXW6YTB========", b"MY==============", b"MY======MY======", b"=MY=====", b"MZ=XW6=="):
        yield PADDED, text, 11
    yield UNPADDED, b"MY======", 9
    # Unused bits that are not zero.
    for text in (b"MZ======", b"MZXR====", b"MZXW7===", b"MZXW6YR="):
        yield PADDED, text, 9
        yield UNPADDED, text.rstrip(b"="), 9
    yield HEX, b"CP======", 9
    # A character of the other alphabet or of none, in a group that is not the last.
    for text in (b"MZXW0YTBMY======", b"mzxw6ytb", b"MZXW 6YT", b"MZXW6YT\n"):
        yield PADDED, text, 9
    yield HEX, b"CPNMUOJW", 9
    yield HEX, b"cpnmuoj1", 9
    for byte in NOT_BASE32:
        yield UNPADDED, bytes((byte, 65)), 2
    for byte in NOT_BASE32HEX:
        yield HEX_UNPADDED, bytes((byte, 48)), 2
    # Typed text.
    for text in (
        SECRET, SECRET.lower(), b"gezd gnbv gy3t qojq gezd gnbv gy3t qojq", b"GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
        b" -GeZdGnBvGy3tQoJq--gezdgnbvgy3tqojq ",
    ):
        yield LENIENT, text, 20
    for text in (
        b"", b" - ", b"mzxw6ytboi", b"mzxw 6ytb oi== ====", b"my", b"m-y- -=====-=", BASE32.lower(),
        b"m", b"mzx", b"my=", b"my=====", b"my=======", b"=", b"=my=====", b"my======my======",
        b"mz", b"mzxr", b"mzxw7", b"mzxw6yr", b"mzxw6ytbo",
    ):
        yield LENIENT, text, 20
    yield LENIENT, b"mzxw6 ytb", 4
    yield LENIENT, b"mzxw6 ytb", 7
    for byte in NOT_TYPED:
        yield LENIENT, bytes((byte, 65)), 2


def encoded_len(kind, n):
    size = (8 * n + 4) // 5 if kind == UNPADDED else 8 * ((n + 4) // 5)
    return (size, True) if size <= MAX else (0, False)


def run_encode(kind, data, size):
    """What the function leaves in a buffer of `size` bytes, and what it returns."""
    text = encode(kind, data)
    if len(text) > size:
        return bytes([FILL]) * size, 0, False
    return text + bytes([FILL]) * (size - len(text)), len(text), True


def run_decode(kind, text, size):
    data = decode(kind, text)
    if data is None or len(data) > size:
        return bytes([FILL]) * size, 0, False
    return data + bytes([FILL]) * (size - len(data)), len(data), True


def array(data):
    return "[" + ", ".join(f"{byte:#04x}" for byte in data) + "]"


def literal(value):
    return str(value).lower() if isinstance(value, bool) else str(value)


def edges(kind):
    """The last length that fits, and the first that does not, written for any width of usize."""
    last = MAX // 8 * 5
    if kind == UNPADDED:
        return ((last + 4, "usize::MAX / 8 * 5 + 4"), (last + 5, "usize::MAX / 8 * 5 + 5"), (MAX, "usize::MAX"))
    return ((last, "usize::MAX / 8 * 5"), (last + 1, "usize::MAX / 8 * 5 + 1"), (MAX, "usize::MAX"))


def size_name(value):
    names = {MAX // 8 * 8: "usize::MAX / 8 * 8", MAX: "usize::MAX"}
    return names.get(value, str(value))


def vectors():
    lines = [f"//! Generated by base32/tests/reference.py. Cases 1–{FIRST_GENERATED - 1} live in main.rt.",
             "//! The first number of a case is the function: 0 with padding, 1 without, 2 and 3 the same with",
             "//! the alphabet of section 7, and 4 the lenient decoder.",
             "", "use super::{check_decode, check_decoded_len, check_encode, check_len};",
             "", "pub(super) fn run() -> u8 {"]
    index = FIRST_GENERATED - 1

    def case(text):
        nonlocal index
        index += 1
        lines.append(f"    if !{text} {{ return {index}; }}")

    lines.append("    // Encoded lengths, and the first length that does not fit.")
    for kind in (PADDED, UNPADDED):
        for n, name in (*((n, str(n)) for n in LENGTHS), *edges(kind)):
            expected, fits = encoded_len(kind, n)
            case(f"check_len({kind}, {name}, {size_name(expected)}, {literal(fits)})")
    lines.append("    // Bytes into buffers filled with 0xaa.")
    for kind, data, room in encodes():
        after, end, fits = run_encode(kind, data, room)
        case(f"check_encode({kind}, &{array(data)}, &mut {array(bytes([FILL]) * room)}, &{array(after)}, {end}, {literal(fits)})")
    lines.append("    // Texts into buffers filled with 0xaa.")
    for kind, text, room in decodes():
        after, end, accepted = run_decode(kind, text, room)
        case(f"check_decode({kind}, &{array(text)}, &mut {array(bytes([FILL]) * room)}, &{array(after)}, {end}, {literal(accepted)})")
    lines.append("    // The number of bytes of a text.")
    for kind, text in ((PADDED, b"MZXW6YTBOI======"), (PADDED, b"MZXW6YTBOI"), (UNPADDED, b"MZXW6YTBOI"),
                       (UNPADDED, b"MZXW6YTBOJ"), (LENIENT, b"mzxw 6ytb-oi"), (LENIENT, b"mzxw 6ytb-oi=")):
        data = decode(kind, text)
        case(f"check_decoded_len({kind}, &{array(text)}, {0 if data is None else len(data)}, {literal(data is not None)})")
    if index > 255:
        raise ValueError(f"An exit status has only eight bits, and there are {index} cases.")
    return "\n".join([*lines, "    0", "}", ""])


def numbers(data):
    return "[ " + ", ".join(str(byte) for byte in data) + " ]" if data else "[]"


def lemma(name, left, right):
    statement = f"pub {name} : {left} ≡ {right}"
    if len(statement) > 104:
        statement = f"pub {name} :\n  {left}\n    ≡ {right}"
    if max(map(len, statement.split("\n"))) > 120:
        statement = f"pub {name} :\n  {left}\n    ≡\n  {right}"
    return ["", statement, "unfolding replicate", f"{name} = refl"]


def examples():
    """lemmas/Examples.antt: the definitions computed on RFC 4648's vectors and on other texts."""
    lines = [
        "-- Generated by base32/tests/reference.py. The definitions at work on small texts: each line",
        "-- is checked by computing both sides.",
        "",
        "from Rattle.stack_base32.specs.Defs use",
        "    base32, base32hex, decode, decode_unpadded, encode, encode_unpadded, normalise, valid,",
        "    valid_unpadded",
        "from RattleGenerated.Prelude use false, true",
        "from native.List use replicate",
        "from std.List use [], ◌∷◌",
        "from std.Path use refl, ◌≡◌",
        "",
        "-- ---- The test vectors of RFC 4648, section 10",
    ]
    for data, plain, hexed in RFC:
        name = data.decode() or "empty"
        for which, text, tail in (("base32", plain, ""), ("base32hex", hexed, "-hex")):
            lines += ["", f'-- {which}("{data.decode()}") is "{text.decode()}", and back.']
            lines += lemma(f"encode-{name}{tail}", f"encode {which} {numbers(data)}", numbers(text))[1:]
            lines += lemma(f"valid-{name}{tail}", f"valid {which} {numbers(text)}", "true")
            lines += lemma(f"decode-{name}{tail}", f"decode {which} {numbers(text)}", numbers(data))
    lines += ["", "-- ---- The key of RFC 6238, appendix B, as an authenticator app shows it",
              "", f'-- "{KEY.decode()}" is "{SECRET.decode()}".']
    lines += lemma("encode-key", f"encode_unpadded base32 {numbers(KEY)}", numbers(SECRET))[1:]
    lines += lemma("decode-key", f"decode_unpadded base32 {numbers(SECRET)}", numbers(KEY))
    lines += ["", "-- ---- Texts that are not well formed"]
    bad = (
        ("no_padding", b"MY", "has no padding"),
        ("one_left", b"M=======", "has a single character, which holds no byte"),
        ("three", b"MZX=====", "has three characters, of which the last is not needed"),
        ("small", b"my======", "has small letters"),
        ("digit", b"M1======", "has a digit that the alphabet leaves out"),
        ("early", b"MY======MY======", "has padding before the end"),
        ("only_marks", b"========", "has only padding"),
        ("unused", b"MZ======", 'has unused bits set: "f" is "MY======" and nothing else'),
    )
    for name, text, why in bad:
        if decode(PADDED, text) is not None:
            raise ValueError(f"{text!r} is well formed.")
        lines += ["", f'-- "{text.decode()}" {why}.']
        lines += lemma(f"not_valid-{name}", f"valid base32 {numbers(text)}", "false")[1:]
    lines += ["", '-- Without padding, "MY======" is not well formed either.']
    lines += lemma("not_valid-padding", f"valid_unpadded base32 {numbers(b'MY======')}", "false")[1:]
    lines += ["", "-- ---- Typed texts"]
    for name, text in (("spaces", b"mz xw-6"), ("padded", b"mzxw 6==="), ("incomplete", b"my=")):
        lines += ["", f'-- "{text.decode()}" is read as "{normalise(text).decode()}".']
        lines += lemma(f"normalise-{name}", f"normalise {numbers(text)}", numbers(normalise(text)))[1:]
    return "\n".join(lines) + "\n"


def survey():
    """Compare the model with the published vectors and with the standard library."""
    for data, plain, hexed in RFC:
        for kind, text in ((PADDED, plain), (UNPADDED, plain.rstrip(b"=")), (HEX, hexed), (HEX_UNPADDED, hexed.rstrip(b"="))):
            if encode(kind, data) != text or decode(kind, text) != data:
                raise ValueError(f"RFC 4648 vector {data!r}")
    if encode(UNPADDED, KEY) != SECRET or base64.b32encode(KEY) != SECRET:
        raise ValueError("The secret of the RFC 6238 key differs.")
    inputs = [bytes((a, b)) for a, b in product(range(0, 256, 5), repeat=2)]
    inputs += [mixed(size, seed) for size in range(80) for seed in range(8)]
    for data in inputs:
        plain, hexed = base64.b32encode(data), base64.b32hexencode(data)
        for kind, text in ((PADDED, plain), (UNPADDED, plain.rstrip(b"=")), (HEX, hexed), (HEX_UNPADDED, hexed.rstrip(b"="))):
            if encode(kind, data) != text or decode(kind, text) != data or library(kind, text) != data:
                raise ValueError(f"round trip of {data!r}")
        for n in (len(data),):
            if (encoded_len(PADDED, n), encoded_len(UNPADDED, n)) != ((len(plain), True), (len(plain.rstrip(b"=")), True)):
                raise ValueError(f"encoded_len({n})")
    texts = 0
    small = ((PADDED, b"AEQ7=*", 8), (UNPADDED, b"AEQ7=*", 7), (HEX, b"0G4V=W", 8), (HEX_UNPADDED, b"0G4V=W", 7),
             (LENIENT, b"Aq7 -=", 8))
    for kind, letters, longest in small:
        for size in range(longest + 1):
            for item in product(letters, repeat=size):
                text = bytes(item)
                if decode(kind, text) != library(kind, text):
                    raise ValueError(f"decode({kind}, {text!r})")
                texts += 1
    for kind in range(5):  # every byte as the first of two characters, and as the last of two
        for byte in range(256):
            for text in (bytes((byte, 65)), bytes((65, byte))):
                text += b"======" if kind in (PADDED, HEX) else b""
                if decode(kind, text) != library(kind, text):
                    raise ValueError(f"decode({kind}, {text!r})")
                texts += 1
    for kind, text, _ in decodes():
        if decode(kind, text) != library(kind, text):
            raise ValueError(f"decode({kind}, {text!r})")
    return len(inputs), texts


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
    inputs, texts = survey()
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale Base32 vectors. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale Base32 examples. Review the output of --emit-examples")
    print(f"Checked the generated files, the vectors of RFC 4648, {inputs} inputs and {texts} texts "
          "against Python's base64.")


if __name__ == "__main__":
    main()
