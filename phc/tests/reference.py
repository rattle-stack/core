"""Generate the cases for stack_phc and check them against a model that shares no code with the crate."""

import argparse
import base64
import importlib.util
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent

# The model of Argon2 that argon2/tests checks against RFC 9106.
spec = importlib.util.spec_from_file_location("argon2_reference", HERE.parents[1] / "argon2/tests/reference.py")
argon2_reference = importlib.util.module_from_spec(spec)
spec.loader.exec_module(argon2_reference)

# src/test.c of the Argon2 reference program, https://github.com/P-H-C/phc-winner-argon2, commit
# f57e61e19229e23c4445b85494dbf7c07de721cb (2021-06-25), CC0 1.0 or Apache 2.0 at your option. These are all
# its strings for Argon2id. Each has: the base-2 logarithm of m, t, p, the password, the salt, the string.
PUBLISHED = (
    (16, 2, 1, "password", "somesalt",
     "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"),
    (18, 2, 1, "password", "somesalt",
     "$argon2id$v=19$m=262144,t=2,p=1$c29tZXNhbHQ$eP4eyR+zqlZX1y5xCFTkw9m5GYx0L5YWwvCFvtlbLow"),
    (8, 2, 1, "password", "somesalt",
     "$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"),
    (8, 2, 2, "password", "somesalt",
     "$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc"),
    (16, 1, 1, "password", "somesalt",
     "$argon2id$v=19$m=65536,t=1,p=1$c29tZXNhbHQ$9qWtwbpyPd3vm1rB1GThgPzZ3/ydHL92zKL+15XZypg"),
    (16, 4, 1, "password", "somesalt",
     "$argon2id$v=19$m=65536,t=4,p=1$c29tZXNhbHQ$kCXUjmjvc5XMqQedpMTsOv+zyJEf5PhtGiUghW9jFyw"),
    (16, 2, 1, "differentpassword", "somesalt",
     "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$C4TWUs9rDEvq7w3+J4umqA32aWKB1+DSiRuBfYxFj94"),
    (16, 2, 1, "password", "diffsalt",
     "$argon2id$v=19$m=65536,t=2,p=1$ZGlmZnNhbHQ$vfMrBczELrFdWP0ZsfhWsRPaHppYdP3MVEMIVlqoFBw"),
)
# From the same file: Argon2i with version 19 and with the old version 16, which this crate refuses.
PUBLISHED_OTHER = (
    "$argon2i$v=19$m=256,t=2,p=1$c29tZXNhbHQ$iekCn0Y3spW+sCcFanM2xBT63UP2sghkUoHLIUpWRS8",
    "$argon2i$m=256,t=2,p=1$c29tZXNhbHQ$/U3YPXYsSb3q9XxHvc0MLxur+GP960kN9j7emXX8zwY",
)
# The example of https://c2sp.org/phc-strings. Its tag was made with a secret, so it is only read here.
PAGE = ("$argon2id$v=19$m=65536,t=2,p=1$gZiV/M1gPc22ElAH/Jh1Hw$CWOrkoo7oJBQ/iyh7uJ0LO2aLEfrHwTWllSAxT0zRno",
        b"\x81\x98\x95\xFC\xCD`=\xCD\xB6\x12P\a\xFC\x98u\x1F")

WORDS = 32768  # What the consumer has: 256 KiB.
TOP = (2**32 - 1, 2**32 - 1, 2**32 - 1)

FORM = re.compile(rb"\$argon2id\$v=19\$m=(0|[1-9][0-9]*),t=(0|[1-9][0-9]*),p=(0|[1-9][0-9]*)"
                  rb"\$([A-Za-z0-9+/]*)\$([A-Za-z0-9+/]*)\Z")


def b64(data):
    return base64.b64encode(data).rstrip(b"=")


def unb64(text):
    """The bytes, or None if a character is left over or an unused bit is set."""
    if len(text) % 4 == 1:
        return None
    data = base64.b64decode(text + b"=" * (-len(text) % 4), validate=True)
    return data if b64(data) == text else None


def parse(text):
    """(m, t, p, salt, tag), or None."""
    found = FORM.match(text)
    if not found:
        return None
    m, t, p = (int(found[i]) for i in (1, 2, 3))
    salt, tag = unb64(found[4]), unb64(found[5])
    if salt is None or tag is None or not 8 <= len(salt) <= 48 or not 12 <= len(tag) <= 64:
        return None
    if not (1 <= p <= 255 and 8 * p <= m < 2**32 and 1 <= t < 2**32):
        return None
    return m, t, p, salt, tag


def string(m, t, p, salt, tag):
    return b"$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s" % (m, t, p, b64(salt), b64(tag))


def tag_of(password, salt, m, t, p, size):
    return argon2_reference.argon2(password, salt, b"", b"", p, size, m, t)


def verdict(password, text, limits, words):
    parts = parse(text)
    if parts is None:
        return "NotAHash"
    m, t, p, salt, tag = parts
    if m > limits[0] or t > limits[1] or p > limits[2] or 128 * (m // (4 * p) * 4 * p) > words:
        return "OverLimit"
    return "Right" if tag_of(password, salt, m, t, p, len(tag)) == tag else "Wrong"


def pattern(length, seed=0):
    return bytes((37 * i + 11 + seed) % 256 for i in range(length))


SALT = pattern(16)
BASE = string(8, 1, 1, SALT, tag_of(b"password", SALT, 8, 1, 1, 32))


def changed(old, new):
    if BASE.count(old) != 1:
        raise ValueError(f"{old} is not in the base string once.")
    return BASE.replace(old, new)


def sized(salt, tag):
    """A right string with other lengths."""
    data = pattern(salt, 5)
    return string(8, 1, 1, data, tag_of(b"password", data, 8, 1, 1, tag))


def verify_cases():
    small = (8, 1, 1)
    yield "The right password.", b"password", BASE, small, WORDS
    yield "Another password.", b"passwore", BASE, small, WORDS
    yield "No password.", b"", BASE, small, WORDS
    yield "The memory is exactly long enough.", b"password", BASE, small, 1024
    yield "One word too few.", b"password", BASE, small, 1023
    yield "The memory limit is one too low.", b"password", BASE, (7, 1, 1), WORDS
    yield "No pass is allowed.", b"password", BASE, (8, 0, 1), WORDS
    yield "No lane is allowed.", b"password", BASE, (8, 1, 0), WORDS
    for power, t, p, password, _, text in PUBLISHED:
        # The tags with 64 MiB and more are not computed here. They go over the limit.
        fits = power == 8
        yield ("Published, and right." if fits else "Published, with more memory than there is."), \
            password.encode(), text.encode(), TOP, WORDS
        if fits:
            yield "Published, with another password.", b"passwore", text.encode(), TOP, WORDS
            yield "Published, above the limit for passes.", password.encode(), text.encode(), (256, 1, p), WORDS
    yield "Two lanes, and one is allowed.", b"password", PUBLISHED[3][5].encode(), (256, 2, 1), WORDS
    for text in PUBLISHED_OTHER:
        yield "Published, for Argon2i.", b"password", text.encode(), TOP, WORDS
    for salt, tag in ((8, 12), (9, 13), (10, 14), (48, 64), (47, 63)):
        yield f"A salt of {salt} bytes and a tag of {tag}.", b"password", sized(salt, tag), TOP, WORDS
    for salt, tag in ((7, 32), (49, 32), (16, 11), (16, 65)):
        yield f"A salt of {salt} bytes and a tag of {tag}.", b"password", sized(salt, tag), TOP, WORDS
    head, salt_text, tag_text = BASE.rsplit(b"$", 2)
    # The last characters of both texts have unused bits. The next character of the alphabet sets one.
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    def set_bit(text):
        return text[:-1] + bytes([alphabet[alphabet.index(text[-1]) + 1]])

    for note, text in (
        ("An empty text.", b""),
        ("Only the front.", b"$argon2id$v=19$m="),
        ("No dollar sign in front.", BASE[1:]),
        ("Argon2i.", changed(b"argon2id", b"argon2i")),
        ("Argon2d.", changed(b"argon2id", b"argon2d")),
        ("A capital letter.", changed(b"argon2id", b"Argon2id")),
        ("Version 16.", changed(b"v=19", b"v=16")),
        ("No version, which means 16.", changed(b"$v=19", b"")),
        ("A zero in front of the version.", changed(b"v=19", b"v=019")),
        ("A zero in front of m.", changed(b"m=8", b"m=08")),
        ("A plus sign.", changed(b"m=8", b"m=+8")),
        ("A minus sign.", changed(b"m=8", b"m=-8")),
        ("A space.", changed(b"m=8", b"m= 8")),
        ("No number.", changed(b"m=8", b"m=")),
        ("A hexadecimal number.", changed(b"m=8", b"m=0x8")),
        ("m is 2^32 + 8, which is 8 in 32 bits.", changed(b"m=8", b"m=4294967304")),
        ("t is 2^32 + 1.", changed(b"t=1", b"t=4294967297")),
        ("p is 2^64 + 1.", changed(b"p=1", b"p=18446744073709551617")),
        ("Too little memory for one lane.", changed(b"m=8", b"m=7")),
        ("No pass.", changed(b"t=1", b"t=0")),
        ("No lane.", changed(b"p=1", b"p=0")),
        ("256 lanes.", changed(b"m=8,t=1,p=1", b"m=2048,t=1,p=256")),
        ("255 lanes are a string, but too much memory.", changed(b"m=8,t=1,p=1", b"m=2040,t=1,p=255")),
        ("The highest numbers.", changed(b"m=8,t=1", b"m=4294967295,t=4294967295")),
        ("Another order.", changed(b"m=8,t=1", b"t=1,m=8")),
        ("A parameter is missing.", changed(b",t=1", b"")),
        ("A parameter twice.", changed(b"t=1", b"t=1,t=1")),
        ("A key id.", changed(b"p=1", b"p=1,keyid=AAAA")),
        ("Associated data.", changed(b"p=1", b"p=1,data=AAAA")),
        ("No tag.", head + b"$" + salt_text),
        ("An empty tag.", head + b"$" + salt_text + b"$"),
        ("An empty salt.", head + b"$$" + tag_text),
        ("Padding after the tag.", BASE + b"="),
        ("Padding after the salt.", head + b"$" + salt_text + b"==$" + tag_text),
        ("An unused bit of the salt is set.", head + b"$" + set_bit(salt_text) + b"$" + tag_text),
        ("An unused bit of the tag is set.", head + b"$" + salt_text + b"$" + set_bit(tag_text)),
        ("A character is missing at the end.", BASE[:-1]),
        ("A character of the url alphabet.", head + b"$" + salt_text + b"$-" + tag_text[1:]),
        ("The other one.", head + b"$" + salt_text + b"$_" + tag_text[1:]),
        ("A newline at the end.", BASE + b"\n"),
        ("A zero byte at the end.", BASE + b"\0"),
        ("A field too many.", BASE + b"$"),
        ("A space in front.", b" " + BASE),
        ("Another tag.", head + b"$" + salt_text + b"$" + (b"A" if tag_text[:1] != b"A" else b"B") + tag_text[1:]),
        ("Another salt.", head + b"$" + (b"A" if salt_text[:1] != b"A" else b"B") + salt_text[1:] + b"$" + tag_text),
        ("A byte above 127.", BASE[:-3] + b"\xc3\xa9" + BASE[-1:]),
    ):
        yield note, b"password", text, TOP, WORDS


def hash_cases():
    for note, password, salt, settings in (
        ("The smallest cost.", b"password", SALT, (8, 1, 1)),
        ("No password.", b"", pattern(16, 3), (8, 1, 1)),
        ("Bytes that are no text.", bytes(range(250, 256)) + b"\0", pattern(16, 90), (19, 3, 2)),
        ("Three digits for p.", b"many lanes", pattern(16, 7), (800, 1, 100)),
        ("100 characters, and then more.", pattern(150, 1), pattern(16, 200), (100, 2, 3)),
    ):
        yield note, password, salt, settings
    yield "Too little memory for two lanes.", b"password", SALT, (15, 1, 2)
    yield "No pass.", b"password", SALT, (8, 0, 1)
    yield "No lane.", b"password", SALT, (8, 1, 0)
    yield "256 lanes.", b"password", SALT, (2048, 1, 256)


def form_cases():
    """Strings that are read and written again. No tag is computed."""
    for power, t, p, _, salt, text in PUBLISHED:
        yield "Published.", text.encode(), (2**power, t, p), salt.encode()
    yield "The example of the page.", PAGE[0].encode(), (65536, 2, 1), PAGE[1]
    yield "The highest numbers and the longest lists.", \
        string(2**32 - 1, 2**32 - 1, 255, pattern(48), pattern(64)), (2**32 - 1, 2**32 - 1, 255), pattern(48)
    for size in (12, 13, 14):
        yield "Short lists.", string(10, 10, 1, pattern(size - 4), pattern(size)), (10, 10, 1), pattern(size - 4)


def rehash_cases():
    yield "The same settings.", BASE, (8, 1, 1)
    yield "More memory.", BASE, (16, 1, 1)
    yield "More passes.", BASE, (8, 2, 1)
    yield "More lanes.", BASE, (8, 1, 2)
    yield "A salt of 8 bytes.", sized(8, 32), (8, 1, 1)
    yield "A tag of 16 bytes.", sized(16, 16), (8, 1, 1)
    yield "No string.", changed(b"v=19", b"v=16"), (8, 1, 1)


def literal(data):
    """A byte string for Rattle."""
    out = ""
    for byte in data:
        char = chr(byte)
        out += f"\\{char}" if char in '"\\' else char if 32 <= byte < 127 else f"\\x{byte:02x}"
    return f'b"{out}"'


def settings_literal(settings):
    return "Settings { memory_kib: %d, passes: %d, lanes: %d }" % settings


def cases():
    lines = ["//! Generated by phc/tests/reference.py. Case 1 lives in main.rt.", "",
             "use stack_phc::{Settings, Verdict};", "",
             "use super::{check_form, check_hash, check_rehash, check_verify};", ""]
    index = 1
    groups = []

    def group(name, entries):
        nonlocal index
        groups.append(name)
        lines.append(f"fn {name}(memory: &mut [u64]) -> u8 {{" if name in ("verifies", "hashes")
                     else f"fn {name}() -> u8 {{")
        for note, function, *values in entries:
            index += 1
            lines.extend((f"    // {note}", f"    if !{function}(", *(f"        {value}," for value in values),
                          f"    ) {{ return {index}; }}"))
        lines.extend(("    0", "}", ""))

    group("verifies", [
        (note, "check_verify", literal(password), literal(text), settings_literal(limits), f"memory, {words}",
         f"Verdict::{verdict(password, text, limits, words)}")
        for note, password, text, limits, words in verify_cases()])
    made = []
    for note, password, salt, settings in hash_cases():
        m, t, p = settings
        text = b""
        if 1 <= p <= 255 and m >= 8 * p and t >= 1:
            text = string(m, t, p, salt, tag_of(password, salt, m, t, p, 32))
        made.append((note, "check_hash", literal(password), "&[" + ", ".join(map(str, salt)) + "]",
                     settings_literal(settings), "memory", literal(text)))
    group("hashes", made)
    group("forms", [(note, "check_form", literal(text), settings_literal(settings), literal(salt))
                    for note, text, settings, salt in form_cases()])
    group("rehashes", [
        (note, "check_rehash", literal(text), settings_literal(settings),
         "false" if (parts := parse(text)) and parts[:3] == settings and len(parts[3]) == 16
         and len(parts[4]) == 32 else "true")
        for note, text, settings in rehash_cases()])
    lines.append("pub(super) fn run(memory: &mut [u64]) -> u8 {")
    for name in groups:
        argument = "memory" if name in ("verifies", "hashes") else ""
        lines.extend((f"    let failed = {name}({argument});", "    if failed != 0 {", "        return failed;", "    }"))
    lines.extend(("    0", "}", ""))
    if index > 255:
        raise ValueError("The number of a case does not fit the exit code.")
    return "\n".join(lines), index


def numbers(data, indent):
    """A list of bytes for AnTT, wrapped at twenty a line."""
    rows = [" ∷ ".join(map(str, data[i:i + 20])) for i in range(0, len(data), 20)]
    return " ∷\n".join(" " * indent + row for row in rows) + " ∷ []"


def examples():
    out = ["""-- Generated by phc/tests/reference.py. The definitions at work on three strings. The checker computes both
-- sides.

from Rattle.stack_argon2.specs.Defs use
    G, GB, GB_at, H', P, P_at, address_block, argon2id, mul_add
from Rattle.stack_blake2b.specs.Defs use
    F, IV, SIGMA, blake2b, block_at, columns, diagonals, finalize, h0, hash_input, last_block, mix, pad,
    param, rotr, round, start, word_at
from Rattle.stack_blake2b.specs.Defs use G as blake2b_G
from Rattle.stack_phc.specs.Defs use hash_string
from native.List use length, replicate
from std.List use List, [], ◌∷◌
from std.Path use refl, ◌≡◌
from text.TextBytes use bytes
"""]
    for name, note, text in (
        ("page", "The example of https://c2sp.org/phc-strings. Its tag was made with a secret, so only the text is\n"
                 "-- checked here.", PAGE[0].encode()),
        ("published", "A string of the Argon2 reference program, src/test.c. Its tag is left to the compiled\n"
                      "-- tests, since computing it here goes over the checker's step limit.", PUBLISHED[2][5].encode()),
        ("small", "A string with the smallest cost, made by the model in Python.", BASE),
    ):
        m, t, p, salt, tag = parse(text)
        out.append(f"""-- {note}
abbrev pub {name}_salt : List ℕ
{name}_salt =
{numbers(salt, 2)}

abbrev pub {name}_tag : List ℕ
{name}_tag =
{numbers(tag, 2)}

pub string-{name} :
  hash_string {m} {t} {p} {name}_salt {name}_tag
    ≡ bytes "{text.decode()}"
string-{name} = refl
""")
    out.append("""-- Its tag is the Argon2id tag of "password".
pub tag-small : argon2id (bytes "password") small_salt [] [] 1 (length small_tag) 8 1 ≡ small_tag
unfolding
    G GB GB_at H' P P_at address_block mul_add
    F blake2b_G IV SIGMA blake2b block_at columns diagonals finalize h0 hash_input last_block mix pad param
    replicate rotr round start word_at
tag-small = refl
""")
    return "\n".join(out).replace("from native.List use", "from Prim.Native.Nat use ℕ\nfrom native.List use", 1)


def survey():
    """The published strings against the model, and the model against itself."""
    for power, t, p, password, salt, text in PUBLISHED:
        parts = parse(text.encode())
        if parts is None or parts[:4] != (2**power, t, p, salt.encode()) or string(*parts) != text.encode():
            raise ValueError(f"The model reads {text} differently.")
        if power == 8 and tag_of(password.encode(), salt.encode(), 2**power, t, p, 32) != parts[4]:
            raise ValueError(f"The model computes another tag for {text}.")
    if parse(PAGE[0].encode())[3] != PAGE[1]:
        raise ValueError("The model reads the salt of the page's example differently.")
    # Change each byte of a string to each other value. Whatever is still read must be written the same.
    accepted = 0
    for at in range(len(BASE)):
        for byte in range(256):
            text = BASE[:at] + bytes([byte]) + BASE[at + 1:]
            parts = parse(text)
            if parts is not None:
                accepted += 1
                if string(*parts) != text:
                    raise ValueError(f"{text} is read, and written differently.")
    return accepted


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    cli.add_argument("--emit-examples", action="store_true", help="print lemmas/Examples.antt")
    arguments = cli.parse_args()
    text, count = cases()
    if arguments.emit:
        print(text, end="")
        return
    if arguments.emit_examples:
        print(examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale phc cases. Review the output of --emit")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale phc examples. Review the output of --emit-examples")
    accepted = survey()
    print(f"Checked {count - 1} generated cases, {len(PUBLISHED)} published strings of the reference program, and "
          f"{accepted} strings that differ in one byte or none.")


if __name__ == "__main__":
    main()
