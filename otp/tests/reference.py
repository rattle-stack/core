"""Generate the executable one-time code vectors and check them against hashlib, hmac and the RFCs."""

import argparse
import hashlib
import hmac
from pathlib import Path


HERE = Path(__file__).resolve().parent
MASK = 0xFFFFFFFF
LAST = 2 ** 64 - 1
BITS_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
# RFC 3174 section 7.3, which has the two messages of FIPS 180 first.
RFC3174 = (
    (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
    (BITS_448, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
    (b"a" * 1000000, "34aa973cd4c4daa4f61eeb2bdbad27316534016f"),
    (b"01234567" * 80, "dea356a2cddd90c7a7ecedc5ebb563934f460452"),
)
SECRET = b"12345678901234567890"
# RFC 4226 appendix D: for counts 0 to 9 the HMAC value, the truncated value and the code.
RFC4226 = (
    ("cc93cf18508d94934c64b65d8ba7667fb7cde4b0", 1284755224, 755224),
    ("75a48a19d4cbe100644e8ac1397eea747a2d33ab", 1094287082, 287082),
    ("0bacb7fa082fef30782211938bc1c5e70416ff44", 137359152, 359152),
    ("66c28227d03a2d5529262ff016a1e6ef76557ece", 1726969429, 969429),
    ("a904c900a64b35909874b33e61c5938a8e15ed1c", 1640338314, 338314),
    ("a37e783d7b7233c083d4f62926c7a25f238d0316", 868254676, 254676),
    ("bc9cd28561042c83f219324d3c607256c03272ae", 1918287922, 287922),
    ("a4fb960c0bc06e1eabb804e5b397cdc4b45596fa", 82162583, 162583),
    ("1b3c89f65e6c9e883012052823443f048b4332db", 673399871, 399871),
    ("1637409809a679dc698207310c8c7fc07290d9e5", 645520489, 520489),
)
# RFC 6238 appendix B with X = 30 and eight digits. The text there gives the 20-byte secret for every
# hash. Its erratum 2866 and its program use 32 bytes for SHA-256, and the table holds only for those.
SECRETS = {"Sha1": SECRET, "Sha256": b"12345678901234567890123456789012"}
RFC6238 = (
    (59, "94287082", "46119246"),
    (1111111109, "07081804", "68084774"),
    (1111111111, "14050471", "67062674"),
    (1234567890, "89005924", "91819424"),
    (2000000000, "69279037", "90698825"),
    (20000000000, "65353130", "77737706"),
)


def pattern(size):
    return bytes((i * 37 + 11) % 256 for i in range(size))


MESSAGES = (b"", b"abc", BITS_448, b"01234567" * 80,
            *(pattern(size) for size in (1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 200)))
SIZES = ((0, 0), (1, 8), (20, 8), (63, 8), (64, 8), (65, 8), (131, 60), (200, 120))


def rotl(n, x):
    return (x << n | x >> (32 - n)) & MASK


def sha1_model(message):
    """FIPS 180-4, sections 5 and 6.1."""
    data = message + b"\x80" + bytes((119 - len(message)) % 64) + (8 * len(message)).to_bytes(8, "big")
    state = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0)
    for start in range(0, len(data), 64):
        w = [int.from_bytes(data[i:i + 4], "big") for i in range(start, start + 64, 4)]
        for t in range(16, 80):
            w.append(rotl(1, w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]))
        a, b, c, d, e = state
        for t in range(80):
            if t < 20:
                mixed, k = b & c ^ ~b & d, 0x5A827999
            elif t < 40:
                mixed, k = b ^ c ^ d, 0x6ED9EBA1
            elif t < 60:
                mixed, k = b & c ^ b & d ^ c & d, 0x8F1BBCDC
            else:
                mixed, k = b ^ c ^ d, 0xCA62C1D6
            a, b, c, d, e = (rotl(5, a) + mixed + e + k + w[t]) & MASK, a, rotl(30, b), c, d
        state = tuple((x + y) & MASK for x, y in zip(state, (a, b, c, d, e)))
    return b"".join(word.to_bytes(4, "big") for word in state)


def sha1(message):
    value = hashlib.sha1(message).digest()
    if sha1_model(message) != value:
        raise ValueError(f"The model and hashlib disagree on {len(message)} bytes.")
    return value


def tag(name, key, message):
    """HMAC by Python, and with SHA-1 by RFC 2104 over the model too."""
    value = hmac.new(key, message, name.lower()).digest()
    if name == "Sha1":
        block = (key if len(key) <= 64 else sha1_model(key)).ljust(64, b"\0")
        inner = sha1_model(bytes(b ^ 0x36 for b in block) + message)
        if sha1_model(bytes(b ^ 0x5C for b in block) + inner) != value:
            raise ValueError("The model of HMAC and Python's hmac disagree.")
    return value


def truncated(mac):
    """RFC 4226 section 5.3."""
    offset = mac[-1] & 15
    return int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF


def hotp(name, key, counter, digits):
    return truncated(tag(name, key, counter.to_bytes(8, "big"))) % 10 ** digits


def newest(name, key, code, digits, counters):
    """The largest counter with this code, or None."""
    found = [n for n in counters if 0 <= n <= LAST and hotp(name, key, n, digits) == code]
    return max(found, default=None)


def verify_totp(name, key, code, time, step, digits, window, last_used):
    now = time // step
    return newest(name, key, code, digits,
                  (n for n in range(now - window, now + window + 1) if last_used is None or n > last_used))


def verify_hotp(name, key, code, following, digits, ahead):
    return newest(name, key, code, digits, range(following, following + ahead + 1))


def twins():
    """A time whose window of 255 steps holds two counters with the same code of six digits."""
    now = 1000
    while True:
        seen = {}
        for n in range(now - 255, now + 256):
            code = hotp("Sha1", SECRET, n, 6)
            if code in seen:
                return now, seen[code], n, code
            seen[code] = n
        now += 511


def checks():
    """Calls of verify_totp: hash, code, time, step, digits, window and last used counter."""
    def code(counter, digits=6, name="Sha1"):
        return hotp(name, SECRETS[name], counter, digits)

    time = 1111111109
    now = time // 30
    for apart in (-2, -1, 0, 1, 2):
        yield "Sha1", code(now + apart), time, 30, 6, 1, None
    yield "Sha256", code(now - 1, 8, "Sha256"), time, 30, 8, 1, None
    yield "Sha1", code(now, 7), time, 30, 7, 0, None
    # Already used, used one step before, and used later than every counter of the window.
    yield "Sha1", code(now), time, 30, 6, 1, now
    yield "Sha1", code(now), time, 30, 6, 1, now - 1
    yield "Sha1", code(now + 1), time, 30, 6, 1, now
    yield "Sha1", code(now), time, 30, 6, 1, now - 5
    yield "Sha1", code(now), time, 30, 6, 1, now + 1
    yield "Sha1", code(now), time, 30, 6, 1, LAST
    # Around time zero and around the largest time.
    yield "Sha1", code(0), 0, 30, 6, 1, None
    yield "Sha1", code(0), 59, 30, 6, 255, None
    yield "Sha1", code(0), 59, 30, 6, 255, 0
    yield "Sha1", code(1), 29, 30, 6, 1, 0
    yield "Sha1", code(LAST), LAST, 1, 6, 255, None
    yield "Sha1", code(LAST), LAST - 1, 1, 6, 1, LAST - 1
    yield "Sha1", code(LAST), LAST, 1, 6, 1, LAST
    yield "Sha1", code(LAST - 2), LAST, 1, 6, 1, None
    # A number that no code of six digits has.
    yield "Sha1", code(now) + 10 ** 6, time, 30, 6, 1, None
    # Two counters with the same code. The newest is returned, and then neither is left.
    middle, first, second, both = twins()
    yield "Sha1", both, 30 * middle, 30, 6, 255, None
    yield "Sha1", both, 30 * middle, 30, 6, 255, first
    yield "Sha1", both, 30 * middle, 30, 6, 255, second


def counted():
    """Calls of verify_hotp: code, next counter, digits and how many counters ahead."""
    for counter, following, ahead in ((7, 7, 0), (7, 5, 2), (7, 4, 2), (7, 8, 5), (LAST, LAST, 255),
                                      (LAST, LAST - 3, 255), (0, 0, 255), (260, 5, 255), (261, 5, 255)):
        yield hotp("Sha1", SECRET, counter, 6), following, 6, ahead


def literal(data, indent):
    """An array literal, wrapped at sixteen bytes a line."""
    rows = [", ".join(f"{byte:#04x}" for byte in data[i:i + 16]) for i in range(0, len(data), 16)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


def option(value):
    return "None" if value is None else f"Some({value})"


def vectors():
    lines = ["//! Generated by otp/tests/reference.py. Cases 1–5 live in main.rt.", "",
             "use stack_otp::{Hash, verify_hotp, verify_totp};",
             "use super::{check_hmac, check_hotp, check_sha1, check_totp, is_counter, no_counter};", "",
             "/// The secret of RFC 4226, appendix D.",
             f"const SECRET: [u8; 20] = {literal(SECRET, 0)};", "",
             "/// The secret of RFC 6238, appendix A, for SHA-256.",
             f"const SECRET_32: [u8; 32] = {literal(SECRETS['Sha256'], 0)};", "",
             "pub(super) fn run() -> u8 {"]
    names = {"Sha1": "SECRET", "Sha256": "SECRET_32"}
    index = 5

    def case(note, call):
        nonlocal index
        index += 1
        lines.extend((f"    // {note}", f"    if !{call} {{ return {index}; }}"))

    def arrays(function, *values):
        return f"{function}(\n" + "".join(f"        &{literal(data, 8)},\n" for data in values) + "    )"

    def found(call, expected):
        return f"no_counter({call})" if expected is None else f"is_counter({call}, {expected})"

    for data in MESSAGES:
        case(f"SHA-1 of {len(data)} bytes.", arrays("check_sha1", data, sha1(data)))
    for key_size, size in SIZES:
        key, data = pattern(key_size), pattern(size)
        case(f"HMAC with a key of {key_size} bytes and a message of {size}.",
             arrays("check_hmac", key, data, tag("Sha1", key, data)))
    for counter, (_, _, code) in enumerate(RFC4226):
        case(f"RFC 4226, appendix D, count {counter}.",
             f'check_hotp(Hash::Sha1, &SECRET, {counter}, {code}, b"{code:06}")')
    for name, counter, digits in (("Sha1", 2, 7), ("Sha1", 2, 8), ("Sha256", LAST, 6), ("Sha256", 2 ** 32, 8)):
        code = hotp(name, SECRETS[name], counter, digits)
        case(f"{digits} digits.",
             f'check_hotp(Hash::{name}, &{names[name]}, {counter}, {code}, b"{code:0{digits}}")')
    for time, one, other in RFC6238:
        for name, code in (("Sha1", one), ("Sha256", other)):
            case(f"RFC 6238, appendix B, time {time}: {code}.",
                 f"check_totp(Hash::{name}, &{names[name]}, {time}, {int(code)})")
    for name, code, time, step, digits, window, last_used in checks():
        expected = verify_totp(name, SECRETS[name], code, time, step, digits, window, last_used)
        call = (f"verify_totp(Hash::{name}, &{names[name]}, {code}, {time}, {step}, {digits}, {window}, "
                f"{option(last_used)})")
        case(f"Counter {time // step}, window {window}.", found(call, expected))
    for code, following, digits, ahead in counted():
        expected = verify_hotp("Sha1", SECRET, code, following, digits, ahead)
        call = f"verify_hotp(Hash::Sha1, &SECRET, {code}, {following}, {digits}, {ahead})"
        case(f"From counter {following}, {ahead} ahead.", found(call, expected))
    if index > 255:
        raise ValueError("A process exit code holds at most 255 cases.")
    return "\n".join([*lines, "    0", "}", ""]), index


def survey():
    """Every published value, many lengths, and the two products that stand for divisions."""
    for message, value in RFC3174:
        if sha1(message).hex() != value:
            raise ValueError("SHA-1 differs from a digest of RFC 3174.")
    for counter, (mac, number, code) in enumerate(RFC4226):
        value = tag("Sha1", SECRET, counter.to_bytes(8, "big"))
        if (value.hex(), truncated(value), hotp("Sha1", SECRET, counter, 6)) != (mac, number, code):
            raise ValueError("HOTP differs from RFC 4226, appendix D.")
    for time, one, other in RFC6238:
        for name, code in (("Sha1", one), ("Sha256", other)):
            if f"{hotp(name, SECRETS[name], time // 30, 8):08}" != code:
                raise ValueError("TOTP differs from RFC 6238, appendix B.")
    for factor, shift, power, bits in ((2251799814, 51, 10 ** 6, 31), (3602879702, 55, 10 ** 7, 31),
                                       (2882303762, 58, 10 ** 8, 31), (3435973837, 35, 10, 32)):
        top = 2 ** bits
        quotients = {*range(1000), *range(top // power - 1000, top // power + 1)}
        for x in {q * power + end for q in quotients if q >= 0 for end in (0, power - 1)}:
            if x < top and (x * factor >> shift != x // power or x * factor >= 2 ** 64):
                raise ValueError("A product and a shift differ from a division.")
    for size in range(301):
        sha1(pattern(size))
    for key_size in range(141):
        for size in (0, 8, 55, 64):
            tag("Sha1", pattern(key_size), pattern(size))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    emit = cli.parse_args().emit
    text, cases = vectors()
    if emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale one-time code vectors. Review the output of --emit")
    survey()
    print(f"Checked {cases - 5} generated cases, the values of RFC 3174, RFC 4226 and RFC 6238, and 301 "
          "message lengths against Python's hashlib and hmac.")


if __name__ == "__main__":
    main()
