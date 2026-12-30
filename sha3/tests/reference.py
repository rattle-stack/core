"""Generate the executable SHA-3 vectors and check them against hashlib and a model of FIPS 202."""

import argparse
import hashlib
from pathlib import Path


HERE = Path(__file__).resolve().parent
ABC = b"abc"
BITS_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
BITS_896 = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
            b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
BITS_1600 = b"\xa3" * 200
# Two messages of NIST's validation file SHA3_256ShortMsg.rsp, one byte short of a block and a block long.
NIST_135 = bytes.fromhex("b1f6076509938432145bb15dbe1a7b2e007934be5f753908b50fd24333455970a7429f2ffbd28bd6fe1804c4688311f3"
                         "18fe3fcd9f6744410243e115bcb00d7e039a4fee4c326c2d119c42abd2e8f4155a44472643704cc0bc72403b8a8ab0fd"
                         "4d68e04a059d6e5ed45033b906326abb4eb4147052779bad6a03b55ca5bd8b140e131bed2dfada")
NIST_136 = bytes.fromhex("56ea14d7fcb0db748ff649aaa5d0afdc2357528a9aad6076d73b2805b53d89e73681abfad26bee6c0f3d20215295f354"
                         "f538ae80990d2281be6de0f6919aa9eb048c26b524f4d91ca87b54c0c54aa9b54ad02171e8bf31e8d158a9f586e92ffc"
                         "e994ecce9a5185cc80364d50a6f7b94849a914242fcb73f33a86ecc83c3403630d20650ddb8cd9c4")
# Values that NIST publishes: its example files for the empty message and the 1600-bit message, and
# the validation file above. SHAKE's are the start of the output that the example files show.
NIST = (
    ("sha3_256", b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
    ("sha3_256", BITS_1600, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787"),
    ("sha3_256", NIST_135, "f82d9602b231d332d902cb6436b15aef89acc591cb8626233ced20c0a6e80d7a"),
    ("sha3_256", NIST_136, "4beae3515ba35ec8cbd1d94567e22b0d7809c466abfbafe9610349597ba15b45"),
    ("sha3_512", BITS_1600, "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca8"
                            "1b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"),
    ("shake128", b"", "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
                      "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"),
    ("shake256", b"", "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
                      "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"),
)
# The known digests of "abc" and of the longer messages that FIPS 180 uses for SHA-2. They are not in
# NIST's SHA-3 example files.
KNOWN = (
    ("sha3_256", ABC, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
    ("sha3_256", BITS_448, "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"),
    ("sha3_256", BITS_896, "916f6061fe879741ca6469b43971dfdb28b1a32dc36cb3254e812be27aad1d18"),
    ("sha3_512", ABC, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e"
                      "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"),
)
# Rate in bytes, domain suffix with the padding's first bit, and digest length (none for SHAKE).
KINDS = {"sha3_256": (136, 0x06, 32), "sha3_512": (72, 0x06, 64),
         "shake128": (168, 0x1F, None), "shake256": (136, 0x1F, None)}


def pattern(size):
    return bytes((i * 37 + 11) % 256 for i in range(size))


# The lengths around the ends of blocks of each rate, where the padding takes its short form.
MESSAGES_256 = (b"", ABC, BITS_448, BITS_896, BITS_1600, NIST_135, NIST_136,
                *(pattern(size) for size in (1, 7, 8, 134, 135, 136, 137, 271, 272, 273, 500)),
                b"\xff" * 136)
MESSAGES_512 = (b"", ABC, BITS_1600, *(pattern(size) for size in (70, 71, 72, 73, 143, 144, 145)))
# A message, and how much output is wanted. The output passes the ends of blocks too.
OUTPUTS_128 = ((b"", 0), (b"", 32), (ABC, 1), (BITS_1600, 64), (pattern(167), 167), (pattern(168), 168),
               (pattern(169), 169), (pattern(10), 336), (pattern(10), 337), (pattern(400), 511))
OUTPUTS_256 = ((b"", 0), (b"", 64), (ABC, 1), (BITS_1600, 64), (pattern(135), 135), (pattern(136), 136),
               (pattern(137), 137), (pattern(10), 272), (pattern(10), 273), (pattern(400), 511))


# A model of FIPS 202 that works on single bits, as the standard is written, and not on lanes.
# A state is a dictionary from (x, y, z) to a bit.
COORDINATES = [(x, y, z) for y in range(5) for x in range(5) for z in range(64)]


def register_bits():
    """Algorithm 5: the bits rc(0) .. rc(254)."""
    bits, r = [], [1, 0, 0, 0, 0, 0, 0, 0]
    for _ in range(255):
        bits.append(r[0])
        r = [0] + r
        for i in (0, 4, 5, 6):
            r[i] ^= r[8]
        r = r[:8]
    return bits


RC_BITS = register_bits()


def walk_offsets():
    """Algorithm 2: the offset of each lane."""
    offsets, x, y = {(0, 0): 0}, 1, 0
    for t in range(24):
        offsets[x, y] = (t + 1) * (t + 2) // 2
        x, y = y, (2 * x + 3 * y) % 5
    return offsets


OFFSETS = walk_offsets()


def permute(a):
    """KECCAK-p[1600, 24], sections 3.2 and 3.3."""
    for ir in range(24):
        c = {(x, z): a[x, 0, z] ^ a[x, 1, z] ^ a[x, 2, z] ^ a[x, 3, z] ^ a[x, 4, z]
             for x in range(5) for z in range(64)}
        a = {(x, y, z): a[x, y, z] ^ c[(x - 1) % 5, z] ^ c[(x + 1) % 5, (z - 1) % 64] for x, y, z in COORDINATES}
        a = {(x, y, z): a[x, y, (z - OFFSETS[x, y]) % 64] for x, y, z in COORDINATES}
        a = {(x, y, z): a[(x + 3 * y) % 5, x, z] for x, y, z in COORDINATES}
        a = {(x, y, z): a[x, y, z] ^ ((a[(x + 1) % 5, y, z] ^ 1) & a[(x + 2) % 5, y, z]) for x, y, z in COORDINATES}
        for j in range(7):
            a[0, 0, 2 ** j - 1] ^= RC_BITS[(j + 7 * ir) % 255]
    return a


def lanes(a):
    return [sum(a[x, y, z] << z for z in range(64)) for y in range(5) for x in range(5)]


def model(kind, message, size):
    """Sections 4 to 6, on bit strings: the suffix, pad10*1 and the sponge."""
    rate = 8 * KINDS[kind][0]
    bits = [byte >> i & 1 for byte in message for i in range(8)]
    bits += [0, 1] if kind.startswith("sha3") else [1, 1, 1, 1]
    bits += [1] + [0] * ((-len(bits) - 2) % rate) + [1]
    state = {place: 0 for place in COORDINATES}
    for start in range(0, len(bits), rate):
        for place, bit in zip(COORDINATES, bits[start:start + rate]):
            state[place] ^= bit
        state = permute(state)
    out = [state[place] for place in COORDINATES[:rate]]
    while len(out) < 8 * size:
        state = permute(state)
        out += [state[place] for place in COORDINATES[:rate]]
    return bytes(sum(out[8 * i + j] << j for j in range(8)) for i in range(size))


def library(kind, message, size):
    if kind.startswith("sha3"):
        return getattr(hashlib, kind)(message).digest()
    return getattr(hashlib, kind.replace("shake", "shake_"))(message).digest(size)


def answer(kind, message, size=None):
    size = KINDS[kind][2] or size or 0
    value = library(kind, message, size)
    if model(kind, message, size) != value:
        raise ValueError(f"The model and hashlib disagree on {kind} of {len(message)} bytes.")
    return value


def literal(data, indent):
    """An array literal, wrapped at sixteen bytes a line."""
    rows = [", ".join(f"{byte:#04x}" for byte in data[i:i + 16]) for i in range(0, len(data), 16)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


def table(name, words):
    rows = [", ".join(f"{word:#018x}" for word in words[i:i + 4]) for i in range(0, len(words), 4)]
    return [f"pub(super) const {name}: [u64; {len(words)}] = [", *(f"    {row}," for row in rows), "];", ""]


def permutations():
    once = permute({place: 0 for place in COORDINATES})
    return lanes(once), lanes(permute(once))


def cases():
    """Each case: the checking function, the message, the expected bytes."""
    found = [("check_256", m, answer("sha3_256", m)) for m in MESSAGES_256]
    found += [("check_512", m, answer("sha3_512", m)) for m in MESSAGES_512]
    found += [("check_shake128", m, answer("shake128", m, size)) for m, size in OUTPUTS_128]
    found += [("check_shake256", m, answer("shake256", m, size)) for m, size in OUTPUTS_256]
    return found


def vectors():
    once, twice = permutations()
    lines = ["//! Generated by sha3/tests/reference.py. Cases 1 and 2 live in main.rt.",
             "", "use super::{check_256, check_512, check_shake128, check_shake256};", "",
             "/// The SHA3-256 digest of \"abc\".",
             f"pub(super) const ABC: [u8; 32] = {literal(answer('sha3_256', ABC), 0)};", "",
             "/// KECCAK-f[1600] of the zero state.", *table("ONCE", once),
             "/// KECCAK-f[1600] of that state.", *table("TWICE", twice),
             "pub(super) fn run() -> u8 {"]
    index = 2
    for check, message, expected in cases():
        index += 1
        lines.extend((f"    // {len(message)} bytes in, {len(expected)} bytes out.",
                      f"    if !{check}(",
                      f"        &{literal(message, 8)},",
                      f"        &{literal(expected, 8)},",
                      f"    ) {{ return {index}; }}"))
    if index > 255:
        raise ValueError("A process exit code holds at most 255 cases.")
    return "\n".join([*lines, "    0", "}", ""])


def numbers(path, start, end):
    """The numbers of a table in a source file."""
    text = path.read_text(encoding="utf-8")
    text = text[text.index(start) + len(start):]
    body = text[:text.index(end)].replace("∷", ",")
    return [int(entry, 0) for entry in body.replace("\n", " ").split(",") if entry.strip()]


def survey():
    """The published values, the tables in both sources, and every length up to 340 bytes."""
    for kind, message, value in NIST + KNOWN:
        if library(kind, message, len(value) // 2).hex() != value:
            raise ValueError(f"hashlib differs from a published value of {kind}.")
    constants = [sum(RC_BITS[(j + 7 * ir) % 255] << (2 ** j - 1) for j in range(7)) for ir in range(24)]
    if numbers(HERE.parent / "src/lib.rt", "const RC: [u64; 24] = [", "]") != constants:
        raise ValueError("The round constants are not those of algorithm 5.")
    offsets = [OFFSETS[x, y] for y in range(5) for x in range(5)]
    if numbers(HERE.parent / "specs/Defs.antt", "\noffsets =\n", "[]") != offsets:
        raise ValueError("The offsets are not those of algorithm 2.")
    for size in range(341):
        # One function for each length, so that the model on bits stays quick enough.
        kind = tuple(KINDS)[size % 4]
        answer(kind, pattern(size), size)
    return 341


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    if cli.parse_args().emit:
        print(vectors(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale SHA-3 vectors. Review the output of --emit")
    lengths = survey()
    print(f"Checked {len(cases())} cases, {len(NIST)} values from NIST, {len(KNOWN)} other known values, {lengths} lengths "
          "and the tables of constants and offsets against hashlib and FIPS 202.")


if __name__ == "__main__":
    main()
