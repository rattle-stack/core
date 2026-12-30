"""Generate the executable SHA-512 and SHA-384 vectors and check them against hashlib and a model of FIPS 180-4."""

import argparse
import hashlib
from pathlib import Path


HERE = Path(__file__).resolve().parent
MASK = 0xFFFFFFFFFFFFFFFF
ABC = b"abc"
BITS_448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
BITS_896 = (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
            b"hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")
# NIST's published SHA-512 and SHA-384 digests of the messages above, of "" and of a million letters a.
PUBLISHED = {
    b"": ("cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
        "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"),
    ABC: ("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    BITS_896: ("8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018"
        "501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"),
    b"a" * 1000000: ("e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb"
        "de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b",
        "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985"),
}


def pattern(size):
    return bytes((i * 37 + 11) % 256 for i in range(size))


# The lengths around the ends of blocks and around the place of the length field.
MESSAGES = (b"", ABC, BITS_448, BITS_896,
            *(pattern(size) for size in (1, 64, 111, 112, 113, 119, 120, 127, 128, 129, 239, 240, 256, 300)),
            bytes(128), b"\xff" * 128)
# A message cut in two at an offset. Each piece is fed by its own call.
SPLITS = (
    (b"", 0),
    (ABC, 0),
    (ABC, 1),
    (ABC, 3),
    (BITS_896, 56),
    (pattern(256), 127),
    (pattern(256), 128),
    (pattern(256), 129),
    (pattern(300), 128),
    (pattern(300), 265),
)


def primes(count):
    found = []
    candidate = 2
    while len(found) < count:
        if all(candidate % p for p in found):
            found.append(candidate)
        candidate += 1
    return found


def root_bits(prime, degree):
    """The first 64 bits of the fractional part of a prime's square or cube root."""
    target = prime << (64 * degree)
    low, high = 0, target
    while low < high:
        middle = (low + high + 1) // 2
        if middle ** degree <= target:
            low = middle
        else:
            high = middle - 1
    return low & MASK


K = [root_bits(p, 3) for p in primes(80)]
H512 = [root_bits(p, 2) for p in primes(8)]
H384 = [root_bits(p, 2) for p in primes(16)[8:]]


def rotr(n, x):
    return (x >> n | x << (64 - n)) & MASK


def model(message, start):
    """FIPS 180-4, sections 5 and 6.4, with the constants computed from the primes."""
    data = message + b"\x80" + bytes((239 - len(message)) % 128) + (8 * len(message)).to_bytes(16, "big")
    if len(data) % 128:
        raise ValueError("The padding does not end a block.")
    state = start
    for first in range(0, len(data), 128):
        w = [int.from_bytes(data[i:i + 8], "big") for i in range(first, first + 128, 8)]
        for t in range(16, 80):
            s0 = rotr(1, w[t - 15]) ^ rotr(8, w[t - 15]) ^ w[t - 15] >> 7
            s1 = rotr(19, w[t - 2]) ^ rotr(61, w[t - 2]) ^ w[t - 2] >> 6
            w.append((s1 + w[t - 7] + s0 + w[t - 16]) & MASK)
        a, b, c, d, e, f, g, h = state
        for t in range(80):
            t1 = h + (rotr(14, e) ^ rotr(18, e) ^ rotr(41, e)) + (e & f ^ ~e & g) + K[t] + w[t]
            t2 = (rotr(28, a) ^ rotr(34, a) ^ rotr(39, a)) + (a & b ^ a & c ^ b & c)
            a, b, c, d, e, f, g, h = (t1 + t2) & MASK, a, b, c, (d + t1) & MASK, e, f, g
        state = [(x + y) & MASK for x, y in zip(state, (a, b, c, d, e, f, g, h))]
    return b"".join(word.to_bytes(8, "big") for word in state)


def digests(message):
    """The SHA-512 and the SHA-384 digest, each from hashlib and from the model."""
    values = hashlib.sha512(message).digest(), hashlib.sha384(message).digest()
    if (model(message, H512), model(message, H384)[:48]) != values:
        raise ValueError(f"The model and hashlib disagree on {len(message)} bytes.")
    return values


def literal(data, indent):
    """An array literal, wrapped at sixteen bytes a line."""
    rows = [", ".join(f"{byte:#04x}" for byte in data[i:i + 16]) for i in range(0, len(data), 16)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


def vectors():
    lines = ["//! Generated by sha512/tests/reference.py. Cases 1–6 live in main.rt.",
             "", "use super::{check_split, check_whole};"]
    for name, text, message in (("ABC", '"abc"', ABC), ("MILLION", "a million letters a", b"a" * 1000000)):
        for bits, value in zip((512, 384), (hashlib.sha512(message), hashlib.sha384(message))):
            lines.extend(("", f"/// The SHA-{bits} digest of {text}.",
                          f"pub(super) const {name}_{bits}: [u8; {bits // 8}] = {literal(value.digest(), 0)};"))
    lines.extend(("", "pub(super) fn run() -> u8 {"))
    index = 6
    for data in MESSAGES:
        index += 1
        long, short = digests(data)
        lines.extend((f"    // {len(data)} bytes.",
                      "    if !check_whole(",
                      f"        &{literal(data, 8)},",
                      f"        &{literal(long, 8)},",
                      f"        &{literal(short, 8)},",
                      f"    ) {{ return {index}; }}"))
    for data, cut in SPLITS:
        index += 1
        long, short = digests(data)
        lines.extend((f"    // {len(data)} bytes, cut after {cut}.",
                      "    if !check_split(",
                      f"        &{literal(data[:cut], 8)},",
                      f"        &{literal(data[cut:], 8)},",
                      f"        &{literal(long, 8)},",
                      f"        &{literal(short, 8)},",
                      f"    ) {{ return {index}; }}"))
    if index > 255:
        raise ValueError("A process exit code holds at most 255 cases.")
    return "\n".join([*lines, "    0", "}", ""])


def table(path, start, end):
    """The numbers of a table in a source file."""
    text = path.read_text(encoding="utf-8")
    text = text[text.index(start) + len(start):]
    body = text[:text.index(end)].replace("∷", ",")
    return [int(entry, 16) for entry in body.replace("\n", " ").split(",") if entry.strip()]


def survey():
    """The published digests, the constants in both sources, and every length up to 600 bytes."""
    for message, (long, short) in PUBLISHED.items():
        if (hashlib.sha512(message).hexdigest(), hashlib.sha384(message).hexdigest()) != (long, short):
            raise ValueError("hashlib differs from a published digest.")
    source, specs = HERE.parent / "src/lib.rt", HERE.parent / "specs/Defs.antt"
    for name, count, values in (("K", 80, K), ("H512", 8, H512), ("H384", 8, H384)):
        code = table(source, f"const {name}: [u64; {count}] = [", "]")
        if code != values or table(specs, f"\n{name} =\n", "[]") != values:
            raise ValueError(f"The table {name} does not come from the roots of the first primes.")
    for size in range(601):
        digests(pattern(size))
    return 601


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    if cli.parse_args().emit:
        print(vectors(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale SHA-512 and SHA-384 vectors. Review the output of --emit")
    lengths = survey()
    print(f"Checked {len(MESSAGES)} messages, {len(SPLITS)} cuts, {2 * len(PUBLISHED)} published digests, "
          f"{lengths} lengths and both copies of the constants against hashlib and FIPS 180-4.")


if __name__ == "__main__":
    main()
