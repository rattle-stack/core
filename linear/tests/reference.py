"""Check the compiled-test fixtures and audit the binary64 vector model."""
from __future__ import annotations

import argparse
from itertools import product
import math
from pathlib import Path
import random
import struct

HERE = Path(__file__).resolve().parent
F32, U32 = struct.Struct(">f"), struct.Struct(">I")
SIGN, NORMAL, INF = 0x80000000, 0x00800000, 0x7F800000
LARGEST, NAN = INF - 1, 0x7FC00000


def bits(x):
    """Round to binary32 with a sentinel for any NaN."""
    if math.isnan(x):
        return NAN
    try:
        return U32.unpack(F32.pack(x))[0]
    except OverflowError:
        return INF if x > 0 else SIGN | INF


def decode(words):
    return tuple(F32.unpack(U32.pack(w))[0] for w in words)


def vec(*values):
    return tuple(map(bits, values))


# The operands are raw binary32 words. A plain 1 here means 2**-149.
# vec() makes ordinary real-valued examples easier to read.
CASES2 = (
    (vec(3, 4), vec(-4, 3)),
    (vec(-3, -4), vec(2, -7)),
    (vec(1, 0), vec(0, 1)),
    (vec(0, 1), vec(1, 0)),
    (vec(1, 1), vec(-1, -1)),
    (vec(1 + 2**-23, 1), vec(1 - 2**-23, -1)),  # lost with f32 products
    (vec(1, 1), vec(1, 2**-24)),  # halfway, round down to even
    (vec(1, 1), vec(1 + 2**-23, 2**-24)),  # halfway, round up to even
    ((0, 0), vec(-1, -1)),
    ((SIGN, SIGN), vec(1, 2)),
    ((1, SIGN), vec(1, -1)),
    ((SIGN | 1, 1), (1, 1)),
    ((NORMAL - 1, NORMAL), vec(0.5, 0.5)),
    ((LARGEST, LARGEST), (LARGEST, SIGN | LARGEST)),
    ((LARGEST, SIGN | LARGEST), (LARGEST, SIGN | LARGEST)),
    ((SIGN | LARGEST, 1), vec(-1, 2)),
    ((INF, 0), vec(0, 1)),
    ((1, SIGN | INF), vec(1, -1)),
    ((0x7FC12345, 0), vec(1, 1)),
    ((0, 0xFF800001), vec(1, 1)),
)

CASES3 = (
    (vec(2, -3, 6), vec(-5, 4, 2)),
    (vec(1, 0, 0), vec(0, 1, 0)),
    (vec(0, 1, 0), vec(1, 0, 0)),
    (vec(1, 1, 1), vec(2, 2, 2)),
    (vec(1, 2, 3), vec(4, -1, 5)),
    ((0, SIGN, 0), vec(1, 1, 1)),
    ((SIGN, SIGN, SIGN), vec(1, 2, 3)),
    ((SIGN, 0, SIGN | 1), vec(1, 0, 1)),
    ((1, 1, 1), (1, 2, 3)),
    ((1, SIGN | 2, 3), (LARGEST, 0, LARGEST)),
    ((NORMAL - 1, NORMAL, NORMAL + 1), vec(0.5, 1, -1)),
    ((LARGEST, LARGEST, LARGEST), (LARGEST, LARGEST, LARGEST)),
    ((LARGEST, SIGN | LARGEST, 1), vec(1, 1, 1)),
    ((1, LARGEST, SIGN | NORMAL), vec(1, 2, 3)),
    # The x+y order loses a small addend before cancellation in the first
    # case, then retains it when the same term is added last.
    (vec(2**100, 1, 2**100), vec(1, 1, -1)),
    (vec(2**100, 2**100, 1), vec(1, -1, 1)),
    ((INF, 0, 0), vec(0, 1, 0)),
    ((1, SIGN | INF, 2), vec(-1, 1, 1)),
    ((0, 0, INF), vec(1, 2, 3)),
    ((0x7F800001, 0, 1), vec(1, 1, 1)),
    ((0, 0xFFC12345, 1), vec(0, 1, 0)),
    ((0, 1, NAN), vec(0, 0, 0)),
)


# The exact length is just above a binary32 midpoint. The binary64
# square root lands on that midpoint, so the final tie rounds down.
ABOVE_MIDPOINT = (0x3F800072, 0x39B50544)
LENGTHS = (
    (LARGEST, 0),
    (1, 0),
    vec(3, 4),
    vec(1, 0.02),  # narrowing the square first loses one ulp
    ABOVE_MIDPOINT,
    (SIGN, SIGN),
    (0, SIGN),
    (LARGEST, LARGEST),
    (0, SIGN | INF),
    (NAN, INF),
    (0, 0xFF800001),
)


def dot(a, b):
    # Keep the addition order explicit. Python's sum can compensate for
    # cancellation and would change the expected bits.
    xy = a[0] * b[0] + a[1] * b[1]
    return xy if len(a) == 2 else xy + a[2] * b[2]


def cross(a, b):
    if len(a) == 2:
        return bits(a[0] * b[1] - a[1] * b[0])
    return tuple(bits(a[i] * b[j] - a[j] * b[i]) for i, j in ((1, 2), (2, 0), (0, 1)))


def length(a):
    return bits(math.sqrt(dot(a, a)))


def normalize(a):
    if not all(map(math.isfinite, a)) or not any(a):
        return (0,) * len(a)
    factor = 1.0 / math.sqrt(dot(a, a))
    return tuple(bits(x * factor) for x in a)


def units(word):
    """Return the exact signed integer coefficient of 2**-149."""
    exponent = (word >> 23) & 255
    if exponent == 255:
        raise ValueError(f"nonfinite component {word:#010x}")
    n = word & 0x7FFFFF
    if exponent:
        n = (n + (1 << 23)) << (exponent - 1)
    return -n if word & SIGN else n


def check_direction(source, result):
    """Test ||y - a/||a|||| < 2**-24 exactly, without a square root."""
    if any((x & ~SIGN) >= INF for x in source) or not any(x & ~SIGN for x in source):
        if any(result):
            raise ValueError(f"expected positive zero vector for {source}")
        return
    # For valid directions preserve signs, even when a component rounds to zero.
    if any((x ^ y) & SIGN for x, y in zip(source, result)):
        raise ValueError(f"direction sign mismatch for {source}: {result}")
    a, y = tuple(map(units, source)), tuple(map(units, result))
    d, e = 1 << 149, 1 << (149 - 24)
    # In these units the target is D*a/||a||. Expand its squared distance
    # from y and compare positive sides after multiplying by ||a||.
    lhs = sum(x * x for x in y) + d * d - e * e
    rhs = 2 * d * sum(x * z for x, z in zip(a, y))
    if rhs <= 0 or lhs * lhs * sum(x * x for x in a) >= rhs * rhs:
        raise ValueError(f"direction error at least 2**-24 for {source}: {result}")


def rounds_to(source, word):
    """Compare the squared exact length with squared rounding midpoints."""
    four_square = 4 * sum(units(x) ** 2 for x in source)

    # The next magnitude after LARGEST would be 2**128 in an unbounded format.
    def magnitude(w):
        return (1 << (128 + 149)) if w == INF else units(w)

    for lower in (word - 1, word):
        if lower < 0 or lower == INF:
            continue
        four_midpoint_squared = (magnitude(lower) + magnitude(lower + 1)) ** 2
        round_up = four_square > four_midpoint_squared or (
            four_square == four_midpoint_squared and lower % 2 == 1
        )
        if lower + round_up != word:
            return False
    return True


def survey():
    if not rounds_to(ABOVE_MIDPOINT, 0x3F800073) or length(decode(ABOVE_MIDPOINT)) != 0x3F800072:
        raise ValueError("expected double rounding at the midpoint")
    rng = random.Random(0x51A7)
    edges = (0, SIGN, 1, SIGN | 1, NORMAL - 1, NORMAL, NORMAL + 1,
             bits(1), bits(-1), LARGEST, SIGN | LARGEST)
    count = 0
    for n in (2, 3):
        samples = set(product(edges, repeat=n))
        # Every normal exponent boundary, including equal magnitudes and
        # adjacent values, then a mix of independent signs and exponents.
        for exp in range(1, 255):
            power = exp << 23
            samples.add((power,) * n)
            samples.add((power - 1, SIGN | (power + 1), power)[:n])
        for _ in range(50_000):
            samples.add(tuple(rng.randrange(INF) | (rng.getrandbits(1) << 31) for _ in range(n)))
        for source in samples:
            if any(x & ~SIGN for x in source):
                check_direction(source, normalize(decode(source)))
                if n == 2 and not rounds_to(source, length(decode(source))):
                    raise ValueError(f"length rounding mismatch for {source}")
                count += 1
        if n == 2:
            print(f"{count:,} sampled finite nonzero 2D lengths rounded to nearest, ties to even.")
    print(f"{count:,} finite nonzero vectors. Every sampled direction error was below 2^-24.")


def literal(value):
    if isinstance(value, tuple):
        return "(" + ", ".join(map(literal, value)) + ")"
    return f"{value:#010x}"


def vectors():
    rows = ["//! Generated by linear/tests/reference.py. Return the 1-based failing case.", "",
            "use super::{check2, check3, check_length};", "", "pub(super) fn run() -> u8 {"]
    for index, (a, b) in enumerate((*CASES2, *CASES3), 1):
        u, v = decode(a), decode(b)
        unit = normalize(u)
        check_direction(a, unit)
        args = (a, b, bits(dot(u, v)), bits(dot(u, u)), cross(u, v), unit)
        rows.append(f"    if !check{len(a)}(")
        rows.append(f"        {literal(a)}, {literal(b)},")
        rows.append(f"        {', '.join(map(literal, args[2:]))},")
        rows.append(f"    ) {{ return {index}; }}")
    for index, a in enumerate(LENGTHS, len(CASES2) + len(CASES3) + 1):
        expected = length(decode(a))
        rows.append(f"    if !check_length({literal(a)}, {literal(expected)}) {{ return {index}; }}")
    return "\n".join([*rows, "    0", "}", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", action="store_true", help="print the generated Rattle cases")
    args = parser.parse_args()
    if args.emit:
        print(vectors(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        parser.error("stale native test cases. Review --emit before updating the fixture")
    print(f"Checked {len(CASES2)} 2D, {len(CASES3)} 3D and {len(LENGTHS)} length cases.")
    survey()


if __name__ == "__main__":
    main()
