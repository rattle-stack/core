"""Check an independent model of the library and generate the executable cases.

The model multiplies with tables of powers and logarithms of 3, which is not how the library does it.
"""

import argparse
from itertools import combinations
from pathlib import Path


HERE = Path(__file__).resolve().parent


def tables():
    """Powers of 3 = x + 1, each by a shift and a reduction by 0x11b, and their logarithms."""
    powers, logs, value = [], {}, 1
    for exponent in range(255):
        powers.append(value)
        logs[value] = exponent
        value ^= value << 1
        if value & 0x100:
            value ^= 0x11B
    assert value == 1 and len(logs) == 255, "3 must generate the whole group"
    return powers, logs


POWERS, LOGS = tables()


def mul(a, b):
    return POWERS[(LOGS[a] + LOGS[b]) % 255] if a and b else 0


def inv(a):
    return POWERS[-LOGS[a] % 255] if a else 0


def share(secret, random, threshold, x):
    """Sum c_j * x^j, with x^j from the tables. The library uses Horner's rule."""
    out, d = [], threshold - 1
    for i, byte in enumerate(secret):
        for j, c in enumerate(random[i * d:(i + 1) * d], 1):
            byte ^= mul(c, POWERS[LOGS[x] * j % 255])
        out.append(byte)
    return bytes(out)


def combine(xs, rows):
    """Solve for the polynomial by Gauss elimination and read its constant."""
    n, size = len(xs), len(rows[0])
    system = [[POWERS[LOGS[x] * j % 255] for j in range(n)] + list(row) for x, row in zip(xs, rows)]
    for c in range(n):
        pivot = next(r for r in range(c, n) if system[r][c])
        system[c], system[pivot] = system[pivot], system[c]
        scale = inv(system[c][c])
        system[c] = [mul(v, scale) for v in system[c]]
        for r in range(n):
            if r != c and system[r][c]:
                factor = system[r][c]
                system[r] = [v ^ mul(factor, p) for v, p in zip(system[r], system[c])]
    return bytes(system[0][n:n + size])


def library_mul(a, b):
    """The library's eight steps, line by line."""
    total = 0
    for _ in range(8):
        chosen, over = -(b & 1) & 0xFF, -(a >> 7) & 0xFF
        total ^= a & chosen
        a = (a << 1 & 0xFF) ^ (0x1B & over)
        b >>= 1
    return total


def library_inv(a):
    r = 1
    for _ in range(7):
        a = library_mul(a, a)
        r = library_mul(r, a)
    return r


def stream(count, seed):
    """Fixed bytes that look random, so that the cases never change. Not for real use."""
    out = bytearray()
    while len(out) < count:
        seed = (seed * 6364136223846793005 + 1442695040888963407) % 2**64
        out.append(seed >> 56)
    return bytes(out)


SECRETS = (
    (1, b"one is enough", (7, 200)),
    (2, b"RattleStack", (1, 2, 255)),
    (3, bytes((0x00, 0xFF, 0x80, 0x01, 0x1B)), (5, 9, 77, 254)),
    (5, b"five of six", (3, 1, 4, 15, 92, 65)),
)


def model_checks():
    for a in range(256):
        assert library_inv(a) == inv(a)
        for b in range(256):
            assert library_mul(a, b) == mul(a, b)
    assert mul(0x57, 0x83) == 0xC1 and mul(0x57, 0x13) == 0xFE  # FIPS 197, section 4.2
    # Threshold 2: for each point, secret byte and share byte, exactly one random byte fits.
    for x in (1, 2, 0x53, 0xFF):
        for s in range(256):
            assert len({s ^ mul(x, r) for r in range(256)}) == 256
    # Threshold 3: for two points and a secret, the 65,536 pairs give 65,536 different pairs of shares.
    for s in (0, 0xA7):
        seen = {(share([s], [p, q], 3, 6)[0], share([s], [p, q], 3, 201)[0]) for p in range(256) for q in range(256)}
        assert len(seen) == 65536


def array(data):
    return "[" + ", ".join(f"0x{b:02x}" for b in data) + "]"


def cases():
    """The body of each test, in order."""
    for a, b in ((0, 0), (0, 0xFF), (1, 0xC3), (2, 0x80), (0x57, 0x83), (0x57, 0x13), (0x53, 0xCA), (0xFF, 0xFF), (3, 7)):
        yield f"check_field(0x{a:02x}, 0x{b:02x}, 0x{a ^ b:02x}, 0x{mul(a, b):02x}, 0x{inv(a):02x})"
    for number, (k, secret, xs) in enumerate(SECRETS):
        random = stream((k - 1) * len(secret), number + 1)
        rows = {x: share(secret, random, k, x) for x in xs}
        blank = array([0xEE] * len(secret))
        for x in xs:
            yield (f"check_share(&{array(secret)}, &{array(random)}, {k}, {x}, &mut {blank},\n"
                   f"        &{array(rows[x])}, true)")
        # Every subset of k shares, and all shares at once.
        for chosen in [*combinations(xs, k), xs]:
            picked = [rows[x] for x in chosen]
            assert combine(chosen, picked) == secret
            yield (f"check_combine(&{array(chosen)}, &{array(b''.join(picked))}, &mut {blank},\n"
                   f"        &{array(secret)}, true)")
        # Another order, and too few shares: some other bytes, and no error.
        if k > 1:
            turned = tuple(reversed(xs))[:k]
            yield (f"check_combine(&{array(turned)}, &{array(b''.join(rows[x] for x in turned))}, &mut {blank},\n"
                   f"        &{array(secret)}, true)")
            few = xs[:k - 1]
            wrong = combine(few, [rows[x] for x in few])
            assert wrong != secret
            yield (f"check_combine(&{array(few)}, &{array(b''.join(rows[x] for x in few))}, &mut {blank},\n"
                   f"        &{array(wrong)}, true)")
    # Refusals leave the output alone.
    for secret, random, k, x, size in (
        ((1, 2), (3, 4), 2, 0, 2),        # x is 0
        ((1, 2), (), 0, 1, 2),            # the threshold is 0
        ((1, 2), (3,), 2, 1, 2),          # too few random bytes
        ((1, 2), (3, 4, 5), 2, 1, 2),     # too many
        ((1, 2), (3,), 1, 1, 2),          # threshold 1 takes none
        ((1, 2), (3, 4), 2, 1, 1),        # the output is too short
        ((1, 2), (3, 4), 2, 1, 3),        # or too long
    ):
        kept = array([0xEE] * size)
        yield f"check_share(&{array(secret)}, &{array(random)}, {k}, {x}, &mut {kept}, &{kept}, false)"
    for xs, ys, size in (
        ((), (), 0),                      # no share
        ((), (), 1),
        ((0,), (5,), 1),                  # x is 0
        ((1, 0), (5, 6), 1),
        ((4, 4), (5, 6), 1),              # the same point twice
        ((4, 9, 4), (5, 6, 7), 1),
        ((1, 2), (5, 6, 7), 2),           # the lengths do not fit
        ((1, 2), (5, 6, 7, 8, 9), 2),
        ((1, 2), (5, 6), 0),
    ):
        kept = array([0xEE] * size)
        yield f"check_combine(&{array(xs)}, &{array(ys)}, &mut {kept}, &{kept}, false)"
    # An empty secret has empty shares.
    yield "check_share(&[], &[], 3, 1, &mut [], &[], true)"
    yield "check_combine(&[0x01, 0x02], &[], &mut [], &[], true)"


def render():
    lines = ["//! Generated by shamir/tests/reference.py. Cases 1 and 2 live in main.rt.", "",
             "use super::{check_combine, check_field, check_share};", "", "pub(super) fn run() -> u8 {"]
    for number, case in enumerate(cases(), 3):
        assert number < 256
        lines.append(f"    if !{case} {{ return {number}; }}")
    return "\n".join([*lines, "    0", "}", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--emit", action="store_true", help="print tests/src/cases.rt")
    options = parser.parse_args()
    model_checks()
    text = render()
    if options.emit:
        print(text, end="")
        return
    assert (HERE / "src/cases.rt").read_text() == text, "run with --emit and update tests/src/cases.rt"
    print(f"65,536 products, 256 inverses and {text.count('return')} cases agree")


if __name__ == "__main__":
    main()
