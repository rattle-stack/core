"""Check the RFC 7748 X25519 vectors against two models and generate the Rattle cases.

The first model shares nothing with the Rattle code but the curve. It takes the point (u, 1) on
B y^2 = x^3 + 486662 x^2 + x, with B chosen so that the point is on it, which covers the curve and
its twist. It then doubles and adds points with the chord and tangent formulas, and gives the
x-coordinate, or 0 for the point at infinity. The second model is the RFC's ladder on Python's big
integers. It is faster, runs the iterated test, and must agree with the first on every case.
"""

import argparse
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**255 - 19
A = 486662
FIRST = 1  # case 1 lives in main.rt
NINE = "09" + "00" * 31

# Section 5.2: scalar, u-coordinate, result.
OFFICIAL = (
    ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
     "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
     "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"),
    ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
     "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
     "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"),
)
# Section 5.2: the scalar and the u-coordinate start as 9, and each turn feeds the next.
ITERATED = (
    (1, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"),
    (1000, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"),
)
# Section 6.1: a secret and a public key for each side, and the shared secret.
ALICE = ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
         "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
BOB = ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
       "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
SHARED = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
# The u-coordinates of the points of order 8.
ORDER_8 = ("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
           "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157")


def decode(scalar, u):
    if len(scalar) != 32 or len(u) != 32:
        raise ValueError("A scalar and a u-coordinate have 32 bytes.")
    k = int.from_bytes(scalar, "little") % 2**254 // 8 * 8 + 2**254
    return k, int.from_bytes(u, "little") % 2**255 % P


def by_points(scalar, u):
    k, x = decode(scalar, u)
    b = (x**3 + A * x**2 + x) % P
    if b == 0:  # only x = 0, of order 2, and k is even
        return bytes(32)

    def add(one, two):
        if one is None or two is None:
            return two if one is None else one
        (x1, y1), (x2, y2) = one, two
        if x1 != x2:
            slope = (y2 - y1) * pow(x2 - x1, -1, P)
        elif (y1 + y2) % P == 0:
            return None
        else:
            slope = (3 * x1 * x1 + 2 * A * x1 + 1) * pow(2 * b * y1, -1, P)
        x3 = (b * slope * slope - A - x1 - x2) % P
        return x3, (slope * (x1 - x3) - y1) % P

    total = None
    for digit in bin(k)[2:]:
        total = add(total, total)
        if digit == "1":
            total = add(total, (x, 1))
    return (0 if total is None else total[0]).to_bytes(32, "little")


def by_ladder(scalar, u):
    k, x_1 = decode(scalar, u)
    x_2, z_2, x_3, z_3 = 1, 0, x_1, 1
    for t in reversed(range(255)):
        flip = k >> t & 1
        if flip:
            x_2, z_2, x_3, z_3 = x_3, z_3, x_2, z_2
        aa, bb = (x_2 + z_2)**2 % P, (x_2 - z_2)**2 % P
        da, cb = (x_3 - z_3) * (x_2 + z_2) % P, (x_3 + z_3) * (x_2 - z_2) % P
        e = aa - bb
        x_2, z_2 = aa * bb % P, e * (aa + 121665 * e) % P
        x_3, z_3 = (da + cb)**2 % P, x_1 * (da - cb)**2 % P
        if flip:
            x_2, z_2, x_3, z_3 = x_3, z_3, x_2, z_2
    return (x_2 * pow(z_2, P - 2, P) % P).to_bytes(32, "little")


def x25519(scalar, u):
    result = by_points(scalar, u)
    if by_ladder(scalar, u) != result:
        raise ValueError("The two models disagree.")
    return result


def iterated(count):
    k = u = bytes.fromhex(NINE)
    for _ in range(count):
        k, u = by_ladder(k, u), k
    return k


def coordinate(n):
    return n.to_bytes(32, "little")


def pattern(start):
    return bytes((7 * i + start) % 256 for i in range(32))


def more():
    """Scalars and u-coordinates of our own, by title, with the results of the models."""
    scalar = pattern(3)
    top = 2**255
    groups = (
        ("u from p to 2^255 - 1, which counts as u - p, and values just below p",
         [(scalar, coordinate(n)) for n in (P, P + 1, P + 2, P + 9, top - 1, P - 1, P - 2)]),
        ("The highest bit of u is ignored",
         [(scalar, coordinate(top + n)) for n in (9, 0, P, P + 9, top - 1)]),
        ("Points of small order: the result is zero",
         [(scalar, u) for u in (coordinate(0), coordinate(1), *map(bytes.fromhex, ORDER_8))]),
        ("Scalars with every bit clear or set, and the bits that clamping changes",
         [(bytes(32), coordinate(9)), (b"\xff" * 32, coordinate(9)), (b"\xff" * 32, b"\xff" * 32),
          (b"\x07" + bytes(30) + b"\x80", coordinate(9))]),
        ("Other values",
         [(pattern(start), pattern(start + 100)) for start in (0, 50, 111)]),
    )
    return [(title, [(k, u, x25519(k, u)) for k, u in rows]) for title, rows in groups]


def literal(data):
    items = [f"{byte:#04x}" for byte in data]
    lines = [", ".join(items[i:i + 16]) for i in range(0, 32, 16)]
    return "[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    lines = [f"//! Generated by x25519/tests/reference.py. Case {FIRST} lives in main.rt.", "",
             "use super::{check, check_exchange, check_iterated};", "", "pub(super) fn run() -> u8 {"]
    index = FIRST

    def add(name, row):
        nonlocal index
        index += 1
        body = "".join(f"        {item if isinstance(item, int) else '&' + literal(item)},\n" for item in row)
        lines.append(f"    if !{name}(\n{body}    ) {{ return {index}; }}")

    lines.append("    // Scalar, u, result. RFC 7748 section 5.2.")
    for row in OFFICIAL:
        add("check", map(bytes.fromhex, row))
    lines.append("    // A count of turns and the result. RFC 7748 section 5.2.")
    for count, result in ITERATED:
        add("check_iterated", (count, bytes.fromhex(result)))
    lines.append("    // Two pairs of a secret and a public key, and the shared secret. RFC 7748 section 6.1.")
    add("check_exchange", map(bytes.fromhex, (*ALICE, *BOB, SHARED)))
    for title, rows in more():
        lines.append(f"    // Scalar, u, result. {title}.")
        for row in rows:
            add("check", row)
    return "\n".join([*lines, "    0", "}", ""]), index


def check_official():
    count = 0
    exchange = [(ALICE[0], NINE, ALICE[1]), (BOB[0], NINE, BOB[1]),
                (ALICE[0], BOB[1], SHARED), (BOB[0], ALICE[1], SHARED)]
    for row in (*OFFICIAL, *exchange):
        k, u, result = map(bytes.fromhex, row)
        if x25519(k, u) != result:
            raise ValueError("The models disagree with a result of the RFC.")
        count += 1
    for turns, result in ITERATED:
        if iterated(turns).hex() != result:
            raise ValueError("The model disagrees with the RFC's iterated test.")
        count += 1
    for _, u, result in more()[2][1]:
        if any(result):
            raise ValueError(f"The result for {u.hex()} should be zero.")
    return count


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    options = cli.parse_args()
    text, count = cases()
    official = check_official()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale X25519 cases. Review the output of --emit")
    print(f"Checked {official} RFC 7748 results. {count - FIRST} generated cases are current.")


if __name__ == "__main__":
    main()
