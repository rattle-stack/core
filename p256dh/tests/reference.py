"""Check the P-256 key agreement vectors against a model of our own and generate the Rattle cases.

The model never computes a y-coordinate. It walks a ladder of x-coordinates, with the formulas that give x(P + Q)
from x(P), x(Q) and x(P - Q), and x(2P) from x(P). The Rattle code and the models of p256 and p256sign add points in x
and y, so the model shares no formula with them. It needs no other package and it is not written for secrets.

vectors.json holds the cases of NIST. VECTORS.txt says where each vector comes from.
"""

import argparse
import base64
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
A = -3
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
FIRST = 2  # cases 1 and 2 live in main.rt


def hexed(text):
    return bytes.fromhex(text)


def url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# RFC 5903 section 8.1: i, g^i, r, g^r and girx.
RFC5903 = (
    hexed("C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433"),
    hexed("DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180"
          "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3"),
    hexed("C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53"),
    hexed("D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63"
          "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB"),
    hexed("D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE"),
)
# RFC 7518 appendix C: Alice's d, x || y, Bob's d, x || y and Z.
RFC7518 = (
    url("0_NxaRPUMQoAJt50Gz8YiTr8gRTwyEaCumd-MToTmIo"),
    url("gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0") + url("SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps"),
    url("VEmDZpDXXK8p8N0Cndsxs924q6nS1RXFASRl6BfUqdw"),
    url("weNJy2HscCSM6AEDTDg04biOvhFhyyWvOHQfeF_PxMQ") + url("e8lnCO-AlStT-NJVX-crhB7QRYhiix03illJOVAOyck"),
    bytes([158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49, 110, 163, 218, 128,
           106, 72, 246, 218, 167, 121, 140, 254, 144, 196]),
)


def octets(number):
    return number.to_bytes(32, "big")


def number(data):
    return int.from_bytes(data, "big")


def side(x, b=B):
    return (x**3 + A * x + b) % P


def root(square):
    """The even square root modulo P, or None. P leaves 3 modulo 4."""
    y = pow(square, (P + 1) // 4, P)
    return None if y * y % P != square % P else min(y, P - y, key=lambda value: value % 2)


def double_x(x):
    """x(2P) from x(P). None is the point at infinity. No point of the curve has y = 0."""
    if x is None:
        return None
    return ((x * x - A) ** 2 - 8 * B * x) * pow(4 * side(x), -1, P) % P


def add_x(one, two, apart):
    """x(P + Q) from x(P), x(Q) and x(P - Q), for P - Q that is not infinity. The formula gives x(P + Q) + x(P - Q)."""
    if one is None:
        return two
    if two is None:
        return one
    if one == two:
        return None  # Q = -P, since Q = P would make P - Q infinity.
    both = 2 * ((one + two) * (one * two + A) + 2 * B) * pow(one - two, -2, P)
    return (both - apart) % P


def times(k, x):
    """x([k]P) from x(P)."""
    low, high = None, x
    for digit in f"{k:b}":
        middle = add_x(low, high, x)
        low, high = (middle, double_x(high)) if digit == "1" else (double_x(low), middle)
    return low


def point_of(key):
    """The x-coordinate of a valid key in one of the two forms, or None."""
    if len(key) == 65 and key[0] == 4:
        key = key[1:]
    elif len(key) != 64:
        return None
    x, y = number(key[:32]), number(key[32:])
    return x if x < P and y < P and y * y % P == side(x) else None


def shared_secret(secret, key):
    d, x = number(secret), point_of(key)
    if not 0 < d < N or x is None:
        return None
    found = times(d, x)
    return None if found is None else octets(found)


def lift(x, odd=0):
    """x || y for a point of the curve."""
    y = root(side(x))
    if y is None:
        raise ValueError("No point has this x")
    return octets(x) + octets(P - y if odd else y)


def first_x(start, step, good=True):
    """The first x from start on that a point has, or has not."""
    while (root(side(start)) is not None) != good:
        start += step
    return start


def order_three():
    """A point of order 3 on y^2 = x^3 - 3x + b for another b. Its double has the same x."""
    x = 1
    while True:
        other = (A * A - 3 * x**4 - 6 * A * x * x) * pow(12 * x, -1, P) % P
        y = root(side(x, other))
        if y:
            return octets(x) + octets(y)
        x += 1


ONE, TWO, THREE, LAST, LAST_BUT_ONE = (octets(k) for k in (1, 2, 3, N - 1, N - 2))
SECRET, OTHER = RFC5903[0], RFC5903[2]


def vectors():
    return json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))


def published():
    """Title, secret, key, shared secret."""
    rows = []
    for name, (a, key_a, b, key_b, shared) in (("RFC 5903 section 8.1", RFC5903), ("RFC 7518 appendix C", RFC7518)):
        rows += [(f"{name}, one side", a, key_b, shared), (f"{name}, the other side", b, key_a, shared)]
    rows += [(f"NIST ECC CDH, P-256, COUNT = {i}", hexed(row["dIUT"]), hexed(row["QCAVSx"] + row["QCAVSy"]), hexed(row["ZIUT"]))
             for i, row in enumerate(vectors())]
    return rows


def borders():
    """Title, secret, key."""
    key = RFC5903[3]
    zero = [lift(0), lift(0, 1)]
    nothing = times(pow(number(SECRET), -1, N), 0)
    low, high = first_x(1, 1), first_x(P - 1, -1)
    rows = [(title, secret, key) for title, secret in (
        ("The secret 1 gives x of the key", ONE), ("The secret 2", TWO), ("The secret 3", THREE),
        ("The secret n - 1 gives x of the key too", LAST), ("The secret n - 2", LAST_BUT_ONE),
        ("The secret (n - 1) / 2", octets((N - 1) // 2)), ("The secret (n + 1) / 2, with the same result", octets((N + 1) // 2)),
        ("The secret 2^255", octets(2**255)), ("The secret 2^128 - 1", octets(2**128 - 1)))]
    rows.append(("The opposite point gives the same", SECRET, key[:32] + octets(P - number(key[32:]))))
    rows.append(("The key is the base point", SECRET, lift(GX)))
    rows += [(f"A key with x = 0, {title}", secret, point) for point in zero
             for title, secret in (("the secret 1", ONE), ("the secret 2", TWO), ("a random secret", SECRET), ("the secret n - 1", LAST))]
    rows += [(f"The result is 0, which is a secret and not None, {title}", SECRET, lift(nothing, odd))
             for odd, title in enumerate(("y even", "y odd"))]
    rows += [("The smallest x above 0", SECRET, lift(low)), ("The largest x", SECRET, lift(high))]
    return rows


def refused():
    """Title, secret, the other side's bytes."""
    key = RFC5903[3]
    x, y = key[:32], key[32:]
    small = first_x(0, 1)
    off = first_x(1, 1, good=False)
    bad = lambda value: value.to_bytes(32, "big")
    rows = [(f"The secret {title}", secret, key) for title, secret in (
        ("0", octets(0)), ("n", octets(N)), ("n + 1", octets(N + 1)), ("2^256 - 1", b"\xff" * 32))]
    for title, point in (
            ("y with the last bit changed", x + y[:31] + bytes([y[31] ^ 1])),
            ("x with the last bit changed", x[:31] + bytes([x[31] ^ 1]) + y),
            ("x and y exchanged", y + x),
            ("(0, 0)", bytes(64)),
            ("(1, 0), which has order 2 on another curve", octets(1) + octets(0)),
            ("A point of order 3 on another curve", order_three()),
            ("An x that no point has", octets(off) + octets(1)),
            ("x = p in place of 0", bad(P) + lift(small)[32:]),
            ("x + p for the smallest x above 0", bad(first_x(1, 1) + P) + lift(first_x(1, 1))[32:]),
            ("y = p", x + bad(P)),
            ("x = 2^256 - 1", b"\xff" * 32 + y),
            ("y = 2^256 - 1", x + b"\xff" * 32)):
        rows += [(title, SECRET, point), (f"{title}, after the byte 4", SECRET, b"\x04" + point)]
    rows += [("An invalid key and an invalid secret", octets(0), bytes(64))]
    rows += [(title, SECRET, data) for title, data in (
        ("No bytes", b""), ("One byte 0, the point at infinity", b"\x00"), ("The byte 4 alone", b"\x04"),
        ("The x-coordinate alone", x), ("The compressed form, y even", b"\x02" + x),
        ("The compressed form, y odd", b"\x03" + x), ("63 bytes", key[:63]), ("66 bytes", b"\x04" + key + b"\x00"),
        ("The hybrid form, y even", b"\x06" + key), ("The hybrid form, y odd", b"\x07" + key),
        ("65 bytes that start with 0", b"\x00" + key), ("A byte after x || y", key + b"\x00"),
        ("65 zeros", bytes(65)), ("The uncompressed form twice", (b"\x04" + key) * 2))]
    return rows


def pairs():
    """Title, two secrets. Each side uses the public key that stack_p256sign makes for the other."""
    return [("The secrets of RFC 5903", SECRET, OTHER), ("The secrets of RFC 7518", RFC7518[0], RFC7518[2]),
            ("1 and n - 1", ONE, LAST), ("The same secret on both sides", SECRET, SECRET), ("n - 1 on both sides", LAST, LAST),
            ("2 and (n + 1) / 2, whose product is 1 modulo n", TWO, octets((N + 1) // 2)), ("A random secret and 3", OTHER, THREE)]


def literal(data):
    if not data:
        return "&[]"
    items = [f"{byte:#04x}" for byte in data]
    lines = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "&[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    index = FIRST
    lines = [f"//! Generated by p256dh/tests/reference.py. Cases 1 to {FIRST} live in main.rt.", "",
             "use super::{agree, check, refuse};", ""]
    groups = (
        ("published", "check", "Secret, key, shared secret.", published()),
        ("borders", "check", "Secret, key, shared secret.", [(*row, shared_secret(*row[1:])) for row in borders()]),
        ("refused", "refuse", "Secret, key.", refused()),
        ("pairs", "agree", "Two secrets, shared secret.",
         [(title, a, b, octets(times(number(a) * number(b) % N, GX))) for title, a, b in pairs()]),
    )
    for name, function, comment, rows in groups:
        lines.extend([f"/// {comment}", f"fn {name}() -> u8 {{"])
        for title, *row in rows:
            index += 1
            body = "".join(f"        {literal(item)},\n" for item in row)
            lines.extend([f"    // {title}.", f"    if !{function}(\n{body}    ) {{ return {index}; }}"])
        lines.extend(["    0", "}", ""])
    lines.append("pub(super) fn run() -> u8 {")
    for name, *_ in groups:
        lines.extend([f"    let failed = {name}();", "    if failed != 0 { return failed; }"])
    return "\n".join([*lines, "    0", "}", ""]), index


def expect(right, what):
    if not right:
        raise ValueError(f"The model disagrees. {what}.")


def check_model():
    expect(times(N, GX) is None and times(N - 1, GX) == GX and times(N + 1, GX) == GX, "The order of G")
    for a, key_a, b, key_b, _ in (RFC5903, RFC7518):
        expect(times(number(a), GX) == point_of(key_a) and times(number(b), GX) == point_of(key_b), "The keys of an RFC")
    for row in vectors():
        expect(point_of(hexed(row["QIUTx"] + row["QIUTy"])) == times(int(row["dIUT"], 16), GX), f"The key of {row['dIUT']}")
    for title, secret, key, shared in published():
        expect(shared_secret(secret, key) == shared == shared_secret(secret, b"\x04" + key), title)
    for title, secret, key in borders():
        expect(shared_secret(secret, key) is not None, title)
    for title, secret, key in refused():
        expect(shared_secret(secret, key) is None, title)
    for title, a, b in pairs():
        one = times(number(a), times(number(b), GX))
        expect(one == times(number(b), times(number(a), GX)) == times(number(a) * number(b) % N, GX), title)
    expect(sum(shared_secret(*row[1:]) == bytes(32) for row in borders()) >= 2, "The cases with the result 0")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    options = cli.parse_args()
    check_model()
    text, count = cases()
    if count > 255:
        raise ValueError("A case number has to fit the exit status")
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale P-256 key agreement cases. Review the output of --emit")
    print(f"Checked 2 RFC examples from both sides and {len(vectors())} NIST vectors. "
          f"{len(borders())} border cases, {len(refused())} refusals and {len(pairs())} pairs agree with the model. "
          f"{count - FIRST} generated cases are current.")


if __name__ == "__main__":
    main()
