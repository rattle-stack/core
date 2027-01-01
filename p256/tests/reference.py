"""Check the P-256 vectors against a model of our own and generate the Rattle cases.

The model does not use the formulas of the Rattle code. It holds a point as its two coordinates, adds two
points with the slope of the line through them, which takes an inverse each time, and reads the bits of a
scalar from the lowest up. It takes the hashes from hashlib. It needs no other package.

The signatures in RFC_6979 are those of RFC 6979 appendix A.2.5 for SHA-256, SHA-384 and SHA-512, copied
from the text at https://www.rfc-editor.org/rfc/rfc6979.txt. vectors.json holds a selection of the
Wycheproof cases, and VECTORS.txt says where they come from. With --wycheproof P1363 DER the model also
runs over the two full Wycheproof files.
"""

import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
FIRST = 1  # case 1 lives in main.rt

# RFC 6979 appendix A.2.5: the private key, the public key, and hash, message, r, s.
SECRET = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
KEY = (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
       0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
RFC_6979 = (
    ("sha256", b"sample",
     0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
     0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
    ("sha384", b"sample",
     0x0EAFEA039B20E9B42309FB1D89E213057CBF973DC0CFC8F129EDDDC800EF7719,
     0x4861F0491E6998B9455193E34E7B0D284DDD7149A74B95B9261F13ABDE940954),
    ("sha512", b"sample",
     0x8496A60B5E9B47C825488827E0495B0E3FA109EC4568FD3F8D1097678EB97F00,
     0x2362AB1ADBE2B8ADF9CB9EDAB740EA6049C028114F2460F96554F61FAE3302FE),
    ("sha256", b"test",
     0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
     0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
    ("sha384", b"test",
     0x83910E8B48BB0C74244EBDF7F07A1C5413D61472BD941EF3920E623FBCCEBEB6,
     0x8DDBEC54CF8CD5874883841D712142A56A8D0F218F5003CB0296B6B509619F2C),
    ("sha512", b"test",
     0x461D93F31B6540894788FD206C07CFA0CC35F46FA3C91816FFF1040AD1581A04,
     0x39AF9F15DE0DB8D97E72719C74820D304CE5226E32DEDAE67519E840D1194E55),
)


def on_curve(x, y):
    return (y * y - (x * x * x - 3 * x + B)) % P == 0


def add(p, q):
    """The sum of two points. None is the point at infinity."""
    if p is None or q is None:
        return q if p is None else p
    (x1, y1), (x2, y2) = p, q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        slope = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P)
    else:
        slope = (y2 - y1) * pow(x2 - x1, -1, P)
    x = (slope * slope - x1 - x2) % P
    return x, (slope * (x1 - x) - y1) % P


def multiply(k, point):
    total = None
    while k:
        if k & 1:
            total = add(total, point)
        point = add(point, point)
        k >>= 1
    return total


def number(data):
    return int.from_bytes(data, "big")


def pair(x, y):
    return x.to_bytes(32, "big") + y.to_bytes(32, "big")


def sha256(message):
    return hashlib.sha256(message).digest()


def valid_key(key):
    x, y = number(key[:32]), number(key[32:])
    return len(key) == 64 and x < P and y < P and on_curve(x, y)


def verify_digest(key, digest, signature):
    r, s = number(signature[:32]), number(signature[32:])
    if not valid_key(key) or not 1 <= r < N or not 1 <= s < N:
        return False
    w = pow(s, -1, N)
    point = add(multiply(number(digest) * w % N, G), multiply(r * w % N, (number(key[:32]), number(key[32:]))))
    return point is not None and point[0] % N == r


def integer(value):
    """A number as a DER INTEGER. Python counts the sign bit in."""
    data = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return bytes([2, len(data)]) + data


def encode_der(signature):
    body = integer(number(signature[:32])) + integer(number(signature[32:]))
    return bytes([48, len(body)]) + body


def decode_der(data):
    """Read what has the right shape, write it again, and keep it if the bytes are the same."""
    try:
        size = data[3]
        r, s = data[4:4 + size], data[6 + size:]
        signature = pair(number(r), number(s))
    except (IndexError, OverflowError):
        return None
    return signature if encode_der(signature) == data else None


def flip(data, bit):
    out = bytearray(data)
    out[bit // 8] ^= 128 >> bit % 8
    return bytes(out)


def wycheproof(rows):
    for row in rows:
        yield (f"{row['flag']}, {row['id']}", bytes.fromhex(row["key"]), bytes.fromhex(row["message"]),
               bytes.fromhex(row["signature"]), row["valid"])


def digests():
    """Title, public key, digest, signature and whether it is valid."""
    key = pair(*KEY)
    rows = [(f"RFC 6979 appendix A.2.5, {name}, \"{message.decode()}\"", key,
             hashlib.new(name, message).digest()[:32], pair(r, s), True)
            for name, message, r, s in RFC_6979]
    _, message, r, s = RFC_6979[0]
    digest, good = sha256(message), pair(r, s)
    rows += [
        ("s replaced by n - s", key, digest, pair(r, N - s), True),
        ("One bit of r changed", key, digest, flip(good, 255), False),
        ("One bit of s changed", key, digest, flip(good, 256), False),
        ("One bit of the digest changed", key, flip(digest, 0), good, False),
        ("One bit of the key changed", flip(key, 511), digest, good, False),
        ("r = 0", key, digest, pair(0, s), False),
        ("s = 0", key, digest, pair(r, 0), False),
        ("r = n", key, digest, pair(N, s), False),
        ("s = n", key, digest, pair(r, N), False),
        ("s = 2^256 - 1", key, digest, pair(r, 2**256 - 1), False),
        ("The key (0, 0)", bytes(64), digest, good, False),
        ("The digest n stands for e = 0", key, N.to_bytes(32, "big"), *zero_digest()),
        ("The digest 0", key, bytes(32), *zero_digest()),
    ]
    # With e = -r d the two multiples are opposite points, and with e = r d they are equal.
    opposite, equal = -r * SECRET % N, r * SECRET % N
    rows.append(("[u]G + [v]Q is the point at infinity", key, opposite.to_bytes(32, "big"), good, False))
    x = multiply(2 * r * SECRET * pow(s, -1, N) % N, G)[0]
    rows.append(("[u]G = [v]Q, and the sum has another x", key, equal.to_bytes(32, "big"), good, x % N == r))
    # The same with a sum that fits: R = 2 [v]Q for v = 1, so r = s and R = 2 Q.
    r = add(KEY, KEY)[0] % N
    rows.append(("[u]G = [v]Q, and the sum has the right x", key, (r * SECRET % N).to_bytes(32, "big"), pair(r, r), True))
    return rows


def zero_digest():
    """A signature for e = 0: R = [v]Q, with v = 1 and r = s."""
    r = KEY[0] % N
    return pair(r, r), True


def keys():
    """Title, bytes, and whether decode_uncompressed takes them."""
    x, y = KEY
    good = b"\x04" + pair(x, y)
    root = pow(B, (P + 1) // 4, P)  # the y of x = 0
    return (
        ("The key of RFC 6979", good, True),
        ("The base point", b"\x04" + pair(*G), True),
        ("The opposite point", b"\x04" + pair(x, P - y), True),
        ("x = 0", b"\x04" + pair(0, root), True),
        ("x = p in place of 0", b"\x04" + pair(P, root), False),
        ("y = 2^256 - 1", b"\x04" + pair(x, 2**256 - 1), False),
        ("Not on the curve", b"\x04" + pair(x, y ^ 1), False),
        ("The coordinates in the other order", b"\x04" + pair(y, x), False),
        ("(0, 0)", b"\x04" + bytes(64), False),
        ("The form 2", b"\x02" + pair(x, y), False),
        ("The hybrid form 6", b"\x06" + pair(x, y), False),
        ("The compressed form", b"\x02" + x.to_bytes(32, "big"), False),
        ("The point at infinity", b"\x00", False),
        ("No bytes", b"", False),
        ("One byte less", good[:-1], False),
        ("One byte more", good + b"\x00", False),
    )


def forms():
    """Title and DER bytes, which the model reads or refuses."""
    top = 2**256 - 1
    rows = [(f"r = {r:#x}, s = {s:#x}", encode_der(pair(r, s)))
            for r, s in ((0, 0), (1, 127), (128, 255), (256, 2**248 - 1), (2**255 - 1, 2**255), (top, top), (0, top))]
    rows += [
        ("An empty r", bytes([48, 5, 2, 0, 2, 1, 1])),
        ("An empty s", bytes([48, 5, 2, 1, 1, 2, 0])),
        ("No s", bytes([48, 3, 2, 1, 1])),
        ("An INTEGER with a zero byte too many", bytes([48, 7, 2, 2, 0, 127, 2, 1, 1])),
        ("The same for s", bytes([48, 7, 2, 1, 1, 2, 2, 0, 0])),
        ("A negative r", bytes([48, 6, 2, 1, 128, 2, 1, 1])),
        ("s is 2^256", bytes([48, 38, 2, 1, 1, 2, 33, 1]) + bytes(32)),
        ("Bytes after s, counted", bytes([48, 7, 2, 1, 1, 2, 1, 1, 0])),
        ("Bytes after s, not counted", bytes([48, 6, 2, 1, 1, 2, 1, 1, 0])),
        ("The tag of a SET", bytes([49, 6, 2, 1, 1, 2, 1, 1])),
        ("The length of r goes past the end", bytes([48, 6, 2, 30, 1, 2, 1, 1])),
    ]
    return rows


def literal(data):
    if not data:
        return "[]"
    items = [f"{byte:#04x}" for byte in data]
    lines = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    vectors = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
    index = FIRST
    lines = [f"//! Generated by p256/tests/reference.py. Case {FIRST} lives in main.rt.", "",
             "use super::{check, check_der, check_form, check_digest, check_key};", ""]
    groups = []

    def group(name, function, comment, rows):
        """One function of the Rattle file. The first item of a row is its title, and the keys have names."""
        nonlocal index
        groups.append(name)
        lines.extend([f"/// {comment}", f"fn {name}() -> u8 {{"])
        names = {}
        for title, *row in rows:
            index += 1
            lines.append(f"    // {title}.")
            items = []
            for place, item in enumerate(row):
                if isinstance(item, bool):
                    items.append(str(item).lower())
                elif place == 0 and function in ("check", "check_der", "check_digest"):
                    if item not in names:
                        names[item] = f"key_{len(names) + 1}"
                        lines.append(f"    let {names[item]} = {literal(item)};")
                    items.append(f"&{names[item]}")
                else:
                    items.append(f"&{literal(item)}")
            body = "".join(f"        {item},\n" for item in items)
            lines.append(f"    if !{function}(\n{body}    ) {{ return {index}; }}")
        lines.extend(["    0", "}", ""])

    group("digests", "check_digest", "Public key, digest, signature, valid.", digests())
    group("wycheproof", "check", "Wycheproof: public key, message, signature, valid.", wycheproof(vectors["p1363"]))
    group("wycheproof_der", "check_der",
          "Wycheproof: public key, message, signature in DER, whether the form is right, valid.",
          [(title, key, message, data, decode_der(data) is not None, valid)
           for title, key, message, data, valid in wycheproof(vectors["der"])])
    group("keys", "check_key", "The 65 bytes of a key and whether they are taken.", keys())
    group("forms", "check_form", "DER bytes, whether they are taken, and the 64 bytes.",
          [(title, data, decode_der(data) is not None, decode_der(data) or bytes(64)) for title, data in forms()])
    lines.append("pub(super) fn run() -> u8 {")
    for name in groups:
        lines.extend([f"    let failed = {name}();", "    if failed != 0 { return failed; }"])
    return "\n".join([*lines, "    0", "}", ""]), index


def check_rows(rows, der):
    for title, key, message, data, valid in rows:
        signature = decode_der(data) if der else data if len(data) == 64 else None
        if (signature is not None and verify_digest(key, sha256(message), signature)) != valid:
            raise ValueError(f"The model disagrees with Wycheproof. {title}.")


def check_model(full):
    if not on_curve(*G) or multiply(N, G) is not None or multiply(SECRET, G) != KEY:
        raise ValueError("The curve or the key is wrong.")
    for title, key, digest, signature, valid in digests():
        if verify_digest(key, digest, signature) != valid:
            raise ValueError(f"The model disagrees. {title}.")
    for title, data, valid in keys():
        if (len(data) == 65 and data[0] == 4 and valid_key(data[1:])) != valid:
            raise ValueError(f"The model disagrees. {title}.")
    vectors = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
    check_rows(wycheproof(vectors["p1363"]), False)
    check_rows(wycheproof(vectors["der"]), True)
    count = len(vectors["p1363"]) + len(vectors["der"])
    for path, der in zip(full or (), (False, True)):
        rows = [{"flag": test["flags"][0], "id": test["tcId"], "key": group["publicKey"]["uncompressed"][2:],
                 "message": test["msg"], "signature": test["sig"], "valid": test["result"] == "valid"}
                for group in json.loads(Path(path).read_text(encoding="utf-8"))["testGroups"]
                for test in group["tests"]]
        check_rows(wycheproof(rows), der)
        print(f"The model agrees with all {len(rows)} cases of {Path(path).name}.")
    return count


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    cli.add_argument("--wycheproof", nargs=2, metavar=("P1363", "DER"), help="run over the two full files too")
    options = cli.parse_args()
    official = check_model(options.wycheproof)
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale P-256 cases. Review the output of --emit")
    print(f"Checked {len(RFC_6979)} RFC 6979 and {official} Wycheproof vectors. {count - FIRST} generated cases are current.")


if __name__ == "__main__":
    main()
