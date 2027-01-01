"""Check the P-256 signing vectors against a model of our own and generate the Rattle cases.

The model shares nothing with the Rattle code or with the model of p256. It walks a ladder of two points that
are always G apart, on plain x and y, and finds inverses with Python's pow. HMAC is written out from RFC 2104,
and the loop over nonces follows the steps a to h of RFC 6979 section 3.2 and has no limit. It needs no
other package and it is not written for secrets.

vectors.json holds the cases of NIST. VECTORS.txt says where each vector comes from.
"""

import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
FIRST = 2  # cases 1 and 2 live in main.rt

# RFC 6979 appendix A.2.5: the private key and the public key.
SECRET = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
KEY = (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
       0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
# Message, nonce, r, s for that key and SHA-256. The first two are from the RFC. The last is from the tests of
# the Go project, which do not give the nonce, and its first candidate is not below n.
PUBLISHED = (
    (b"sample", 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60,
     0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
     0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
    (b"test", 0xD16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0,
     0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
     0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
    (b"wv[vnX", None,
     0xEFD9073B652E76DA1B5A019C0E4A2E3FA529B035A6ABB91EF67F0ED7A1F21234,
     0x3DB4706C9D9F4A4FE13BB5E08EF0FAB53A57DBAB2061C83A35FA411C68D2BA33),
)


def plus(one, two):
    """The sum of two points. None is the point at infinity."""
    if one is None:
        return two
    if two is None:
        return one
    if one[0] != two[0]:
        slope = (two[1] - one[1]) * pow(two[0] - one[0], -1, P) % P
    elif one[1] == two[1] and one[1] != 0:
        slope = (3 * one[0] ** 2 - 3) * pow(2 * one[1], -1, P) % P
    else:
        return None
    x = (slope**2 - one[0] - two[0]) % P
    return x, (slope * (one[0] - x) - one[1]) % P


def times(k, point):
    low, high = None, point
    for digit in f"{k:b}":
        middle = plus(low, high)
        low, high = (middle, plus(high, high)) if digit == "1" else (plus(low, low), middle)
    return low


def octets(number):
    return number.to_bytes(32, "big")


def number(data):
    return int.from_bytes(data, "big")


def mac(key, data):
    """HMAC-SHA-256 for a key of at most 64 bytes."""
    block = key.ljust(64, b"\x00")
    inner = hashlib.sha256(bytes(byte ^ 0x36 for byte in block) + data).digest()
    return hashlib.sha256(bytes(byte ^ 0x5C for byte in block) + inner).digest()


def nonces(secret, digest):
    """The candidates of RFC 6979 section 3.2, in order and without an end."""
    seed = octets(secret) + octets(number(digest) % N)
    value, key = b"\x01" * 32, b"\x00" * 32
    for byte in (b"\x00", b"\x01"):
        key = mac(key, value + byte + seed)
        value = mac(key, value)
    while True:
        value = mac(key, value)
        yield number(value)
        key = mac(key, value + b"\x00")
        value = mac(key, value)


def with_nonce(secret, digest, k):
    """r and s of FIPS 186-5 section 6.4.1, or None if the nonce cannot be used."""
    if not 0 < k < N:
        return None
    r = times(k, G)[0] % N
    s = pow(k, -1, N) * (number(digest) + r * secret) % N
    return (r, s) if r and s else None


def public_key(secret):
    d = number(secret)
    if not 0 < d < N:
        return None
    x, y = times(d, G)
    return octets(x) + octets(y)


def sign_digest(secret, digest):
    d = number(secret)
    if not 0 < d < N:
        return None
    found = next(filter(None, (with_nonce(d, digest, k) for k in nonces(d, digest))))
    return octets(found[0]) + octets(found[1])


def sha256(message):
    return hashlib.sha256(message).digest()


def accepts(key, digest, signature):
    """FIPS 186-5 section 6.4.2, for a key that is on the curve."""
    r, s = number(signature[:32]), number(signature[32:])
    if not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    point = plus(times(number(digest) * w % N, G), times(r * w % N, (number(key[:32]), number(key[32:]))))
    return point is not None and point[0] % N == r


def vectors():
    return json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))


REFUSED = (("The secret 0", octets(0)), ("The secret n", octets(N)), ("The secret n + 1", octets(N + 1)),
           ("The secret 2^256 - 1", b"\xff" * 32))
ENDS = (("The secret 1", octets(1)), ("The secret 2", octets(2)), ("The secret n - 2", octets(N - 2)),
        ("The secret n - 1", octets(N - 1)))


def keys():
    """Title, secret."""
    rows = [("The key of RFC 6979 appendix A.2.5", octets(SECRET))]
    rows += [(f"NIST KeyPair, P-256, number {i}", bytes.fromhex(row["d"])) for i, row in enumerate(vectors()["keys"], 1)]
    rows += [(f"NIST SigGen, P-256 and SHA-256, key {i}", bytes.fromhex(row["d"]))
             for i, row in enumerate(vectors()["signatures"], 1)]
    return [*rows, *ENDS, ("The secret 2^255", octets(2**255)), ("The secret 2^128 - 1", octets(2**128 - 1)), *REFUSED]


def messages():
    """Title, secret, message."""
    rows = [(f'The published signature of "{message.decode()}"', octets(SECRET), message) for message, *_ in PUBLISHED]
    rows += [(f"Key and message of NIST SigGen {i}, with the nonce of RFC 6979", bytes.fromhex(row["d"]),
              bytes.fromhex(row["Msg"])) for i, row in enumerate(vectors()["signatures"], 1)]
    rows += [(f"A message of {size} bytes", octets(SECRET), bytes(i % 251 for i in range(size)))
             for size in (0, 1, 55, 56, 64, 200)]
    return rows + [(title, secret, b"sample") for title, secret in ENDS + REFUSED]


def digests():
    """Title, secret, digest."""
    secret = octets(SECRET)
    return [
        ("The digest 0", secret, octets(0)),
        ("The digest n - 1", secret, octets(N - 1)),
        ("The digest n, with the same signature as 0", secret, octets(N)),
        ("The digest 5", secret, octets(5)),
        ("The digest n + 5, with the same signature as 5", secret, octets(N + 5)),
        ("The digest 2^256 - 1", secret, b"\xff" * 32),
        ("The first 32 bytes of a SHA-384 digest", secret, hashlib.sha384(b"sample").digest()[:32]),
        ("The secret n - 1 and the digest n - 1", octets(N - 1), octets(N - 1)),
        ("The secret 0 and the digest 0", octets(0), octets(0)),
        ("The secret n and the digest 1", octets(N), octets(1)),
    ]


def literal(data):
    if not data:
        return "&[]"
    items = [f"{byte:#04x}" for byte in data]
    lines = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "&[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    index = FIRST
    lines = [f"//! Generated by p256sign/tests/reference.py. Cases 1 to {FIRST} live in main.rt.", "",
             "use super::{check_digest, check_key, check_sign, no_digest, no_key, no_sign};", ""]
    groups = (
        ("keys", "key", "Secret, public key.", [(*row, public_key(row[1])) for row in keys()]),
        ("messages", "sign", "Secret, message, signature.",
         [(*row, sign_digest(row[1], sha256(row[2]))) for row in messages()]),
        ("digests", "digest", "Secret, digest, signature.", [(*row, sign_digest(*row[1:])) for row in digests()]),
    )
    for name, function, comment, rows in groups:
        lines.extend([f"/// {comment}", f"fn {name}() -> u8 {{"])
        for title, *row in rows:
            index += 1
            call = f"check_{function}" if row[-1] is not None else f"no_{function}"
            body = "".join(f"        {literal(item)},\n" for item in row if item is not None)
            lines.extend([f"    // {title}.", f"    if !{call}(\n{body}    ) {{ return {index}; }}"])
        lines.extend(["    0", "}", ""])
    lines.append("pub(super) fn run() -> u8 {")
    for name, *_ in groups:
        lines.extend([f"    let failed = {name}();", "    if failed != 0 { return failed; }"])
    return "\n".join([*lines, "    0", "}", ""]), index


def expect(right, what):
    if not right:
        raise ValueError(f"The model disagrees. {what}.")


def check_model():
    expect(times(N, G) is None and times(N - 1, G) == (G[0], P - G[1]), "The order of G")
    expect(times(SECRET, G) == KEY, "The key of the RFC")
    for message, nonce, r, s in PUBLISHED:
        digest = sha256(message)
        used = next(k for k in nonces(SECRET, digest) if with_nonce(SECRET, digest, k))
        expect(nonce in (None, used), f"The nonce of {message}")
        expect(with_nonce(SECRET, digest, used) == (r, s), f"The signature of {message}")
    expect(next(nonces(SECRET, sha256(b"wv[vnX"))) >= N, "The first candidate that is refused")
    rows = vectors()
    for row in rows["keys"] + rows["signatures"]:
        expect(public_key(bytes.fromhex(row["d"])).hex() == row["Qx"] + row["Qy"], f"The public key of {row['d']}")
    for row in rows["signatures"]:
        found = with_nonce(int(row["d"], 16), sha256(bytes.fromhex(row["Msg"])), int(row["k"], 16))
        expect(found == (int(row["R"], 16), int(row["S"], 16)), f"The signature with the nonce {row['k']}")
    high = total = 0
    for title, secret, digest in [(t, s, sha256(m)) for t, s, m in messages()] + digests():
        signature = sign_digest(secret, digest)
        if signature is None:
            continue
        r, s = signature[:32], number(signature[32:])
        expect(accepts(public_key(secret), digest, signature), f"{title}: not accepted")
        expect(accepts(public_key(secret), digest, r + octets(N - s)), f"{title}: the other s")
        total += 1
        high += s > N // 2
    return len(rows["keys"]), len(rows["signatures"]), high, total


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    options = cli.parse_args()
    pairs, signatures, high, total = check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale P-256 signing cases. Review the output of --emit")
    print(f"Checked {len(PUBLISHED)} published signatures, {pairs} NIST key pairs and {signatures} NIST signatures. "
          f"{high} of {total} signatures have s > n / 2. {count - FIRST} generated cases are current.")


if __name__ == "__main__":
    main()
