"""Check the RFC 8032 Ed25519 vectors against a model of our own and generate the Rattle cases.

The model does not use the formulas of the Rattle code. It holds a point as its two coordinates, adds
two points with the addition law of the curve -x^2 + y^2 = 1 + d x^2 y^2, which takes an inverse each
time, and reads the bits of a scalar from the highest down. It takes SHA-512 from hashlib. It needs
no other package.

The vectors in OFFICIAL are those of RFC 8032 section 7.1, copied from the text at
https://www.rfc-editor.org/rfc/rfc8032.txt by a script, which removed the page breaks.
"""

import argparse
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P
L = 2**252 + 27742317777372353535851937790883648493
B = (15112221349535400772501151409588531511454012693041857206046113283949847762202,
     46316835694926478169428394003475163141307993866256225615783033603165251855960)
ZERO = (0, 1)
FIRST = 1  # case 1 lives in main.rt

# Name, secret key, public key, message, signature.
OFFICIAL = (
    ("1",
     "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
     "d25bf5f0595bbe24655141438e7a100b"),
    ("2",
     "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
     "387b2eaeb4302aeeb00d291612bb0c00"),
    ("3",
     "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc659"
     "4a7c15e9716ed28dc027beceea1ec40a"),
    ("1024",
     "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
     "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
     "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1"
     "e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
     "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a"
     "7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
     "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc10"
     "3b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
     "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d"
     "502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
     "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089b"
     "eccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
     "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969b"
     "e3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
     "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988d"
     "cda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
     "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7"
     "984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
     "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac09"
     "43bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
     "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f161"
     "0e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
     "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8ca"
     "c60c905c15fc910840b94c00a0b9d0",
     "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b"
     "5e8fcd4f681e30a6ac00a9704a188a03"),
    ("SHA(abc)",
     "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
     "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
     "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd"
     "454d4423643ce80e2a9ac94fa54ca49f",
     "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e030"
     "3dca179c138ac17ad9bef1177331a704"),
)


def add(one, two):
    (x1, y1), (x2, y2) = one, two
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def multiply(n, point):
    total = ZERO
    for digit in bin(n)[2:]:
        total = add(total, total)
        if digit == "1":
            total = add(total, point)
    return total


def on_curve(point):
    x, y = point
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def encode(point):
    x, y = point
    return (y + (x % 2) * 2**255).to_bytes(32, "little")


def decode(data):
    """The point that 32 bytes stand for, or None."""
    n = int.from_bytes(data, "little")
    sign, y = n >> 255, n % 2**255
    if y >= P:
        return None
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    if square == 0:
        return None if sign else (0, y)
    if pow(square, (P - 1) // 2, P) != 1:
        return None
    x = pow(square, (P + 3) // 8, P)
    if x * x % P != square:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x * x % P != square:
        raise ValueError("This number has a square root, and it was not found.")
    return (x if x % 2 == sign else P - x, y)


def digest(*parts):
    return hashlib.sha512(b"".join(parts)).digest()


def number(data):
    return int.from_bytes(data, "little")


def secret(seed):
    h = digest(seed)
    return number(h[:32]) % 2**254 // 8 * 8 + 2**254, h[32:]


def public_key(seed):
    return encode(multiply(secret(seed)[0], B))


def sign(seed, message, shift=ZERO):
    """The signature. With `shift`, that point is added to R, which only a dishonest signer does."""
    s, prefix = secret(seed)
    r = number(digest(prefix, message)) % L
    first = encode(add(multiply(r, B), shift))
    k = number(digest(first, public_key(seed), message))
    return first + ((r + k * s) % L).to_bytes(32, "little")


def verify(public, message, signature, factor=8):
    first, s = decode(signature[:32]), number(signature[32:])
    key = decode(public)
    if first is None or key is None or s >= L:
        return False
    k = number(digest(signature[:32], public, message))
    left = multiply(factor * s, B)
    return left == add(multiply(factor, first), multiply(factor * k, key))


def flip(data, bit):
    out = bytearray(data)
    out[bit // 8] ^= 1 << bit % 8
    return bytes(out)


def raw(n):
    return n.to_bytes(32, "little")


def small_order():
    """A point of order 8: L times a point that is not a multiple of B."""
    y = 2
    while True:
        point = decode(raw(y))
        if point is not None:
            result = multiply(L, point)
            if multiply(4, result) != ZERO:
                return result
        y += 1


def has_small_order(public):
    """Whether these bytes are a point, and 8 times it is the neutral point."""
    point = decode(public)
    return point is not None and multiply(8, point) == ZERO


def libsodium_has_small_order(point):
    """The test of ge25519_has_small_order in libsodium's ed25519_ref10.c: x = 0, y = 0 or x^2 = -y^2."""
    x, y = point
    root = pow(2, (P - 1) // 4, P)
    return x == 0 or y == 0 or x in (y * root % P, -y * root % P)


def small_points():
    """All eight points of small order: the multiples of one of order 8."""
    return [multiply(n, small_order()) for n in range(8)]


def small_order_cases():
    """Public key and whether it is a point of small order, by title."""
    public = bytes.fromhex(OFFICIAL[0][2])
    top = 2**255
    return (
        ("The eight points of small order, each in its only encoding",
         [(encode(point), True) for point in small_points()]),
        ("The other bytes that some programs read as one of them: y = p or p + 1, or x = 0 with x_0 = 1. They are no point",
         [(raw(n), False) for n in (P, P + top, P + 1, P + 1 + top, 1 + top, P - 1 + top)]),
        ("A y whose x has no square root, and the largest number", [(no_root(), False), (b"\xff" * 32, False)]),
        ("The public keys of RFC 8032 section 7.1", [(bytes.fromhex(row[2]), False) for row in OFFICIAL]),
        ("The public keys of the model's seeds", [(row[1], False) for row in more()]),
        ("The base point, and a public key with each of the other seven points added",
         [(encode(B), False)] + [(encode(add(decode(public), point)), False) for point in small_points()[1:]]),
        ("One bit away from the neutral point", [(raw(3), False), (raw(1 + 2**254), False)]),
    )


LEMMAS = """\
-- Generated by ed25519/tests/reference.py. The checker computes `has_small_order` for the eight points of small
-- order, for other bytes that some programs read as one of them, and for the public key of TEST 1.

from Rattle.stack_ed25519.specs.Defs use
    affine, choose_root, d, decodePoint, fadd, fmul, fsub, has_small_order, neutral, point_at, point_double,
    point_equal, small_point, times_8
from Rattle.stack_ed25519.specs.Lemmas.Powers use fast, odd-factor
from Rattle.stack_ed25519.specs.Lemmas.Vectors use
    candidate-fast, decode-fast, decode-fast-is, decode-key-1, key_1, root-fast
from std.Bool use false, true
from std.List use List, [], ◌∷◌
from std.Option use none
from std.Path use ap, refl, sym, ◌∙◌, ◌≡◌

-- The points, and the small multiples of one of order 8. The first is the neutral point.
@SMALL@
-- y = p or p + 1, or x = 0 with x_0 = 1. RFC 8032 does not decode them.
@NOTHING@
pub key-1-is-not-small : has_small_order key_1 ≡ false
unfolding has_small_order small_point times_8 point_equal neutral affine point_double fadd fsub fmul
key-1-is-not-small = ap small_point decode-key-1 ∙ refl
"""
FAST = "decode-fast candidate-fast root-fast fast odd-factor choose_root point_at affine d fadd fsub fmul"


def numbers(data):
    return " ∷ ".join([*map(str, data), "[]"])


def lemmas():
    """lemmas/SmallOrder.antt"""
    small, nothing = ([public for public, _ in rows] for _, rows in small_order_cases()[:2])
    return LEMMAS.replace("@SMALL@", "".join(f"""\
pub small-{i} : has_small_order
    ({numbers(key[:16])[:-5]}
      ∷ {numbers(key[16:])}) ≡ true
unfolding
    has_small_order small_point times_8 point_equal neutral point_double {FAST}
small-{i} = ap small_point (sym (decode-fast-is _)) ∙ refl

""" for i, key in enumerate(small))).replace("@NOTHING@", "".join(f"""\
pub nothing-{i} : decodePoint
    ({numbers(key[:16])[:-5]}
      ∷ {numbers(key[16:])}) ≡ none
unfolding
    {FAST}
nothing-{i} = sym (decode-fast-is _) ∙ refl

""" for i, key in enumerate(nothing)))


def no_root():
    y = 2
    while decode(raw(y)) is not None:
        y += 1
    return raw(y)


def groups():
    """Public key, message, signature and whether it is valid, by title."""
    _, seed, public, message, signature = OFFICIAL[2]
    seed, public, message, signature = map(bytes.fromhex, (seed, public, message, signature))
    first, second = signature[:32], signature[32:]
    s = number(second)
    odd = small_order()
    shifted = sign(seed, message, odd)
    one = encode(ZERO)
    null = one + bytes(32)
    return (
        ("One bit changed, in R, S, the public key and the message",
         [(public, message, flip(signature, 0), False), (public, message, flip(signature, 255), False),
          (public, message, flip(signature, 256), False), (public, message, flip(signature, 511), False),
          (flip(public, 3), message, signature, False), (flip(public, 255), message, signature, False),
          (public, flip(message, 0), signature, False), (public, message + b"\0", signature, False)]),
        ("S + L stands for the same multiple of B and is refused, and so are L and 2^256 - 1",
         [(public, message, first + raw(s + L), False), (one, message, one + raw(L), False),
          (public, message, first + b"\xff" * 32, False)]),
        ("The neutral point as R and as the public key, with S = 0: valid by the equation",
         [(one, message, null, True)]),
        ("The same with y = p + 1 in place of 1, in the public key and in R",
         [(raw(P + 1), message, null, False), (one, message, raw(P + 1) + bytes(32), False)]),
        ("The same with x = 0 and x_0 = 1",
         [(raw(1 + 2**255), message, null, False), (one, message, raw(1 + 2**255) + bytes(32), False)]),
        ("A y whose x has no square root, in the public key and in R",
         [(no_root(), message, signature, False), (public, message, no_root() + second, False)]),
        ("A point of order 8 added to R, or as the public key: valid only with the factor 8",
         [(public, message, shifted, True), (encode(odd), b"abc", null, True)]),
        ("The point (0, -1), whose y is the largest below p",
         [(raw(P - 1), message, null, True), (raw(P - 1), message, raw(P - 1) + bytes(32), True)]),
    )


def more():
    """Seeds and messages of our own. The lengths are around the ends of SHA-512's blocks."""
    rows = []
    for length in (47, 48, 64, 79, 80, 200):
        seed = bytes((11 * i + length) % 256 for i in range(32))
        message = bytes((7 * i + length) % 256 for i in range(length))
        rows.append((seed, public_key(seed), message, sign(seed, message)))
    for seed in (bytes(32), b"\xff" * 32):
        rows.append((seed, public_key(seed), b"abc", sign(seed, b"abc")))
    return rows


def literal(data):
    if not data:
        return "[]"
    items = [f"{byte:#04x}" for byte in data]
    lines = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    lines = [f"//! Generated by ed25519/tests/reference.py. Case {FIRST} lives in main.rt.", "",
             "use super::{check, check_small_order, check_verify};", "", "pub(super) fn run() -> u8 {"]
    index = FIRST

    def case(name, row, tail=""):
        nonlocal index
        index += 1
        body = "".join(f"        &{literal(item)},\n" for item in row)
        lines.append(f"    if !{name}(\n{body}{tail}    ) {{ return {index}; }}")

    lines.append("    // Secret key, public key, message, signature.")
    for name, *row in OFFICIAL:
        lines.append(f"    // RFC 8032 section 7.1, TEST {name}.")
        case("check", map(bytes.fromhex, row))
    lines.append("    // The same, from the model.")
    for row in more():
        case("check", row)
    for title, rows in groups():
        lines.append(f"    // Public key, message, signature, valid. {title}.")
        for *row, valid in rows:
            case("check_verify", row, f"        {str(valid).lower()},\n")
    for title, rows in small_order_cases():
        lines.append(f"    // Public key, whether it has small order. {title}.")
        for public, small in rows:
            case("check_small_order", [public], f"        {str(small).lower()},\n")
    return "\n".join([*lines, "    0", "}", ""]), index


def check_model():
    if not on_curve(B) or multiply(L, B) != ZERO or 5 * B[1] % P != 4:
        raise ValueError("The base point is wrong.")
    for name, *row in OFFICIAL:
        seed, public, message, signature = map(bytes.fromhex, row)
        if public_key(seed) != public or sign(seed, message) != signature:
            raise ValueError(f"The model disagrees with the RFC's TEST {name}.")
        if not verify(public, message, signature) or not verify(public, message, signature, 1):
            raise ValueError(f"The model refuses the signature of TEST {name}.")
    for title, rows in groups():
        for public, message, signature, valid in rows:
            if verify(public, message, signature) != valid:
                raise ValueError(f"The model disagrees. {title}.")
    # The two points of order 8 are what tells the two equations apart.
    for public, message, signature, _ in groups()[-2][1]:
        if verify(public, message, signature, 1):
            raise ValueError("This signature should fail without the factor 8.")
    if len(set(small_points())) != 8 or multiply(8, small_order()) != ZERO:
        raise ValueError("These are not the eight points of small order.")
    for title, rows in small_order_cases():
        for public, small in rows:
            point = decode(public)
            if has_small_order(public) != small or (point is not None and libsodium_has_small_order(point) != small):
                raise ValueError(f"The model disagrees. {title}.")
            if point is None and verify(public, b"abc", encode(ZERO) + bytes(32)):
                raise ValueError("The model accepts a signature for bytes that are no point.")
            if small and not any(verify(public, bytes([n]), encode(ZERO) + bytes(32)) for n in range(8)):
                raise ValueError("A key of small order should have signatures that anyone can make.")
    return len(OFFICIAL)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    cli.add_argument("--emit-lemmas", action="store_true", help="print lemmas/SmallOrder.antt")
    options = cli.parse_args()
    official = check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if options.emit_lemmas:
        print(lemmas(), end="")
        return
    if (HERE.parent / "lemmas/SmallOrder.antt").read_text(encoding="utf-8") != lemmas():
        cli.error("stale Ed25519 lemmas. Review the output of --emit-lemmas")
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale Ed25519 cases. Review the output of --emit")
    print(f"Checked {official} RFC 8032 vectors. {count - FIRST} generated cases are current.")


if __name__ == "__main__":
    main()
