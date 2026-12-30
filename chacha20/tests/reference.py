"""Check the RFC 8439 vectors against an independent ChaCha20 and generate the Rattle cases.

The model here works on a 4 by 4 matrix with whole-row arithmetic, and turns the rows to make the
diagonals into columns. The Rattle code works on sixteen words one quarter round at a time.
"""

import argparse
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
MASK = 0xFFFFFFFF
LIMIT = 1 << 32

COUNTING_KEY = bytes(range(32)).hex()
# Section 2.1.1: the quarter round, four words in and four words out.
QUARTERS = (
    ((0x11111111, 0x01020304, 0x9B8D6F43, 0x01234567), (0xEA2A92F4, 0xCB1CF8CE, 0x4581472E, 0x5881C4BB)),
    # Section 2.2.1, places 2, 7, 8 and 13 of the state.
    ((0x516461B1, 0x2A5F714C, 0x53372767, 0x3D631689), (0xBDB886DC, 0xCFACAFD2, 0xE46BEA80, 0xCCC07C79)),
)
# Section 2.3.2.
BLOCK = (1, COUNTING_KEY, "000000090000004a00000000",
         "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
         "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
# Section 2.4.2.
SUNSCREEN = (1, COUNTING_KEY, "000000000000004a00000000",
             (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
              b"the future, sunscreen would be it.").hex(),
             "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357"
             "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
             "5af90bbf74a35be6b40b8eedf2785e42874d")
# Section A.1: block counter, key, nonce, keystream block.
A1 = (
    (0, "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000",
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a37"
     "6a43b8f41518a11cc387b669b2ee6586"),
    (1, "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000",
     "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed29b721769ce64e43d57133b074d839d5"
     "31ed1f28510afb45ace10a1f4b794d6f"),
    (1, "0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000000",
     "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a8eca00bbb4a73bdad192b5c42f73f2fd"
     "4e273644c8b36125a64addeb006c13a0"),
    (2, "00ff000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000",
     "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca13b25aa26cb4a648cb9b9d1be65b2c09"
     "24a66c54d545ec1b7374f4872e99f096"),
    (0, "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000002",
     "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c78a970e0e955c14f3a88e741b97c286f7"
     "5f8fc299e8148362fa198a39531bed6d"),
)
# Section A.2: block counter, key, nonce, plaintext, ciphertext.
A2 = (
    (0, "0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000",
     "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
     "00000000000000000000000000000000",
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7da41597c5157488d7724e03fb8d84a37"
     "6a43b8f41518a11cc387b669b2ee6586"),
    (1, "0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000002",
     "416e79207375626d697373696f6e20746f20746865204945544620696e74656e6465642062792074686520436f6e7472"
     "696275746f7220666f72207075626c69636174696f6e20617320616c6c206f722070617274206f6620616e2049455446"
     "20496e7465726e65742d4472616674206f722052464320616e6420616e792073746174656d656e74206d616465207769"
     "7468696e2074686520636f6e74657874206f6620616e204945544620616374697669747920697320636f6e7369646572"
     "656420616e20224945544620436f6e747269627574696f6e222e20537563682073746174656d656e747320696e636c75"
     "6465206f72616c2073746174656d656e747320696e20494554462073657373696f6e732c2061732077656c6c20617320"
     "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e69636174696f6e73206d61646520617420616e"
     "792074696d65206f7220706c6163652c207768696368206172652061646472657373656420746f",
     "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec2a97948bd3722915c8f3d337f7d37005"
     "0e9e96d647b7c39f56e031ca5eb6250d4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950"
     "42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85ad00f8449ed8f72d0d662ab052691ca66"
     "424bc86d2df80ea41f43abf937d3259dc4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b"
     "0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6ccc3aaf9f3979c92b3720fc88dc95ed84"
     "a1be059c6499b9fda236e7e818b04b0bc39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f"
     "5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e698ced759c3ff9b6477338f3da4f9cd85"
     "14ea9982ccafb341b2384dd902f3d1ab7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221"),
    (42, "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000000000000000002",
     "2754776173206272696c6c69672c20616e642074686520736c6974687920746f7665730a446964206779726520616e64"
     "2067696d626c6520696e2074686520776162653a0a416c6c206d696d737920776572652074686520626f726f676f7665"
     "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
     "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf166d3df2d721caf9b21e5fb14c616871"
     "fd84c54f9d65b283196c7fe4f60553ebf39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77"
     "04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1"),
)

def rows_add(x, y):
    return [(a + b) & MASK for a, b in zip(x, y)]


def rows_mix(x, y, bits):
    out = []
    for a, b in zip(x, y):
        doubled = (a ^ b) * (LIMIT + 1)  # two copies side by side, so that a shift is a rotation
        out.append(doubled >> (32 - bits) & MASK)
    return out


def quarter_rows(a, b, c, d):
    """Four quarter rounds at once, one for each column of the four rows."""
    a = rows_add(a, b); d = rows_mix(d, a, 16)
    c = rows_add(c, d); b = rows_mix(b, c, 12)
    a = rows_add(a, b); d = rows_mix(d, a, 8)
    c = rows_add(c, d); b = rows_mix(b, c, 7)
    return a, b, c, d


def turn(row, places):
    return row[places:] + row[:places]


def block(key, counter, nonce):
    if len(key) != 32 or len(nonce) != 12 or not 0 <= counter < LIMIT:
        raise ValueError("A block needs a 32-byte key, a 12-byte nonce and a counter below 2^32.")
    flat = struct.unpack("<16I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce)
    first = [list(flat[i:i + 4]) for i in range(0, 16, 4)]
    a, b, c, d = first
    for _ in range(10):
        a, b, c, d = quarter_rows(a, b, c, d)
        b, c, d = turn(b, 1), turn(c, 2), turn(d, 3)
        a, b, c, d = quarter_rows(a, b, c, d)
        b, c, d = turn(b, 3), turn(c, 2), turn(d, 1)
    total = [word for row, start in zip((a, b, c, d), first) for word in rows_add(row, start)]
    return struct.pack("<16I", *total)


def chacha20(key, counter, nonce, data):
    """The ciphertext, or None if a block number would pass 2^32 - 1."""
    blocks = -(-len(data) // 64)
    if counter + blocks > LIMIT:
        return None
    stream = b"".join(block(key, counter + n, nonce) for n in range(blocks))
    return bytes(x ^ y for x, y in zip(data, stream))


def pattern(length):
    return bytes((7 * i + 3) % 256 for i in range(length))


def blocks():
    """Every single-block case as (counter, key, nonce, keystream)."""
    official = [(c, bytes.fromhex(k), bytes.fromhex(n), bytes.fromhex(s)) for c, k, n, s in (BLOCK, *A1)]
    key, nonce = pattern(32), pattern(12)
    return official, [(c, key, nonce, block(key, c, nonce)) for c in (0, 0x7FFFFFFF, 0x80000000, MASK)]


def streams():
    """Every message case as (counter, key, nonce, data, result after the call, accepted)."""
    official = [(c, *map(bytes.fromhex, rest), True) for c, *rest in (SUNSCREEN, *A2)]
    key, nonce, more = pattern(32), pattern(12), []
    # Lengths around the edge of a block, and counters at the very end of their range.
    for counter, length in (
        (0, 0), (0, 1), (0, 63), (0, 64), (0, 65), (5, 128), (5, 129),
        (MASK, 0), (MASK, 1), (MASK, 64), (MASK, 65), (MASK - 1, 128), (MASK - 1, 129), (MASK - 1, 192),
    ):
        data = pattern(length)
        result = chacha20(key, counter, nonce, data)
        more.append((counter, key, nonce, data, data if result is None else result, result is not None))
    return official, more


def literal(data):
    items = [f"{byte:#04x}" for byte in data]
    if len(items) <= 16:
        return "[" + ", ".join(items) + "]"
    lines = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    lines = ["//! Generated by chacha20/tests/reference.py. Cases 1 to 5 live in main.rt.", "",
             "use super::{check_block, check_quarter, check_stream};", "", "pub(super) fn run() -> u8 {"]
    index = 5

    def add(call):
        nonlocal index
        index += 1
        lines.append(f"    if !{call} {{ return {index}; }}")

    def words(values):
        return "(" + ", ".join(f"{value:#010x}" for value in values) + ")"

    lines.append("    // RFC 8439 sections 2.1.1 and 2.2.1.")
    for before, after in QUARTERS:
        add(f"check_quarter({words(before)}, {words(after)})")
    titles = ("RFC 8439 sections 2.3.2 and A.1", "Other values of the counter, from the Python model")
    for title, group in zip(titles, blocks()):
        lines.append(f"    // Single blocks. {title}.")
        for counter, key, nonce, stream in group:
            add(f"check_block(\n        &{literal(key)}, {counter:#x}, &{literal(nonce)},\n"
                f"        &{literal(stream)},\n    )")
    titles = ("RFC 8439 sections 2.4.2 and A.2", "Lengths and counters at their edges, from the Python model")
    for title, group in zip(titles, streams()):
        lines.append(f"    // Messages. {title}.")
        for counter, key, nonce, data, after, accepted in group:
            add(f"check_stream(\n        &{literal(key)}, {counter:#x}, &{literal(nonce)},\n"
                f"        &{literal(data)},\n        &mut {literal(data)},\n"
                f"        &{literal(after)}, {str(accepted).lower()},\n    )")
    return "\n".join([*lines, "    0", "}", ""]), index


def check_official():
    count = 0
    for before, after in QUARTERS:
        got = quarter_rows(*[[word] for word in before])
        if tuple(row[0] for row in got) != after:
            raise ValueError("The model disagrees with a quarter round of the RFC.")
        count += 1
    for counter, key, nonce, stream in blocks()[0]:
        if block(key, counter, nonce) != stream:
            raise ValueError("The model disagrees with a block of the RFC.")
        count += 1
    for counter, key, nonce, data, after, _ in streams()[0]:
        if chacha20(key, counter, nonce, data) != after:
            raise ValueError("The model disagrees with a message of the RFC.")
        count += 1
    return count


def survey():
    """The laws that specs/Lemmas proves, on many lengths and cuts."""
    key, nonce, total = pattern(32), pattern(12), 0
    for length in range(0, 260):
        data = pattern(length)
        sent = chacha20(key, 9, nonce, data)
        if len(sent) != length or chacha20(key, 9, nonce, sent) != data:
            raise ValueError("Encrypting twice must give the message back.")
        for n in range(length // 64 + 1):
            head, tail = data[:64 * n], data[64 * n:]
            if chacha20(key, 9, nonce, head) + chacha20(key, 9 + n, nonce, tail) != sent:
                raise ValueError("Two pieces must give the same bytes as the whole.")
            total += 1
    return total


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    text, count = cases()
    if cli.parse_args().emit:
        print(text, end="")
        return
    official = check_official()
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale ChaCha20 cases. Review the output of --emit")
    print(f"Checked {official} RFC 8439 vectors, {count - 5} generated cases and {survey()} cuts.")


if __name__ == "__main__":
    main()
