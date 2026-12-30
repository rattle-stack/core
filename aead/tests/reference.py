"""Check the RFC 8439 AEAD vectors against an independent model and generate the Rattle cases.

The model joins the authenticated bytes in memory, as the RFC's text does, and evaluates Poly1305 as
a polynomial with Python's big integers. Its ChaCha20 works on a flat list of sixteen words. The
Rattle code joins nothing and feeds Poly1305 piece by piece.
"""

import argparse
from pathlib import Path

HERE = Path(__file__).resolve().parent
P = 2**130 - 5
MASK = 2**32 - 1
LONGEST = 64 * MASK  # the RFC's P_MAX, one block less than ChaCha20 alone allows
FIRST = 5  # cases below FIRST + 1 live in main.rt

# Key, nonce, one-time key. Section 2.6.2, section 2.8.2, the three of section A.4, section A.5.
KEYS = (
    ("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
     "000000000001020304050607",
     "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646"),
    ("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
     "070000004041424344454647",
     "7bac2b252db447af09b67a55a4e955840ae1d6731075d9eb2a9375783ed553ff"),
    ("0000000000000000000000000000000000000000000000000000000000000000",
     "000000000000000000000000",
     "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"),
    ("0000000000000000000000000000000000000000000000000000000000000001",
     "000000000000000000000002",
     "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739"),
    ("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000000000000000002",
     "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae"),
    ("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000102030405060708",
     "bdf04aa95ce4de8995b14bb6a18fecaf26478f50c054f563dbc0a21e261572aa"),
)
# Key, nonce, associated data, plaintext, ciphertext, tag. Section 2.8.2, then section A.5.
OFFICIAL = (
    ("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
     "070000004041424344454647",
     "50515253c0c1c2c3c4c5c6c7",
     "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f66202739393a20496620492063"
     "6f756c64206f6666657220796f75206f6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
     "637265656e20776f756c642062652069742e",
     "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b"
     "1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
     "3ff4def08e4b7a9de576d26586cec64b6116",
     "1ae10b594f09e26a7e902ecbd0600691"),
    ("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
     "000000000102030405060708",
     "f33388860000000000004e91",
     "496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f72206120"
     "6d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c6163"
     "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e"
     "20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d4472616674732061732072"
     "65666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e20617320"
     "2fe2809c776f726b20696e2070726f67726573732e2fe2809d",
     "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0"
     "bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855"
     "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e9"
     "9040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a"
     "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130"
     "305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b",
     "eead9d67890cbb22392336fea1851f38"),
)


def quarter(s, a, b, c, d):
    for add, to, bits in ((b, a, 16), (d, c, 12), (b, a, 8), (d, c, 7)):
        s[to] = s[to] + s[add] & MASK
        mixed = d if to == a else b
        word = s[mixed] ^ s[to]
        s[mixed] = (word << bits | word >> 32 - bits) & MASK


def block(key, counter, nonce):
    raw = b"expand 32-byte k" + key + counter.to_bytes(4, "little") + nonce
    if len(raw) != 64:
        raise ValueError("A block needs a 32-byte key and a 12-byte nonce.")
    first = [int.from_bytes(raw[i:i + 4], "little") for i in range(0, 64, 4)]
    s = first[:]
    for _ in range(10):
        for i in range(4):
            quarter(s, i, 4 + i, 8 + i, 12 + i)
        for i in range(4):
            quarter(s, i, 4 + (i + 1) % 4, 8 + (i + 2) % 4, 12 + (i + 3) % 4)
    return b"".join((x + y & MASK).to_bytes(4, "little") for x, y in zip(s, first))


def one_time_key(key, nonce):
    return block(key, 0, nonce)[:32]


def crypt(key, nonce, data):
    stream = b"".join(block(key, 1 + n, nonce) for n in range((len(data) + 63) // 64))
    return bytes(x ^ y for x, y in zip(data, stream))


def poly1305(key, message):
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    pieces = [message[i:i + 16] + b"\x01" for i in range(0, len(message), 16)]
    total = sum(int.from_bytes(piece, "little") * pow(r, len(pieces) - i, P)
                for i, piece in enumerate(pieces))
    return ((total % P + int.from_bytes(key[16:], "little")) % 2**128).to_bytes(16, "little")


def tag(key, nonce, aad, sent):
    joined = b""
    for piece in (aad, sent):
        joined += piece
        while len(joined) % 16:
            joined += b"\0"
    joined += len(aad).to_bytes(8, "little") + len(sent).to_bytes(8, "little")
    return poly1305(one_time_key(key, nonce), joined)


def seal(key, nonce, aad, text):
    if len(text) > LONGEST:
        return None
    sent = crypt(key, nonce, text)
    return sent, tag(key, nonce, aad, sent)


def unseal(key, nonce, aad, sent, mac):
    if len(sent) > LONGEST or tag(key, nonce, aad, sent) != mac:
        return None
    return crypt(key, nonce, sent)


def pattern(length, start=3):
    return bytes((7 * i + start) % 256 for i in range(length))


def flip(data, place, bit=0):
    out = bytearray(data)
    out[place] ^= 1 << bit
    return bytes(out)


def messages():
    """Every accepted case as (key, nonce, aad, text, sent, tag), the RFC's and those of the model."""
    official = [tuple(map(bytes.fromhex, row)) for row in OFFICIAL]
    key, nonce, more = pattern(32, 90), pattern(12, 17), []
    # Lengths around the edge of a Poly1305 block and of a ChaCha20 block, for either input.
    for a, n in ((0, 0), (0, 1), (1, 0), (16, 0), (0, 16), (15, 17), (16, 16), (17, 15), (12, 63),
                 (31, 64), (32, 65), (33, 128), (64, 129)):
        aad, text = pattern(a), pattern(n, 50)
        more.append((key, nonce, aad, text, *seal(key, nonce, aad, text)))
    return official, more


def forgeries():
    """Every refused case as (what was changed, key, nonce, aad, sent, tag)."""
    out = []
    for name, row in zip(("section 2.8.2", "section A.5"), messages()[0]):
        key, nonce, aad, _, sent, mac = row
        out += [
            (f"{name}: first bit of the tag", key, nonce, aad, sent, flip(mac, 0)),
            (f"{name}: last bit of the tag", key, nonce, aad, sent, flip(mac, 15, 7)),
            (f"{name}: first byte of the ciphertext", key, nonce, aad, flip(sent, 0), mac),
            (f"{name}: last byte of the ciphertext", key, nonce, aad, flip(sent, -1, 7), mac),
            (f"{name}: first byte of the associated data", key, nonce, flip(aad, 0), sent, mac),
            (f"{name}: last byte of the associated data", key, nonce, flip(aad, -1, 4), sent, mac),
        ]
    key, nonce, aad, _, sent, mac = messages()[0][0]
    out += [
        ("another key", flip(key, 31), nonce, aad, sent, mac),
        ("another nonce", key, flip(nonce, 11), aad, sent, mac),
        ("no associated data", key, nonce, b"", sent, mac),
        ("the ciphertext cut short", key, nonce, aad, sent[:-1], mac),
        ("an empty ciphertext", key, nonce, aad, b"", mac),
        ("a tag of zeros", key, nonce, aad, sent, bytes(16)),
        # The padded bytes are the same in these two. Only the block of lengths tells them apart.
        ("a zero moved from the padding into the associated data", key, nonce, aad + b"\0", sent, mac),
        ("a zero moved from the padding into the ciphertext", key, nonce, aad, sent + b"\0", mac),
    ]
    return out


def literal(data):
    items = [f"{byte:#04x}" for byte in data]
    if len(items) <= 16:
        return "[" + ", ".join(items) + "]"
    lines = [", ".join(items[i:i + 16]) for i in range(0, len(items), 16)]
    return "[\n" + "".join(f"            {line},\n" for line in lines) + "        ]"


def cases():
    lines = [f"//! Generated by aead/tests/reference.py. Cases 1 to {FIRST} live in main.rt.", "",
             "use super::{check, check_refused};", "", "pub(super) fn run() -> u8 {"]
    index = FIRST

    def add(name, row, mutable):
        nonlocal index
        index += 1
        body = "".join(f"        &{'mut ' if i == mutable else ''}{literal(item)},\n" for i, item in enumerate(row))
        lines.append(f"    if !{name}(\n{body}    ) {{ return {index}; }}")

    titles = ("RFC 8439 sections 2.8.2 and A.5", "Other lengths, from the Python model")
    for title, group in zip(titles, messages()):
        lines.append(f"    // Key, nonce, associated data, message, the message again, ciphertext, tag. {title}.")
        for key, nonce, aad, text, sent, mac in group:
            add("check", (key, nonce, aad, text, text, sent, mac), 4)
    lines.append("    // Must be refused: key, nonce, associated data, ciphertext, the ciphertext again, tag.")
    for name, key, nonce, aad, sent, mac in forgeries():
        lines.append(f"    // Changed: {name}.")
        add("check_refused", (key, nonce, aad, sent, sent, mac), 4)
    return "\n".join([*lines, "    0", "}", ""]), index


def check_official():
    for row in KEYS:
        key, nonce, mac_key = map(bytes.fromhex, row)
        if one_time_key(key, nonce) != mac_key:
            raise ValueError("The model disagrees with a one-time key of the RFC.")
    for key, nonce, aad, text, sent, mac in messages()[0]:
        if seal(key, nonce, aad, text) != (sent, mac) or unseal(key, nonce, aad, sent, mac) != text:
            raise ValueError("The model disagrees with an AEAD vector of the RFC.")
    for name, key, nonce, aad, sent, mac in forgeries():
        if unseal(key, nonce, aad, sent, mac) is not None:
            raise ValueError(f"The model accepts a forgery. Changed: {name}.")
    return len(KEYS) + len(OFFICIAL)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    text, count = cases()
    official = check_official()
    if cli.parse_args().emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale AEAD cases. Review the output of --emit")
    print(f"Checked {official} RFC 8439 vectors. {count - FIRST} generated cases are current, "
          f"{len(forgeries())} of them forgeries.")


if __name__ == "__main__":
    main()
