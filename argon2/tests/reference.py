"""Generate the executable Argon2id vectors and check them against a model of RFC 9106."""

import argparse
import hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
MASK = 2**64 - 1
SL = 4

# RFC 9106, section 5. Each has 32 KiB, 3 passes, 4 lanes and a tag of 32 bytes.
INPUTS = (bytes([1]) * 32, bytes([2]) * 16, bytes([3]) * 8, bytes([4]) * 12)
TAG_D = bytes.fromhex("512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb")
TAG_I = bytes.fromhex("c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8")
# Section 5.3, Argon2id: the tag, the pre-hashing digest, and after each pass the first four words of
# block 0 and the last four of block 31.
TAG = bytes.fromhex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
DIGEST = bytes.fromhex("2889de487eb42ae500c0007ed9252f1069eadec40d5765b485de6dc2437a67b8"
                       "546a2f0acc1a0882db8fcf74714b472e94df421a5da1112ffa11434370a1e997")
PASSES = (
    ((0x6b2e09f10671bd43, 0xf69f5c27918a21be, 0xdea7810ea41290e1, 0x6787f7171870f893),
     (0x377fa81666dc7f2b, 0x50e586398a9c39c8, 0x6f732732a550924a, 0x81f88b28683ea8e5)),
    ((0x3653ec9d01583df9, 0x69ef53a72d1e1fd3, 0x35635631744ab54f, 0x599512e96a37ab6e),
     (0x4d4b435cea35caa6, 0xc582210d99ad1359, 0xd087971b36fd6d77, 0xa55222a93754c692)),
    ((0x942363968ce597a4, 0xa22448c0bdad5760, 0xa5f80662b6fa8748, 0xa0f9b9ce392f719f),
     (0xd723359b485f509b, 0xcb78824f42375111, 0x35bc8cc6e83b1875, 0x0b012846a40f346a)),
)

# Output sizes of H' around its two branches and the number of blocks.
SIZES = (1, 32, 63, 64, 65, 95, 96, 97, 128, 129, 1024)

# Lengths of password, salt, secret and data, then memory in KiB, passes, lanes and tag length.
SHAPES = (
    (8, 16, 0, 0, 8, 1, 1, 32),        # The smallest memory.
    (0, 0, 0, 0, 8, 1, 1, 4),          # Empty inputs and the shortest tag.
    (70, 8, 5, 0, 15, 2, 1, 64),       # 15 KiB are rounded down to 12 blocks.
    (129, 200, 0, 9, 50, 3, 3, 65),    # Three lanes, 48 blocks, a tag with two hashes.
    (3, 16, 32, 32, 80, 1, 10, 100),   # Ten lanes of 8 blocks.
    (8, 16, 0, 0, 200, 4, 5, 16),
    (8, 16, 0, 0, 600, 1, 1, 32),      # Segments of 150 blocks, so two address blocks for each.
    (8, 16, 0, 0, 1024, 2, 1, 32),     # Segments of 256 blocks, exactly two address blocks.
    (8, 16, 0, 0, 1024, 1, 2, 24),     # Segments of 128 blocks, exactly one.
)


def le32(n):
    return n.to_bytes(4, "little")


def h(size, text):
    """Section 3.2. H^x is BLAKE2b with a digest of x bytes."""
    return hashlib.blake2b(text, digest_size=size).digest()


def h_long(size, text):
    """Section 3.3."""
    if size <= 64:
        return h(size, le32(size) + text)
    r = -(-size // 32) - 2
    v = h(64, le32(size) + text)
    out = v[:32]
    for _ in range(r - 1):
        v = h(64, v)
        out += v[:32]
    return out + h(size - 32 * r, v)


def gb(v, a, b, c, d):
    """Section 3.6."""
    def mul_add(x, y):
        return (x + y + 2 * (x & 0xffffffff) * (y & 0xffffffff)) & MASK

    def rot(x, n):
        return (x >> n | x << (64 - n)) & MASK

    v[a] = mul_add(v[a], v[b])
    v[d] = rot(v[d] ^ v[a], 32)
    v[c] = mul_add(v[c], v[d])
    v[b] = rot(v[b] ^ v[c], 24)
    v[a] = mul_add(v[a], v[b])
    v[d] = rot(v[d] ^ v[a], 16)
    v[c] = mul_add(v[c], v[d])
    v[b] = rot(v[b] ^ v[c], 63)


def p(registers):
    """Section 3.6, on eight registers of two words."""
    v = [word for register in registers for word in register]
    gb(v, 0, 4, 8, 12)
    gb(v, 1, 5, 9, 13)
    gb(v, 2, 6, 10, 14)
    gb(v, 3, 7, 11, 15)
    gb(v, 0, 5, 10, 15)
    gb(v, 1, 6, 11, 12)
    gb(v, 2, 7, 8, 13)
    gb(v, 3, 4, 9, 14)
    return [(v[2 * i], v[2 * i + 1]) for i in range(8)]


def xor(x, y):
    return [a ^ b for a, b in zip(x, y)]


def g(x, y):
    """Section 3.5."""
    r = xor(x, y)
    registers = [(r[2 * i], r[2 * i + 1]) for i in range(64)]
    q = []
    for i in range(8):
        q += p(registers[8 * i:8 * i + 8])
    columns = [p(q[i::8]) for i in range(8)]
    z = [word for k in range(8) for i in range(8) for word in columns[i][k]]
    return xor(z, r)


def words(text):
    return [int.from_bytes(text[i:i + 8], "little") for i in range(0, len(text), 8)]


def octets(block):
    return b"".join(word.to_bytes(8, "little") for word in block)


def argon2(password, salt, secret, data, lanes, size, memory, passes, kind=2, trace=None):
    """Section 3.2. A block that is not computed yet is None, so that reading one would fail."""
    def sized(text):
        return le32(len(text)) + text

    h0 = h(64, le32(lanes) + le32(size) + le32(memory) + le32(passes) + le32(0x13) + le32(kind)
           + sized(password) + sized(salt) + sized(secret) + sized(data))
    if trace is not None:
        trace.append(h0)
    total = 4 * lanes * (memory // (4 * lanes))
    q = total // lanes
    segment = q // SL
    b = [[None] * q for _ in range(lanes)]
    for i in range(lanes):
        for j in range(2):
            b[i][j] = words(h_long(1024, h0 + le32(j) + le32(i)))
    zero = [0] * 128
    for r in range(passes):
        for sl in range(SL):
            for lane in range(lanes):
                independent = kind == 1 or kind == 2 and r == 0 and sl < 2
                stream = []
                if independent:
                    for n in range(-(-segment // 128)):
                        z = [r, lane, sl, total, passes, kind, n + 1] + [0] * 121
                        stream += g(zero, g(zero, z))
                for at in range(segment):
                    j = sl * segment + at
                    if r == 0 and j < 2:
                        continue
                    x = stream[at] if independent else b[lane][(j - 1) % q][0]
                    j1, j2 = x & 0xffffffff, x >> 32
                    other = lane if r == 0 and sl == 0 else j2 % lanes
                    # The columns of W, the oldest first.
                    first = 0 if r == 0 else (sl + 1) * segment
                    done = sl if r == 0 else 3
                    w = [(first + k) % q for k in range(done * segment)]
                    if other == lane:
                        w += list(range(sl * segment, j))
                        w.remove((j - 1) % q)
                    elif at == 0:
                        w.pop()
                    y = len(w) * (j1 * j1 >> 32) >> 32
                    ref = b[other][w[len(w) - 1 - y]]
                    new = g(b[lane][(j - 1) % q], ref)
                    b[lane][j] = new if r == 0 else xor(new, b[lane][j])
        if trace is not None:
            trace.append((b[0][0], b[lanes - 1][q - 1]))
    c = zero
    for lane in range(lanes):
        c = xor(c, b[lane][q - 1])
    return h_long(size, octets(c))


def pattern(length, seed=0):
    return bytes((37 * i + 11 + seed) % 256 for i in range(length))


def literal(data, indent=0):
    """An array of bytes, wrapped at sixteen a line."""
    return array([f"{byte:#04x}" for byte in data], 16, indent)


def words_literal(block, indent=0):
    """An array of words, wrapped at four a line."""
    return array([f"{word:#018x}" for word in block], 4, indent)


def array(items, width, indent):
    rows = [", ".join(items[i:i + width]) for i in range(0, len(items), width)]
    if len(rows) < 2:
        return "[" + "".join(rows) + "]"
    return "[\n" + "".join(f"{' ' * indent}    {row},\n" for row in rows) + " " * indent + "]"


def inputs(shape):
    return tuple(pattern(length, seed) for seed, length in enumerate(shape[:4]))


def vectors():
    x, y = words(pattern(1024)), words(pattern(1024, 91))
    state = [word for register in p([(x[2 * i], x[2 * i + 1]) for i in range(8)]) for word in register]
    lines = ["//! Generated by argon2/tests/reference.py. Cases 1–9 live in main.rt.", "",
             "use super::{check_argon2id, check_long_hash};", "",
             "/// The tag of RFC 9106, section 5.3.",
             f"pub(super) const TAG: [u8; 32] = {literal(TAG)};", ""]
    for note, name, block in (
        ("After the last pass of section 5.3, the first words of block 0.", "FIRST_WORDS", PASSES[2][0]),
        ("And the last words of block 31.", "LAST_WORDS", PASSES[2][1]),
        ("An input of P.", "STATE", x[:16]),
        ("Its output.", "PERMUTED", state),
        ("The two inputs of G.", "LEFT", x),
        ("The second.", "RIGHT", y),
        ("The output.", "COMPRESSED", g(x, y)),
    ):
        lines.extend((f"/// {note}",
                      f"pub(super) const {name}: [u64; {len(block)}] = {words_literal(block)};", ""))
    lines.append("pub(super) fn run() -> u8 {")
    index = 9

    def case(note, function, *values):
        nonlocal index
        index += 1
        lines.extend((f"    // {note}", f"    if !{function}(", *(f"        {value}," for value in values),
                      f"    ) {{ return {index}; }}"))

    for size in SIZES:
        text = pattern(size % 90)
        case(f"{size} bytes of H'.", "check_long_hash", f"&{literal(text, 8)}",
             f"&{literal(h_long(size, text), 8)}")
    for shape in SHAPES:
        memory, passes, lanes, size = shape[4:]
        tag = argon2(*inputs(shape), lanes, size, memory, passes)
        case(f"m = {memory}, t = {passes}, p = {lanes}, {size} bytes of output.", "check_argon2id",
             *(f"&{literal(text, 8)}" for text in inputs(shape)), f"{memory}, {passes}, {lanes}",
             f"&{literal(tag, 8)}")
    return "\n".join([*lines, "    0", "}", ""])


def survey():
    """The published values against the model."""
    def same(left, right, what):
        if left != right:
            raise ValueError(f"The model differs: {what}.")

    same(argon2(*INPUTS, 4, 32, 32, 3, 0), TAG_D, "section 5.1")
    same(argon2(*INPUTS, 4, 32, 32, 3, 1), TAG_I, "section 5.2")
    trace = []
    same(argon2(*INPUTS, 4, 32, 32, 3, 2, trace), TAG, "section 5.3")
    same(trace[0], DIGEST, "section 5.3, the pre-hashing digest")
    for number, (first, last) in enumerate(trace[1:]):
        same((tuple(first[:4]), tuple(last[124:])), PASSES[number], f"section 5.3, pass {number}")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    if cli.parse_args().emit:
        print(vectors(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale argon2 vectors. Review the output of --emit")
    survey()
    print("Checked sections 5.1 to 5.3 of RFC 9106 with their digest and blocks for Argon2id, "
          f"{len(SIZES)} outputs of H' and {len(SHAPES)} more tags against a model.")


if __name__ == "__main__":
    main()
