"""Generate the executable vectors for stack_bits and check them against an independent model.

The model works on lists of binary digits and on a table of the powers of two. It shares no
mask or shift with the library. Each expected value is also checked against the contract
clauses of bits/src/lib.rt, written here as plain arithmetic on natural numbers.
"""

import argparse
from pathlib import Path
import random


HERE = Path(__file__).resolve().parent
WIDTH = 32
LIMIT = 2 ** WIDTH
MAX = LIMIT - 1
POWERS = [2 ** k for k in range(WIDTH)]

# Value, alignment.
ALIGN = (
    (0, 1), (0, 8), (1, 1), (13, 8), (16, 8), (17, 8), (100, 12), (4097, 4096),
    (5, 0), (5, 3), (5, 6), (5, MAX),
    (MAX, 1), (MAX, 2), (MAX - 1, 2), (0xFFFFFFF8, 8), (0xFFFFFFF9, 8),
    (0xFFFFF000, 4096), (0xFFFFF001, 4096),
    (0, 0x80000000), (1, 0x80000000), (0x7FFFFFFF, 0x80000000), (0x80000000, 0x80000000),
    (0x80000001, 0x80000000),
)
# Word, bit position.
BITS = (
    (0, 0), (1, 0), (5, 1), (5, 2), (0, 31), (0x80000000, 31), (0x7FFFFFFF, 31),
    (MAX, 0), (MAX, 31), (0xDEADBEEF, 16), (0xDEADBEEF, 17),
    (5, 32), (5, 33), (MAX, 32), (1, MAX),
)
# Word, first bit of the field, number of bits, value to write.
FIELDS = (
    (0xABCD, 4, 8, 0), (0xABCD, 4, 8, 0xFF), (0x12345678, 12, 4, 0xF), (0, 0, 1, 1),
    (0xDEADBEEF, 0, 32, 0x12345678), (0, 0, 32, MAX), (MAX, 16, 16, 0), (MAX, 0, 16, 0x1234),
    (0xDEADBEEF, 31, 1, 0), (0xDEADBEEF, 31, 1, 1), (0xDEADBEEF, 8, 16, 0xFFFF),
    (0xDEADBEEF, 0, 0, 0), (MAX, 5, 0, 0), (0xDEADBEEF, 32, 0, 0),
    (MAX, 0, 0, 1), (0xDEADBEEF, 8, 16, 0x10000), (0xDEADBEEF, 31, 1, 2),
    (0xDEADBEEF, 32, 1, 0), (0xDEADBEEF, 31, 2, 1), (5, 33, 0, 0), (5, 0, 33, 0),
    (5, MAX, 1, 0), (5, 1, MAX, 0),
)
# Inputs for the standard library's methods that the crate does not repeat.
STD = (0, 1, 2, 3, 4, 5, 255, 256, 257, 0x7FFFFFFF, 0x80000000, 0x80000001, 0xDEADBEEF, MAX)


# ---- The model: digits and tables.

def digits(x):
    """The 32 binary digits of x, lowest first."""
    return [int(c) for c in reversed(format(x, "032b"))]


def number(ds):
    return int("".join(str(d) for d in reversed(ds)) or "0", 2)


def align_down(x, a):
    if a not in POWERS:
        return x, False
    return x // a * a, True


def align_up(x, a):
    if a not in POWERS:
        return x, False
    multiple = -(-x // a) * a
    return (multiple, True) if multiple < LIMIT else (x, False)


def get_bit(x, k):
    return k < WIDTH and digits(x)[k] == 1


def write_bit(x, k, digit):
    if k >= WIDTH:
        return x, False
    ds = digits(x)
    ds[k] = digit(ds[k])
    return number(ds), True


def set_bit(x, k):
    return write_bit(x, k, lambda d: 1)


def clear_bit(x, k):
    return write_bit(x, k, lambda d: 0)


def toggle_bit(x, k):
    return write_bit(x, k, lambda d: 1 - d)


def low_mask(count):
    if count > WIDTH:
        return 0, False
    return number([1] * count + [0] * (WIDTH - count)), True


def extract_bits(x, start, count):
    if start + count > WIDTH:
        return 0, False
    return number(digits(x)[start:start + count]), True


def insert_bits(x, start, count, value):
    needed = len(format(value, "b")) if value else 0
    if start + count > WIDTH or needed > count:
        return x, False
    ds = digits(x)
    ds[start:start + count] = digits(value)[:count]
    return number(ds), True


def std(x):
    """(is a power of two, floor of log2, next power of two, number of ones)."""
    log2 = (len(format(x, "b")) - 1, True) if x else (0, False)
    above = [p for p in POWERS if p >= x]
    return x in POWERS, log2, (above[0], True) if above else (0, False), format(x, "b").count("1")


# ---- The contracts, clause by clause, in the arithmetic of natural numbers.

def sub(a, b):
    return max(a - b, 0)


def mod(a, b):
    return a if b == 0 else a % b


def bit(x, k):
    return 0 if k >= 64 else x // 2 ** k % 2


def below_power(v, k):
    return k >= 64 or v < 2 ** k


def others_kept(x, y, k):
    return all(bit(y, j) == bit(x, j) for j in range(WIDTH + 8) if j != k)


def holds_align_down(x, a, result):
    y, ok = result
    if ok != (a in POWERS):
        return False
    if not ok:
        return y == x
    return y == sub(x, mod(x, a)) and mod(y, a) == 0 and y <= x < y + a


def holds_align_up(x, a, result):
    y, ok = result
    multiple = x + mod(sub(a, mod(x, a)), a)
    if ok != (a in POWERS and multiple < LIMIT):
        return False
    if not ok:
        return y == x
    return y == multiple and mod(y, a) == 0 and x <= y < x + a


def holds_get_bit(x, k, result):
    return result == (bit(x, k) == 1) and (k < WIDTH or not result)


def holds_set_bit(x, k, result):
    y, ok = result
    if ok != (k < WIDTH):
        return False
    if not ok:
        return y == x
    return y == x + (1 - bit(x, k)) * 2 ** k and bit(y, k) == 1 and others_kept(x, y, k)


def holds_clear_bit(x, k, result):
    y, ok = result
    if ok != (k < WIDTH):
        return False
    if not ok:
        return y == x
    return y == sub(x, bit(x, k) * 2 ** k) and bit(y, k) == 0 and others_kept(x, y, k)


def holds_toggle_bit(x, k, result):
    y, ok = result
    if ok != (k < WIDTH):
        return False
    if not ok:
        return y == x
    return (y + 2 * bit(x, k) * 2 ** k == x + 2 ** k and bit(y, k) == sub(1, bit(x, k))
            and others_kept(x, y, k))


def holds_low_mask(count, result):
    y, ok = result
    if ok != (count <= WIDTH):
        return False
    if not ok:
        return y == 0
    return y == 2 ** count - 1 and all(bit(y, j) == (1 if j < count else 0) for j in range(WIDTH + 8))


def holds_extract_bits(x, start, count, result):
    y, ok = result
    if ok != (start + count <= WIDTH):
        return False
    if not ok:
        return y == 0
    return (y == x // 2 ** start % 2 ** count and y < 2 ** count
            and all(bit(y, j) == bit(x, start + j) for j in range(count)))


def holds_insert_bits(x, start, count, value, result):
    y, ok = result
    if ok != (start + count <= WIDTH and below_power(value, count)):
        return False
    if not ok:
        return y == x
    return (y // 2 ** start % 2 ** count == value and y % 2 ** start == x % 2 ** start
            and y // 2 ** (start + count) == x // 2 ** (start + count))


def check_align(x, a):
    down, up = align_down(x, a), align_up(x, a)
    if not (holds_align_down(x, a, down) and holds_align_up(x, a, up)):
        raise ValueError(f"The model and the contract disagree on aligning {x} to {a}.")
    return down, up


def check_bit(x, k):
    results = get_bit(x, k), set_bit(x, k), clear_bit(x, k), toggle_bit(x, k)
    if not (holds_get_bit(x, k, results[0]) and holds_set_bit(x, k, results[1])
            and holds_clear_bit(x, k, results[2]) and holds_toggle_bit(x, k, results[3])):
        raise ValueError(f"The model and the contract disagree on bit {k} of {x}.")
    return results


def check_field(x, start, count, value):
    results = low_mask(count), extract_bits(x, start, count), insert_bits(x, start, count, value)
    if not (holds_low_mask(count, results[0]) and holds_extract_bits(x, start, count, results[1])
            and holds_insert_bits(x, start, count, value, results[2])):
        raise ValueError(f"The model and the contract disagree on field {start}+{count} of {x}.")
    return results


# ---- The generated file.

def literal(value):
    if isinstance(value, tuple):
        return "(" + ", ".join(map(literal, value)) + ")"
    if isinstance(value, bool):
        return str(value).lower()
    return str(value) if value < 256 else f"{value:#010x}"


def vectors():
    lines = ["//! Generated by bits/tests/reference.py. Cases 1 to 6 are in main.rt.",
             "", "use super::{check_align, check_bit, check_field, check_std};", "",
             "pub(super) fn run() -> u8 {"]
    index = 6

    def case(name, *arguments):
        nonlocal index
        index += 1
        text = ", ".join(map(literal, arguments))
        lines.append(f"    if !{name}({text}) {{ return {index}; }}")

    lines.append("    // Alignment: value, alignment, rounded down, rounded up.")
    for x, a in ALIGN:
        case("check_align", x, a, *check_align(x, a))
    lines.append("    // One bit: word, position, whether it is set, then set, cleared and flipped.")
    for x, k in BITS:
        case("check_bit", x, k, *check_bit(x, k))
    lines.append("    // Fields: word, start, count, value, then the mask, the field read and the field written.")
    for x, start, count, value in FIELDS:
        case("check_field", x, start, count, value, *check_field(x, start, count, value))
    lines.append("    // The standard library: power of two, floor of log2, next power of two, ones.")
    for x in STD:
        case("check_std", x, *std(x))
    if index > 255:
        raise ValueError("A case number no longer fits the exit code.")
    return "\n".join([*lines, "    0", "}", ""])


def survey():
    """Compare the model with the contracts on every small input and on random words."""
    count = 0
    for x in range(64):
        for a in range(70):
            check_align(x, a)
            count += 1
        for k in range(40):
            check_bit(x, k)
            count += 1
    for start in range(35):
        for size in range(35):
            for x, value in ((0, 0), (MAX, 0), (0xDEADBEEF, 1), (0x12345678, 2 ** size - 1),
                             (0x0F0F0F0F, 2 ** size)):
                check_field(x, start, size, min(value, MAX))
                count += 1
    rng = random.Random(20261225)
    for _ in range(20000):
        x = rng.randrange(LIMIT)
        k = rng.randrange(34)
        check_align(x, rng.choice(POWERS + [0, 3, 12, MAX]))
        check_bit(x, k)
        start = rng.randrange(34)
        size = rng.randrange(34)
        check_field(x, start, size, rng.randrange(2 ** min(size + 1, WIDTH)))
        count += 3
    for x in (0, 1, MAX):
        for a in (0, 1, 2, 0x80000000, MAX):
            check_align(x, a)
            count += 1
    return count


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the expected Rattle test cases")
    if cli.parse_args().emit:
        print(vectors(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != vectors():
        cli.error("stale bit vectors. Review the output of --emit")
    checked = survey()
    cases = len(ALIGN) + len(BITS) + len(FIELDS) + len(STD)
    print(f"Checked {cases} bit vectors and {checked} model results against the contracts.")


if __name__ == "__main__":
    main()
