"""Generate the Merkle tree vectors, and check the algorithms against the text of RFC 9162.

MTH, PATH and PROOF below follow sections 2.1.1, 2.1.3.1 and 2.1.4.1. `rfc_inclusion` and
`rfc_consistency` follow the numbered steps of sections 2.1.3.2 and 2.1.4.2. `climb` and `follow`
are the same as the definitions in specs/Defs.antt, which go up one level at a time. All of them
have to agree, on good proofs and on damaged ones.
"""

import argparse
import hashlib
from pathlib import Path


HERE = Path(__file__).resolve().parent

# The eight entries of the certificate-transparency project's reference tree, and the roots of the
# trees of the first 1 to 8 of them.
ENTRIES = [bytes.fromhex(text) for text in (
    "", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f")]
PUBLISHED_ROOTS = (
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
)
EMPTY_ROOT = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def sha(data):
    return hashlib.sha256(data).digest()


def leaf(entry):
    return sha(b"\x00" + entry)


def node(left, right):
    return sha(b"\x01" + left + right)


def split(n):
    k = 1
    while 2 * k < n:
        k *= 2
    return k


def mth(entries):
    if not entries:
        return sha(b"")
    if len(entries) == 1:
        return leaf(entries[0])
    k = split(len(entries))
    return node(mth(entries[:k]), mth(entries[k:]))


def path(m, entries):
    if len(entries) == 1:
        return []
    k = split(len(entries))
    if m < k:
        return path(m, entries[:k]) + [mth(entries[k:])]
    return path(m - k, entries[k:]) + [mth(entries[:k])]


def subproof(m, entries, known):
    if m == len(entries):
        return [] if known else [mth(entries)]
    k = split(len(entries))
    if m <= k:
        return subproof(m, entries[:k], known) + [mth(entries[k:])]
    return subproof(m - k, entries[k:], False) + [mth(entries[:k])]


def proof(m, entries):
    return subproof(m, entries, True)


def rfc_inclusion(leaf_hash, index, size, hashes, root):
    """Section 2.1.3.2, step by step."""
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf_hash
    for p in hashes:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node(p, r)
            if not fn & 1:
                while not (fn & 1 or fn == 0):
                    fn >>= 1
                    sn >>= 1
        else:
            r = node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def rfc_consistency(first, second, hashes, first_root, second_root):
    """Section 2.1.4.2, step by step, for 0 < first < second."""
    if not hashes:
        return False
    if first & (first - 1) == 0:
        hashes = [first_root] + hashes
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = hashes[0]
    for c in hashes[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node(c, fr), node(c, sr)
            if not fn & 1:
                while not (fn & 1 or fn == 0):
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_root and sr == second_root and sn == 0


def climb(fn, sn, r, rest):
    while sn:
        if fn % 2 == 1:
            if len(rest) < 32:
                return None
            r, rest = node(rest[:32], r), rest[32:]
        elif fn != sn:
            if len(rest) < 32:
                return None
            r, rest = node(r, rest[:32]), rest[32:]
        fn, sn = fn // 2, sn // 2
    return None if rest else r


def inclusion(leaf_hash, index, size, flat, root):
    return index < size and climb(index, size - 1, leaf_hash, flat) == root


def follow(fn, sn, old, new, rest):
    while sn:
        if fn % 2 == 1:
            if len(rest) < 32:
                return None
            old, new, rest = node(rest[:32], old), node(rest[:32], new), rest[32:]
        elif fn != sn:
            if len(rest) < 32:
                return None
            new, rest = node(new, rest[:32]), rest[32:]
        fn, sn = fn // 2, sn // 2
    return None if rest else (old, new)


def consistency(first, second, flat, first_root, second_root):
    if not 0 < first < second:
        return False
    fn, sn = first - 1, second - 1
    while fn % 2 == 1:
        fn, sn = fn // 2, sn // 2
    start = first_root
    if fn:
        if len(flat) < 32:
            return False
        start, flat = flat[:32], flat[32:]
    return follow(fn, sn, start, start, flat) == (first_root, second_root)


def flip(data, bit):
    changed = bytearray(data)
    changed[bit // 8] ^= 1 << (bit % 8)
    return bytes(changed)


def damaged(hashes):
    """The list itself, and lists that are shorter, longer, changed or in another order."""
    yield hashes
    yield hashes[:-1]
    yield hashes[1:]
    yield hashes + [bytes(32)]
    yield [bytes(32)] + hashes
    yield hashes[::-1]
    for at in range(len(hashes)):
        yield hashes[:at] + [flip(hashes[at], 5 * at)] + hashes[at + 1:]


def check_models():
    assert mth([]).hex() == EMPTY_ROOT
    assert tuple(mth(ENTRIES[:n]).hex() for n in range(1, 9)) == PUBLISHED_ROOTS
    entries = [bytes([i]) * (i % 5) + bytes([i]) for i in range(40)]
    roots = [mth(entries[:n]) for n in range(41)]
    leaves = [leaf(entry) for entry in entries]
    compared = 0
    for n in range(1, 41):
        for i in range(n):
            good = path(i, entries[:n])
            assert inclusion(leaves[i], i, n, b"".join(good), roots[n])
            for hashes in damaged(good):
                for index, size in ((i, n), (i, n + 1), (i, max(n - 1, 0)), (i + 1, n), (i ^ 1, n), (i, 2 * n)):
                    expected = rfc_inclusion(leaves[i], index, size, hashes, roots[n])
                    assert inclusion(leaves[i], index, size, b"".join(hashes), roots[n]) == expected
                    # The theorem: for the tree's real size, only entry i has this leaf hash.
                    assert not (expected and size == n and index != i)
                    compared += 1
        for m in range(1, n):
            good = proof(m, entries[:n])
            assert consistency(m, n, b"".join(good), roots[m], roots[n])
            for hashes in damaged(good):
                for first, second in ((m, n), (m + 1, n), (m, n + 1), (m - 1, n), (m, 2 * n)):
                    if 0 < first < second:
                        expected = rfc_consistency(first, second, hashes, roots[m], roots[n])
                        assert consistency(first, second, b"".join(hashes), roots[m], roots[n]) == expected
                        compared += 1
    return compared


def literal(data, indent):
    if len(data) <= 8:
        return "&[" + ", ".join(f"0x{x:02x}" for x in data) + "]"
    lines = [", ".join(f"0x{x:02x}" for x in data[i:i + 16]) + "," for i in range(0, len(data), 16)]
    return "&[\n" + "".join(f"{indent}    {line}\n" for line in lines) + f"{indent}]"


def cases():
    """(function, arguments) for each case. Each expected answer comes from the RFC's steps."""
    roots = [mth(ENTRIES[:n]) for n in range(9)]
    found = []

    def include(call, i, index, size, hashes, n):
        expected = rfc_inclusion(leaf(ENTRIES[i]), index, size, hashes, roots[n])
        assert expected == (call == "included"), (i, index, size, n)
        found.append((call, (ENTRIES[i], index, size, b"".join(hashes), f"&ROOT_{n}")))

    def extend(call, first, second, hashes, m, n):
        expected = 0 < first < second and rfc_consistency(first, second, hashes, roots[m], roots[n])
        assert expected == (call == "extended"), (first, second, m, n)
        found.append((call, (first, second, b"".join(hashes), f"&ROOT_{m}", f"&ROOT_{n}")))

    for n in range(1, 9):
        for i in range(n):
            include("included", i, i, n, path(i, ENTRIES[:n]), n)
    for n in range(2, 9):
        i = n // 2
        good = path(i, ENTRIES[:n])
        include("not_included", i, i - 1, n, good, n)
        include("not_included", i, i, 2 * n + 1, good, n)
        include("not_included", i, i, n, [flip(good[0], 8 * n + 3)] + good[1:], n)
        include("not_included", i, i, n, good + [bytes(32)], n)
    include("not_included", 0, 0, 0, [], 1)
    include("not_included", 0, 1, 1, [], 1)
    include("not_included", 0, 8, 8, path(0, ENTRIES), 8)
    # The size belongs to the root: this proof for 3 entries has the same steps as one for 4.
    include("included", 0, 0, 4, path(0, ENTRIES[:3]), 3)
    for n in range(2, 9):
        for m in range(1, n):
            extend("extended", m, n, proof(m, ENTRIES[:n]), m, n)
    for n in range(3, 9):
        m = n - 2
        good = proof(m, ENTRIES[:n])
        extend("not_extended", m + 1, n, good, m, n)
        extend("not_extended", m, 2 * n + 1, good, m, n)
        extend("not_extended", m, n, [flip(good[0], 8 * n + 3)] + good[1:], m, n)
        extend("not_extended", m, n, good + [bytes(32)], m, n)
    extend("not_extended", 0, 4, [], 0, 4)
    extend("not_extended", 4, 4, [], 4, 4)
    extend("not_extended", 5, 4, proof(4, ENTRIES[:5]), 5, 4)
    return found


GROUP = 8
FIRST = 4


def render():
    found = cases()
    assert FIRST + len(found) <= 256
    out = [f"//! Generated by merkle/tests/reference.py. Cases 1–{FIRST - 1} live in main.rt.\n\n",
           "use super::{extended, included, not_extended, not_included};\n\n"]
    for n in range(9):
        out.append(f"/// The root of the first {n} entries.\n")
        out.append(f"pub(super) const ROOT_{n}: [u8; 32] = {literal(mth(ENTRIES[:n]), '')[1:]};\n\n")
    groups = [found[i:i + GROUP] for i in range(0, len(found), GROUP)]
    number = FIRST
    for index, group in enumerate(groups):
        out.append(f"fn group_{index}() -> u8 {{\n")
        for call, arguments in group:
            out.append(f"    if !{call}(\n")
            for argument in arguments:
                text = literal(argument, "        ") if isinstance(argument, bytes) else str(argument)
                out.append(f"        {text},\n")
            out.append(f"    ) {{ return {number}; }}\n")
            number += 1
        out.append("    0\n}\n\n")
    out.append("pub(super) fn run() -> u8 {\n")
    for index in range(len(groups)):
        out.append(f"    let failed = group_{index}();\n    if failed != 0 {{ return failed; }}\n")
    out.append("    0\n}\n")
    return "".join(out), len(found)


def check_lemmas():
    """The evaluated lemmas in lemmas/Vectors.antt have to hold the same bytes."""
    text = "".join((HERE.parent / "lemmas" / "Vectors.antt").read_text().split())
    three = ENTRIES[:3]
    for data in (mth(three), b"".join(path(1, three)), b"".join(proof(2, three))):
        assert "∷".join(f"0x{x:02x}" for x in data) + "∷[]" in text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write src/cases.rt instead of checking it")
    options = parser.parse_args()
    compared = check_models()
    text, count = render()
    target = HERE / "src" / "cases.rt"
    if options.write:
        target.write_text(text)
    assert target.read_text() == text, "src/cases.rt is not what this script generates"
    check_lemmas()
    print(f"{count} generated cases match, and the two forms of the algorithms agree on {compared} inputs.")


if __name__ == "__main__":
    main()
