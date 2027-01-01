#!/usr/bin/env python3
"""A verifier for the three sizes of ML-DSA, written from FIPS 204 and independent of the Rattle code.

It uses hashlib and plain integers only. Run without arguments, it checks itself against the cases in
tests/vectors.json, compares the table in src/lib.rt with the formula of appendix B, compares the numbers in
lemmas/Example*.antt and lemmas/Vectors.antt, and checks that the three files tests/src/cases*.rt are what
--emit prints.

  --emit SIZE         print the cases for 44, 65 or 87
  --acvp FILE         check every case for pure signatures in an internalProjection.json
  --wycheproof FILE   check every case in an mldsa_SIZE_verify_test.json
"""
import argparse
import collections
import hashlib
import json
import pathlib
import re
import sys

Q = 8380417
# Section 4, table 1.
Set = collections.namedtuple("Set", "tau lam gamma_1 gamma_2 k l eta omega")
SETS = {
    44: Set(39, 128, 2**17, (Q - 1) // 88, 4, 4, 2, 80),
    65: Set(49, 192, 2**19, (Q - 1) // 32, 6, 5, 4, 55),
    87: Set(60, 256, 2**19, (Q - 1) // 32, 8, 7, 2, 75),
}
SUFFIX = {44: "", 65: "_65", 87: "_87"}
HERE = pathlib.Path(__file__).resolve().parent


def H(data, size):
    return hashlib.shake_256(data).digest(size)


def G(data, size):
    return hashlib.shake_128(data).digest(size)


# Appendix B: 1753^BitRev8(m) mod q.
ZETAS = [pow(1753, int(f"{m:08b}"[::-1], 2), Q) for m in range(256)]


def ntt(w):
    """Algorithm 41."""
    w, m, length = list(w), 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            for j in range(start, start + length):
                t = ZETAS[m] * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def ntt_inverse(w):
    """Algorithm 42."""
    w, m, length = list(w), 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = -ZETAS[m] * (t - w[j + length]) % Q
        length *= 2
    return [8347681 * x % Q for x in w]


def rej_ntt_poly(seed):
    """Algorithm 30, without a limit: the output is made longer until it is enough."""
    size = 1008
    while True:
        stream, out = G(seed, size), []
        for at in range(0, size - 2, 3):
            z = int.from_bytes(stream[at:at + 3], "little") & 0x7FFFFF
            if z < Q:
                out.append(z)
            if len(out) == 256:
                return out
        size *= 2


def sample_in_ball(seed, tau):
    """Algorithm 29, without a limit."""
    size = 272
    while True:
        try:
            stream = H(seed, size)
            signs, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
            for i in range(256 - tau, 256):
                while stream[at] > i:
                    at += 1
                j = stream[at]
                at += 1
                c[i] = c[j]
                c[j] = -1 if signs >> (i + tau - 256) & 1 else 1
            return c
        except IndexError:
            size *= 2


def unpack(data, bits):
    number = int.from_bytes(data, "little")
    return [number >> (bits * i) & ((1 << bits) - 1) for i in range(256)]


def decode_z(p, sig):
    """Algorithm 27, the vector z, and the bytes after it."""
    at, bits, z = p.lam // 4, p.gamma_1.bit_length(), []
    for _ in range(p.l):
        z.append([p.gamma_1 - v for v in unpack(sig[at:at + 32 * bits], bits)])
        at += 32 * bits
    return z, sig[at:]


def hint_bit_unpack(p, y):
    """Algorithm 21."""
    h, index = [[0] * 256 for _ in range(p.k)], 0
    for i in range(p.k):
        end = y[p.omega + i]
        if end < index or end > p.omega:
            return None
        row = y[index:end]
        if any(a >= b for a, b in zip(row, row[1:])):
            return None
        for j in row:
            h[i][j] = 1
        index = end
    return None if any(y[index:p.omega]) else h


def use_hint(gamma_2, h, r):
    """Algorithms 36 and 40."""
    r0 = r % (2 * gamma_2)
    if r0 > gamma_2:
        r0 -= 2 * gamma_2
    if r - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * gamma_2)
    if h == 1:
        m = (Q - 1) // (2 * gamma_2)
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def verify_internal(size, pk, text, sig, mu=None):
    """Algorithm 8."""
    p = SETS[size]
    z_bits = p.gamma_1.bit_length()
    if len(pk) != 32 + 320 * p.k or len(sig) != p.lam // 4 + 32 * z_bits * p.l + p.omega + p.k:
        return False
    commitment = sig[:p.lam // 4]
    z, y = decode_z(p, sig)
    h = hint_bit_unpack(p, y)
    if h is None or max(abs(x) for row in z for x in row) >= p.gamma_1 - p.tau * p.eta:
        return False
    mu = mu or H(H(pk, 64) + text, 64)
    return H(mu + b"".join(packed_rows(p, pk, commitment, z, h)), p.lam // 4) == commitment


def packed_rows(p, pk, commitment, z, h):
    """Algorithm 8, lines 5 to 10, and algorithm 28: the bytes that each polynomial of w'1 makes."""
    c = ntt([x % Q for x in sample_in_ball(commitment, p.tau)])
    z = [ntt([x % Q for x in row]) for row in z]
    bits = ((Q - 1) // (2 * p.gamma_2) - 1).bit_length()
    for r in range(p.k):
        total = [0] * 256
        for s in range(p.l):
            a = rej_ntt_poly(pk[:32] + bytes([s, r]))
            total = [(x + y * v) % Q for x, y, v in zip(total, a, z[s])]
        t = ntt([x * 2**13 % Q for x in unpack(pk[32 + 320 * r:352 + 320 * r], 10)])
        w = ntt_inverse([(x - y * v) % Q for x, y, v in zip(total, c, t)])
        number = sum(use_hint(p.gamma_2, h[r][j], w[j]) << (bits * j) for j in range(256))
        yield number.to_bytes(32 * bits, "little")


def verify(size, pk, message, context, sig):
    """Algorithm 3."""
    if len(context) > 255:
        return False
    return verify_internal(size, pk, bytes([0, len(context)]) + context + message, sig)


def load():
    data = json.loads((HERE / "vectors.json").read_text())
    signatures = {}
    for case in data["cases"]:
        if "signature" in case:
            sig = bytearray.fromhex(case["signature"])
        else:
            sig = bytearray(signatures[case["signature_of"]])
            for at, byte in case["edits"]:
                sig[at] = byte
        signatures[case["name"]] = bytes(sig)
    return data, signatures


def literal(data):
    rows = []
    for at in range(0, len(data), 24):
        rows.append("    " + "".join(f"0x{b:02x}, " for b in data[at:at + 24]).rstrip())
    return "[\n" + "\n".join(rows) + "\n]" if data else "[]"


def emit_cases(size):
    data, _ = load()
    p, suffix = SETS[size], SUFFIX[size]
    length = p.lam // 4 + 32 * p.gamma_1.bit_length() * p.l + p.omega + p.k
    chosen = [(n, case) for n, case in enumerate(data["cases"], 1) if case["size"] == size]
    out = [
        "//! Generated by mldsa/tests/reference.py from mldsa/tests/vectors.json, which names the sources.",
        "",
        f"use super::{{check{suffix}, check_edited{suffix}}};",
        "",
    ]
    for n in sorted({case["key"] for _, case in chosen}):
        out.append(f"pub(super) const KEY_{n}: [u8; {32 + 320 * p.k}] = {literal(bytes.fromhex(data['keys'][n - 1]))};\n")
    for _, case in chosen:
        name = case["name"].upper().replace("-", "_")
        if "signature" in case:
            out.append(f"pub(super) const {name}: [u8; {length}] = {literal(bytes.fromhex(case['signature']))};\n")
    run = ["/// 0, or the number of the first case with the wrong answer.", "pub(super) fn run() -> u8 {"]
    for n, case in chosen:
        name = case["name"].upper().replace("-", "_")
        message, context = bytes.fromhex(case["message"]), bytes.fromhex(case["context"])
        arguments = [f"&KEY_{case['key']}"]
        for part, text in (("MESSAGE", message), ("CONTEXT", context)):
            if len(text) > 48:
                out.append(f"const {name}_{part}: [u8; {len(text)}] = {literal(text)};\n")
                arguments.append(f"&{name}_{part}")
            else:
                arguments.append("&[" + ", ".join(f"0x{b:02x}" for b in text) + "]")
        valid = "true" if case["valid"] else "false"
        run.append(f"    // {case['source']}, {case['name'].split('-')[-1]}: {case['note']}.")
        if "signature" in case:
            call = f"check{suffix}({', '.join(arguments)}, &{name}, {valid})"
        else:
            base = case["signature_of"].upper().replace("-", "_")
            places = ", ".join(str(at) for at, _ in case["edits"])
            new = ", ".join(f"0x{byte:02x}" for _, byte in case["edits"])
            call = f"check_edited{suffix}({', '.join(arguments)}, &{base}, &[{places}], &[{new}], {valid})"
        run.append(f"    if !{call} {{ return {n}; }}")
    run += ["    0", "}", ""]
    return "\n".join(out + run)


def check_files(arguments):
    total = 0
    if arguments.acvp:
        for group in json.loads(pathlib.Path(arguments.acvp).read_text())["testGroups"]:
            if group["preHash"] == "preHash":
                continue
            size = int(group["parameterSet"][-2:])
            for case in group["tests"]:
                pk, sig = bytes.fromhex(case["pk"]), bytes.fromhex(case["signature"])
                if group["signatureInterface"] == "external":
                    answer = verify(size, pk, bytes.fromhex(case["message"]), bytes.fromhex(case["context"]), sig)
                elif group["externalMu"]:
                    answer = verify_internal(size, pk, b"", sig, bytes.fromhex(case["mu"]))
                else:
                    answer = verify_internal(size, pk, bytes.fromhex(case["message"]), sig)
                assert answer == case["testPassed"], f"ACVP {case['tcId']}"
                total += 1
    if arguments.wycheproof:
        file = json.loads(pathlib.Path(arguments.wycheproof).read_text())
        size = int(file["algorithm"][-2:])
        for group in file["testGroups"]:
            for case in group["tests"]:
                answer = verify(size, bytes.fromhex(group["publicKey"]), bytes.fromhex(case["msg"]),
                                bytes.fromhex(case.get("ctx", "")), bytes.fromhex(case["sig"]))
                assert answer == (case["result"] == "valid"), f"Wycheproof {case['tcId']}"
                total += 1
    print(f"The model gives the published answer for all {total} cases of the files.")


def numbers(path, name):
    """The list that a definition or the right side of a lemma holds."""
    text = (HERE.parent / "lemmas" / path).read_text()
    found = re.search(rf"^(?:pub )?{re.escape(name)}(?: :[^\n]*≡| =)\n((?:  \d[^\n]*\n)+)", text, re.M)
    return [int(x) for x in re.findall(r"\d+", found.group(1))]


def check_lemmas(data, signatures):
    """The numbers in lemmas/Example*.antt and lemmas/Vectors.antt."""
    for size, name in ((44, "wycheproof-1"), (65, "wycheproof-65-1"), (87, "wycheproof-87-1")):
        case = next(c for c in data["cases"] if c["name"] == name)
        pk, sig, path = bytes.fromhex(data["keys"][case["key"] - 1]), signatures[name], f"Example{size}.antt"
        assert bytes(numbers(path, "public_key")) == pk
        assert bytes(numbers(path, "signature")) == sig
        assert bytes(numbers(path, "message")) == bytes.fromhex(case["message"])
        text = (HERE.parent / "lemmas" / path).read_text()
        for i, row in enumerate(decode_z(SETS[size], sig)[0]):
            assert f"short-{i} : norm (sigDecode-𝐳 ML-DSA-{size} signature {i}) ≡ {max(map(abs, row))}\n" in text
        if size == 87:
            z, y = decode_z(SETS[size], sig)
            rows = list(packed_rows(SETS[size], pk, sig[:64], z, hint_bit_unpack(SETS[size], y)))
            assert bytes(numbers(path, "first")) == b"".join(rows[:4])
            assert bytes(numbers(path, "second")) == b"".join(rows[4:])
    pk, sig = bytes.fromhex(data["keys"][5]), signatures["wycheproof-1"]
    assert bytes(numbers("Vectors.antt", "ρ₁")) == pk[:32]
    assert bytes(numbers("Vectors.antt", "c̃₁")) == sig[:32]
    entry = rej_ntt_poly(pk[:32] + bytes([1, 0]))
    assert numbers("Vectors.antt", "expand-1") == entry[:8]
    assert numbers("Vectors.antt", "expand-1-end") == entry[252:]
    assert numbers("Vectors.antt", "challenge-1") == ntt([x % Q for x in sample_in_ball(sig[:32], 39)])[:8]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--emit", type=int, choices=SETS)
    parser.add_argument("--acvp")
    parser.add_argument("--wycheproof")
    arguments = parser.parse_args()
    if arguments.emit:
        sys.stdout.write(emit_cases(arguments.emit))
        return
    if arguments.acvp or arguments.wycheproof:
        check_files(arguments)
        return
    data, signatures = load()
    for case in data["cases"]:
        answer = verify(case["size"], bytes.fromhex(data["keys"][case["key"] - 1]), bytes.fromhex(case["message"]),
                        bytes.fromhex(case["context"]), signatures[case["name"]])
        assert answer == case["valid"], case["name"]
    source = (HERE.parent / "src" / "lib.rt").read_text()
    table = re.search(r"const ZETAS: \[u32; 256\] = \[(.*?)\];", source, re.S).group(1)
    assert [int(x) for x in re.findall(r"\d+", table)] == ZETAS, "the table in src/lib.rt"
    assert ntt_inverse(ntt(range(256))) == list(range(256))
    for size, suffix in SUFFIX.items():
        file = f"cases{suffix}.rt"
        assert (HERE / "src" / file).read_text() == emit_cases(size), f"tests/src/{file} is not current"
    check_lemmas(data, signatures)
    print(f"The model gives the published answer for all {len(data['cases'])} cases.")
    print("The table, the numbers in lemmas/ and the three files of cases are current.")


if __name__ == "__main__":
    main()
