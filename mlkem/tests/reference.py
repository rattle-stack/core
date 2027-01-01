#!/usr/bin/env python3
"""ML-KEM-768 written from FIPS 203, independent of the Rattle code.

It uses hashlib and plain integers only. Run without arguments, it checks itself against the cases in
tests/vectors.json, compares the tables in src/lib.rt with the formulas of section 4.3, compares the numbers
in lemmas/Example.antt, and checks that tests/src/cases.rt is what --emit prints.

  --emit                print tests/src/cases.rt
  --emit-example        print the lists in lemmas/Example.antt
  --acvp-keygen FILE    check every ML-KEM-768 case in ML-KEM-keyGen-FIPS203/internalProjection.json
  --acvp-encap FILE     check every ML-KEM-768 case in ML-KEM-encapDecap-FIPS203/internalProjection.json
  --wycheproof FILE     check every case in a file mlkem_768_*.json
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys

Q = 3329
K = 3
ETA = 2
DU = 10
DV = 4
LIMIT = 1008
HERE = pathlib.Path(__file__).resolve().parent


# Section 4.1.
def G(data):
    out = hashlib.sha3_512(data).digest()
    return out[:32], out[32:]


def H(data):
    return hashlib.sha3_256(data).digest()


def J(data):
    return hashlib.shake_256(data).digest(32)


def PRF(seed, n):
    return hashlib.shake_256(seed + bytes([n])).digest(64 * ETA)


def bit_reverse(i):
    return int(f"{i:07b}"[::-1], 2)


# Section 4.3: 17^BitRev7(i) and 17^(2 BitRev7(i) + 1), modulo q.
ZETAS = [pow(17, bit_reverse(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bit_reverse(i) + 1, Q) for i in range(128)]


def compress(d, f):
    """Equation 4.7. 2^d x / q is never halfway between two integers, since q is odd."""
    return [(2 * (x << d) + Q) // (2 * Q) % (1 << d) for x in f]


def decompress(d, f):
    """Equation 4.8, where a half goes up."""
    return [(2 * Q * y + (1 << d)) // (2 << d) for y in f]


def byte_encode(d, f):
    """Algorithm 5: 256 numbers of d bits, the lowest bit of the first one first."""
    return sum(x << (d * i) for i, x in enumerate(f)).to_bytes(32 * d, "little")


def byte_decode(d, data):
    """Algorithm 6."""
    number = int.from_bytes(data, "little")
    return [(number >> (d * i) & ((1 << d) - 1)) % (Q if d == 12 else 1 << d) for i in range(256)]


def sample_ntt(seed):
    """Algorithm 7, without a limit. The second result is the number of bytes that were read."""
    size = LIMIT
    while True:
        stream, out = hashlib.shake_128(seed).digest(size), []
        for at in range(0, size, 3):
            c = stream[at:at + 3]
            for value in (c[0] + 256 * (c[1] % 16), c[1] // 16 + 16 * c[2]):
                if value < Q and len(out) < 256:
                    out.append(value)
            if len(out) == 256:
                return out, at + 3
        size *= 2


def sample_cbd(data):
    """Algorithm 8."""
    bits = [byte >> j & 1 for byte in data for j in range(8)]
    return [(sum(bits[2 * i * ETA + j] for j in range(ETA))
             - sum(bits[2 * i * ETA + ETA + j] for j in range(ETA))) % Q for i in range(256)]


def ntt(f):
    """Algorithm 9."""
    f, i, length = list(f), 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            for j in range(start, start + length):
                t = ZETAS[i] * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
            i += 1
        length //= 2
    return f


def ntt_inverse(f):
    """Algorithm 10."""
    f, i, length = list(f), 127, 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = ZETAS[i] * (f[j + length] - t) % Q
            i -= 1
        length *= 2
    return [x * 3303 % Q for x in f]


def multiply(f, g):
    """Algorithms 11 and 12."""
    h = []
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h += [(a0 * b0 + a1 * b1 * GAMMAS[i]) % Q, (a0 * b1 + a1 * b0) % Q]
    return h


def add(*polynomials):
    return [sum(xs) % Q for xs in zip(*polynomials)]


def dot(u, v):
    return add(*(multiply(a, b) for a, b in zip(u, v)))


def matrix(rho, used=None):
    """Lines 3 to 7 of algorithm 13: the bytes 33 and 34 are j and i."""
    rows = []
    for i in range(K):
        rows.append([])
        for j in range(K):
            entry, size = sample_ntt(rho + bytes([j, i]))
            rows[i].append(entry)
            if used is not None:
                used.append(size)
    return rows


def pke_keygen(d):
    """Algorithm 13. Line 1 hashes d and the byte k."""
    rho, sigma = G(d + bytes([K]))
    a = matrix(rho)
    s = [ntt(sample_cbd(PRF(sigma, n))) for n in range(K)]
    e = [ntt(sample_cbd(PRF(sigma, K + n))) for n in range(K)]
    t = [add(dot(a[i], s), e[i]) for i in range(K)]
    return b"".join(byte_encode(12, x) for x in t) + rho, b"".join(byte_encode(12, x) for x in s)


def pke_encrypt(ek, m, r):
    """Algorithm 14."""
    t = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    a = matrix(ek[1152:])
    y = [ntt(sample_cbd(PRF(r, n))) for n in range(K)]
    e1 = [sample_cbd(PRF(r, K + n)) for n in range(K)]
    e2 = sample_cbd(PRF(r, 2 * K))
    u = [add(ntt_inverse(dot([a[j][i] for j in range(K)], y)), e1[i]) for i in range(K)]
    v = add(ntt_inverse(dot(t, y)), e2, decompress(1, byte_decode(1, m)))
    return b"".join(byte_encode(DU, compress(DU, x)) for x in u) + byte_encode(DV, compress(DV, v))


def pke_decrypt(dk, c):
    """Algorithm 15."""
    u = [decompress(DU, byte_decode(DU, c[320 * i:320 * (i + 1)])) for i in range(K)]
    v = decompress(DV, byte_decode(DV, c[960:]))
    s = [byte_decode(12, dk[384 * i:384 * (i + 1)]) for i in range(K)]
    w = [(x - y) % Q for x, y in zip(v, ntt_inverse(dot(s, [ntt(x) for x in u])))]
    return byte_encode(1, compress(1, w))


def keygen(d, z):
    """Algorithm 16."""
    ek, dk = pke_keygen(d)
    return ek, dk + ek + H(ek) + z


def encapsulation_key_check(ek):
    """Section 7.2."""
    return len(ek) == 1184 and all(
        byte_encode(12, byte_decode(12, ek[at:at + 384])) == ek[at:at + 384] for at in range(0, 1152, 384))


def decapsulation_key_check(dk):
    """Section 7.3."""
    return len(dk) == 2400 and H(dk[1152:2336]) == dk[2336:2368]


def encapsulate(ek, m):
    """The check of section 7.2, then algorithm 17: (K, c), or None."""
    if not encapsulation_key_check(ek):
        return None
    k, r = G(m + H(ek))
    return k, pke_encrypt(ek, m, r)


def decapsulate(dk, c):
    """The checks of section 7.3, then algorithm 18: K, or None."""
    if len(c) != 1088 or not decapsulation_key_check(dk):
        return None
    ek, h, z = dk[1152:2336], dk[2336:2368], dk[2368:]
    m = pke_decrypt(dk[:1152], c)
    k, r = G(m + h)
    return k if pke_encrypt(ek, m, r) == c else J(z + c)


def check_case(case):
    """One case of vectors.json. `null` stands for a refusal."""
    x = {name: value if value is None or name in ("name", "kind", "note") else bytes.fromhex(value)
         for name, value in case.items()}
    if case["kind"] == "keygen":
        return keygen(x["d"], x["z"]) == (x["ek"], x["dk"])
    if case["kind"] == "encapsulate":
        want = None if x["K"] is None else (x["K"], x["c"])
        return encapsulate(x["ek"], x["m"]) == want
    if case["kind"] == "decapsulate":
        return decapsulate(x["dk"], x["c"]) == x["K"]
    ek, dk = keygen(x["d"], x["z"])
    return ek == x["ek"] and decapsulate(dk, x["c"]) == x["K"]


def numbers(data, sep, per_line, form, indent):
    lines = [sep.join(form(b) for b in data[i:i + per_line]) for i in range(0, len(data), per_line)]
    return "\n".join(indent + line + sep.rstrip() for line in lines)


def emit(cases):
    """tests/src/cases.rt."""
    out = ["//! Generated by mlkem/tests/reference.py from mlkem/tests/vectors.json, which names the sources.", "",
           "use super::{check_decapsulate, check_encapsulate, check_keygen, check_pair};", ""]
    names, run = {}, []

    def constant(label, value):
        if value not in names:
            names[value] = label
            out.append(f"pub(super) const {label}: [u8; {len(value) // 2}] = [")
            out.append(numbers(bytes.fromhex(value), ", ", 24, lambda b: f"0x{b:02x}", "    "))
            out.extend(["];", ""])
        return "&" + names[value]

    for n, case in enumerate(cases, 1):
        label = case["name"].upper().replace("-", "_")
        args = []
        for field in {"keygen": ("d", "z", "ek", "dk"), "encapsulate": ("ek", "m", "c", "K"),
                      "decapsulate": ("dk", "c", "K"), "pair": ("d", "z", "ek", "c", "K")}[case["kind"]]:
            value = case[field]
            if field == "K":
                args.append("None" if value is None else "Some(" + constant(f"{label}_K", value) + ")")
            else:
                args.append(constant(f"{label}_{field.upper()}", value if value is not None else "00" * 1088))
        run.append(f"    // {case['name']}: {case['note']}.")
        run.append(f"    if !check_{case['kind']}({', '.join(args)}) {{ return {n}; }}")
    out += ["/// The number of the first case that fails, or 0.", "pub(super) fn run() -> u8 {", *run, "    0", "}"]
    return "\n".join(out) + "\n"


def emit_example(cases):
    """The lists in lemmas/Example.antt."""
    by = {case["name"]: case for case in cases}
    one, two, three = by["acvp-keygen-26"], by["acvp-encap-26"], by["acvp-decap-87"]
    lists = [("d₁", one["d"]), ("z₁", one["z"]), ("ek₁", one["ek"]), ("dk₁", one["dk"][:2304]),
             ("h₁", one["dk"][4672:4736]),
             ("m₂", two["m"]), ("c₂", two["c"]), ("K₂", two["K"]), ("dk₂", by["acvp-encap-26-back"]["dk"]),
             ("dk₃", three["dk"]), ("c₃", three["c"]), ("K₃", three["K"])]
    out = []
    for name, value in lists:
        line, lines = " ", []
        for b in bytes.fromhex(value):
            if len(line) > 104:
                lines.append(line)
                line = " "
            line += f" {b} ∷"
        out.append(f"unfoldable pub {name} : List ℕ\n{name} =\n" + "\n".join(lines + [line + " []"]) + "\n")
    return "\n".join(out)


def run_acvp_keygen(path):
    count = 0
    for group in json.load(open(path))["testGroups"]:
        if group["parameterSet"] == "ML-KEM-768":
            for t in group["tests"]:
                got = keygen(bytes.fromhex(t["d"]), bytes.fromhex(t["z"]))
                if got != (bytes.fromhex(t["ek"]), bytes.fromhex(t["dk"])):
                    sys.exit(f"{path}: case {t['tcId']} disagrees")
                count += 1
    print(f"{count} ACVP key generation cases agree")


def run_acvp_encap(path):
    count = 0
    for group in json.load(open(path))["testGroups"]:
        if group["parameterSet"] != "ML-KEM-768":
            continue
        for t in group["tests"]:
            x = {name: bytes.fromhex(t[name]) for name in ("ek", "dk", "c", "k", "m") if name in t}
            kind = group["function"]
            if kind == "encapsulation":
                good = encapsulate(x["ek"], x["m"]) == (x["k"], x["c"]) and decapsulate(x["dk"], x["c"]) == x["k"]
            elif kind == "decapsulation":
                good = decapsulate(x["dk"], x["c"]) == x["k"]
            elif kind == "decapsulationKeyCheck":
                good = decapsulation_key_check(x["dk"]) == t["testPassed"]
            elif kind == "encapsulationKeyCheck":
                good = encapsulation_key_check(x["ek"]) == t["testPassed"]
            else:
                sys.exit(f"{path}: unknown function {kind}")
            if not good:
                sys.exit(f"{path}: case {t['tcId']} disagrees")
            count += 1
    print(f"{count} ACVP encapsulation, decapsulation and key check cases agree")


def run_wycheproof(path):
    count, most = 0, 0
    for group in json.load(open(path))["testGroups"]:
        for t in group["tests"]:
            x = {name: bytes.fromhex(t[name]) for name in ("seed", "ek", "dk", "c", "K", "m") if name in t}
            valid = t["result"] == "valid"
            if "seed" in x and len(x["seed"]) != 64:
                good = not valid
            elif group["type"] == "MLKEMTest":
                ek, dk = keygen(x["seed"][:32], x["seed"][32:])
                used = []
                matrix(ek[1152:], used)
                most = max(most, *used)
                good = decapsulate(dk, x["c"]) == (x["K"] if valid else None) and (ek == x["ek"] or not valid)
            elif group["type"] == "MLKEMEncapsTest":
                good = encapsulate(x["ek"], x["m"]) == ((x["K"], x["c"]) if valid else None)
            elif group["type"] == "MLKEMKeyGen":
                good = keygen(x["seed"][:32], x["seed"][32:]) == (x["ek"], x["dk"])
            elif group["type"] == "MLKEMDecapsValidationTest":
                good = decapsulate(x["dk"], x["c"]) == (x["K"] if valid else None)
            else:
                sys.exit(f"{path}: unknown type {group['type']}")
            if not good:
                sys.exit(f"{path}: case {t['tcId']} disagrees")
            count += 1
    print(f"{count} Wycheproof cases agree in {pathlib.Path(path).name}"
          + (f", with at most {most} bytes of SHAKE128 for an entry" if most else ""))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--emit", action="store_true")
    parser.add_argument("--emit-example", action="store_true")
    parser.add_argument("--acvp-keygen")
    parser.add_argument("--acvp-encap")
    parser.add_argument("--wycheproof", action="append", default=[])
    args = parser.parse_args()
    cases = json.loads((HERE / "vectors.json").read_text())["cases"]
    if args.emit:
        sys.stdout.write(emit(cases))
        return
    if args.emit_example:
        sys.stdout.write(emit_example(cases))
        return
    for case in cases:
        if not check_case(case):
            sys.exit(f"{case['name']}: the model disagrees")
    source = (HERE.parent / "src/lib.rt").read_text()
    for name, table in (("ZETAS", ZETAS), ("GAMMAS", GAMMAS)):
        text = re.search(rf"const {name}: \[u16; 128\] = \[([^\]]*)\]", source).group(1)
        if [int(x) for x in re.findall(r"\d+", text)] != table:
            sys.exit(f"{name} in src/lib.rt is wrong")
    if (HERE / "src/cases.rt").read_text() != emit(cases):
        sys.exit("tests/src/cases.rt is not what --emit prints")
    if emit_example(cases) not in (HERE.parent / "lemmas/Example.antt").read_text():
        sys.exit("the lists in lemmas/Example.antt are not what --emit-example prints")
    print(f"{len(cases)} cases, the tables, tests/src/cases.rt and lemmas/Example.antt agree with the model")
    if args.acvp_keygen:
        run_acvp_keygen(args.acvp_keygen)
    if args.acvp_encap:
        run_acvp_encap(args.acvp_encap)
    for path in args.wycheproof:
        run_wycheproof(path)


if __name__ == "__main__":
    main()
