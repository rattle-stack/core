#!/usr/bin/env python3
"""An ML-DSA-44 verifier written from FIPS 204, independent of the Rattle code.

It uses hashlib and plain integers only. Run without arguments, it checks itself against the cases in
tests/vectors.json, compares the table in src/lib.rt with the formula of appendix B, compares the numbers in
lemmas/Example.antt and lemmas/Vectors.antt, and checks that tests/src/cases.rt is what --emit prints.

  --emit              print tests/src/cases.rt
  --acvp FILE         check every ML-DSA-44 case for pure signatures in an internalProjection.json
  --wycheproof FILE   check every case in an mldsa_44_verify_test.json
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys

Q = 8380417
GAMMA_1 = 2**17
GAMMA_2 = (Q - 1) // 88
BETA = 78
OMEGA = 80
TAU = 39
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


def sample_in_ball(seed):
    """Algorithm 29, without a limit."""
    size = 272
    while True:
        try:
            stream = H(seed, size)
            signs, at, c = int.from_bytes(stream[:8], "little"), 8, [0] * 256
            for i in range(256 - TAU, 256):
                while stream[at] > i:
                    at += 1
                j = stream[at]
                at += 1
                c[i] = c[j]
                c[j] = -1 if signs >> (i + TAU - 256) & 1 else 1
            return c
        except IndexError:
            size *= 2


def unpack(data, bits):
    number = int.from_bytes(data, "little")
    return [number >> (bits * i) & ((1 << bits) - 1) for i in range(256)]


def hint_bit_unpack(y):
    """Algorithm 21."""
    h, index = [[0] * 256 for _ in range(4)], 0
    for i in range(4):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        row = y[index:end]
        if any(a >= b for a, b in zip(row, row[1:])):
            return None
        for j in row:
            h[i][j] = 1
        index = end
    return None if any(y[index:OMEGA]) else h


def use_hint(h, r):
    """Algorithms 36 and 40."""
    r0 = r % (2 * GAMMA_2)
    if r0 > GAMMA_2:
        r0 -= 2 * GAMMA_2
    if r - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r - r0) // (2 * GAMMA_2)
    if h == 1:
        return (r1 + 1) % 44 if r0 > 0 else (r1 - 1) % 44
    return r1


def verify_internal(pk, text, sig, mu=None):
    """Algorithm 8."""
    if len(pk) != 1312 or len(sig) != 2420:
        return False
    commitment = sig[:32]
    z = [[GAMMA_1 - v for v in unpack(sig[32 + 576 * i:608 + 576 * i], 18)] for i in range(4)]
    h = hint_bit_unpack(sig[2336:])
    if h is None or max(abs(x) for p in z for x in p) >= GAMMA_1 - BETA:
        return False
    mu = mu or H(H(pk, 64) + text, 64)
    c = ntt([x % Q for x in sample_in_ball(commitment)])
    z = [ntt([x % Q for x in p]) for p in z]
    packed = b""
    for r in range(4):
        total = [0] * 256
        for s in range(4):
            a = rej_ntt_poly(pk[:32] + bytes([s, r]))
            total = [(x + y * v) % Q for x, y, v in zip(total, a, z[s])]
        t = ntt([x * 2**13 % Q for x in unpack(pk[32 + 320 * r:352 + 320 * r], 10)])
        w = ntt_inverse([(x - y * v) % Q for x, y, v in zip(total, c, t)])
        number = sum(use_hint(h[r][j], w[j]) << (6 * j) for j in range(256))
        packed += number.to_bytes(192, "little")
    return H(mu + packed, 32) == commitment


def verify(pk, message, context, sig):
    """Algorithm 3."""
    if len(context) > 255:
        return False
    return verify_internal(pk, bytes([0, len(context)]) + context + message, sig)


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


def emit_cases():
    data, _ = load()
    out = [
        "//! Generated by mldsa/tests/reference.py from mldsa/tests/vectors.json, which names the sources.",
        "",
        "use super::{check, check_edited};",
        "",
    ]
    for n, key in enumerate(data["keys"], 1):
        out.append(f"pub(super) const KEY_{n}: [u8; 1312] = {literal(bytes.fromhex(key))};\n")
    for case in data["cases"]:
        name = case["name"].upper().replace("-", "_")
        if "signature" in case:
            out.append(f"pub(super) const {name}: [u8; 2420] = {literal(bytes.fromhex(case['signature']))};\n")
    run = ["/// 0, or the number of the first case with the wrong answer.", "pub(super) fn run() -> u8 {"]
    for n, case in enumerate(data["cases"], 1):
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
        run.append(f"    // {case['source']}, {case['name'].split('-')[1]}: {case['note']}.")
        if "signature" in case:
            call = f"check({', '.join(arguments)}, &{name}, {valid})"
        else:
            base = case["signature_of"].upper().replace("-", "_")
            places = ", ".join(str(at) for at, _ in case["edits"])
            new = ", ".join(f"0x{byte:02x}" for _, byte in case["edits"])
            call = f"check_edited({', '.join(arguments)}, &{base}, &[{places}], &[{new}], {valid})"
        run.append(f"    if !{call} {{ return {n}; }}")
    run += ["    0", "}", ""]
    return "\n".join(out + run)


def check_files(arguments):
    total = 0
    if arguments.acvp:
        for group in json.loads(pathlib.Path(arguments.acvp).read_text())["testGroups"]:
            if group["parameterSet"] != "ML-DSA-44" or group["preHash"] == "preHash":
                continue
            for case in group["tests"]:
                pk, sig = bytes.fromhex(case["pk"]), bytes.fromhex(case["signature"])
                if group["signatureInterface"] == "external":
                    answer = verify(pk, bytes.fromhex(case["message"]), bytes.fromhex(case["context"]), sig)
                elif group["externalMu"]:
                    answer = verify_internal(pk, b"", sig, bytes.fromhex(case["mu"]))
                else:
                    answer = verify_internal(pk, bytes.fromhex(case["message"]), sig)
                assert answer == case["testPassed"], f"ACVP {case['tcId']}"
                total += 1
    if arguments.wycheproof:
        for group in json.loads(pathlib.Path(arguments.wycheproof).read_text())["testGroups"]:
            for case in group["tests"]:
                answer = verify(bytes.fromhex(group["publicKey"]), bytes.fromhex(case["msg"]),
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
    """The numbers in lemmas/Example.antt and lemmas/Vectors.antt."""
    case = next(c for c in data["cases"] if c["name"] == "wycheproof-1")
    pk, sig = bytes.fromhex(data["keys"][case["key"] - 1]), signatures["wycheproof-1"]
    assert bytes(numbers("Example.antt", "public_key")) == pk
    assert bytes(numbers("Example.antt", "signature")) == sig
    assert bytes(numbers("Example.antt", "message")) == bytes.fromhex(case["message"])
    text = (HERE.parent / "lemmas" / "Example.antt").read_text()
    for i in range(4):
        largest = max(abs(GAMMA_1 - v) for v in unpack(sig[32 + 576 * i:608 + 576 * i], 18))
        assert f"short-{i} : norm (sigDecode-𝐳 signature {i}) ≡ {largest}\n" in text
    assert bytes(numbers("Vectors.antt", "ρ₁")) == pk[:32]
    assert bytes(numbers("Vectors.antt", "c̃₁")) == sig[:32]
    entry = rej_ntt_poly(pk[:32] + bytes([1, 0]))
    assert numbers("Vectors.antt", "expand-1") == entry[:8]
    assert numbers("Vectors.antt", "expand-1-end") == entry[252:]
    assert numbers("Vectors.antt", "challenge-1") == ntt([x % Q for x in sample_in_ball(sig[:32])])[:8]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--emit", action="store_true")
    parser.add_argument("--acvp")
    parser.add_argument("--wycheproof")
    arguments = parser.parse_args()
    if arguments.emit:
        sys.stdout.write(emit_cases())
        return
    if arguments.acvp or arguments.wycheproof:
        check_files(arguments)
        return
    data, signatures = load()
    for case in data["cases"]:
        answer = verify(bytes.fromhex(data["keys"][case["key"] - 1]), bytes.fromhex(case["message"]),
                        bytes.fromhex(case["context"]), signatures[case["name"]])
        assert answer == case["valid"], case["name"]
    source = (HERE.parent / "src" / "lib.rt").read_text()
    table = re.search(r"const ZETAS: \[u32; 256\] = \[(.*?)\];", source, re.S).group(1)
    assert [int(x) for x in re.findall(r"\d+", table)] == ZETAS, "the table in src/lib.rt"
    assert ntt_inverse(ntt(range(256))) == list(range(256))
    assert (HERE / "src" / "cases.rt").read_text() == emit_cases(), "tests/src/cases.rt is not current"
    check_lemmas(data, signatures)
    print(f"The model gives the published answer for all {len(data['cases'])} cases.")
    print("The table, the numbers in lemmas/ and tests/src/cases.rt are current.")


if __name__ == "__main__":
    main()
