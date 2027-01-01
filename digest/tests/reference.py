"""Check Content-Digest and Repr-Digest (RFC 9530) against a model of our own and generate the Rattle cases.

There are two models. `verdict` cuts a field with regular expressions and is as strict as the library. `rfc_digests`
follows the steps of RFC 8941, section 4.2, for a whole dictionary, with every type of item, and is as loose as the RFC
allows. Whatever the strict one accepts, the loose one has to read in the same way. The hashes come from hashlib.

vectors.json holds the published examples, and VECTORS.txt says where they come from. Each case also names the outcome
that is expected by hand, and the model has to agree. For the altered fields at the end the model alone says what has
to come out.
"""

import argparse
import base64
import binascii
import hashlib
import json
import random
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
SIZES = {b"sha-256": 32, b"sha-512": 64}
MEMBER = re.compile(rb" *([a-z*][a-z0-9_.*-]*)=:((?:[A-Za-z0-9+/]{4})*"
                    rb"(?:[A-Za-z0-9+/][AQgw]==|[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=)?):")


# ---- The strict model

def read(header):
    """The digests of a field by name, or the reason of a refusal."""
    if not header.strip(b" "):
        return "Missing"
    found = {}
    for part in header.split(b","):
        member = MEMBER.fullmatch(part)
        if not member:
            return "Malformed"
        name = member[1]
        if name not in SIZES:
            continue
        if name in found:
            return "Repeated"
        found[name] = base64.b64decode(member[2], validate=True)
        if len(found[name]) != SIZES[name]:
            return "Size"
    return found or "Missing"


def verdict(header, body):
    found = read(header)
    if isinstance(found, dict):
        for name, digest in found.items():
            if hashlib.new(name.decode().replace("-", ""), body).digest() != digest:
                return "Mismatch"
    return found


# ---- RFC 8941, section 4.2, step by step

class Fail(Exception):
    pass


class Text:
    def __init__(self, data):
        self.data, self.at = data, 0

    def peek(self):
        return self.data[self.at:self.at + 1]

    def take(self, pattern):
        match = re.compile(pattern).match(self.data, self.at)
        if not match:
            raise Fail
        self.at = match.end()
        return match


def rfc_key(text):
    return text.take(rb"[a-z*][a-z0-9_\-.*]*")[0]


def rfc_bare(text):
    first = text.peek()
    if first == b":":
        code = text.take(rb":([A-Za-z0-9+/=]*):")[1].rstrip(b"=")
        try:
            return base64.b64decode(code + b"=" * (-len(code) % 4))
        except binascii.Error:
            raise Fail from None
    if first == b'"':
        return text.take(rb'"(?:[\x20\x21\x23-\x5B\x5D-\x7E]|\\["\\])*"')[0].decode()
    if first == b"?":
        return text.take(rb"\?[01]")[0].decode()
    if first and first in b"-0123456789":
        number = text.take(rb"-?([0-9]+)(?:\.([0-9]+))?")
        if len(number[1]) > (12 if number[2] else 15) or len(number[2] or b"") > 3:
            raise Fail
        return number[0].decode()
    return text.take(rb"[A-Za-z*][A-Za-z0-9!#$%&'*+\-.^_`|~:/]*")[0].decode()


def rfc_parameters(text):
    while text.peek() == b";":
        text.take(rb"; *")
        rfc_key(text)
        if text.peek() == b"=":
            text.at += 1
            rfc_bare(text)


def rfc_member(text):
    if text.peek() != b"(":
        item = rfc_bare(text)
        rfc_parameters(text)
        return item
    text.at += 1
    while True:
        text.take(rb" *")
        if text.peek() == b")":
            text.at += 1
            rfc_parameters(text)
            return "list"
        rfc_bare(text)
        rfc_parameters(text)
        if text.peek() not in (b" ", b")"):
            raise Fail


def rfc_digests(header):
    """The dictionary, or None if it has to be ignored. Of two equal keys the last one counts."""
    text, found = Text(header), {}
    text.take(rb" *")
    try:
        while text.at < len(header):
            key = rfc_key(text)
            if text.peek() == b"=":
                text.at += 1
                found[key] = rfc_member(text)
            else:
                rfc_parameters(text)
                found[key] = True
            text.take(rb"[ \t]*")
            if text.at == len(header):
                break
            text.take(rb",[ \t]*")
            if text.at == len(header):
                raise Fail
    except Fail:
        return None
    return found


# ---- What the library writes

def member(name, data):
    return name + b"=:" + base64.b64encode(data) + b":"


def field(names, body):
    return b", ".join(member(n, hashlib.new(n.decode().replace("-", ""), body).digest()) for n in names)


WRITES = {"OnlySha256": [b"sha-256"], "OnlySha512": [b"sha-512"], "Both": [b"sha-256", b"sha-512"]}


# ---- The cases

def spoil(rng, header):
    """One change, such as a mistake or an attack could make."""
    parts, at = header.split(b", "), rng.randrange(len(header))
    way = rng.randrange(9)
    if way == 0:
        return header[:at] + bytes([rng.choice(b" \t,:;=\"AaZz09+/-_*.\\\n\x00\x80")]) + header[at + 1:]
    if way == 1:
        return header[:at] + header[at + 1:]
    if way == 2:
        return header[:at] + bytes([rng.choice(b" \t,:;=\"Aa0")]) + header[at:]
    if way == 3:
        return b", ".join(parts + [rng.choice(parts)])
    if way == 4:
        return b", ".join(parts + [rng.choice([b"md5=:AA==:", b"x", b"y=1", b"*=::", b"z=:AB==:", b"a=:AA==:;b", b""])])
    if way == 5:
        return rng.choice([b",", b",  ", b" , ", b",\t"]).join(parts)
    if way == 6:
        return b", ".join(rng.sample(parts, len(parts)))
    if way == 7:
        return header[:at]
    return header.replace(b"sha-256", b"sha-512", 1)


def own_cases():
    body, other = b"How do I know it is the same?", b"How do I know it is the same!"
    one, two, both = field([b"sha-256"], body), field([b"sha-512"], body), field(WRITES["Both"], body)
    wrong, wrong_two = field([b"sha-256"], other), field([b"sha-512"], other)
    short = hashlib.sha256(body).digest()
    cases = [
        ("The first digest is right and the second is not.", one + b", " + wrong_two, "Mismatch"),
        ("The second digest is right and the first is not.", wrong + b", " + two, "Mismatch"),
        ("The other order.", two + b", " + one, "Ok"),
        ("Without a space behind the comma.", one + b"," + two, "Ok"),
        ("Spaces in front.", b"  " + one + b",   " + two, "Ok"),
        ("An unknown algorithm beside a right one.", b"blake3=:AAAA:, " + one, "Ok"),
        ("An unknown algorithm, twice.", b"x=:AA==:, x=:AQ==:, " + one, "Ok"),
        ("A deprecated algorithm with a wrong digest has no effect.", one + b", md5=:AAAAAAAAAAAAAAAAAAAAAA==:", "Ok"),
        ("The same digest twice.", one + b", " + one, "Repeated"),
        ("A wrong one and then a right one, where RFC 8941 takes the last.", wrong + b", " + one, "Repeated"),
        ("A right one and then a wrong one.", two + b", " + wrong_two, "Repeated"),
        ("An empty field.", b"", "Missing"),
        ("Only spaces.", b"   ", "Missing"),
        ("Only an unknown algorithm.", b"blake3=:AAAA:", "Missing"),
        ("A deprecated algorithm whose digest is right.", member(b"sha", hashlib.sha1(body).digest()), "Missing"),
        ("Names that are almost right.", b"sha256=:AAAA:, sha-2566=:AAAA:, sha-25=:AAAA:, sha-384=:AAAA:", "Missing"),
        ("No bytes.", b"sha-256=::", "Size"),
        ("31 bytes.", member(b"sha-256", short[:31]), "Size"),
        ("33 bytes.", member(b"sha-256", short + b"\x00"), "Size"),
        ("A SHA-256 digest as sha-512.", member(b"sha-512", short), "Size"),
        ("A SHA-512 digest as sha-256.", member(b"sha-256", hashlib.sha512(body).digest()), "Size"),
        ("65 bytes.", member(b"sha-512", hashlib.sha512(body).digest() + b"\x00"), "Size"),
        ("Capitals.", b"SHA-256" + one[7:], "Malformed"),
        ("Without padding.", one.replace(b"=:", b":").replace(b":", b"=:", 1), "Malformed"),
        ("Too much padding.", one[:-1] + b"=:", "Malformed"),
        ("Bits that are not used and not zero.", member(b"sha-256", bytes(32)).replace(b"A=:", b"B=:"), "Malformed"),
        ("The alphabet for addresses.", one.replace(b"+", b"-").replace(b"/", b"_"), "Malformed"),
        ("A parameter.", one + b";q=1", "Malformed"),
        ("A string.", b'sha-256="' + one[9:-1] + b'"', "Malformed"),
        ("A comma in a string of another member.", one + b', x="a, b"', "Malformed"),
        ("No value.", b"sha-256", "Malformed"),
        ("No bytes and no colon.", b"sha-256=", "Malformed"),
        ("One colon.", b"sha-256=:", "Malformed"),
        ("Not closed.", one[:-1], "Malformed"),
        ("The old field Digest of RFC 3230.", b"SHA-256=" + one[9:-1], "Malformed"),
        ("Another member has no bytes.", one + b", x=1", "Malformed"),
        ("A comma at the end.", one + b",", "Malformed"),
        ("A comma at the start.", b"," + one, "Malformed"),
        ("Two commas.", one + b",," + two, "Malformed"),
        ("A space in front of the comma.", one + b" , " + two, "Malformed"),
        ("A space at the end.", one + b" ", "Malformed"),
        ("A tab behind the comma.", one + b",\t" + two, "Malformed"),
        ("A line feed at the end.", one + b"\n", "Malformed"),
        ("A zero byte at the end.", one + b"\x00", "Malformed"),
        ("Another body.", wrong, "Mismatch"),
        ("Two digests of another body.", field(WRITES["Both"], other), "Mismatch"),
        ("The digest of no body.", field([b"sha-256"], b""), "Mismatch"),
    ]
    found = [(note, header, body, 9, expected) for note, header, expected in cases]
    # The lengths where the padding of the hashes changes, each cut once.
    for size in (1, 55, 56, 63, 64, 65, 111, 112, 119, 127, 128, 129, 200):
        text = bytes(range(33, 33 + size % 90)) + b"x" * (size - size % 90)
        found.append((f"A body of {size} bytes.", field(WRITES["Both"], text), text, size // 2, "Ok"))
    rng = random.Random(9530)
    for _ in range(60):
        header = spoil(rng, rng.choice([one, two, both, both]))
        found.append(("An altered field.", header, body, rng.randrange(len(body) + 1), None))
    return found


def all_cases():
    found = []
    for example in VECTORS:
        body = bytes.fromhex(example["body_hex"]) if "body_hex" in example else example["body"].encode()
        header = example["header"].encode()
        found.append((example["source"] + ".", header, body, len(body) // 2, example["expected"]))
    return found + own_cases()


def outcome(found):
    return "Ok" if isinstance(found, dict) else found


def check_model(cases):
    for note, header, body, _, expected in cases:
        found = verdict(header, body)
        if expected is not None and outcome(found) != expected:
            raise SystemExit(f"{note} The model says {outcome(found)} and not {expected}.")
        if isinstance(found, dict):
            loose = rfc_digests(header)
            if loose is None or any(loose.get(name) != found.get(name) for name in SIZES):
                raise SystemExit(f"{note} RFC 8941 reads this field in another way.")
    reasons = {outcome(verdict(header, body)) for _, header, body, _, _ in cases}
    if reasons != {"Ok", "Malformed", "Repeated", "Size", "Missing", "Mismatch"}:
        raise SystemExit("There is no case for some outcome.")


# ---- Rattle and AnTT

def literal(data):
    named = {34: '\\"', 92: "\\\\", 10: "\\n", 9: "\\t"}
    return 'b"' + "".join(named.get(b) or (chr(b) if 32 <= b < 127 else f"\\x{b:02x}") for b in data) + '"'


def option(found, name):
    return f"Some([{', '.join(map(str, found[name]))}])" if name in found else "None"


def result(found):
    if not isinstance(found, dict):
        return f"Err(Refusal::{found})"
    return f"Ok(Digests {{ sha256: {option(found, b'sha-256')}, sha512: {option(found, b'sha-512')} }})"


def cases_text(cases):
    calls = []
    for note, header, body, cut, _ in cases:
        calls.append((note, "checks", [literal(header), literal(body), str(cut), result(verdict(header, body))]))
    for body in (b"", b'{"hello": "world"}\n', bytes(range(256))):
        for way, names in WRITES.items():
            text = field(names, body)
            for room in (200, len(text), len(text) - 1, 0):
                wanted = f"Some({literal(text)})" if room >= len(text) else "None"
                calls.append((f"{way}, with {room} bytes of room.", "writes",
                              [literal(body), f"Algorithms::{way}", str(room), wanted]))
    if len(calls) > 255:
        raise SystemExit("Too many cases for an exit code.")
    lines = ["//! Generated by digest/tests/reference.py.", "", "use super::{checks, writes};",
             "use stack_digest::{Algorithms, Digests, Refusal};", ""]
    groups = range(0, len(calls), 10)
    for group in groups:
        lines.append(f"fn group_{group // 10 + 1}() -> u8 {{")
        for place, (note, name, arguments) in enumerate(calls[group:group + 10], group + 1):
            lines += [f"    // {note}", f"    if !{name}("]
            lines += [f"        {argument}," for argument in arguments]
            lines.append(f"    ) {{ return {place}; }}")
        lines += ["    0", "}", ""]
    lines.append("pub(super) fn run() -> u8 {")
    for group in groups:
        lines += [f"    let failed = group_{group // 10 + 1}();", "    if failed != 0 {", "        return failed;", "    }"]
    lines += ["    0", "}", ""]
    return "\n".join(lines), len(calls)


def numbers(data):
    rows, row = [], "   "
    for item in [f"{b} ∷" for b in data] + ["[]"]:
        if len(row) + len(item) + 1 > 118:
            rows.append(row)
            row = "   "
        row += " " + item
    return "\n".join(rows + [row])


OPEN = {"sha256": "Ch H0 K Maj T1 T2 add_words compress hash_padded next_word round sha256 with_next word_at Σ0 Σ1 σ0 σ1",
        "sha512": "Ch H512 K Maj T1 T2 add_words compress hash_padded next_word round sha512 with_next word_at Σ0 Σ1 σ0 σ1"}


def examples():
    body = VECTORS[3]["body"].encode()
    lines = ["-- Generated by digest/tests/reference.py. The definitions at work on RFC 9530, appendix B.1, and on the first",
             "-- example of its section 2, which has the same body. The checker computes both sides.", "",
             "from Rattle.stack_digest.specs.Defs use Fits, header_text",
             "from Rattle.stack_digest.specs.Lemmas.Written use written-fits",
             "from Rattle.stack_digest.types use OnlySha256, OnlySha512"]
    for name in OPEN:
        words = OPEN[name].split()
        if name == "sha512":
            words = [f"{w} as {w}'" if w != "sha512" and w != "H512" else w for w in words]
        rows, row = [], "   "
        for item in [w + "," for w in words[:-1]] + [words[-1]]:
            if len(row) + len(item) + 1 > 118:
                rows.append(row)
                row = "   "
            row += " " + item
        lines += [f"from Rattle.stack_{name}.specs.Defs use"] + rows + [row]
    lines += ["from RattleGenerated.Prelude use List, [], refl, ℕ, ◌∷◌, ◌≡◌", "from native.List use replicate",
              "from std.Path use subst", "", f"-- {json.dumps(body.decode())}", "abbrev pub body : List ℕ", "body =",
              numbers(body)]
    for name, way, header in (("sha256", "OnlySha256", VECTORS[3]["header"]), ("sha512", "OnlySha512", VECTORS[0]["header"])):
        words = OPEN[name].split()
        if name == "sha512":
            words = [w + "'" if w != "sha512" and w != "H512" else w for w in words]
        lines += ["", f"-- {header[:100]}", f"abbrev pub header-{name} : List ℕ", f"header-{name} =",
                  numbers(header.encode()), "", "-- `write` makes the published field,",
                  f"pub written-{name} : header_text {way} body ≡ header-{name}",
                  "unfolding " + " ".join(words) + " replicate", f"written-{name} = refl", "",
                  "-- and it fits the published body.", f"pub fits-{name} : Fits header-{name} body",
                  f"fits-{name} = subst (λ h. Fits h body) written-{name} (written-fits {way} body)"]
    return "\n".join(lines) + "\n"


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", choices=("cases", "examples"), help="print the Rattle test cases or lemmas/Examples.antt")
    options = cli.parse_args()
    found = all_cases()
    check_model(found)
    text, count = cases_text(found)
    if options.emit:
        print(text if options.emit == "cases" else examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale digest cases. Review the output of --emit cases")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale digest examples. Review the output of --emit examples")
    print(f"Checked {len(VECTORS)} published examples and {count - len(VECTORS)} cases of our own. All are current.")


if __name__ == "__main__":
    main()
