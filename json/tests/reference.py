"""An independent model of stack_json, and the cases that the compiled tests run.

The model works on bytes. It reads tokens with regular expressions written from RFC 8259 and RFC 3629,
and keeps its own stack, so it shares nothing with the library's code. It is compared with

- the file names of JSONTestSuite (vectors/jsontestsuite.json), which say what a parser should answer,
- Python's json module, on those files and on generated texts. Python is laxer in places. Each kind of
  difference has to be one of those that DIFFERENCES names.

    python3 -B json/tests/reference.py            check all of this, and that src/cases.rt is up to date
    python3 -B json/tests/reference.py --report   print how each file of the suite is answered
    python3 -B json/tests/reference.py --emit     print src/cases.rt
"""

import json
import random
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
CASES = HERE / "src/cases.rt"
DEPTH = 128

# ---- The model

WS = re.compile(rb"[ \t\n\r]*")
NUMBER = re.compile(rb"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
WIDE = (
    rb"[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]"
    rb"|[\xEE-\xEF][\x80-\xBF]{2}|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}"
)
STRING = re.compile(
    rb'"(?:[\x20\x21\x23-\x5B\x5D-\x7F]|' + WIDE + rb'|\\["\\/bfnrt]|\\u[0-9A-Fa-f]{4})*"')
LITERAL = re.compile(rb"null|true|false")


class Node:
    """A value: its kind, its text, and its elements or its members as pairs of a name's text and a value."""

    def __init__(self, kind, start):
        self.kind, self.start, self.text, self.items = kind, start, b"", []


def parse(data, limit=DEPTH):
    """The value of a JSON text, or None. No recursion: `stack` holds the arrays and objects that are open."""
    stack, root, at = [], None, WS.match(data).end()
    want = "value"  # or "first", "name", "after"
    key = None
    while True:
        byte = data[at:at + 1]
        if want in ("first", "after") and byte == (b"]" if stack[-1].kind == "array" else b"}"):
            node = stack.pop()
            at += 1
            node.text = data[node.start:at]
            done = node
        elif want == "after":
            if byte != b",":
                return None
            at = WS.match(data, at + 1).end()
            want = "value" if stack[-1].kind == "array" else "name"
            continue
        elif want == "name" or (want == "first" and stack[-1].kind == "object"):
            found = STRING.match(data, at)
            if not found:
                return None
            keys[-1] = found[0]
            at = WS.match(data, found.end()).end()
            if data[at:at + 1] != b":":
                return None
            at = WS.match(data, at + 1).end()
            want = "value"
            continue
        elif byte in (b"[", b"{"):
            if len(stack) == limit:
                return None
            node = Node("array" if byte == b"[" else "object", at)
            if not stack:
                keys = []
            stack.append(node)
            keys.append(None)
            at = WS.match(data, at + 1).end()
            want = "first"
            continue
        else:
            for kind, pattern in (("string", STRING), ("number", NUMBER), ("literal", LITERAL)):
                found = pattern.match(data, at)
                if found:
                    break
            else:
                return None
            done = Node(found[0].decode() if kind == "literal" else kind, at)
            done.text = found[0]
            at = found.end()
        # A value is complete.
        if done.kind in ("array", "object"):
            keys.pop()
        if not stack:
            return done if WS.match(data, at).end() == len(data) else None
        stack[-1].items.append(done if stack[-1].kind == "array" else (keys[-1], done))
        at = WS.match(data, at).end()
        want = "after"


SHORT = {b"b": b"\b", b"f": b"\f", b"n": b"\n", b"r": b"\r", b"t": b"\t"}


def says(text):
    """What a string says, in UTF-8. None if half of a surrogate pair is in it."""
    out, high = b"", None
    for piece in re.findall(rb"\\u[0-9A-Fa-f]{4}|\\.|[^\\]", text[1:-1], re.S):
        code = int(piece[2:], 16) if piece[:2] == b"\\u" else None
        if high is not None:
            if code is None or not 0xDC00 <= code < 0xE000:
                return None
            out += chr(0x10000 + (high - 0xD800) * 0x400 + code - 0xDC00).encode()
            high = None
        elif code is not None and 0xD800 <= code < 0xDC00:
            high = code
        elif code is not None and 0xDC00 <= code < 0xE000:
            return None
        elif code is not None:
            out += chr(code).encode()
        elif piece[:1] == b"\\":
            out += SHORT.get(piece[1:], piece[1:])
        else:
            out += piece
    return None if high is not None else out


def get(node, name):
    """The kind of answer that `Value::get` gives, and the text of the value."""
    if node.kind != "object":
        return "NotObject", b""
    found = [value for key, value in node.items if says(key) == name]
    if not found:
        return "Missing", b""
    return ("One", found[0].text) if len(found) == 1 else ("Repeated", b"")


def integer(node, low, high, signs):
    if node.kind != "number" or not re.fullmatch(rb"-?[0-9]+" if signs else rb"[0-9]+", node.text):
        return None
    number = int(node.text)
    return number if low <= number <= high else None


def as_u64(node):
    return integer(node, 0, 2**64 - 1, False)


def as_i64(node):
    return integer(node, -2**63, 2**63 - 1, True)


# ---- Python's json module

DIFFERENCES = {
    "NaN": "Python takes NaN, Infinity and -Infinity as numbers",
    "encoding": "Python takes bytes in UTF-16 or UTF-32, and a byte order mark before UTF-8",
    "surrogate": "Python takes surrogate code points written in UTF-8 form, which RFC 3629 forbids",
    "depth": "the library stops at 128 levels, and Python at a limit of its interpreter",
}


class Constant(Exception):
    pass


def refuse(_):
    raise Constant


def python(data, **options):
    """Whether json.loads takes the bytes, and the value."""
    try:
        return True, json.loads(data, **options)
    except (ValueError, RecursionError):
        return False, None


def plain_python(data, **options):
    """The same without NaN, and with a strict decoder for UTF-8."""
    try:
        return python(data.decode("utf-8"), parse_constant=refuse, **options)
    except (Constant, UnicodeDecodeError):
        return False, None


def difference(data):
    """None if the model and Python agree, and otherwise a key of DIFFERENCES."""
    ours, theirs = parse(data) is not None, python(data)[0]
    if ours == theirs:
        return None
    if not ours and parse(data, 10**9) is not None:
        return "depth"
    if ours:
        raise AssertionError(f"Python refuses {data[:80]!r}")
    try:
        python(data, parse_constant=refuse)
    except Constant:
        return "NaN"
    if json.detect_encoding(data) != "utf-8":
        return "encoding"
    if re.search(rb"\xED[\xA0-\xBF][\x80-\xBF]", data):
        return "surrogate"
    raise AssertionError(f"Python takes {data[:80]!r}")


def same_value(node, value):
    """The model's tree against what Python gives with object_pairs_hook=Pairs and parse_int=str."""
    if node.kind in ("null", "true", "false"):
        return value is {"null": None, "true": True, "false": False}[node.kind]
    if node.kind == "number":
        return isinstance(value, Number) and value.text == node.text.decode()
    if node.kind == "string":
        said = says(node.text)
        return isinstance(value, str) and (
            value.encode("utf-8", "surrogatepass") == said if said is not None else
            any(0xD800 <= ord(c) < 0xE000 for c in value))
    if node.kind == "array":
        return type(value) is list and len(value) == len(node.items) and all(map(same_value, node.items, value))
    return isinstance(value, Pairs) and len(value.pairs) == len(node.items) and all(
        same_value(key_node(key), name) and same_value(one, other)
        for (key, one), (name, other) in zip(node.items, value.pairs))


def key_node(text):
    node = Node("string", 0)
    node.text = text
    return node


class Number:
    def __init__(self, text):
        self.text = text


class Pairs:
    def __init__(self, pairs):
        self.pairs = pairs


# ---- JSONTestSuite

def suite():
    packed = json.loads((HERE / "vectors/jsontestsuite.json").read_text())
    return {name: bytes.fromhex(data) for name, data in packed["files"].items()}


LARGE = {
    "n_structure_100000_opening_arrays.json": b"[" * 100000,
    "n_structure_open_array_object.json": b'[{"":' * 50000 + b"\n",
}


def check_suite(report=False):
    files = suite()
    if len(files) != 316:
        raise AssertionError("The suite has 318 files, and 316 of them are small.")
    counts = Counter()
    for name, data in sorted({**files, **LARGE}.items()):
        ours = parse(data) is not None
        if name[0] in "yn" and ours != (name[0] == "y"):
            raise AssertionError(f"{name}: {'accepted' if ours else 'refused'}")
        kind = difference(data)
        counts[name[0], ours, kind] += 1
        if report:
            note = f"   ({DIFFERENCES[kind]})" if kind else ""
            print(f"{name:60} {'accepted' if ours else 'refused'}{note}")
    return counts


# ---- Generated texts

ATOMS = [
    b"null", b"true", b"false", b"0", b"-0", b"10", b"-12", b"01", b"1.", b"1.5", b".5", b"1e5", b"1E+05", b"1e", b"-",
    b"+1", b"18446744073709551615", b"18446744073709551616", b"-9223372036854775808", b"NaN", b"-Infinity",
    b'""', b'"a"', b'"\\u0061"', b'"\\ud83d\\ude00"', b'"\\ud83d"', b'"\\ude00\\ud83d"', b'"\\x"', b'"\\u12g4"',
    b'"\\u+123"', b'"\\u 123"', b'"\t"', b'"\x7f"', b'"\xc3\xa9"', b'"\xc0\x80"', b'"\xed\xa0\x80"', b'"\xf4\x90\x80\x80"',
    b'"\xf0\x9f\x98\x80"', b'"\xe2\x82"', b'"', b"'a'", b"nul", b"TRUE", b"\xc2\xa0", b"\x00", b"\xef\xbb\xbf",
]


def generate(rng, level=0):
    space = rng.choice([b"", b"", b"", b" ", b"\n\t", b"\r ", b"\x0c" if rng.random() < 0.05 else b""])
    kind = rng.random()
    if level > 4 or kind < 0.45:
        good = rng.random() < 0.9
        value = rng.choice([a for a in ATOMS if (parse(a) is not None) == good])
    elif kind < 0.72:
        value = b"[" + space + b",".join(generate(rng, level + 1) for _ in range(rng.randrange(4))) + b"]"
    else:
        names = [b'"a"', b'"\\u0061"', b'"b"', b'"\\ud800"', b'"\xc3\xa9"', b'"\\u00e9"']
        value = b"{" + b",".join(
            space + rng.choice(names) + space + b":" + generate(rng, level + 1)
            for _ in range(rng.randrange(4))) + (space if rng.random() < 0.5 else b"") + b"}"
    return space + value + space


def damage(rng, data):
    """Change, drop or add one byte."""
    at = rng.randrange(len(data) + 1)
    byte = bytes([rng.choice(b'[]{}:,"\\ue01-+. \n\x00\x80\xff')])
    return data[:at] + rng.choice([b"", byte]) + data[at + rng.randrange(2):]


def check_generated(count=60000):
    rng = random.Random(8259)
    seen = Counter()
    for round_ in range(count):
        data = generate(rng)
        if round_ % 2:
            data = damage(rng, data)
        node = parse(data)
        seen[node is not None, difference(data)] += 1
        taken, value = plain_python(data, object_pairs_hook=Pairs, parse_int=Number, parse_float=Number)
        if taken != (node is not None) or (node and not same_value(node, value)):
            raise AssertionError(f"{data!r}")
    # Every text of one to four bytes out of these.
    letters = [bytes([b]) for b in b'[]{}:,"\\0-1.e+ n\x80\xc3']
    short = [b""]
    for _ in range(4):
        short = [s + b for s in short for b in letters]
        for data in short:
            taken, _ = plain_python(data)
            if taken != (parse(data) is not None):
                raise AssertionError(f"{data!r}")
            seen[taken, difference(data)] += 1
    return seen


# ---- The cases of the compiled tests

def literal(data):
    out = ""
    for byte in data:
        if byte in b'"\\':
            out += "\\" + chr(byte)
        elif 32 <= byte < 127:
            out += chr(byte)
        else:
            out += {9: "\\t", 10: "\\n", 13: "\\r"}.get(byte, f"\\x{byte:02x}")
    return f'b"{out}"'


def option(value, show=str):
    return "None" if value is None else f"Some({show(value)})"


KINDS = {"null": "Null", "true": "True", "false": "False", "number": "Number", "string": "String",
         "array": "Array", "object": "Object"}

VALID = [
    b"", b" ", b"[", b"[" * 128 + b"]" * 128, b"[" * 129 + b"]" * 129, b'{"a":' * 128 + b"0" + b"}" * 128,
    b'{"a":' * 129 + b"0" + b"}" * 129, b"[" * 128 + b"[]" + b"]" * 128, b"[" * 127 + b"{}" + b"]" * 127,
]
TREES = [
    b" null ", b"true", b"false", b"-0.5e+3", b'"x"', b"[]", b"[ ]", b"{}", b"{ }",
    b' [ 1 , "a,]" ,[2, 3],{"b":[]} , null ] ', b'{"a":1,"b":{"a":2}, "c" : [ 3 ] }', b'{"\\u0061" : "}" }',
]
NAMES = [
    (b'{"a":1,"b":2}', b"a"), (b'{"a":1,"b":2}', b"b"), (b'{"a":1,"b":2}', b"c"), (b'{"a":1,"b":2}', b""),
    (b'{"a":1,"b":2,"a":1}', b"a"), (b'{"a":1,"b":2,"a":1}', b"b"), (b'{"a":1,"\\u0061":2}', b"a"),
    (b'{"a":1,"a":2,"a":3}', b"a"), (b'{"\\u00e9":[1]}', "\u00e9".encode()), (b"[1]", b"a"), (b"{}", b"a"),
    (b'{"\\ud800":1,"x":2}', b"x"), (b'{"\\ud800":1}', b"\xed\xa0\x80"), (b'{"":0}', b""),
    (b'{"x":{"a":1}}', b"a"), (b'{"ab":1,"a":2}', b"a"), (b'{"a":1,"ab":2}', b"ab"),
    (b'{"\\ud83d\\ude00":7}', "\U0001F600".encode()),
]
STRINGS = [
    (b'""', 0), (b'"abc"', 3), (b'"abc"', 2), (b'"abc"', 9), (rb'"\"\\\/\b\f\n\r\t"', 8), (rb'"\n"', 0),
    (rb'"\u0000"', 1), (rb'"\u007F\u0080\u07fF\u0800\uD7ff\uE000\uffff"', 20), (rb'"\ud800\udc00\uDBFF\uDFFF"', 8),
    (rb'"\ud800\udc00"', 3), (rb'"\u20ac"', 2), (rb'"\ud800"', 9), (rb'"\udc00"', 9), (rb'"\ud800\u0041"', 9),
    (rb'"\ud800\ud800\udc00"', 9), (rb'"\ud800x"', 9), (rb'"\ud800\n"', 9), (rb'"\udc00\ud800"', 9),
    ('"\u00e9\u20ac\U0001F600\U0010FFFF"'.encode(), 13), ('"\u00e9\u20ac\U0001F600\U0010FFFF"'.encode(), 12),
]
INTEGERS = [
    b"0", b"-0", b"7", b"-7", b"18446744073709551615", b"18446744073709551616", b"18446744073709551620",
    b"99999999999999999999999", b"9223372036854775807", b"9223372036854775808", b"-9223372036854775808",
    b"-9223372036854775809", b"-18446744073709551616", b"1.0", b"1e3", b"-1E0", b'"1"', b"null", b"[1]", b"1234567890",
]


def rows(node):
    """The elements, or the names and values, one after the other."""
    if node.kind == "array":
        return [item.text for item in node.items]
    return [text for name, value in node.items for text in (name, value.text)]


def emit():
    out = ["//! Generated by json/tests/reference.py.", "",
           "use super::{Expected, integers, looks_up, parses, reads, steps};", "use stack_json::Kind;", ""]
    files = sorted(suite().items())
    groups = [files[i:i + 20] for i in range(0, len(files), 20)]
    out.append("// The small files of JSONTestSuite, https://github.com/nst/JSONTestSuite, MIT licence, copyright")
    out.append("// 2016 Nicolas Seriot. A name with y has to be accepted and one with n refused. One with i is open.")
    for number, group in enumerate(groups, 1):
        out.append(f"fn suite_{number}() -> bool {{")
        for name, data in group:
            out.append(f"    // {name}")
            out.append(f"    if !parses({literal(data)}, {str(parse(data) is not None).lower()}) {{ return false; }}")
        out += ["    true", "}", ""]
    out.append("/// The number of the first group or case that fails, or zero.")
    out.append("pub(super) fn run() -> u8 {")
    code = 0
    for number in range(1, len(groups) + 1):
        code += 1
        out.append(f"    if !suite_{number}() {{ return {code}; }}")
    out += ["    match more() {", "        0 => strings_and_numbers(),", "        code => code,", "    }", "}", ""]

    def case(call):
        nonlocal code
        code += 1
        out.append(f"    if !{call} {{ return {code}; }}")

    out.append("fn more() -> u8 {")
    out.append("    // At most 128 levels.")
    for data in VALID:
        case(f"parses({literal(data)}, {str(parse(data) is not None).lower()})")
    out.append("    // The kind, and the elements or members.")
    for data in TREES:
        node = parse(data)
        texts = ", ".join("&" + literal(t) + "[..]" for t in rows(node))
        case(f"steps({literal(data)}, Kind::{KINDS[node.kind]}, &[{texts}])")
    out.append("    // Members by name.")
    for data, name in NAMES:
        answer, text = get(parse(data), name)
        case(f"looks_up({literal(data)}, {literal(name)}, Expected::{answer}, {literal(text)})")
    out += ["    0", "}", "", "fn strings_and_numbers() -> u8 {", "    // What a string says, into a buffer of this size."]
    for data, size in STRINGS:
        said = says(data)
        fits = said if said is not None and len(said) <= size else None
        case(f"reads({literal(data)}, {size}, {str(fits is not None).lower()}, {literal(fits or b'')})")
    out.append("    // Whole numbers, as u64 and as i64.")
    for data in INTEGERS:
        node = parse(data)
        case(f"integers({literal(data)}, {option(as_u64(node))}, {option(as_i64(node))})")
    out += ["    0", "}", ""]
    if code > 255:
        raise AssertionError("Too many exit codes.")
    return "\n".join(out)


def check_model():
    for data, name in NAMES:
        node = parse(data)
        if node.kind == "object":
            pairs = json.loads(data, object_pairs_hook=list)
            values = [v for k, v in pairs if k.encode("utf-8", "replace") == name]
            answer = {0: "Missing", 1: "One"}.get(len(values), "Repeated")
            if get(node, name)[0] != answer:
                raise AssertionError(f"{data!r} {name!r}")
    for data, _ in STRINGS:
        try:
            expected = json.loads(data).encode()
        except UnicodeEncodeError:
            expected = None
        if says(data) != expected:
            raise AssertionError(f"{data!r}")


def main():
    if sys.argv[1:] == ["--emit"]:
        sys.stdout.write(emit())
        return
    if sys.argv[1:] == ["--report"]:
        check_suite(report=True)
        return
    check_model()
    counts = check_suite()
    generated = check_generated()
    if CASES.read_text() != emit():
        raise SystemExit("src/cases.rt is not what --emit prints.")
    for (letter, ours, kind), count in sorted(counts.items(), key=str):
        print(f"suite {letter}_ {'accepted' if ours else 'refused'}: {count}" + (f", where {DIFFERENCES[kind]}" if kind else ""))
    for (ours, kind), count in sorted(generated.items(), key=str):
        print(f"generated, {'accepted' if ours else 'refused'}: {count}" + (f", where {DIFFERENCES[kind]}" if kind else ""))


if __name__ == "__main__":
    main()
