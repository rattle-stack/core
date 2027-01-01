"""Check HTTP Message Signatures with Ed25519 against a model of our own and generate the Rattle cases.

The model cuts the headers with split and regular expressions, and has its own Ed25519 with the addition law of the
curve, SHA-512 from hashlib and base64 from base64. It needs no other package and no network. Each case that is written
out also names the outcome that is expected by hand, and the model has to agree. For the altered headers at the end the
model alone says what has to come out.

vectors.json holds the published examples, and VECTORS.txt says where they come from. All other signatures are made
here with the published test key.
"""

import argparse
import base64
import hashlib
import json
import random
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
MAX_TIME = 999_999_999_999_999


# ---- Ed25519

P = 2**255 - 19
D = -121665 * pow(121666, -1, P) % P
L = 2**252 + 27742317777372353535851937790883648493
B = (15112221349535400772501151409588531511454012693041857206046113283949847762202,
     46316835694926478169428394003475163141307993866256225615783033603165251855960)


def add(one, two):
    (x1, y1), (x2, y2) = one, two
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def multiply(n, point):
    total = (0, 1)
    for digit in bin(n)[2:]:
        total = add(total, total)
        if digit == "1":
            total = add(total, point)
    return total


def pack(point):
    return (point[1] | (point[0] & 1) << 255).to_bytes(32, "little")


def unpack(data):
    number = int.from_bytes(data, "little")
    y, odd = number & (2**255 - 1), number >> 255
    if y >= P:
        return None
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if x * x % P != square:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x * x % P != square or (x == 0 and odd):
        return None
    return (P - x if x & 1 != odd else x, y)


def digest(*pieces):
    return int.from_bytes(hashlib.sha512(b"".join(pieces)).digest(), "little")


def secret_parts(seed):
    whole = hashlib.sha512(seed).digest()
    return int.from_bytes(whole[:32], "little") & (2**254 - 8) | 2**254, whole[32:]


def public_key(seed):
    return pack(multiply(secret_parts(seed)[0], B))


def ed25519_sign(seed, message):
    scalar, prefix = secret_parts(seed)
    nonce = digest(prefix, message) % L
    front = pack(multiply(nonce, B))
    return front + ((nonce + digest(front, public_key(seed), message) * scalar) % L).to_bytes(32, "little")


def ed25519_verify(key, message, signature):
    a, r, s = unpack(key), unpack(signature[:32]), int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= L:
        return False
    return multiply(8 * s, B) == add(multiply(8, r), multiply(8 * digest(signature[:32], key, message), a))


def small_order(key):
    point = unpack(key)
    return point is not None and multiply(8, point) == (0, 1)


# ---- The headers

def cut(text, separator):
    """The parts of a text between separators that are not in quotes."""
    out = []
    for piece in text.split(separator):
        if out and out[-1].count(b'"') % 2:
            out[-1] += separator + piece
        else:
            out.append(piece)
    return out


def found(key, parts):
    """What follows a key, in each part that has it."""
    heads = [re.match(rb" *([a-z0-9_.*-]*)(.*)", part, re.DOTALL) for part in parts]
    return [head.group(2) for head in heads if head.group(1) == key]


def one_member(label, header):
    values = found(label, cut(header, b","))
    return values[0][1:] if len(values) == 1 and values[0].startswith(b"=") else None


STRING = rb'"[ !#-\[\]-~]*"'
DERIVED = rb'"@(?!signature-params"|query-param")[a-z-]+"(?:;req)?'
QUERY = rb'"@query-param";name=' + STRING
FIELD = rb'"[a-z0-9!#$%&\'*+.^_`|~-]+"(?:;(?:sf|bs|tr|req|key=' + STRING + rb"))?"
IDENTIFIER = re.compile(DERIVED + rb"|" + QUERY + rb"|" + FIELD)
VALUES = {b"created": rb"0|[1-9][0-9]{0,14}", b"nonce": STRING}
VALUES = {name: re.compile(VALUES[b"created" if name in (b"created", b"expires") else b"nonce"])
          for name in (b"created", b"expires", b"nonce", b"alg", b"keyid", b"tag")}


def read(label, header):
    """The value, the covered items and the parameters of a member, or the name of a refusal."""
    if not re.fullmatch(rb"[a-z*][a-z0-9_.*-]*", label):
        return "Label"
    if not re.fullmatch(rb"[ -\[\]-~]*", header):
        return "Header"
    value = one_member(label, header)
    if value is None:
        return "Missing"
    pieces = cut(value[1:], b")")
    if not value.startswith(b"(") or len(pieces) < 2:
        return "Malformed"
    behind = value[len(pieces[0]) + 2:]
    if behind and not behind.startswith(b";"):
        return "Malformed"
    parameters = {}
    for part in cut(behind[1:], b";"):
        name, equals, text = part.partition(b"=")
        if name in parameters or not equals or name not in VALUES or not VALUES[name].fullmatch(text):
            return "Parameter"
        parameters[name] = int(text) if text.isdigit() else text[1:-1]
    if b"created" not in parameters:
        return "Created"
    if parameters.pop(b"alg", b"ed25519") != b"ed25519":
        return "Algorithm"
    return value, cut(pieces[0], b" "), tuple(
        parameters.get(name) for name in (b"created", b"expires", b"nonce", b"keyid", b"tag"))


def read_signature(label, header):
    value = one_member(label, header) if re.fullmatch(rb"[ -\[\]-~]*", header) else None
    if value is None or not re.fullmatch(rb":[A-Za-z0-9+/]{86}==:", value):
        return None
    signature = base64.b64decode(value[1:-1])
    return signature if base64.b64encode(signature) == value[1:-1] else None


def components_right(components):
    names = [name for name, *_ in components]
    return len(set(names)) == len(names) and all(
        IDENTIFIER.fullmatch(name) and re.fullmatch(rb"[\t -~]*", value) for name, value, *_ in components)


def signature_base(items, components, value):
    values = {name: text for name, text, *_ in components}
    return b"".join(b"%s: %s\n" % (item, values[item]) for item in items) + b'"@signature-params": ' + value


def verify(key, label, header, signature, components, now, max_age, tolerance, work, places):
    """The parameters and the marks, or the name of a refusal."""
    if places != len(components):
        return "Room"
    member = read(label, header)
    if isinstance(member, str):
        return member
    value, items, parameters = member
    made = read_signature(label, signature)
    if made is None:
        return "Encoding"
    if now - parameters[0] > max_age + tolerance:
        return "TooOld"
    if parameters[0] - now > tolerance:
        return "TooNew"
    if parameters[1] is not None and now - parameters[1] > tolerance:
        return "Expired"
    if not components_right(components):
        return "Components"
    if small_order(key):
        return "Key"
    names = [name for name, *_ in components]
    for at, item in enumerate(items):
        if item not in names:
            return "Unknown"
        if item in items[at + 1:]:
            return "Repeated"
    base = signature_base(items, components, value)
    if len(base) > work:
        return "Room"
    if not ed25519_verify(key, base, made):
        return "Signature"
    if any(required and name not in items for name, _, required in components):
        return "Uncovered"
    return parameters, [name in items for name in names]


def write_input(label, items, parameters, alg=b""):
    created, expires, nonce, keyid, tag = parameters
    out = b"%s=(%s);created=%d" % (label, b" ".join(items), created)
    if expires is not None:
        out += b";expires=%d" % expires
    for name, text in ((b"nonce", nonce), (b"keyid", keyid), (b"tag", tag)):
        if text is not None:
            out += b';%s="%s"' % (name, text)
    return out + alg


def write_signature(label, signature):
    return label + b"=:" + base64.b64encode(signature) + b":"


def sign(seed, label, components, parameters, work, input_room, signature_room):
    """The two headers, or the name of a refusal."""
    if not re.fullmatch(rb"[a-z*][a-z0-9_.*-]*", label):
        return "Label"
    if not components or not components_right(components):
        return "Components"
    times = [time for time in parameters[:2] if time is not None]
    if max(times) > MAX_TIME or not all(re.fullmatch(STRING, b'"%s"' % text) for text in parameters[2:] if text is not None):
        return "Parameter"
    if times[-1] < times[0]:
        return "Expired"
    header = write_input(label, [name for name, *_ in components], parameters)
    base = signature_base([name for name, *_ in components], components, header[len(label) + 1:])
    signature = write_signature(label, ed25519_sign(seed, base))
    if len(header) > input_room or len(base) > work or len(signature) > signature_room:
        return "Room"
    return header, signature


# ---- The published examples and the cases

def unbase64url(text):
    return base64.urlsafe_b64decode(text + "=")


SEED, PUBLIC = unbase64url(VECTORS["secret"]), unbase64url(VECTORS["public"])
ROOM = 1024


def published(number, group="signed"):
    item = VECTORS[group][number]
    return (item["label"].encode(), item["input"].encode(), item["signature"].encode(),
            [(name.encode(), value.encode(), True) for name, value in item["components"]])


def signed(header, components, label=b"sig1", seed=SEED):
    """The header Signature for a header Signature-Input that has one member, whatever that holds."""
    value = header[len(label) + 1:]
    items = cut(cut(value[1:], b")")[0], b" ")
    values = {name: text for name, text, *_ in components}
    known = [(item, values.get(item, b"")) for item in items]
    return write_signature(label, ed25519_sign(seed, signature_base(items, known, value)))


def verify_cases():
    label, header, good, parts = published(0)
    now = 1618884473
    usual = dict(key=PUBLIC, label=label, header=header, signature=good, components=parts, now=now, max_age=300,
                 tolerance=5, work=ROOM, places=None)
    rows = []

    def case(name, outcome=None, **changes):
        row = {**usual, **changes}
        if row["places"] is None:
            row["places"] = len(row["components"])
        rows.append((name, row, outcome))

    def own(name, outcome, header, components=None, **changes):
        """A header of our own, rightly signed."""
        components = two if components is None else components
        case(name, outcome, label=b"sig1", header=header, signature=signed(header, components), components=components,
             **{"now": 100, **changes})

    two = [(b'"@method"', b"GET", True), (b'"@authority"', b"example.com", True)]
    plain = b'sig1=("@method" "@authority");created=100'

    case("the published example")
    for number in (1, 2):
        name, text, signature, components = published(number)
        case(f"the published example {number} for web bots", label=name, header=text, signature=signature,
             components=components, now=1735689600)
    name, text, signature, components = published(0, "not_as_printed")
    case("an example whose signature does not fit its text", "Signature", label=name, header=text, signature=signature,
         components=components, now=1735689600)
    case("the same without the quotes around the value", label=name, header=text, signature=signature,
         components=[(item, value.strip(b'"'), True) for item, value, _ in components], now=1735689600)
    # The time.
    case("as old as the maximum age and the tolerance", now=now + 305)
    case("a second older", "TooOld", now=now + 306)
    case("as far in the future as the tolerance", now=now - 5)
    case("a second further", "TooNew", now=now - 6)
    case("no age and no tolerance", max_age=0, tolerance=0)
    case("no age and no tolerance, a second later", "TooOld", max_age=0, tolerance=0, now=now + 1)
    case("the last second there is", "TooOld", now=2**64 - 1)
    case("the last second there is, and no limit", now=2**64 - 1, max_age=2**64 - 1, tolerance=2**64 - 1)
    own("not expired", None, plain + b";expires=110", now=115)
    own("expired", "Expired", plain + b";expires=110", now=116)
    own("expired before it was created", "Expired", plain + b";expires=90")
    own("no created", "Created", b'sig1=("@method" "@authority");expires=110')
    own("no parameters", "Parameter", b'sig1=("@method" "@authority")')
    own("the largest time", None, b'sig1=("@method" "@authority");created=999999999999999', now=MAX_TIME)
    own("a time of 16 digits", "Parameter", b'sig1=("@method" "@authority");created=1000000000000000', now=10**15)
    own("the second 0", None, b'sig1=("@method" "@authority");created=0', now=0)
    # Something is altered.
    case("another key", "Signature", key=public_key(bytes(32)))
    case("a key that is no point", "Signature", key=b"\x02" + bytes(31))
    case("the neutral point as the key", "Key", key=b"\x01" + bytes(31))
    case("a key of order 4", "Key", key=bytes(32))
    for at, value in enumerate((b"Tue, 20 Apr 2021 02:07:56 GMT", b"GET", b"/Foo", b"example.org", b"text/json", b"")):
        case(f"component {at + 1} has another value", "Signature",
             components=parts[:at] + [(parts[at][0], value, True)] + parts[at + 1:])
    case("another created", "Signature", header=header.replace(b"473;", b"474;"))
    case("another keyid", "Signature", header=header.replace(b"test-key", b"best-key"))
    case("another order of components", "Signature", header=header.replace(b'"date" "@method"', b'"@method" "date"'))
    case("one component less", "Signature", header=header.replace(b'"date" ', b""))
    case("a space after the value", "Signature", components=parts[:1] + [(b'"@method"', b"POST ", True)] + parts[2:])
    # Values that could forge a line.
    for name, value in (
            ("a line feed", b'GET\n"@authority": example.com'), ("a line feed at the end", b"GET\n"), ("a carriage return", b"GET\r"),
            ("a zero byte", b"G\0T"), ("a byte above ASCII", b"G\xc3\x89T"), ("the byte 127", b"GET\x7f"), ("an escape", b"\x1b[0m")):
        own(f"a value with {name}", "Components", plain, [(b'"@method"', value, True), two[1]])
    own("a value with a tab", None, plain, [(b'"@method"', b"G\tT", True), two[1]])
    own("a value that looks like a line", None, plain, [(b'"@method"', b'GET "@authority": example.org', True), two[1]])
    own("no value", None, plain, [(b'"@method"', b"", True), two[1]])
    forged = [(b'"@method"', b'GET\n"@authority": example.com', True), (b'"@authority"', b"evil.example", True)]
    one_line = b'sig1=("@method");created=100'
    case("a signature over two lines, shown as one component", "Components", label=b"sig1", header=one_line,
         signature=signed(one_line, forged), components=forged, now=100)
    # What is covered.
    own("one is not covered and not required", None, b'sig1=("@method");created=100', [two[0], (b'"@authority"', b"evil.example", False)])
    own("one is required and not covered", "Uncovered", b'sig1=("@method");created=100')
    own("one is covered and not given", "Unknown", plain, two[:1])
    own("one is covered twice", "Repeated", b'sig1=("@method" "@method");created=100')
    own("nothing is covered", "Unknown", b"sig1=();created=100")
    own("nothing is given", "Unknown", plain, [])
    own("none is required", None, plain, [(name, value, False) for name, value, _ in two])
    own("the same component twice in the list of the caller", "Components", plain, [two[0], two[0], two[1]])
    # Identifiers.
    for name, text, outcome in (
            ("a field", b'"content-digest"', None), ("a field and sf", b'"x";sf', None), ("bs", b'"x";bs', None),
            ("tr", b'"x";tr', None), ("req", b'"@method";req', None), ("key", b'"signature-agent";key="sig1"', None),
            ("a key with separators", b'"x";key="a b,c;d)=("', None), ("an empty key", b'"x";key=""', None),
            ("name", b'"@query-param";name="Pet"', None), ("every kind of byte in a name", b"\"x!#$%&'*+-.^_`|~09z\"", None),
            ("a query parameter without a name", b'"@query-param"', "Components"),
            ("req for a query parameter", b'"@query-param";req', "Components"),
            ("a name for a field", b'"x";name="a"', "Components"), ("a key for a derived component", b'"@method";key="a"', "Components"),
            ("sf for a derived component", b'"@method";sf', "Components"),
            ("two parameters", b'"x";req;sf', "Components"), ("another parameter", b'"x";other', "Components"),
            ("a value for a flag", b'"x";sf=?1', "Components"), ("a key without quotes", b'"x";key=a', "Components"),
            ("nothing after the semicolon", b'"x";', "Components"), ("a capital letter", b'"Date"', "Components"),
            ("no quotes", b"date", "Components"), ("an empty name", b'""', "Components"), ("only an at sign", b'"@"', "Components"),
            ("a digit in a derived component", b'"@a1"', "Components"), ("a space in a name", b'"a b"', "Components"),
            ("a colon in a name", b'"a: b"', "Components"), ("a line feed in a name", b'"a\nb"', "Components"),
            ("the last line itself", b'"@signature-params"', "Components"),
            ("the last line itself with a parameter", b'"@signature-params";req', "Components"), ("nothing", b"", "Components")):
        components = [(text, b"1", True)]
        head = b"sig1=(" + (text if b"\n" not in text else b'"ab"') + b");created=100"
        own(f"identifier: {name}", outcome, head, components)
    own("identifier: another spelling than in the list", "Unknown", b'sig1=("x";sf);created=100', [(b'"x"', b"1", True)])
    # Parameters.
    everything = plain + b';expires=200;nonce="n/+=";alg="ed25519";keyid="k";tag="web-bot-auth"'
    own("all six parameters", None, everything)
    own("another order of the parameters", None, b'sig1=("@method" "@authority");tag="t";keyid="";created=100')
    for name, text, outcome in (
            ("another alg", b';alg="hmac-sha256"', "Algorithm"), ("alg in capitals", b';alg="Ed25519"', "Algorithm"), ("an empty alg", b';alg=""', "Algorithm"),
            ("alg without quotes", b";alg=ed25519", "Parameter"), ("created twice", b";created=100", "Parameter"),
            ("two tags", b';tag="a";tag="b"', "Parameter"), ("an unknown one", b";x=1", "Parameter"),
            ("a name in capitals", b';Tag="a"', "Parameter"), ("no name", b";", "Parameter"), ("no value", b";tag", "Parameter"),
            ("an empty value", b";tag=", "Parameter"), ("no quote at the end", b';tag="a', "Parameter"),
            ("one quote", b';tag="', "Parameter"), ("a space in front", b' ;tag="a"', "Parameter"),
            ("a space after the semicolon", b'; tag="a"', "Parameter"), ("a space at the end", b" ", "Parameter"),
            ("a minus", b";expires=-1", "Parameter"), ("a fraction", b";expires=200.5", "Parameter"), ("a zero in front", b";expires=0200", "Parameter"),
            ("a time in quotes", b';expires="200"', "Parameter"), ("no digits", b";expires=", "Parameter"),
            ("an escape", b';tag="a\\"b"', "Header"), ("a tab", b';tag="a\tb"', "Header"), ("a line feed", b';tag="a\nb"', "Header"),
            ("separators in a string", b';tag="a,sig1=(b);created=1"', None)):
        own(f"parameter: {name}", outcome, plain + text)
    # The form of Signature-Input.
    for name, text, outcome in (
            ("no header", b"", "Missing"), ("another label", b"sig2" + plain[4:], "Missing"), ("a longer label", b"sig11" + plain[4:], "Missing"),
            ("only the label", b"sig1", "Missing"), ("no list", b"sig1=1;created=100", "Malformed"), ("nothing", b"sig1=", "Malformed"),
            ("no end of the list", b'sig1=("@method" "@authority";created=100', "Malformed"),
            ("something behind the list", b'sig1=("@method" "@authority")x;created=100', "Malformed"),
            ("two spaces between items", b'sig1=("@method"  "@authority");created=100', "Unknown"),
            ("a space before the first item", b'sig1=( "@method" "@authority");created=100', "Unknown"),
            ("a tab between items", b'sig1=("@method"\t"@authority");created=100', "Header")):
        case(f"form: {name}", outcome, label=b"sig1", header=text, signature=good.replace(b"sig-b26", b"sig1"), components=two, now=100)
    right = signed(plain, two)
    other = b'sig2=("@path");created=1;keyid="a,b"'
    for name, inputs, signatures, outcome in (
            ("after another member", other + b", " + plain, b"sig2=:AAAA:, " + right, None),
            ("before another member", plain + b"," + other, right + b",sig2=:AAAA:", None),
            ("the label twice", plain + b", " + plain, right, "Missing"),
            ("the label twice, the second time alone", plain + b", sig1", right, "Missing"),
            ("the signature twice", plain, right + b", " + right, "Encoding"),
            ("a space before the comma", plain + b" , " + other, right, "Parameter"),
            ("the label in a string of another member", b'sig2=();tag="sig1=(1)", ' + plain, right, None)):
        case(f"headers: {name}", outcome, label=b"sig1", header=inputs, signature=signatures, components=two, now=100)
    for name, text in (("an empty one", b""), ("a capital letter", b"Sig1"), ("a digit first", b"1sig"), ("an equals sign", b"sig1=")):
        case(f"label: {name}", "Label", label=text)
    text = b'*a-0_.*=("@method");created=100'
    case("label: every kind of byte", label=b"*a-0_.*", header=text, signature=signed(text, two, b"*a-0_.*"),
         components=two[:1], now=100)
    # The header Signature.
    raw = base64.b64decode(good[9:-1])
    scalar = int.from_bytes(raw[32:], "little")
    for name, text, outcome in (
            ("no header", b"", "Encoding"), ("another label", b"sig1" + good[7:], "Encoding"), ("no colons", good.replace(b":", b""), "Encoding"),
            ("63 bytes", write_signature(label, raw[:63]), "Encoding"), ("65 bytes", write_signature(label, raw + b"\0"), "Encoding"),
            ("no padding", good.replace(b"==:", b":"), "Encoding"), ("a letter of base64url", good.replace(b":w", b":-"), "Encoding"),
            ("bits after the last byte", good.replace(b"w==", b"x=="), "Encoding"), ("a parameter", good + b";a=1", "Encoding"),
            ("a space at the end", good + b" ", "Encoding"), ("a line feed at the end", good + b"\n", "Encoding"),
            ("another first byte", write_signature(label, bytes([raw[0] ^ 1]) + raw[1:]), "Signature"),
            ("another last byte", write_signature(label, raw[:63] + bytes([raw[63] ^ 1])), "Signature"),
            ("s and the order of the group", write_signature(label, raw[:32] + (scalar + L).to_bytes(32, "little")), "Signature"),
            ("only zeros", write_signature(label, bytes(64)), "Signature")):
        case(f"signature: {name}", outcome, signature=text)
    # Room.
    size = len(signature_base([name for name, *_ in parts], parts, header[8:]))
    case("a buffer that is just long enough", work=size)
    case("a buffer that is one byte too short", "Room", work=size - 1)
    case("no buffer", "Room", work=0)
    case("one mark too few", "Room", places=5)
    case("one mark too many", "Room", places=7)
    # Altered bytes. The model says what has to come out.
    source = random.Random(9421)
    for number in range(40):
        text, signature, components = bytearray(everything), signed(everything, two), list(two)
        if number % 4 < 3:
            at = source.randrange(len(text))
            if number % 4 == 0:
                text[at] = source.choice(b'"(),;= :az09\\@-')
            elif number % 4 == 1:
                del text[at]
            else:
                text.insert(at, source.choice(b'"(),;= :az09\\@-'))
        else:
            raw_signature = bytearray(signature)
            raw_signature[source.randrange(len(signature))] = source.choice(b"=:AZaz09+/, ")
            signature = bytes(raw_signature)
        case(f"altered headers {number + 1}", ..., label=b"sig1", header=bytes(text), signature=signature, components=components, now=100)
    return rows


def sign_cases():
    label, header, good, parts = published(0)
    plain = (1618884473, None, None, b"test-key-ed25519", None)
    size = len(signature_base([name for name, *_ in parts], parts, header[8:]))
    agent = [(b'"@authority"', b"example.com", True), (b'"signature-agent";key="sig1"', b'"https://bot.example"', False)]
    rows = []

    def case(name, outcome=None, seed=SEED, label=label, components=parts, parameters=plain, work=ROOM, input_room=ROOM,
             signature_room=ROOM):
        rows.append((name, (seed, label, components, parameters, work, input_room, signature_room), outcome))

    case("the published example")
    case("buffers that are just long enough", work=size, input_room=len(header), signature_room=len(good))
    case("a work buffer that is too short", "Room", work=size - 1)
    case("no room for Signature-Input", "Room", input_room=len(header) - 1)
    case("no room for Signature", "Room", signature_room=len(good) - 1)
    case("no room at all", "Room", work=0, input_room=0, signature_room=0)
    case("a web bot with all parameters", label=b"sig1", components=agent,
         parameters=(1735689600, 1735689660, b"bm9uY2U=", b"poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U", b"web-bot-auth"))
    case("another key", seed=bytes(range(32)))
    for time in (0, 9, 10, 99, 100, 10**14, MAX_TIME):
        case(f"created at {time}", label=b"*", components=parts[:1], parameters=(time, time, None, None, None))
    case("empty strings", parameters=(1, None, b"", b"", b""))
    case("a time of 16 digits", "Parameter", parameters=(10**15, None, None, None, None))
    case("the same for expires", "Parameter", parameters=(1, 2**64 - 1, None, None, None))
    case("expires before created", "Expired", parameters=(10, 9, None, None, None))
    for at, name in ((2, "nonce"), (3, "keyid"), (4, "tag")):
        for what, text in (("a quote", b'a";tag="b'), ("a backslash", b"\\"), ("a line feed", b"a\nb"), ("a byte above ASCII", b"\x80")):
            case(f"{what} in {name}", "Parameter", parameters=tuple(text if place == at else item for place, item in enumerate(plain)))
    case("no component", "Components", components=[])
    case("a component twice", "Components", components=parts + parts[:1])
    case("a line feed in a value", "Components", components=[(b'"@method"', b'GET\n"@path": /', True)])
    case("an identifier without quotes", "Components", components=[(b"date", b"1", True)])
    case("no label", "Label", label=b"")
    case("a label that ends its key", "Label", label=b"a=1,b")
    return rows


def read_cases():
    label, header, _, _ = published(1)
    rows = [("the published example 1 for web bots", label, header), ("another label", b"sig2", header), ("no label", b"", header)]
    rows += [("no created", b"a", b"a=()"), ("only created, and no component", b"a", b"a=();created=7"), ("an unknown parameter", b"a", b"a=();created=7;b=1")]
    return [(name, (key, text)) for name, key, text in rows]


def label_cases():
    text = published(1)[1] + b', sig2=("x";key="a,b=");created=1,  c'
    return [(f"place {place}", (text, place)) for place in range(4)] + [("no header", (b"", 0)), ("no header, place 1", (b"", 1))]


def label_at(header, place):
    parts = cut(header, b",")
    return re.match(rb" *([a-z0-9_.*-]*)", parts[place]).group(1) if place < len(parts) else None


# ---- The Rattle text

def literal(data):
    out = []
    for byte in data:
        if byte in (0x22, 0x5C):
            out.append("\\" + chr(byte))
        elif 32 <= byte < 127:
            out.append(chr(byte))
        else:
            out.append({9: "\\t", 10: "\\n", 13: "\\r"}.get(byte, f"\\x{byte:02x}"))
    return 'b"' + "".join(out) + '"'


def option(item):
    if item is None:
        return "None"
    return f"Some({literal(item) if isinstance(item, bytes) else item})"


def text_of(item):
    if isinstance(item, bytes):
        return literal(item)
    if isinstance(item, list):
        return "&[" + ", ".join(
            f"Component {{ identifier: {literal(name)}, value: {literal(value)}, required: {str(required).lower()} }}"
            for name, value, required in item) + "]"
    if isinstance(item, tuple):
        created, expires, nonce, keyid, tag = item
        return (f"Parameters {{ created: {created}, expires: {option(expires)}, nonce: {option(nonce)}, "
                f"keyid: {option(keyid)}, tag: {option(tag)} }}")
    return str(item)


def fixed(data):
    """An array of 32 bytes."""
    return "&[" + ", ".join(str(byte) for byte in data) + "]"


def cases():
    lines = ["//! Generated by httpsig/tests/reference.py. The secret key here is published: never use it.", "",
             "use super::{checks_label, checks_read, checks_sign, checks_verify};",
             "use stack_httpsig::{Component, Parameters, Refusal};", ""]
    index = 1  # 1 is a case in main.rt
    groups = []

    def group(name, rows, call):
        """Write functions with at most 20 cases each."""
        nonlocal index, lines
        for start in range(0, len(rows), 20):
            function = f"{name}_{start // 20 + 1}"
            groups.append(function)
            lines += [f"fn {function}() -> u8 {{"]
            for title, arguments, *expected in rows[start:start + 20]:
                index += 1
                check, values = call(title, arguments, *expected)
                lines += [f"    // {title[0].upper() + title[1:]}.", f"    if !{check}("]
                lines += [f"        {value}," for value in values]
                lines += [f"    ) {{ return {index}; }}"]
            lines += ["    0", "}", ""]

    def compare(title, result, outcome):
        if outcome is not ... and (result if isinstance(result, str) else None) != outcome:
            raise ValueError(f"{title}: the model says {result}.")

    def verify_call(title, row, outcome):
        result = verify(**row)
        compare(title, result, outcome)
        values = [fixed(row["key"])] + [text_of(row[name]) for name in (
            "label", "header", "signature", "components", "now", "max_age", "tolerance", "work")]
        if isinstance(result, str):
            return "checks_verify", values + [f"Err(Refusal::{result})", "&[" + ", ".join(["false"] * row["places"]) + "]"]
        return "checks_verify", values + [f"Ok({text_of(result[0])})", "&[" + ", ".join(str(mark).lower() for mark in result[1]) + "]"]

    def sign_call(title, row, outcome):
        result = sign(*row)
        compare(title, result, outcome)
        if not isinstance(result, str):
            again = verify(public_key(row[0]), row[1], *result, row[2], row[3][0], 0, 0, ROOM, len(row[2]))
            if isinstance(again, str):
                raise ValueError(f"{title}: the model refuses its own signature as {again}.")
        seed, label, components, parameters, *rooms = row
        shown = f"Err(Refusal::{result})" if isinstance(result, str) else f"Ok(({literal(result[0])}, {literal(result[1])}))"
        return "checks_sign", [fixed(seed), literal(label), text_of(components), "&" + text_of(parameters), *map(str, rooms), shown]

    def read_call(_, row):
        result = read(*row)
        return "checks_read", [*map(literal, row), f"Err(Refusal::{result})" if isinstance(result, str) else f"Ok({text_of(result[2])})"]

    def label_call(_, row):
        return "checks_label", [literal(row[0]), str(row[1]), option(label_at(*row))]

    group("verify", verify_cases(), verify_call)
    group("sign", sign_cases(), sign_call)
    group("read", read_cases(), read_call)
    group("label", label_cases(), label_call)
    if index > 254:
        raise ValueError("Too many cases for an exit code.")
    lines += ["pub(super) fn run() -> u8 {"]
    for name in groups:
        lines += [f"    let failed = {name}();", "    if failed != 0 {", "        return failed;", "    }"]
    return "\n".join([*lines, "    0", "}", ""]), index - 1


def wrapped(data):
    """A list of bytes as AnTT text, in lines."""
    items, rows = [f"{byte} ∷" for byte in data] + ["[]"], ["   "]
    for item in items:
        if len(rows[-1]) + len(item) > 110:
            rows.append("   ")
        rows[-1] += " " + item
    return "\n".join(rows)[4:]


def examples():
    label, header, _, parts = published(0)
    base = signature_base([name for name, *_ in parts], parts, header[8:])
    lines = [
        "-- Generated by httpsig/tests/reference.py. The definitions at work on the example in RFC 9421, appendix B.2.6.",
        "-- The checker computes both sides.", "",
        "from Rattle.stack_httpsig.specs.Defs use base_of, input_text",
        "from Rattle.stack_httpsig.types use Component, Parameters",
        "from RattleGenerated.Prelude use List, None, Some, [], refl, true, ℕ, ◌∷◌, ◌≡◌",
        "from RattleOwnership.References use RefValue", "",
        "ref : List ℕ → RefValue (List ℕ)", "ref text = record { now = text }", ""]
    names = []
    for number, (name, value, _) in enumerate(parts, 1):
        lines += [f"-- {name.decode()}: {value.decode()}", f"abbrev part-{number} : Component", f"part-{number} = record {{",
                  f"  identifier = record {{ now =\n    {wrapped(name)} }};",
                  f"  value = record {{ now =\n    {wrapped(value)} }};", "  required = true;", "}", ""]
        names.append(f"part-{number}")
    lines += ["abbrev parts : List Component", "parts = " + " ∷ ".join(names) + " ∷ []", "",
              "-- sig-b26", "abbrev label : List ℕ", "label =", "    " + wrapped(label), "",
              "-- The published header Signature-Input.", "abbrev header : List ℕ", "header =", "    " + wrapped(header), "",
              "abbrev parameters : Parameters", "parameters = record {", "  created = 1618884473;", "  expires = None;",
              "  nonce = None;", f"  keyid = Some (record {{ now =\n    {wrapped(b'test-key-ed25519')} }});", "  tag = None;", "}", "",
              "-- The published signature base.", "pub base-example :", "  base_of label header parts ≡ (", "    " + wrapped(base) + ")",
              "base-example = refl", "",
              "-- `sign` writes that header.", "pub input-example : input_text label parts parameters ≡ header", "input-example = refl"]
    text = "\n".join(lines) + "\n"
    return text.replace("ref : List ℕ → RefValue (List ℕ)\nref text = record { now = text }\n\n", "").replace(
        "from RattleOwnership.References use RefValue\n", "")


def check_model():
    if public_key(SEED) != PUBLIC:
        raise ValueError("The published key does not fit its secret key.")
    for number, item in enumerate(VECTORS["signed"]):
        label, header, good, parts = published(number)
        value, items, _ = read(label, header)
        if write_signature(label, ed25519_sign(SEED, signature_base(items, parts, value))) != good:
            raise ValueError(f"{item['name']}: the model makes another signature.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", choices=("cases", "examples"), help="print the Rattle test cases or lemmas/Examples.antt")
    options = cli.parse_args()
    check_model()
    text, count = cases()
    if options.emit:
        print(text if options.emit == "cases" else examples(), end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale httpsig cases. Review the output of --emit cases")
    if (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8") != examples():
        cli.error("stale httpsig examples. Review the output of --emit examples")
    print(f"Checked 3 published signatures and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
