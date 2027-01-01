"""Check Web Bot Auth against a model of our own and generate the Rattle cases.

The model shares nothing with the library, nor with the models of stack_httpsig and stack_jwk. It cuts headers and
addresses with regular expressions, reads key sets with json, and has its own Ed25519 in extended coordinates. It needs
no other package and no network.

For a request that is refused, the model gives the set of all reasons that are true at the first stage that fails. Each
case that is written out names the outcome that we expect by hand, and the model has to agree.

vectors.json holds the draft's examples, and VECTORS.txt says where they come from. All other signatures are made here
with two keys that everybody knows.
"""

import argparse
import base64
import hashlib
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
VECTORS = json.loads((HERE / "vectors.json").read_text(encoding="utf-8"))
HIGHEST = 10**15 - 1


# ---- Ed25519, RFC 8032, section 5.1, with the coordinates X, Y, Z and T

P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
ORDER = 2**252 + 27742317777372353535851937790883648493


def plus(p, q):
    a, b = (p[1] - p[0]) * (q[1] - q[0]) % P, (p[1] + p[0]) * (q[1] + q[0]) % P
    c, d = 2 * p[3] * q[3] * D % P, 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def times(n, p):
    out = (0, 1, 1, 0)
    while n:
        if n & 1:
            out = plus(out, p)
        p, n = plus(p, p), n >> 1
    return out


def equal(p, q):
    return (p[0] * q[2] - q[0] * p[2]) % P == 0 and (p[1] * q[2] - q[1] * p[2]) % P == 0


def find_x(y, sign):
    if y >= P:
        return None
    square = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if (x * x - square) % P or (x == 0 and sign):
        return None
    return P - x if x % 2 != sign else x


def point(data):
    number = int.from_bytes(data, "little")
    y, sign = number % 2**255, number >> 255
    x = find_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


BASE = point(((4 * pow(5, P - 2, P)) % P).to_bytes(32, "little"))


def press(p):
    inverse = pow(p[2], P - 2, P)
    return (p[1] * inverse % P | (p[0] * inverse % P % 2) << 255).to_bytes(32, "little")


def hashed(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little")


def halves(seed):
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] = h[31] & 63 | 64
    return int.from_bytes(h[:32], "little"), bytes(h[32:])


def public_of(seed):
    return press(times(halves(seed)[0], BASE))


def sign(seed, message):
    a, prefix = halves(seed)
    r = hashed(prefix + message) % ORDER
    front = press(times(r, BASE))
    s = (r + hashed(front + public_of(seed) + message) * a) % ORDER
    return front + s.to_bytes(32, "little")


def signed_by(public, message, signature):
    a, r, s = point(public), point(signature[:32]), int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= ORDER:
        return False
    k = hashed(signature[:32] + public + message)
    return equal(times(8 * s, BASE), plus(times(8, r), times(8 * k, a)))


def weak(public):
    a = point(public)
    return a is not None and equal(times(8, a), (0, 1, 1, 0))


# ---- Keys

def url64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def thumbprint(public):
    return url64(hashlib.sha256(b'{"crv":"Ed25519","kty":"OKP","x":"' + url64(public) + b'"}').digest())


class Pairs(list):
    """The members of a JSON object, with those that occur twice."""

    def all(self, name):
        return [value for key, value in self if key == name]


def usable(element):
    """The public key in an element of a key set, or None."""
    if not isinstance(element, Pairs):
        return None
    if element.all("kty") != ["OKP"] or element.all("crv") != ["Ed25519"] or element.all("d"):
        return None
    if element.all("use") not in ([], ["sig"]) or element.all("alg") not in ([], ["EdDSA"], ["Ed25519"]):
        return None
    operations = element.all("key_ops")
    if operations and not (len(operations) == 1 and type(operations[0]) is list and "verify" in operations[0]):
        return None
    x = element.all("x")
    if len(x) != 1 or not isinstance(x[0], str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", x[0], re.ASCII):
        return None
    data = base64.urlsafe_b64decode(x[0] + "=")
    return data if url64(data).decode() == x[0] else None


def key_in(keys, keyid):
    """The key with this thumbprint, or the reason why there is none."""
    try:
        whole = json.loads(keys.decode("utf-8"), object_pairs_hook=Pairs)
    except ValueError:
        return "Malformed"
    if not isinstance(whole, Pairs) or len(whole.all("keys")) != 1:
        return "Malformed"
    elements = whole.all("keys")[0]
    if type(elements) is not list:
        return "Malformed"
    found = [key for key in map(usable, elements) if key is not None and thumbprint(key) == keyid]
    return found[0] if found else "NoKey"


# ---- The address

HOST = r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*(?::(?!443(?![0-9]))[1-9][0-9]{0,4})?"
PCHAR = r"[A-Za-z0-9._~!$&'()*+,;=:@-]"
ADDRESS = re.compile(rf"https://({HOST})((?:/{PCHAR}*)*)", re.ASCII)


def split_address(text):
    """The host and what follows it, or None for an address that is refused."""
    found = ADDRESS.fullmatch(text.decode("latin-1"))
    if not found or {".", ".."} & set(found[2].split("/")):
        return None
    if int(found[1].partition(":")[2] or 0) > 65535:
        return None
    return found[1].encode(), found[2].encode()


def normal(text):
    """The normal form of RFC 3986, sections 6.2.2 and 6.2.3, for an address of https. Used to check `split_address`."""
    scheme, rest = text.split("://", 1)
    cut = re.match(r"([^/?#]*)([^?#]*)(.*)", rest, re.S)
    user, at, host = cut[1].rpartition("@")
    host = re.sub(r":(?:443)?$", "", host.lower())

    def escape(found):
        char = chr(int(found[1], 16))
        return char if re.fullmatch(r"[A-Za-z0-9._~-]", char) else "%" + found[1].upper()

    source, out = re.sub("%([0-9A-Fa-f]{2})", escape, cut[2]), []
    parts = source.split("/")
    for place, part in enumerate(parts):
        if part == "..":
            if len(out) > 1:
                out.pop()
        elif part != ".":
            out.append(part)
        if part in (".", "..") and place == len(parts) - 1:
            out.append("")
    return f"{scheme.lower()}://{user}{at}{host}{'/'.join(out) or '/'}{cut[3]}"


# ---- Headers

PIECE = re.compile(r'(?:[^",]|"[^"]*(?:"|\Z))*', re.S)


def cut(text, separator):
    """The parts between separators that are not in quotes."""
    parts, place = [], 0
    pattern = re.compile(PIECE.pattern.replace(",", re.escape(separator)), re.S)
    while True:
        found = pattern.match(text, place)
        parts.append(found[0])
        place = found.end() + 1
        if place > len(text):
            return parts


def member(label, header):
    """The value of the one member with this label, or None."""
    text = header.decode("latin-1")
    found = [re.match(r" *([a-z0-9_.*-]*)(.*)", part, re.S) for part in cut(text, ",")]
    found = [one[2] for one in found if one[1] == label.decode("latin-1")]
    return found[0][1:] if len(found) == 1 and found[0].startswith("=") else None


def printable(header):
    return re.fullmatch(rb"[ -\[\]-~]*", header) is not None


STRING = r'"([ !#-\[\]-~]*)"'
TIME = r"(0|[1-9][0-9]{0,14})"


def read_input(label, header):
    """The items, the parameters and the value of the member; or the set of reasons."""
    if not re.fullmatch(rb"[a-z*][a-z0-9_.*-]*", label):
        return {"Label"}
    if not printable(header):
        return {"Header"}
    value = member(label, header)
    if value is None:
        return {"Missing"}
    found = re.match(r'\(((?:[^")]|"[^"]*")*)\)(;.*|)\Z', value, re.S)
    if not found:
        return {"Malformed"}
    said, wrong = {}, False
    for part in cut(found[2][1:], ";"):
        one = re.match(r"([a-z0-9_.*-]*)(.*)", part, re.S)
        kind = {"created": TIME, "expires": TIME, "nonce": STRING, "alg": STRING, "keyid": STRING, "tag": STRING}.get(one[1])
        good = re.fullmatch("=" + kind, one[2]) if kind else None
        if not good or one[1] in said:
            wrong = True
        else:
            said[one[1]] = int(good[1]) if kind is TIME else good[1].encode()
    if wrong:
        return {"Parameter"}
    faults = {"Created"} if "created" not in said else set()
    if said.get("alg", b"ed25519") != b"ed25519":
        faults.add("Algorithm")
    return faults or (cut(found[1], " "), said, value)


WELL_KNOWN = b"/.well-known/http-message-signatures-directory"
ALL = ("Single", "Origin", "Direct")
OLD_NAME = b'"signature-agent"'


def agent_name(label):
    return b'"signature-agent";key="' + label + b'"'


def read_agent(label, agents):
    """The form, the host, the path, the component and its value; or the name of a refusal."""
    if not printable(agents):
        return "Member"
    if agents.startswith(b'"'):
        name, value = OLD_NAME, agents.decode("latin-1")
    else:
        name, value = agent_name(label), member(label, agents)
    if value is None or not re.fullmatch(STRING, value):
        return "Member"
    place = split_address(value[1:-1].encode("latin-1"))
    if place is None:
        return "Address"
    host, tail = place
    only_host = tail in (b"", b"/")
    if name == OLD_NAME:
        return ("Single", host, WELL_KNOWN, name, value) if only_host else "Address"
    return ("Origin", host, WELL_KNOWN, name, value) if only_host else ("Direct", host, tail, name, value)


def claim(forms, label, agents, header):
    """What `claim` gives: the items, the parameters, the value, and what `read_agent` gives; or the set of reasons."""
    found = read_input(label, header)
    if isinstance(found, set):
        return {f"Signature(Why::{why})" for why in found}
    items, said, value = found
    faults = set()
    if said.get("tag") != b"web-bot-auth":
        faults.add("Tag")
    if "expires" not in said:
        faults.add("Expires")
    if "keyid" not in said:
        faults.add("Keyid")
    agent = read_agent(label, agents)
    if isinstance(agent, str):
        faults.add(agent)
    elif agent[0] not in forms:
        faults.add("NotTaken")
    old = printable(agents) and agents.startswith(b'"')
    if (OLD_NAME if old else agent_name(label)).decode("latin-1") not in items:
        faults.add("AgentUncovered")
    if not {'"@authority"', '"@target-uri"'} & set(items):
        faults.add("HostUncovered")
    return faults or (items, said, value, agent)


NAME = r'"(?:@[a-z-]+|[a-z0-9!#$%&\'*+.^_`|~-]+)"'
FIELD = r'"[a-z0-9!#$%&\'*+.^_`|~-]+"'


def identifier(text):
    text = text.decode("latin-1")
    if text.startswith('"@query-param"'):
        return re.fullmatch('"@query-param";name=' + STRING, text) is not None
    if text.startswith('"@signature-params"'):
        return False
    return re.fullmatch(rf"{NAME}(;req)?|{FIELD};(sf|bs|tr|key={STRING})", text) is not None


def check(host, path, keys, forms, label, agents, header, signature, components, now, max_age, tolerance, room, places):
    """What `check` gives: the form, the host, the path and the marks; or the set of reasons."""
    found = claim(forms, label, agents, header)
    if isinstance(found, set):
        return found
    items, said, value, (form, named, place, name_of_agent, mine) = found
    if (named, place) != (host, path):
        return {"Elsewhere"}
    key = key_in(keys, said["keyid"])
    if isinstance(key, str):
        return {key}
    given = {}
    for name, text, _ in reversed(components):
        given[name.decode("latin-1")] = text
    if given.get(name_of_agent.decode("latin-1"), b"") != mine.encode("latin-1"):
        return {"NotGiven"}
    faults = set()
    if places != len(components):
        faults.add("Room")
    text = member(label, signature) if printable(signature) else None
    data = None
    if text and re.fullmatch(r":[A-Za-z0-9+/]{86}==:", text):
        data = base64.b64decode(text[1:-1])
    if data is None or base64.b64encode(data).decode() != text[1:-1]:
        faults.add("Encoding")
    if said["created"] + max_age + tolerance < now:
        faults.add("TooOld")
    if said["created"] > now + tolerance:
        faults.add("TooNew")
    if said["expires"] + tolerance < now:
        faults.add("Expired")
    names = [name for name, _, _ in components]
    if len(set(names)) != len(names) or not all(map(identifier, names)) or any(
            re.fullmatch(rb"[\t -~]*", text) is None for _, text, _ in components):
        faults.add("Components")
    if len(set(items)) != len(items):
        faults.add("Repeated")
    if any(name.decode("latin-1") not in items for name, _, needed in components if needed):
        faults.add("Uncovered")
    if weak(key):
        faults.add("Key")
    if any(item not in given for item in items):
        faults.add("Unknown")
    else:
        base = b"".join(item.encode("latin-1") + b": " + given[item] + b"\n" for item in items)
        base += b'"@signature-params": ' + value.encode("latin-1")
        if room < len(base):
            faults.add("Room")
        if data and not signed_by(key, base, data):
            faults.add("Signature")
    if faults:
        return {f"Signature(Why::{why})" for why in faults}
    return form, host, path, [name.decode("latin-1") in items for name in names]


# ---- Requests of our own

ONE = base64.urlsafe_b64decode(VECTORS["secret_key_d"] + "=")
TWO = bytes(range(32))
NOW = 1_800_000_000
HOME = b"https://bot.example/keys.json"
OLD_HOME, OLD_OTHER = b"https://bot.example", b"https://famous.example"
OTHER = b"https://famous.example/keys.json"
ROOM = 1024


def jwk(public, **more):
    return {"kty": "OKP", "crv": "Ed25519", "x": url64(public).decode(), **more}


def jwks(*elements):
    return json.dumps({"keys": list(elements)}, separators=(",", ":")).encode()


KEYS_ONE, KEYS_TWO = jwks(jwk(public_of(ONE))), jwks(jwk(public_of(TWO)))


def quote(text):
    return b'"' + text + b'"'


def write_input(label, items, **said):
    """The header Signature-Input. A parameter that is None is left out."""
    text = label + b"=(" + b" ".join(items) + b")"
    for name, value in said.items():
        if value is not None:
            text += b";" + name.encode() + b"=" + (str(value).encode() if isinstance(value, int) else quote(value))
    return text


def signature_over(seed, header, components):
    """The header Signature for the first member of a header, whatever is wrong with it."""
    label, value = header.split(b"=", 1)
    inside = value[1:value.index(b")")]
    given = {name: text for name, text, _ in reversed(components)}
    base = b"".join(item + b": " + given.get(item, b"") + b"\n" for item in inside.split(b" "))
    return label + b"=:" + base64.b64encode(sign(seed, base + b'"@signature-params": ' + value)) + b":"


def place_of(at):
    """Where the directory of an address is, and something else for one that is refused."""
    found = split_address(at)
    host, tail = found if found else (b"bot.example", b"/keys.json")
    return {"host": host, "path": WELL_KNOWN if tail in (b"", b"/") else tail}


def request(seed=ONE, label=b"sig1", at=HOME, old=False, agents=None, items=None, parts=None, header=None, signature=None,
            **more):
    """The arguments of `check` for a request that `seed` signed, with everything right that is not given here."""
    said = {"created": NOW, "expires": NOW + 60, "keyid": thumbprint(public_of(seed)), "tag": b"web-bot-auth"}
    call = {**place_of(at), "keys": KEYS_ONE, "forms": ALL, "now": NOW, "max_age": 60, "tolerance": 5, "room": ROOM}
    for name, value in more.items():
        (call if name in call else said)[name] = value
    components = parts if parts is not None else [
        (b'"@method"', b"GET", True), (b'"@authority"', b"example.com", True), (b'"@path"', b"/items", True),
        (OLD_NAME if old else agent_name(label), quote(at), True)]
    items = [name for name, _, _ in components] if items is None else items
    header = write_input(label, items, **said) if header is None else header
    if agents is None:
        agents = quote(at) if old else label + b"=" + quote(at)
    call.update(label=label, agents=agents, header=header,
                signature=signature_over(seed, header, components) if signature is None else signature,
                components=components)
    call.setdefault("places", len(components))
    return call


AGENT = agent_name(b"sig1")
HOSTED = [(b'"@authority"', b"example.com", True), (AGENT, quote(HOME), True)]
MORE = [(b'"@method"', b"GET", False), (b'"@authority"', b"example.com", True), (b'"@path"', b"/items", False),
        (AGENT, quote(HOME), True)]


def draft(name, keys="directory"):
    """An example of the draft, as the arguments of `check`."""
    item = VECTORS[name]
    agents = item["signature_agent"].encode()
    old = agents.startswith(b'"')
    value = agents if old else agents.split(b"=", 1)[1]
    return {**place_of(value[1:-1]), "keys": VECTORS[keys].encode(), "forms": ALL, "label": b"sig2",
            "agents": agents, "header": item["signature_input"].encode(),
            "signature": item["signature"].encode(), "now": 1735689600, "max_age": 60, "tolerance": 0, "room": ROOM,
            "components": [(b'"@authority"', item["authority"].encode(), True),
                           (OLD_NAME if old else agent_name(b"sig2"), value, True)],
            "places": 2}


def like_chatgpt(seed=ONE, at=OLD_HOME, path=b"/2/events", **more):
    """A request in the shape of the captures of 2025 from chatgpt.com: the same components and parameters, in the same
    order. The key, the host of the agent and the nonce are ours."""
    parts = [(b'"@authority"', b"api.example.com", True), (b'"@method"', b"GET", True), (b'"@path"', path, True),
             (OLD_NAME, quote(at), True)]
    header = (b'sig1=("@authority" "@method" "@path" "signature-agent");created=%d;keyid="%s";expires=%d;nonce="%s"'
              b';tag="web-bot-auth";alg="ed25519"') % (NOW, more.pop("keyid", thumbprint(public_of(seed))), NOW + 3600,
                                                       url64(bytes(range(64))))
    return request(seed=seed, at=at, old=True, parts=parts, header=header, **more)


def addressed(at):
    return request(at=at)


def check_cases():
    """Title, arguments and the outcome that we expect. None stands for a request that is let in."""
    good = request()
    swapped = dict(good, signature=request(seed=TWO)["signature"])
    thumb = thumbprint(public_of(ONE))
    yield "the draft's example, appendix E.2.1, with the key set of E.2.3", draft("ed25519"), None
    yield "the same with the key set of section 5.5.1, whose kid is no thumbprint", draft("ed25519", "directory_with_dates"), None
    yield "the same in the last second", dict(draft("ed25519"), now=4889289600, max_age=4889289600), None
    yield "the same one second later", dict(draft("ed25519"), now=4889289601, max_age=4889289600), "Signature(Why::Expired)"
    yield "the draft's older form, appendix E.2.2, which is the example of Cloudflare", draft("ed25519_legacy"), None
    yield "the same in the last second", dict(draft("ed25519_legacy"), now=1735693200, max_age=7200), None
    yield "the same one second later", dict(draft("ed25519_legacy"), now=1735693201, max_age=7200), "Signature(Why::Expired)"
    yield "the draft's example with RSA, appendix E.1.1", draft("rsa"), "Signature(Why::Algorithm)"
    yield "a request with everything covered", good, None
    yield "only the host and the agent are covered", request(parts=MORE, items=[b'"@authority"', AGENT]), None
    yield "the target URI in place of the host", request(parts=[
        (b'"@target-uri"', b"https://example.com/items?page=2", True), (AGENT, quote(HOME), True)]), None
    yield "the method is required and not covered", request(items=[b'"@authority"', b'"@path"', AGENT]), "Signature(Why::Uncovered)"

    yield "a bot claims the address of another, whose keys the server has", request(seed=TWO, at=OTHER), "NoKey"
    yield "it uses the keyid of the other", request(seed=TWO, at=OTHER, keyid=thumb), "Signature(Why::Signature)"
    yield "it claims the address, and the server has its own keys", dict(
        request(seed=TWO, at=OTHER, keys=KEYS_TWO), host=b"bot.example"), "Elsewhere"
    yield "its own address is let in", request(seed=TWO, keys=KEYS_TWO), None
    yield "it changes the address after signing", dict(good, agents=b"sig1=" + quote(OTHER), host=b"famous.example",
        components=good["components"][:3] + [(AGENT, quote(OTHER), True)]), "Signature(Why::Signature)"
    yield "the signature covers only the member of another label", request(
        label=b"sig1", agents=b"sig1=" + quote(HOME) + b", sig2=" + quote(HOME),
        parts=HOSTED + [(agent_name(b"sig2"), quote(HOME), False)], items=[b'"@authority"', agent_name(b"sig2")]), "AgentUncovered"
    yield "two bots, and the member of this one counts", request(
        agents=b"sig2=" + quote(OTHER) + b", sig1=" + quote(HOME)), None
    yield "the signature of the other bot under this label", swapped, "Signature(Why::Signature)"
    yield "the list has another value for the agent", dict(
        good, components=good["components"][:3] + [(AGENT, quote(OTHER), True)]), "NotGiven"
    yield "the list has the agent without quotes", dict(
        good, components=good["components"][:3] + [(AGENT, HOME, True)]), "NotGiven"
    yield "the list does not have the agent", dict(good, components=good["components"][:3], places=3), "NotGiven"
    yield "the list has the agent twice, and the first value is right", dict(
        good, components=good["components"] + [(AGENT, quote(OTHER), True)], places=5), "Signature(Why::Components)"

    yield "another tag", request(tag=b"web-bot"), "Tag"
    yield "the tag in capitals", request(tag=b"Web-Bot-Auth"), "Tag"
    yield "the tag of a signed directory", request(tag=b"http-message-signatures-directory"), "Tag"
    yield "no tag", request(tag=None), "Tag"
    yield "no expires", request(expires=None), "Expires"
    yield "no created", request(created=None), "Signature(Why::Created)"
    yield "no keyid", request(keyid=None), "Keyid"
    yield "a keyid that is no thumbprint", request(keyid=b"my-key"), "NoKey"
    yield "the keyid is the public key", request(keyid=url64(public_of(ONE))), "NoKey"
    yield "the thumbprint with padding", request(keyid=thumb + b"="), "NoKey"
    yield "the thumbprint without its last letter", request(keyid=thumb[:-1]), "NoKey"
    yield "an empty keyid", request(keyid=b""), "NoKey"
    yield "created at the edge of max_age", request(created=NOW - 65), None
    yield "created one second earlier", request(created=NOW - 66), "Signature(Why::TooOld)"
    yield "created at the edge of the tolerance", request(created=NOW + 5), None
    yield "created one second later", request(created=NOW + 6), "Signature(Why::TooNew)"
    yield "expired at the edge of the tolerance", request(created=NOW - 50, expires=NOW - 5), None
    yield "expired one second earlier", request(created=NOW - 50, expires=NOW - 6), "Signature(Why::Expired)"

    yield "no host", request(items=[b'"@method"', b'"@path"', AGENT]), "HostUncovered"
    yield "the host of a request that belongs to a response", request(
        parts=[(b'"@authority";req', b"example.com", True), (AGENT, quote(HOME), True)]), "HostUncovered"
    yield "no agent", request(items=[b'"@method"', b'"@authority"', b'"@path"']), "AgentUncovered"
    yield "the whole header Signature-Agent and not the member", request(
        parts=HOSTED + [(b'"signature-agent"', b"sig1=" + quote(HOME), False)],
        items=[b'"@authority"', b'"signature-agent"']), "AgentUncovered"
    yield "nothing is covered", request(items=[]), "AgentUncovered"
    yield "a component that the list does not have", request(
        items=[b'"@authority"', b'"@scheme"', AGENT]), "Signature(Why::Unknown)"
    yield "a component twice", request(items=[b'"@authority"', b'"@authority"', b'"@method"', b'"@path"', AGENT]), "Signature(Why::Repeated)"

    yield "no header Signature-Agent", request(agents=b""), "Member"
    yield "a member with another label", request(agents=b"sig2=" + quote(HOME)), "Member"
    yield "the label twice", request(agents=b"sig1=" + quote(HOME) + b", sig1=" + quote(HOME)), "Member"
    yield "a member with a parameter", request(agents=b"sig1=" + quote(HOME) + b";type=jwks_uri"), "Member"
    yield "a member that is a token", request(agents=b"sig1=bot"), "Member"
    yield "a member without a value", request(agents=b"sig1"), "Member"
    yield "a space after the member", request(agents=b"sig1=" + quote(HOME) + b" , a=1"), "Member"
    yield "a backslash in the header", request(agents=b"sig1=" + quote(HOME) + b', a="\\""'), "Member"
    yield "a tab in the header", request(agents=b"sig1=" + quote(HOME) + b",\ta=1"), "Member"

    for title, at, outcome in ADDRESSES:
        yield title, addressed(at), outcome
    yield from old_cases()

    key = jwk(public_of(ONE))
    yield "a directory that is no JSON", request(keys=b"<html>"), "Malformed"
    yield "a directory that is empty", request(keys=b""), "Malformed"
    yield "a single key in place of a set", request(keys=json.dumps(key).encode()), "Malformed"
    yield "a set whose keys are an object", request(keys=b'{"keys":{}}'), "Malformed"
    yield "a set with keys twice", request(keys=b'{"keys":[],' + KEYS_ONE[1:]), "Malformed"
    yield "a set without keys", request(keys=b'{"keys":[]}'), "NoKey"
    yield "the key after others", request(keys=jwks(7, {"kty": "RSA"}, jwk(public_of(TWO)), key)), None
    yield "the key with a name of its own", request(keys=jwks(dict(key, kid="summer"))), None
    yield "another key with this thumbprint as its kid", request(keys=jwks(jwk(public_of(TWO), kid=thumb.decode()))), "NoKey"
    yield "and the right key after it", request(keys=jwks(jwk(public_of(TWO), kid=thumb.decode()), key)), None
    yield "the key twice", request(keys=jwks(key, key)), None
    yield "a key that is not for signatures", request(keys=jwks(dict(key, use="enc"))), "NoKey"
    yield "and the same key for signatures after it", request(keys=jwks(dict(key, use="enc"), key)), None
    yield "a key with its secret part", request(keys=jwks(dict(key, d=url64(ONE).decode()))), "NoKey"
    zero = bytes([1] + [0] * 31)
    yield "a key for which anybody can sign", request(
        keys=jwks(jwk(zero)), keyid=thumbprint(zero)), "Signature(Why::Key)"

    yield "a changed method", dict(good, components=[(b'"@method"', b"DELETE", True)] + good["components"][1:]), "Signature(Why::Signature)"
    yield "a changed host", dict(good, components=good["components"][:1] + [(b'"@authority"', b"example.org", True)]
                                 + good["components"][2:]), "Signature(Why::Signature)"
    yield "a line feed in a value", dict(good, components=[(b'"@method"', b"GET\n", True)] + good["components"][1:]), "Signature(Why::Components)"
    yield "no header Signature", dict(good, signature=b""), "Signature(Why::Encoding)"
    yield "the signature under another label", dict(good, signature=b"sig2" + good["signature"][4:]), "Signature(Why::Encoding)"
    yield "no header Signature-Input", dict(good, header=b""), "Signature(Why::Missing)"
    yield "a parameter that nobody knows", request(key=b"x"), "Signature(Why::Parameter)"
    yield "a label in capitals", dict(good, label=b"Sig1"), "Signature(Why::Label)"
    yield "a buffer that is too short", dict(good, room=100), "Signature(Why::Room)"
    yield "a place too few for the marks", dict(good, places=3), "Signature(Why::Room)"


def old_cases():
    """One string without a label, and a member that is only a host."""
    good = request(at=OLD_HOME, old=True)
    thumb = thumbprint(public_of(ONE))
    parts = good["components"]
    yield "a request in the shape that chatgpt.com sends", like_chatgpt(), None
    yield "the same with another path", dict(like_chatgpt(), components=like_chatgpt(path=b"/x")["components"]), "Signature(Why::Signature)"
    yield "one string", good, None
    yield "one string with a slash at the end", request(at=OLD_HOME + b"/", old=True), None
    yield "one string with a port", request(at=OLD_HOME + b":8443", old=True), None
    yield "one string with a path", request(at=HOME, old=True), "Address"
    yield "one string with the fixed path", request(at=OLD_HOME + WELL_KNOWN, old=True), "Address"
    yield "one string with two slashes at the end", request(at=OLD_HOME + b"//", old=True), "Address"
    yield "one string with http", request(at=b"http://bot.example", old=True), "Address"
    yield "one string with a query", request(at=OLD_HOME + b"/?a", old=True), "Address"
    yield "one string without quotes", dict(good, agents=OLD_HOME), "Member"
    yield "one string with a parameter", dict(good, agents=good["agents"] + b";a"), "Member"
    yield "a space in front of one string", dict(good, agents=b" " + good["agents"]), "Member"
    yield "two strings", dict(good, agents=good["agents"] + b", " + good["agents"]), "Member"
    yield "one string and a member with the label", dict(good, agents=good["agents"] + b", sig1=" + quote(HOME)), "Member"

    yield "a bot sends the string of another, whose keys the server has", like_chatgpt(seed=TWO, at=OLD_OTHER), "NoKey"
    yield "it uses the keyid of the other with one string", like_chatgpt(seed=TWO, at=OLD_OTHER, keyid=thumb), "Signature(Why::Signature)"
    yield "it sends the string of another, and the server has its own keys", dict(
        like_chatgpt(seed=TWO, at=OLD_OTHER, keys=KEYS_TWO), host=b"bot.example"), "Elsewhere"
    yield "its own string is let in", like_chatgpt(seed=TWO, keys=KEYS_TWO), None
    yield "it changes the string after signing", dict(good, agents=quote(OLD_OTHER), host=b"famous.example", components=parts[:3] + [
        (OLD_NAME, quote(OLD_OTHER), True)]), "Signature(Why::Signature)"
    # Two signatures of one request, and the string of the first is there for both.
    second = request(seed=TWO, label=b"sig2", at=OLD_HOME, old=True)
    both = {"header": good["header"] + b", " + second["header"], "signature": good["signature"] + b", " + second["signature"]}
    yield "two signatures with one string, and the first is from its bot", dict(good, **both), None
    yield "the second covers the same string, and its key is not there", dict(second, **both), "NoKey"
    unnamed = request(seed=TWO, label=b"sig2", at=OLD_HOME, old=True, items=[b'"@method"', b'"@authority"', b'"@path"'])
    yield "a second signature that does not cover the string", dict(unnamed, **{
        name: good[name] + b", " + unnamed[name] for name in ("header", "signature")}), "AgentUncovered"

    yield "one string, and the signature covers a member", dict(good, **{name: request(at=OLD_HOME)[name] for name in (
        "header", "signature", "components")}), "AgentUncovered"
    yield "a member, and the signature covers the whole header", dict(
        good, agents=b"sig1=" + quote(OLD_HOME)), "AgentUncovered"
    yield "one string, and the host of the directory with another path", dict(good, path=b"/"), "Elsewhere"
    yield "a member that is a host, and the directory is not at its root", dict(request(at=OLD_HOME), path=b"/"), "Elsewhere"
    yield "the label g of agent.bot.goog, and a member that is a host", request(label=b"g", at=OLD_HOME), None
    yield "a member that is a host with a slash", request(at=OLD_HOME + b"/"), None
    yield "the address of the fixed path is the same place", request(at=OLD_HOME + WELL_KNOWN), None

    old, origin, direct = good, request(at=OLD_HOME), request()
    yield "only one string is taken", dict(old, forms=("Single",)), None
    yield "one string is not taken", dict(old, forms=("Origin", "Direct")), "NotTaken"
    yield "only a member that is a host is taken", dict(origin, forms=("Origin",)), None
    yield "a member that is a host is not taken", dict(origin, forms=("Single", "Direct")), "NotTaken"
    yield "only the address of a directory is taken", dict(direct, forms=("Direct",)), None
    yield "the address of a directory is not taken", dict(direct, forms=("Single", "Origin")), "NotTaken"
    yield "no form is taken", dict(direct, forms=()), "NotTaken"

    yield "one string and no expires", request(at=OLD_HOME, old=True, expires=None), "Expires"
    yield "one string and a keyid that is no thumbprint", request(at=OLD_HOME, old=True, keyid=b"my-key"), "NoKey"
    yield "one string and no keyid", request(at=OLD_HOME, old=True, keyid=None), "Keyid"
    yield "one string and no tag", request(at=OLD_HOME, old=True, tag=None), "Tag"
    yield "one string and no host", request(at=OLD_HOME, old=True, items=[b'"@method"', b'"@path"', OLD_NAME]), "HostUncovered"


ADDRESSES = [
    ("an address with the path of the well-known directory",
     b"https://bot.example/.well-known/http-message-signatures-directory", None),
    ("an address without a path", b"https://bot.example", None),
    ("an address with a port", b"https://bot.example:8443/keys", None),
    ("the highest port with four equal digits", b"https://bot.example:4430/", None),
    ("a segment of three dots, and an empty one", b"https://bot.example/.../a..b//c.", None),
    ("http", b"http://bot.example/keys.json", "Address"),
    ("key material in the header", b"data:application/json,{}", "Address"),
    ("no scheme", b"bot.example", "Address"),
    ("the scheme in capitals", b"HTTPS://bot.example/", "Address"),
    ("nothing", b"", "Address"),
    ("the scheme alone", b"https://", "Address"),
    ("no host", b"https:///keys.json", "Address"),
    ("capitals in the host", b"https://Bot.example/", "Address"),
    ("a dot after the host", b"https://bot.example./", "Address"),
    ("two dots in the host", b"https://bot..example/", "Address"),
    ("a dot before the host", b"https://.example/", "Address"),
    ("the port that https has anyway", b"https://bot.example:443/", "Address"),
    ("a port with a zero in front", b"https://bot.example:0443/", "Address"),
    ("a colon without a port", b"https://bot.example:/", "Address"),
    ("a port with six digits", b"https://bot.example:123456/", "Address"),
    ("the last port", b"https://bot.example:65535/", None),
    ("one more than the last port", b"https://bot.example:65536/", "Address"),
    ("443 in 16 bits", b"https://bot.example:65979/", "Address"),
    ("two ports", b"https://bot.example:1:2/", "Address"),
    ("a name of a user", b"https://famous.example@bot.example/", "Address"),
    ("an address in brackets", b"https://[::1]/", "Address"),
    ("a query", b"https://bot.example/keys.json?a=1", "Address"),
    ("a query without a path", b"https://bot.example?a", "Address"),
    ("a fragment", b"https://bot.example/#a", "Address"),
    ("a percent sign", b"https://bot.example/%61", "Address"),
    ("a segment of one dot", b"https://bot.example/./keys", "Address"),
    ("one dot at the end", b"https://bot.example/a/.", "Address"),
    ("a segment of two dots", b"https://bot.example/a/../keys", "Address"),
    ("two dots at the end", b"https://bot.example/..", "Address"),
    ("a space", b"https://bot.example/a b", "Address"),
]


# More than one reason is true of these, and the case names the one that the code gives.
SEVERAL = (
    "nothing is covered", "a component that the list does not have", "one string without quotes",
    "a space in front of one string", "a key for which anybody can sign", "a line feed in a value",
)


# ---- Writing

def literal(data):
    out = ""
    for byte in data:
        char = chr(byte)
        out += "\\" + char if char in '"\\' else char if 32 <= byte < 127 else f"\\x{byte:02x}"
    return f'b"{out}"'


def cases():
    lines = ["//! Generated by botauth/tests/reference.py. The secret keys here are known to everybody: never use them.", "",
             "use super::{checks, checks_claim};", "use stack_botauth::{Directory, Form, Forms, Refusal};",
             "use stack_httpsig::{Component, Refusal as Why};", ""]
    rows, functions, claims, count = list(check_cases()), [], 0, 1  # 1 is a case in main.rt
    for start in range(0, len(rows), 12):
        functions.append(f"check_{start // 12 + 1}")
        lines += [f"fn {functions[-1]}() -> u8 {{"]
        for title, row, outcome in rows[start:start + 12]:
            count += 1
            found = check(**row)
            if not (isinstance(found, set) and outcome in found) if outcome else isinstance(found, set):
                raise ValueError(f"{title}: the model says {found}.")
            if outcome and len(found) > 1 and title not in SEVERAL:
                raise ValueError(f"{title}: {found} are all true. Say so in SEVERAL, or change the case.")
            lines += [f"    // {title[0].upper() + title[1:]}.", "    if !checks("]
            taken = ", ".join(f"{name.lower()}: {str(name in row['forms']).lower()}" for name in ALL)
            lines += [f"        Directory {{ host: {literal(row['host'])}, path: {literal(row['path'])}, keys: {literal(row['keys'])} }},"]
            lines += [f"        Forms {{ {taken} }},"]
            lines += [f"        {literal(row[name])}," for name in ("label", "agents", "header", "signature")]
            lines += ["        &["]
            lines += [f"            Component {{ identifier: {literal(name)}, value: {literal(value)}, required: {str(needed).lower()} }},"
                      for name, value, needed in row["components"]]
            lines += ["        ],", f"        {row['now']}, {row['max_age']}, {row['tolerance']}, {row['room']},"]
            if outcome:
                lines += [f"        Err(Refusal::{outcome}), &[{', '.join(['false'] * row['places'])}],"]
            else:
                form, host, path, marks = found
                lines += [f"        Ok((Form::{form}, {literal(host)}, {literal(path)})), &[{', '.join(str(mark).lower() for mark in marks)}],"]
            lines += [f"    ) {{ return {count}; }}"]
            # The claim of the same request.
            seen = claim(row["forms"], row["label"], row["agents"], row["header"])
            if isinstance(seen, set):
                if outcome not in seen:
                    raise ValueError(f"{title}: the claim is refused for {seen}.")
                said = f"Err(Refusal::{outcome})"
            else:
                form, host, path, name, value = seen[3]
                said = (f"Ok((Form::{form}, {literal(host)}, {literal(path)}, {literal(seen[1]['keyid'])}, {literal(name)}, "
                        f"{literal(value.encode())}))")
            claims += 1
            lines += [f"    if !checks_claim(Forms {{ {taken} }}, {literal(row['label'])}, {literal(row['agents'])}, {literal(row['header'])},",
                      f"        {said},", f"    ) {{ return {count}; }}"]
        lines += ["    0", "}", ""]
    if count > 254:
        raise ValueError("Too many cases for an exit code.")
    lines += ["pub(super) fn run() -> u8 {"]
    for name in functions:
        lines += [f"    let failed = {name}();", "    if failed != 0 {", "        return failed;", "    }"]
    reached = {outcome for _, _, outcome in rows}
    for name in ("Tag", "Expires", "Keyid", "Member", "Address", "NotTaken", "AgentUncovered", "HostUncovered", "Elsewhere", "Malformed",
                 "NoKey", "NotGiven"):
        if name not in reached:
            raise ValueError(f"No case for {name}.")
    return "\n".join([*lines, "    0", "}", ""]), count - 1


def check_model():
    key = base64.urlsafe_b64decode(VECTORS["public_key_x"] + "=")
    if public_of(ONE) != key or thumbprint(key).decode() != VECTORS["thumbprint"]:
        raise ValueError("The draft's key does not fit its secret key or its thumbprint.")
    if base64.b64encode(hashlib.sha256(VECTORS["directory"].encode()).digest()).decode() != VECTORS["directory_sha256"]:
        raise ValueError("The draft's directory does not have the digest that is printed.")
    row = draft("ed25519")
    if signature_over(ONE, row["header"], row["components"]) != row["signature"]:
        raise ValueError("The model makes another signature for the draft's example.")
    old = VECTORS["ed25519_legacy"]
    parts = [(b'"@authority"', b"example.com", True), (b'"signature-agent"', old["signature_agent"].encode(), True)]
    if signature_over(ONE, old["signature_input"].encode(), parts) != old["signature"].encode():
        raise ValueError("The model makes another signature for the draft's older form.")
    examples = (HERE.parent / "lemmas/Examples.antt").read_text(encoding="utf-8")
    for item in (row["agents"].decode(), row["header"].decode(), old["signature_agent"], old["signature_input"]):
        if 'bytes "' + item.replace('"', '\\"') + '"\n' not in examples:
            raise ValueError("lemmas/Examples.antt does not have the text " + item)
    for title, at, outcome in ADDRESSES:
        found = split_address(at)
        if found and f"https://{found[0].decode()}{found[1].decode() or '/'}" != normal(at.decode()):
            raise ValueError(f"{title}: accepted, and not in the normal form.")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--emit", action="store_true", help="print the Rattle test cases")
    options = cli.parse_args()
    check_model()
    text, count = cases()
    if options.emit:
        print(text, end="")
        return
    if (HERE / "src/cases.rt").read_text(encoding="utf-8") != text:
        cli.error("stale botauth cases. Review the output of --emit")
    print(f"Checked the draft's examples and {count} generated cases. All are current.")


if __name__ == "__main__":
    main()
