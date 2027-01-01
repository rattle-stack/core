#!/usr/bin/env python3
"""An independent model of stack_cose, which makes the cases in src/cases.rt and checks lemmas/Examples.antt.

The model follows RFC 9052 with plain Python values. It reads CBOR with the model in cbor/tests/reference.py, and it takes
Ed25519 and P-256 from ed25519/tests/reference.py and p256/tests/reference.py. The messages that `sign_es256` has to make
come from the model in p256sign/tests/reference.py, which makes the nonce by RFC 6979. It needs no other package and no
network.

examples.json has the COSE_Sign1 examples of https://github.com/cose-wg/Examples. VECTORS.txt says where they are from.

    python3 -B cose/tests/reference.py            check everything
    python3 -B cose/tests/reference.py --write    write src/cases.rt again
"""
import hashlib
import importlib.util
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REASONS = ['', 'Cbor', 'Tag', 'Structure', 'Header', 'Parameter', 'Twice', 'Algorithm', 'Critical', 'Payload', 'Room',
           'Key', 'Signature']
EDDSA, ES256 = b'\x27', b'\x26'
# RFC 9053 and RFC 9864: the two numbers for each kind of key, as integers.
NUMBERS = {True: (-8, -19), False: (-7, -9)}


def model(name):
    """The model of another library."""
    spec = importlib.util.spec_from_file_location(name + '_model', HERE.parents[1] / name / 'tests/reference.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cbor, ed25519, p256, p256sign = model('cbor'), model('ed25519'), model('p256'), model('p256sign')


class Refused(Exception):
    """The reason is the argument."""


# ---- Making CBOR

def head(major, value):
    return cbor.encode_head(major, value)


def bstr(content):
    return head(2, len(content)) + content


def tstr(content):
    return head(3, len(content.encode())) + content.encode()


def integer(value):
    return head(0, value) if value >= 0 else head(1, -1 - value)


def array(*items):
    return head(4, len(items)) + b''.join(items)


def header(*pairs):
    """A map in the order that is right."""
    return head(5, len(pairs)) + b''.join(key + value for key, value in sorted(pairs))


def label(one):
    return integer(one) if isinstance(one, int) else tstr(one)


NIL = b'\xf6'


def message(protected, unprotected, payload, signature, tagged=True):
    return (b'\xd2' if tagged else b'') + array(
        bstr(protected), unprotected, NIL if payload is None else bstr(payload), bstr(signature))


def to_be_signed(protected, external, payload):
    """RFC 9052 section 4.4."""
    return array(tstr('Signature1'), bstr(protected), bstr(external), bstr(payload))


# ---- The model

def pairs_of(content):
    """The pairs of a protected header, as encoded keys and read values."""
    item = cbor.parse(content or b'\xa0')
    if item is None or item[0] != 'Map':
        raise Refused('Header')
    return item[2], item[3]


def parameter(key, value):
    """Section 3.1 and table 3, for one pair."""
    if key[0] not in ('Unsigned', 'Negative', 'Text'):
        return False
    whole, text = ('Unsigned', 'Negative'), ('Text',)
    allowed = {b'\x01': whole + text, b'\x03': ('Unsigned',) + text, b'\x04': ('Bytes',), b'\x05': ('Bytes',),
               b'\x06': ('Bytes',)}
    return key[3] not in allowed or value[0] in allowed[key[3]]


def headers(signed, other):
    if not all(parameter(key, value) for key, value in signed + other):
        raise Refused('Parameter')
    one, two = ({key[3]: value for key, value in pairs} for pairs in (signed, other))
    if b'\x05' in one | two and b'\x06' in one | two:
        raise Refused('Parameter')
    if set(one) & set(two):
        raise Refused('Twice')
    return one, two


def choose(one, two, ed, understood):
    if b'\x01' not in one or one[b'\x01'][3] not in map(integer, NUMBERS[ed]):
        raise Refused('Algorithm')
    known = {b'\x01', b'\x02'} | {label(name) for name in understood}
    if b'\x02' in two:
        raise Refused('Critical')
    if b'\x02' in one:
        kind, _, parts, _ = one[b'\x02']
        if kind != 'Array' or not 1 <= len(parts) <= 64 or any(part[3] not in one or part[3] not in known for part in parts):
            raise Refused('Critical')


def read(text, tagged):
    """The encoded headers, the payload or None, the signature, and both headers as dictionaries."""
    item = cbor.parse(text)
    if item is None:
        raise Refused('Cbor')
    if (item[0] == 'Tag') != tagged or tagged and item[1] != 18:
        raise Refused('Tag')
    if tagged:
        item = item[2][0]
    if item[0] != 'Array' or [part[0] for part in item[2]] not in (
            ['Bytes', 'Map', 'Bytes', 'Bytes'], ['Bytes', 'Map', 'Null', 'Bytes']):
        raise Refused('Structure')
    protected, unprotected, payload, signature = item[2]
    signed, shown = pairs_of(protected[2])
    one, two = headers(signed, unprotected[2])
    return shown, unprotected[3], None if payload[0] == 'Null' else payload[2], signature[2], one, two


def check(ed, key, text, tagged, detached, external, understood, room):
    """(reason, protected header, payload, what was written to the buffer)."""
    written = b''
    try:
        shown, _, payload, signature, one, two = read(text, tagged)
        choose(one, two, ed, understood)
        if (payload is None) == (detached is None):
            raise Refused('Payload')
        payload = detached if payload is None else payload
        whole = to_be_signed(shown, external, payload)
        if len(whole) > room:
            raise Refused('Room')
        written = whole
        if len(signature) != 64:
            raise Refused('Signature')
        if ed and ed25519.has_small_order(key):
            raise Refused('Key')
        good = ed25519.verify(key, whole, signature) if ed else \
            p256.verify_digest(key, hashlib.sha256(whole).digest(), signature)
        if not good:
            raise Refused('Signature')
    except Refused as why:
        return why.args[0], b'', b'', written
    return '', shown, payload, written


def sign(ed, secret, protected, kid, payload, detached, tagged, external, understood, work, out):
    """(reason, message, what was written to `work`)."""
    written = b''
    try:
        signed, _ = pairs_of(protected)
        other = [] if kid is None else cbor.parse(header((b'\x04', bstr(kid))))[2]
        one, two = headers(signed, other)
        choose(one, two, ed, understood)
        whole = to_be_signed(protected, external, payload)
        unprotected = header() if kid is None else header((b'\x04', bstr(kid)))
        inside = None if detached else payload
        if len(message(protected, unprotected, inside, bytes(64), tagged)) > out or len(whole) > work:
            raise Refused('Room')
        written = whole
        signature = ed25519.sign(secret, whole) if ed else p256sign.sign_digest(secret, hashlib.sha256(whole).digest())
        if signature is None:
            raise Refused('Key')
    except Refused as why:
        return why.args[0], b'', written
    return '', message(protected, unprotected, inside, signature, tagged), whole


# ---- The keys. TEST KEYS: anyone can read these. Never sign anything that matters with them.

SEED = hashlib.sha256(b'RattleStack cose TEST KEY 1, not a secret').digest()
PUBLIC = ed25519.public_key(SEED)
SECRET = p256.number(hashlib.sha256(b'RattleStack cose TEST KEY 2, not a secret').digest()) % p256.N
POINT = p256.pair(*p256.multiply(SECRET, p256.G))


def ecdsa(text):
    """r || s by FIPS 186-5 section 6.4.1. The nonce is from a hash. This is for test keys only."""
    e = p256.number(hashlib.sha256(text).digest())
    k = 1 + p256.number(hashlib.sha512(SECRET.to_bytes(32, 'big') + text).digest()) % (p256.N - 1)
    r = p256.multiply(k, p256.G)[0] % p256.N
    return p256.pair(r, pow(k, -1, p256.N) * (e + r * SECRET) % p256.N)


def made(ed, protected, unprotected=b'\xa0', payload=b'This is the content.', external=b'', tagged=True, detached=False,
         over=None):
    """A message whose signature is right, also if its headers are not. `over` is signed in place of `protected`."""
    whole = to_be_signed(protected if over is None else over, external, payload)
    signature = ed25519.sign(SEED, whole) if ed else ecdsa(whole)
    return message(protected, unprotected, None if detached else payload, signature, tagged)


# ---- The official examples

def official():
    return json.loads((HERE / 'examples.json').read_text(encoding='utf-8'))


def sorted_maps(value):
    """The same message in deterministic CBOR. Only headers that nobody signed may change by this."""
    return cbor.encode(value)


def official_checks():
    """The rows for the examples: each one with the function for its algorithm, and the other function too."""
    rows, accepted, refused, odd = [], [], [], []
    for one in official():
        text, external = bytes.fromhex(one['message']), bytes.fromhex(one['external'])
        name, tagged = one['file'], not one['file'].endswith('sign-pass-03.json')
        ours = (one['algorithm'], one['curve']) in (('EdDSA', 'Ed25519'), ('ES256', 'P-256'))
        for ed in (True, False):
            here = ours and ed == (one['curve'] == 'Ed25519')
            key = bytes.fromhex(one['key']) if here else PUBLIC if ed else POINT
            rows.append((name, ed, key, text, tagged, None, external, ()))
            why = check(*rows[-1][1:], 9999)[0]
            if here:
                (refused if why else accepted).append((name, why, one['fails']))
                if not why and check(*rows[-1][1:], 9999)[3].hex() != one['signed']:
                    raise ValueError(f'{name}: the Sig_structure is another one')
            elif not why:
                raise ValueError(f'{name} passes with the wrong function')
            if here and cbor.parse(text) is None:
                odd.append(name)
                plain = sorted_maps(cbor.loose(text)[0])
                rows.append((name + ', with sorted keys in the unprotected header', ed, key, plain, tagged, None, external, ()))
                if check(*rows[-1][1:], 9999)[0]:
                    raise ValueError(f'{name}: the sorted message is refused')
    return rows, accepted, refused, odd


# ---- Our own cases

def deep(levels):
    """An item with this many arrays around a place in it."""
    return b'\x81' * levels + b'\x00'


def bad_headers(ed):
    """(name, protected header, unprotected header, understood labels): right or wrong, and always with a right signature."""
    a = (b'\x01', EDDSA if ed else ES256)
    other = (b'\x01', ES256 if ed else EDDSA)
    new = (b'\x01', integer(-19 if ed else -9))
    wide = b'\x38' + bytes([7 if ed else 6])

    def crit(*labels):
        return b'\x02', array(*map(label, labels))

    return [
        ('only the algorithm', header(a), header(), ()),
        ('an empty protected header', b'', header(), ()),
        ('an empty protected header, and the algorithm outside', b'', header(a), ()),
        ('an empty map as the protected header, and the algorithm outside', header(), header(a), ()),
        ('the algorithm in both headers', header(a), header(a), ()),
        ('another algorithm outside', header(a), header(other), ()),
        ('the other algorithm', header(other), header(), ()),
        ('the algorithm as a text', header((b'\x01', tstr('EdDSA' if ed else 'ES256'))), header(), ()),
        ('the algorithm as a byte string', header((b'\x01', bstr(EDDSA))), header(), ()),
        ('the number of RFC 9864', header(new), header(), ()),
        ('the number of RFC 9864 and a key id', header(new, (b'\x04', bstr(b'11'))), header(), ()),
        ('the number of RFC 9864 for the other function', header((b'\x01', integer(-9 if ed else -19))), header(), ()),
        ('the number of RFC 9864 only outside', header(), header(new), ()),
        ('the number of RFC 9864 only outside, and an empty protected header', b'', header(new), ()),
        ('the old number inside and the new one outside', header(a), header(new), ()),
        ('the new number inside and the old one outside', header(new), header(a), ()),
        ('both numbers inside', b'\xa2' + b''.join(a + new), header(), ()),
        ('both numbers in an array', header((b'\x01', array(a[1], new[1]))), header(), ()),
        ('the new number with a longer head than needed', header((b'\x01', b'\x38' + (b'\x12' if ed else b'\x08'))), header(), ()),
        *((f'the number {number}', header((b'\x01', integer(number))), header(), ())
          for number in (-18, -20, -10, -6, -35, -36, -51, -52, -53, 18, 19, 9)),
        ('crit with the new number', header(new, crit(1)), header(), ()),
        ('crit with 64 labels', header(a, crit(*[1] * 64)), header(), ()),
        ('crit with 65 labels', header(a, crit(*[1] * 65)), header(), ()),
        ('crit with 65 labels that the caller understands', header(a, crit(*[7] * 65), (label(7), b'\x00')), header(), (7,)),
        ('the algorithm with a longer head than needed', header((b'\x01', wide)), header(), ()),
        ('the label of the algorithm with a longer head than needed', header((b'\x18\x01', a[1])), header(), ()),
        ('the algorithm as a positive number', header((b'\x01', integer(8 if ed else 7))), header(), ()),
        ('the algorithm twice', b'\xa2' + b''.join(a) * 2, header(), ()),
        ('the algorithm in an array', array(*a), header(), ()),
        ('something after the protected header', header(a) + b'\x00', header(), ()),
        ('a protected header that ends early', header(a)[:-1], header(), ()),
        ('a protected header of indefinite length', b'\xbf' + b''.join(a) + b'\xff', header(), ()),
        ('labels that do not rise', b'\xa2\x04\x41\x31' + b''.join(a), header(), ()),
        ('a key id inside', header(a, (b'\x04', bstr(b'11'))), header(), ()),
        ('a key id outside', header(a), header((b'\x04', bstr(b'11'))), ()),
        ('a key id in both headers', header(a, (b'\x04', bstr(b'11'))), header((b'\x04', bstr(b'12'))), ()),
        ('a key id that is a text', header(a), header((b'\x04', tstr('11'))), ()),
        ('a key id inside that is a number', header(a, (b'\x04', b'\x0b')), header(), ()),
        ('a content type as a number', header(a, (b'\x03', integer(60))), header(), ()),
        ('a content type as a text', header(a, (b'\x03', tstr('a/b'))), header(), ()),
        ('a negative content type', header(a, (b'\x03', integer(-1))), header(), ()),
        ('a content type as a byte string', header(a), header((b'\x03', bstr(b'a/b'))), ()),
        ('an IV', header(a, (b'\x05', bstr(b'iv'))), header(), ()),
        ('an IV that is a number', header(a), header((b'\x05', b'\x01')), ()),
        ('a Partial IV', header(a), header((b'\x06', bstr(b'iv'))), ()),
        ('a Partial IV that is a list', header(a), header((b'\x06', array())), ()),
        ('an IV and a Partial IV inside', header(a, (b'\x05', bstr(b'')), (b'\x06', bstr(b''))), header(), ()),
        ('an IV inside and a Partial IV outside', header(a, (b'\x05', bstr(b''))), header((b'\x06', bstr(b''))), ()),
        ('an IV outside and a Partial IV inside', header(a, (b'\x06', bstr(b''))), header((b'\x05', bstr(b''))), ()),
        ('an IV and a Partial IV outside', header(a), header((b'\x05', bstr(b'')), (b'\x06', bstr(b''))), ()),
        ('a label that is a byte string', header(a, (bstr(b'x'), b'\x00')), header(), ()),
        ('a label outside that is a byte string', header(a), header((bstr(b'x'), b'\x00')), ()),
        ('a label that is false', header(a, (b'\xf4', b'\x00')), header(), ()),
        ('a label that is an array', header(a), header((array(), b'\x00')), ()),
        ('a label that nobody knows, without crit', header(a, (label(-70000), b'\xf5')), header((label('x'), NIL)), ()),
        ('a label that nobody knows in both headers', header(a, (label('x'), b'\xf5')), header((label('x'), NIL)), ()),
        ('crit with the algorithm', header(a, crit(1)), header(), ()),
        ('crit with crit', header(a, crit(2)), header(), ()),
        ('crit with the same label twice', header(a, crit(1, 1)), header(), ()),
        ('crit with a content type that nobody understands', header(a, crit(3), (b'\x03', b'\x00')), header(), ()),
        ('crit with a content type that the caller understands', header(a, crit(3), (b'\x03', b'\x00')), header(), (3,)),
        ('crit with a label of our own', header(a, crit(-70000), (label(-70000), b'\x00')), header(), (7, -70000)),
        ('crit with a text as the label', header(a, crit('exp'), (label('exp'), b'\x00')), header(), (7, 'exp')),
        ('crit with a text that nobody understands', header(a, crit('exp'), (label('exp'), b'\x00')), header(), ('ex', 'expx')),
        ('crit with two labels, and one that nobody understands',
         header(a, crit(7, 'exp'), (label(7), b'\x00'), (label('exp'), b'\x00')), header(), (7,)),
        ('crit with two labels that the caller understands',
         header(a, crit(7, 'exp'), (label(7), b'\x00'), (label('exp'), b'\x00')), header(), ('exp', 7)),
        ('crit with a label that is missing', header(a, crit(7)), header(), (7,)),
        ('crit with a label that is only outside', header(a, crit(7)), header((label(7), b'\x00')), (7,)),
        ('an empty crit', header(a, crit()), header(), ()),
        ('crit that is a number', header(a, (b'\x02', b'\x01')), header(), ()),
        ('crit that is a map', header(a, (b'\x02', b'\xa1\x01\x01')), header(), ()),
        ('crit with a byte string', header(a, (b'\x02', array(bstr(b'x')))), header(), ()),
        ('crit outside', header(a), header(crit(1)), ()),
        ('crit in both headers', header(a, crit(1)), header(crit(1)), ()),
        ('crit with the largest number', header(a, crit(2**63 - 1), (label(2**63 - 1), b'\x00')), header(), (2**63 - 1,)),
        ('crit with the smallest number', header(a, crit(-2**63), (label(-2**63), b'\x00')), header(), (-2**63,)),
        ('crit with a number that no i64 has', header(a, crit(2**63), (label(2**63), b'\x00')), header(), (-2**63, 2**63 - 1)),
        ('a value with 125 levels outside', header(a), header((label('x'), deep(125))), ()),
        ('a value with 126 levels outside, which makes 129', header(a), header((label('x'), deep(126))), ()),
        ('a value with 127 levels inside', header(a, (label('x'), deep(127))), header(), ()),
        ('a value with 128 levels inside', header(a, (label('x'), deep(128))), header(), ()),
    ]


def shapes(ed):
    """(name, message, tagged, detached payload, external data): about everything but the headers."""
    protected = header((b'\x01', EDDSA if ed else ES256))
    payload = b'This is the content.'
    good = made(ed, protected)
    plain = good[1:]
    signature = good[-64:]
    parts = [bstr(protected), b'\xa0', bstr(payload), bstr(signature)]
    rows = [
        ('a right message', good, True, None, b''),
        ('the same without the tag', plain, False, None, b''),
        ('no tag, and the tag is expected', plain, True, None, b''),
        ('the tag, and none is expected', good, False, None, b''),
        ('the tag 17', b'\xd1' + plain, True, None, b''),
        ('the tag 98', b'\xd8\x62' + plain, True, None, b''),
        ('the tag 18 with a longer head', b'\xd8\x12' + plain, True, None, b''),
        ('the tag 18 twice', b'\xd2' + good, True, None, b''),
        ('the CWT tag around it', b'\xd8\x3d' + good, True, None, b''),
        ('an empty payload', made(ed, protected, payload=b''), True, None, b''),
        ('a payload of 23 bytes', made(ed, protected, payload=bytes(23)), True, None, b''),
        ('a payload of 24 bytes', made(ed, protected, payload=bytes(24)), True, None, b''),
        ('a payload of 255 bytes', made(ed, protected, payload=bytes(255)), True, None, b''),
        ('a payload of 256 bytes', made(ed, protected, payload=bytes(256)), True, None, b''),
        ('external data', made(ed, protected, external=b'ab'), True, None, b'ab'),
        ('external data of 300 bytes', made(ed, protected, external=bytes(300)), True, None, bytes(300)),
        ('other external data', made(ed, protected, external=b'ab'), True, None, b'aB'),
        ('external data that the caller leaves out', made(ed, protected, external=b'ab'), True, None, b''),
        ('external data that was not signed', good, True, None, b'ab'),
        ('a detached payload', made(ed, protected, detached=True), True, payload, b''),
        ('a detached payload and external data', made(ed, protected, external=b'x', detached=True), True, payload, b'x'),
        ('a detached payload that is empty', made(ed, protected, payload=b'', detached=True), True, b'', b''),
        ('another detached payload', made(ed, protected, detached=True), True, payload[:-1], b''),
        ('a detached payload that the caller leaves out', made(ed, protected, detached=True), True, None, b''),
        ('the payload in the message and from the caller', good, True, payload, b''),
        ('an empty payload in the message, and the caller has it', made(ed, protected, payload=b''), True, payload, b''),
        ('a null payload in two bytes', b'\xd2' + array(parts[0], parts[1], b'\xf8\xf6', parts[3]), True, payload, b''),
        ('undefined as the payload', b'\xd2' + array(parts[0], parts[1], b'\xf7', parts[3]), True, payload, b''),
        ('a text as the payload', b'\xd2' + array(parts[0], parts[1], tstr(payload.decode()), parts[3]), True, None, b''),
        ('a text as the signature', b'\xd2' + array(*parts[:3], head(3, 64) + bytes(64)), True, None, b''),
        ('a map as the protected header', b'\xd2' + array(protected, *parts[1:]), True, None, b''),
        ('a byte string as the unprotected header', b'\xd2' + array(parts[0], bstr(b'\xa0'), *parts[2:]), True, None, b''),
        ('three items', b'\xd2' + array(*parts[:3]), True, None, b''),
        ('five items', b'\xd2' + array(*parts, b'\x00'), True, None, b''),
        ('the signature before the payload', b'\xd2' + array(parts[0], parts[1], parts[3], parts[2]), True, None, b''),
        ('a COSE_Sign message with the tag 18', b'\xd2' + array(*parts[:3], array(array(parts[0], b'\xa0', parts[3]))), True, None, b''),
        ('a map', b'\xd2' + header(*((integer(i), part) for i, part in enumerate(parts))), True, None, b''),
        ('a number', b'\x01', False, None, b''),
        ('nothing', b'', True, None, b''),
        ('only the tag', b'\xd2', True, None, b''),
        ('one byte more', good + b'\x00', True, None, b''),
        ('one byte less', good[:-1], True, None, b''),
        ('an array of indefinite length', b'\xd2\x9f' + b''.join(parts) + b'\xff', True, None, b''),
        ('a longer head for the payload', b'\xd2' + array(*parts[:2], b'\x58' + bytes([len(payload)]) + payload, parts[3]), True, None, b''),
        ('a payload in pieces', b'\xd2' + array(*parts[:2], b'\x5f' + bstr(payload) + b'\xff', parts[3]), True, None, b''),
        ('a signature of 63 bytes', message(protected, b'\xa0', payload, signature[:-1]), True, None, b''),
        ('a signature of 65 bytes', message(protected, b'\xa0', payload, signature + b'\0'), True, None, b''),
        ('no signature', message(protected, b'\xa0', payload, b''), True, None, b''),
        ('a signature for the context "Signature"', message(protected, b'\xa0', payload, (
            (lambda text: ed25519.sign(SEED, text)) if ed else ecdsa)(
                array(tstr('Signature'), bstr(protected), bstr(b''), bstr(payload)))), True, None, b''),
        ('a signature for the payload alone', message(protected, b'\xa0', payload,
                                                     ed25519.sign(SEED, payload) if ed else ecdsa(payload)), True, None, b''),
        ('a header that was not signed', made(ed, header((b'\x01', EDDSA if ed else ES256), (b'\x03', b'\0')), over=protected),
         True, None, b''),
        ('a payload that was not signed', message(protected, b'\xa0', payload[::-1], signature), True, None, b''),
        ('the empty message of bstr h\'a0\'', made(ed, b'\xa0'), True, None, b''),
    ]
    places = (1, 3, 5, 6, 7, 9, 20, len(good) - 66, len(good) - 64, len(good) - 33, len(good) - 32, len(good) - 1)
    for place in places:
        changed = bytearray(good)
        changed[place] ^= 1
        rows.append((f'bit 0 of byte {place} changed', bytes(changed), True, None, b''))
    return rows


def key_rows():
    """Keys that are wrong, or for which a signature says nothing."""
    ed, es = made(True, header((b'\x01', EDDSA))), made(False, header((b'\x01', ES256)))
    rows = [('another key', True, ed25519.public_key(SECRET.to_bytes(32, 'big')), ed),
            ('another key', False, p256.pair(*p256.multiply(SECRET + 1, p256.G)), es),
            ('y before x', False, POINT[32:] + POINT[:32], es),
            ('a key of zeros', False, bytes(64), es),
            ('a key that is not on the curve', False, POINT[:-1] + bytes([POINT[-1] ^ 1]), es)]
    signature = es[-64:]
    r, s = p256.number(signature[:32]), p256.number(signature[32:])
    for name, one in (('n - s in place of s, which ECDSA accepts too', p256.pair(r, p256.N - s)), ('s before r', p256.pair(s, r)),
                      ('r is 0', p256.pair(0, s)), ('s is 0', p256.pair(r, 0)), ('s is n', p256.pair(r, p256.N))):
        rows.append((name, False, POINT, es[:-64] + one))
    for index, point in enumerate(ed25519.small_points()):
        key = ed25519.encode(point)
        rows.append((f'a key of small order, number {index}', True, key, ed))
        if index == 0:
            # With the neutral element as the key, R = s * B is right for every message.
            forged = ed25519.encode(ed25519.multiply(5, ed25519.B)) + (5).to_bytes(32, 'little')
            whole = ed[:-64] + forged
            if not ed25519.verify(key, to_be_signed(header((b'\x01', EDDSA)), b'', b'This is the content.'), forged):
                raise ValueError('the forged signature does not pass RFC 8032')
            rows.append(('a forged signature for the key 01 00 .. 00', True, key, whole))
    return [(name, one, key, text, True, None, b'', ()) for name, one, key, text in rows]


def changed(random_, text):
    """A message after one or two small changes."""
    data = bytearray(text)
    for _ in range(random_.choice((1, 1, 2))):
        place = random_.randrange(len(data) - 60) if random_.random() < 0.9 else random_.randrange(len(data))
        kind = random_.randrange(4)
        if kind == 0:
            data[place] ^= 1 << random_.randrange(8)
        elif kind == 1:
            data[place] = random_.choice((0, 1, 0x20, 0x40, 0x41, 0x60, 0x80, 0xa0, 0xa1, 0xd2, 0xf6, 0xff))
        elif kind == 2:
            del data[place]
        else:
            data.insert(place, random_.choice((0, 1, 0x40, 0x60, 0x80, 0xa0, 0xf6)))
    return bytes(data)


def random_rows(random_, count):
    rows = []
    for number in range(count):
        ed = random_.random() < 0.5
        pairs = [(b'\x01', integer(random_.choice(NUMBERS[ed])))]
        others = []
        for one, value in ((3, b'\x00'), (4, bstr(b'k')), (5, bstr(b'i')), (6, bstr(b'p')), (7, b'\x80'), ('a', NIL), (-9, b'\x20')):
            place = random_.randrange(8)
            if place in (0, 1):
                pairs.append((label(one), value))
            if place in (1, 2, 3) and random_.random() < 0.7:
                others.append((label(one), value))
        if random_.random() < 0.4:
            pairs.append((b'\x02', array(*(random_.choice(pairs)[0] for _ in range(random_.randrange(1, 3))))))
        understood = tuple(one for one in (3, 4, 5, 6, 7, 'a', -9) if random_.random() < 0.7)
        tagged, apart = random_.random() < 0.7, random_.random() < 0.3
        external = bytes(random_.randrange(256) for _ in range(random_.choice((0, 0, 5))))
        payload = bytes(random_.randrange(256) for _ in range(random_.choice((0, 9, 30))))
        text = made(ed, header(*pairs), header(*others), payload, external, tagged, apart)
        if random_.random() < 0.6:
            text = changed(random_, text)
        rows.append((f'random message {number}', ed, PUBLIC if ed else POINT, text, tagged, payload if apart else None, external,
                     understood))
    return rows


def checks():
    rows = []
    for ed in (True, False):
        key = PUBLIC if ed else POINT
        for name, text, tagged, detached, external in shapes(ed):
            rows.append((name, ed, key, text, tagged, detached, external, ()))
        for name, protected, unprotected, understood in bad_headers(ed):
            rows.append((name, ed, key, made(ed, protected, unprotected), True, None, b'', understood))
    return rows + key_rows()


def signing():
    """(name, Ed25519 or not, secret, protected header, key id, payload, detached, tagged, external data, understood labels)."""
    return signing_with(True, SEED) + signing_with(False, SECRET.to_bytes(32, 'big')) + secrets()


def secrets():
    """Secrets at the borders of the range from 1 to n - 1, and a key that the RFC publishes."""
    rows = [(f'the secret {name}', value) for name, value in (
        ('1', 1), ('n - 1', p256.N - 1), ('0', 0), ('n', p256.N), ('n + 1', p256.N + 1), ('2^256 - 1', 2**256 - 1),
        ('of RFC 6979 appendix A.2.5', p256sign.SECRET))]
    rows = [(name, False, value.to_bytes(32, 'big'), header((b'\x01', ES256)), b'11', b'This is the content.', False, True, b'', ())
            for name, value in rows]
    # The header is checked before the secret.
    return rows + [('the secret 0 and a header for the other function', False, bytes(32), header((b'\x01', EDDSA)), None, b'', False,
                    True, b'', ())]


def signing_with(ed, secret):
    a = (b'\x01', EDDSA if ed else ES256)
    text = b'This is the content.'
    rows = [('a small message', secret, header(a), None, text, False, True, b'', ()),
            ('the number of RFC 9864, a key id and external data', secret, header((b'\x01', integer(-19 if ed else -9))), b'11', text, False, True,
             b'ext', ()),
            ('a key id', secret, header(a), b'11', text, False, True, b'', ()),
            ('an empty key id', secret, header(a), b'', text, False, True, b'', ()),
            ('a key id of 24 bytes', secret, header(a), bytes(24), text, False, True, b'', ()),
            ('no tag', secret, header(a), b'11', text, False, False, b'', ()),
            ('a detached payload', secret, header(a), None, text, True, True, b'', ()),
            ('a detached payload, external data, a key id and no tag', secret, header(a), b'k', text, True, False, b'ext', ()),
            ('an empty payload', secret, header(a), None, b'', False, True, b'', ()),
            ('a payload of 256 bytes', secret, header(a), None, bytes(range(256)), False, True, b'', ()),
            ('external data of 24 bytes', secret, header(a), None, text, False, True, bytes(24), ())]
    for name, protected, _, understood in bad_headers(ed):
        rows.append((name, secret, protected, None, text, False, True, b'', understood))
    for name, protected in (('a key id in both headers', header(a, (b'\x04', bstr(b'1')))),
                            ('a key id outside, and an IV inside', header(a, (b'\x05', bstr(b'1'))))):
        rows.append((name, secret, protected, b'11', text, False, True, b'', ()))
    return [(row[0], ed, *row[1:]) for row in rows]


def official_signing():
    """The one example for which there is a seed and a header that `sign_ed25519` can make."""
    rows = []
    for one in official():
        if one['file'] == 'eddsa-examples/eddsa-sig-01.json':
            rows.append((one['file'], True, bytes.fromhex(one['seed']), bytes.fromhex('a201270300'), b'11', b'This is the content.',
                         False, True, b'', ()))
            if sign(*rows[-1][1:], 9999, 9999)[1].hex() != one['message']:
                raise ValueError('the model signs the official example in another way')
    return rows


# ---- The Rattle cases

def literal(text):
    """A byte string of Rattle, with the printable characters as they are."""
    return 'b"' + ''.join(chr(byte) if 32 <= byte < 127 and byte not in b'"\\' else f'\\x{byte:02x}' for byte in text) + '"'


def option(found):
    return 'None' if found is None else f'Some({literal(found)})'


def labels(understood):
    return '&[' + ', '.join(f'Label::Int({one})' if isinstance(one, int) else f'Label::Text("{one}")' for one in understood) + ']'


def form(tagged):
    return 'Form::Tagged' if tagged else 'Form::Untagged'


def check_line(row):
    name, ed, key, text, tagged, detached, external, understood = row
    why, protected, payload, whole = check(*row[1:], 9999)
    return name, (f'checks({str(ed).lower()}, {literal(key)}, {literal(text)}, {form(tagged)}, {option(detached)}, '
                  f'{literal(external)}, {labels(understood)}, {REASONS.index(why)}, {literal(protected)}, {literal(payload)}, '
                  f'{literal(whole)})')


def sign_line(row):
    name, ed, seed, protected, kid, payload, detached, tagged, external, understood = row
    why, text, whole = sign(*row[1:], 9999, 9999)
    return name, (f'signs({str(ed).lower()}, {literal(seed)}, {literal(protected)}, {option(kid)}, {literal(payload)}, {str(detached).lower()}, '
                  f'{form(tagged)}, {literal(external)}, {labels(understood)}, {REASONS.index(why)}, {literal(text)}, '
                  f'{literal(whole)})')


def read_line(row):
    name, _, _, text, tagged = row[:5]
    try:
        shown, other, payload, signature, _, _ = read(text, tagged)
        why = ''
    except Refused as error:
        why, shown, other, payload, signature = error.args[0], b'', b'', None, b''
    return name, (f'reads({literal(text)}, {form(tagged)}, {REASONS.index(why)}, {literal(shown)}, {literal(other)}, '
                  f'{option(payload)}, {literal(signature)})')


def groups():
    random_ = random.Random(9052)
    rows = official_checks()[0]
    own = checks()
    return [('official_checks', list(map(check_line, rows))),
            ('official_reads', list(map(read_line, rows[::2]))),
            ('official_signing', list(map(sign_line, official_signing()))),
            ('checked', list(map(check_line, own))),
            ('read_cases', list(map(read_line, (row for row in own if row[1])))),
            ('signed', list(map(sign_line, signing()))),
            ('random_cases', list(map(check_line, random_rows(random_, 100))))]


def cases():
    out = ['//! Generated by cose/tests/reference.py. The keys here are public: never use them.', '',
           'use super::{checks, reads, signs};', 'use stack_cose::{Form, Label};', '']
    calls, count = [], 0
    for group, lines in groups():
        count += len(lines)
        for start in range(0, len(lines), 20):
            name = f'{group}_{start // 20 + 1}'
            calls.append(name)
            body = ''.join(f'    // {title}\n    if !{line} {{ return false; }}\n' for title, line in lines[start:start + 20])
            out.append(f'fn {name}() -> bool {{\n{body}    true\n}}\n')
    out.append('/// Zero, or the number of the first group with a case that fails.\npub fn all() -> u8 {')
    out += [f'    if !{name}() {{ return {number}; }}' for number, name in enumerate(calls, 10)]
    out.append('    0\n}\n')
    return '\n'.join(out), count, len(calls)


# ---- The texts for lemmas/Examples.antt

def numbers(text):
    parts = [str(byte) for byte in text] + ['[]']
    lines, now = [], '   '
    for index, part in enumerate(parts):
        piece = f' {part}' + (' ∷' if index + 1 < len(parts) else '')
        if len(now) + len(piece) > 116:
            lines.append(now)
            now = '   '
        now += piece
    return '\n'.join(lines + [now])


def examples():
    """Whether lemmas/Examples.antt, which is written by hand, has the official texts."""
    text = (HERE.parent / 'lemmas/Examples.antt').read_text(encoding='utf-8')
    for name, field in (('eddsa-examples/eddsa-sig-01.json', 'message'), ('eddsa-examples/eddsa-sig-01.json', 'signed'),
                        ('ecdsa-examples/ecdsa-sig-01.json', 'signed'), ('sign1-tests/sign-pass-02.json', 'signed')):
        data = next(bytes.fromhex(one[field]) for one in official() if one['file'] == name)
        if numbers(data) not in text:
            raise ValueError(f'lemmas/Examples.antt has another text for {name}, {field}')


# ---- The checks of the model itself

def check_model():
    ed25519.check_model()
    p256.check_model(None)
    rows, accepted, refused, odd = official_checks()
    for name, _, fails in accepted:
        if fails:
            raise ValueError(f'{name} has to fail')
    reasons = {name: why for name, why, fails in refused if not fails}
    if reasons != {'sign1-tests/sign-pass-01.json': 'Algorithm', **dict.fromkeys(odd, 'Cbor')}:
        raise ValueError(f'other examples are refused: {reasons}')
    for row in signing() + official_signing():
        why, text, whole = sign(*row[1:], 9999, 9999)
        _, ed, seed, _, _, payload, detached, tagged, external, understood = row
        key = ed25519.public_key(seed) if ed else p256sign.public_key(seed)
        if (why == 'Key') != (not ed and row[3] == header((b'\x01', ES256)) and not 0 < p256.number(seed) < p256.N):
            raise ValueError(f'{row[0]}: the model refuses the wrong secrets')
        if not why and check(ed, key, text, tagged, payload if detached else None, external, understood,
                             9999)[0]:
            raise ValueError(f'{row[0]}: the message that was made is refused')
    return len(rows), accepted, refused, odd


def main():
    total, accepted, refused, odd = check_model()
    text, count, number = cases()
    examples()
    path = HERE / 'src/cases.rt'
    if sys.argv[1:] == ['--write']:
        path.write_text(text, encoding='utf-8')
    if path.read_text(encoding='utf-8') != text:
        sys.exit('cases.rt is stale. Run this with --write and read the changes.')
    reasons = {}
    for row in checks() + random_rows(random.Random(9052), 100):
        why = check(*row[1:], 9999)[0] or 'accepted'
        reasons[why] = reasons.get(why, 0) + 1
    print(f'{len(official())} official examples, {len(accepted) + len(refused)} of them for our algorithms: {len(accepted)} pass')
    for name, why, fails in refused:
        print(f'  refused: {name}: {why}' + ('' if fails else ', and the example is right'))
    print(f'  not in deterministic CBOR: {len(odd)}')
    print(f'our own checks: {reasons}')
    print(f'{count} cases in {number} groups. All are current.')


if __name__ == '__main__':
    main()
