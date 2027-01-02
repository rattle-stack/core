#!/usr/bin/env python3
"""An independent model of stack_cwt, which makes the cases in src/cases.rt and checks lemmas/Examples.antt.
It checks tokens, and it makes them.

The model follows RFC 8392 with plain Python values. The signed message and CBOR come from the models in
cose/tests/reference.py and cbor/tests/reference.py. It needs no other package and no network. VECTORS.txt says where the
official values are from.

    python3 -B cwt/tests/reference.py            check everything
    python3 -B cwt/tests/reference.py --write    write src/cases.rt again
"""
import importlib.util
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('cose_model', HERE.parents[1] / 'cose/tests/reference.py')
cose = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cose)
cbor, Refused = cose.cbor, cose.Refused
header, integer, bstr, tstr, array, literal = cose.header, cose.integer, cose.bstr, cose.tstr, cose.array, cose.literal

REASONS = cose.REASONS + ['HeaderClaims', 'NotClaims', 'Claim', 'NoExpiry', 'Expired', 'TooEarly', 'Issuer', 'Audience']

# ---- RFC 8392, appendix A

RFC_CLAIMS = bytes.fromhex(
    'a70175636f61703a2f2f61732e6578616d706c652e636f6d02656572696b77037818636f61703a2f2f6c696768742e6578616d706c652e636f'
    '6d041a5612aeb0051a5610d9f0061a5610d9f007420b71')
RFC_KEY = bytes.fromhex('143329cce7868e416927599cf65a34f3ce2ffda55a7eca69ed8919a394d42f0f'
                        '60f7f1a780d8a783bfb7a2dd6b2796e8128dbbcef9d3d168db9529971a36e7b9')
RFC_SECRET = bytes.fromhex('6c1382765aec5358f117733d281c1c7bdc39884d04a45a1e6c67c858bc206c19')
RFC_TOKEN = bytes.fromhex(
    'd28443a10126a104524173796d6d657472696345434453413235365850a70175636f61703a2f2f61732e6578616d706c652e636f6d02656572'
    '696b77037818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0051a5610d9f0061a5610d9f007420b7158405427c1'
    'ff28d23fbad1f29c4c7c6a555e601d6fa29f9179bc3d7438bacaca5acd08c8d4d4f96131680c429a01f85951ecee743a52b9b63632c5720912'
    '0e1c9e30')
RFC_MAC = bytes.fromhex(
    'd83dd18443a10104a1044c53796d6d65747269633235365850a70175636f61703a2f2f61732e6578616d706c652e636f6d02656572696b7703'
    '7818636f61703a2f2f6c696768742e6578616d706c652e636f6d041a5612aeb0051a5610d9f0061a5610d9f007420b7148093101ef6d789200')
RFC_ISSUER, RFC_AUDIENCE = b'coap://as.example.com', b'coap://light.example.com'
NBF, EXP = 1443944944, 1444064944


# ---- The model

def frame(token):
    """The message in the token, and whether it has to have the tag 18."""
    item = cbor.parse(token)
    if item is None or item[0] != 'Tag':
        return token, False
    return (item[2][0][3] if item[1] == 61 else token), True


def typed(claims):
    """The values of the claims 1 to 7, by key. None if one of them has the wrong type."""
    kinds = {1: 'Text', 2: 'Text', 4: 'Unsigned', 5: 'Unsigned', 6: 'Unsigned', 7: 'Bytes'}
    found = {}
    for key, kind in kinds.items():
        value = claims.get(('Unsigned', key))
        if value is not None:
            if value[0] != kind:
                return None
            found[key] = value[1] if kind == 'Unsigned' else value[2]
    audience = claims.get(('Unsigned', 3))
    if audience is not None:
        names = audience[2] if audience[0] == 'Array' else [audience]
        if any(one[0] != 'Text' for one in names):
            return None
        found[3] = [one[2] for one in names]
    return found


def verify(ed, key, token, policy, now):
    """(reason, protected header, payload, claims, what was written to the buffer)."""
    issuer, audience, required, leeway = policy
    message, tagged = frame(token)
    why, protected, payload, written = cose.check(ed, key, message, tagged, None, b'', (), 9999)
    if why:
        return why, b'', b'', {}, written

    def refuse(reason):
        return reason, b'', b'', {}, written

    _, _, _, _, one, two = cose.read(message, tagged)
    if b'\x0f' in one or b'\x0f' in two:
        return refuse('HeaderClaims')
    item = cbor.parse(payload)
    if item is None or item[0] != 'Map':
        return refuse('NotClaims')
    claims = typed({(name[0], name[1]): value for name, value in item[2] if name[0] == 'Unsigned'})
    if claims is None:
        return refuse('Claim')
    if required and 4 not in claims:
        return refuse('NoExpiry')
    if 4 in claims and not now - leeway < claims[4]:
        return refuse('Expired')
    if 5 in claims and not now + leeway >= claims[5]:
        return refuse('TooEarly')
    if issuer is not None and claims.get(1) != issuer:
        return refuse('Issuer')
    if (3 in claims) != (audience is not None) or audience is not None and audience not in claims[3]:
        return refuse('Audience')
    return '', protected, payload, claims, written


# ---- Our own cases. TEST KEYS: anyone can read them in cose/tests/reference.py.

NOW = 1_800_000_000
ISS, AUD = b'https://login.example', b'api'
POLICY = (ISS, AUD, True, 0)


def make(ed, payload, protected=None, unprotected=b'\xa0', tagged=True, cwt=False):
    protected = header((b'\x01', cose.EDDSA if ed else cose.ES256)) if protected is None else protected
    return (b'\xd8\x3d' if cwt else b'') + cose.made(ed, protected, unprotected, payload, b'', tagged)


def claims(**changes):
    """A right claims set after some changes. A value is an encoded item, and None leaves the claim out."""
    values = {'iss': tstr(ISS.decode()), 'sub': tstr('ann'), 'aud': tstr('api'), 'exp': integer(NOW + 100),
              'nbf': integer(NOW - 100), 'iat': integer(NOW - 100), 'cti': bstr(b'\x01\x02')} | changes
    keys = {'iss': 1, 'sub': 2, 'aud': 3, 'exp': 4, 'nbf': 5, 'iat': 6, 'cti': 7}
    return header(*((integer(keys[name]), value) for name, value in values.items() if value is not None))


def double(value):
    return bytes([0xfb]) + value


def sets():
    """(name, payload, policy, time): about the claims. Every signature is right."""
    a = tstr('api')
    rows = [('all seven claims', claims(), POLICY, NOW)]

    def add(name, policy=POLICY, now=NOW, **changes):
        rows.append((name, claims(**changes), policy, now))

    # exp and nbf, at the edges
    for leeway in (0, 1, 60):
        policy = (ISS, AUD, True, leeway)
        for shift in (-1, 0, 1):
            add(f'exp plus the leeway {leeway}, {shift} seconds later', policy, NOW + 100 + leeway + shift)
            add(f'nbf less the leeway {leeway}, {shift} seconds later', policy, NOW - 100 - leeway + shift)
    top = 2**64 - 1
    add('exp is 0', exp=integer(0))
    add('exp is 0 at the time 0', now=0, exp=integer(0), nbf=None)
    add('exp is 0 at the time 0, with a leeway of 1', (ISS, AUD, True, 1), 0, exp=integer(0), nbf=None)
    add('exp is the largest number', exp=integer(top))
    add('exp and the time are the largest number', now=top, exp=integer(top))
    add('exp, the time and the leeway are the largest number', (ISS, AUD, True, top), top, exp=integer(top))
    add('nbf is the largest number', nbf=integer(top))
    add('nbf and the leeway are the largest number', (ISS, AUD, True, top), nbf=integer(top))
    add('nbf is 0', nbf=integer(0))
    add('no nbf', nbf=None)
    add('no exp', exp=None)
    add('no exp, and none is asked for', (ISS, AUD, False, 0), exp=None)
    add('an old exp, and none is asked for', (ISS, AUD, False, 0), exp=integer(5))
    add('iat in the future', iat=integer(NOW + 1000))
    # Types of dates
    wrong = {'tag 1': b'\xc1' + integer(NOW + 100), 'a float': double(b'\x41\xda\xd2\x74\x80\x19\x00\x00'),
             'a half float': b'\xf9\x3c\x00', 'a negative number': integer(-1), 'a text': tstr('1'), 'a byte string': bstr(b'\x01'),
             'null': b'\xf6', 'true': b'\xf5', 'an array': array(integer(1)), 'a bignum': b'\xc2' + bstr(b'\x01' + bytes(8))}
    for name, value in wrong.items():
        for claim in ('exp', 'nbf', 'iat'):
            add(f'{claim} is {name}', **{claim: value})
    # The other types
    for claim in ('iss', 'sub'):
        for name, value in (('a byte string', bstr(ISS)), ('a number', integer(1)), ('an array', array(tstr(ISS.decode()))),
                            ('null', b'\xf6'), ('in the tag 32', b'\xd8\x20' + tstr(ISS.decode()))):
            add(f'{claim} is {name}', **{claim: value})
            add(f'{claim} is {name}, and the policy has no issuer', (None, AUD, True, 0), **{claim: value})
    for name, value in (('a text', tstr('ab')), ('a number', integer(1)), ('an array', array()), ('null', b'\xf6')):
        add(f'cti is {name}', cti=value)
    add('cti is empty', cti=bstr(b''))
    add('sub is empty', sub=tstr(''))
    add('sub is not ASCII', sub=tstr('Zoë 東'))
    # iss
    nobody = (None, AUD, True, 0)
    add('no iss', iss=None)
    add('no iss, and the policy has none', nobody, iss=None)
    add('any iss, if the policy has none', nobody, iss=tstr('x'))
    for name, value in (('another iss', 'https://evil.example'), ('a longer iss', ISS.decode() + '/'), ('a shorter iss', ISS.decode()[:-1]),
                        ('iss in other letters', ISS.decode().upper()), ('an empty iss', '')):
        add(name, iss=tstr(value))
    add('an empty iss that the policy names', (b'', AUD, True, 0), iss=tstr(''))
    add('no iss, and the policy names the empty one', (b'', AUD, True, 0), iss=None)
    add('a policy whose issuer is not UTF-8', (b'\xff', AUD, True, 0), iss=tstr('x'))
    # aud
    lists = {'the audience alone': array(a), 'the audience last': array(tstr('x'), tstr('y'), a), 'the audience first': array(a, tstr('x')),
             'other audiences': array(tstr('x'), tstr('y')), 'nobody': array(), 'the audience and a number': array(a, integer(1)),
             'a number and the audience': array(integer(1), a), 'the audience in another list': array(array(a)),
             'the audience and a byte string': array(a, bstr(b'api')), 'the audience twice': array(a, a)}
    for name, value in lists.items():
        add(f'aud is a list with {name}', aud=value)
    for name, value in (('a byte string', bstr(AUD)), ('a number', integer(3)), ('a map', header((a, a))), ('a longer text', tstr('apis')),
                        ('a shorter text', tstr('ap')), ('empty', tstr('')), ('null', b'\xf6')):
        add(f'aud is {name}', aud=value)
        add(f'aud is {name}, and the policy has none', (ISS, None, True, 0), aud=value)
    add('no aud', aud=None)
    add('no aud, and the policy has none', (ISS, None, True, 0), aud=None)
    add('an aud, and the policy has none', (ISS, None, True, 0))
    add('an empty list as aud, and the policy has none', (ISS, None, True, 0), aud=array())
    # More than one thing is wrong
    add('expired, and for another audience', aud=tstr('x'), exp=integer(1))
    add('expired, and of another issuer', iss=tstr('x'), exp=integer(1))
    add('expired and too early', exp=integer(1), nbf=integer(NOW + 1))
    return rows


def other_sets():
    """Payloads that `claims` does not make."""
    good = [(integer(1), tstr(ISS.decode())), (integer(3), tstr('api')), (integer(4), integer(NOW + 100))]
    body = b''.join(key + value for key, value in good)
    plain = header(*good)
    nested = make(True, plain)
    return [
        ('an empty map', b'\xa0', (None, None, False, 0)),
        ('an empty map, and exp is asked for', b'\xa0', (None, None, True, 0)),
        ('the three claims of the policy', plain, POLICY),
        ('a claim that nobody knows', header(*good, (integer(-70000), b'\xf5'), (tstr('x'), array(header()))), POLICY),
        ('the claims 0 and 8', header(*good, (integer(0), b'\xf5'), (integer(8), header())), POLICY),
        ('the names of JWT as keys', header((tstr('iss'), good[0][1]), (tstr('aud'), good[1][1]), (tstr('exp'), good[2][1])), POLICY),
        ('exp under the text "exp" and wrong', header(*good, (tstr('exp'), integer(1))), POLICY),
        ('exp under -4', header(*good[:2], (integer(-4), good[2][1])), POLICY),
        ('exp under -5, whose argument is 4', header(*good[:2], (integer(-5), good[2][1])), POLICY),
        ('exp under the byte string 04', header(*good[:2], (bstr(b'\x04'), good[2][1])), POLICY),
        ('exp under a longer head', b'\xa3' + good[0][0] + good[0][1] + good[1][0] + good[1][1] + b'\x18\x04' + good[2][1], POLICY),
        ('exp twice', b'\xa4' + body + integer(4) + integer(NOW + 200), POLICY),
        ('iss twice', b'\xa4' + good[0][0] + good[0][1] + body, POLICY),
        ('a claim of our own twice', b'\xa5' + body + integer(9) + b'\x00' + integer(9) + b'\x00', POLICY),
        ('keys that do not rise', b'\xa3' + b''.join(key + value for key, value in reversed(good)), POLICY),
        ('a map of indefinite length', b'\xbf' + body + b'\xff', POLICY),
        ('a date with a longer head', b'\xa3' + body[:-5] + b'\x1b' + (NOW + 100).to_bytes(8, 'big'), POLICY),
        ('something after the map', plain + b'\x00', POLICY),
        ('a map that ends early', plain[:-1], POLICY),
        ('the map in the tag 61', b'\xd8\x3d' + plain, POLICY),
        ('the map in a byte string', bstr(plain), POLICY),
        ('a list', array(*(value for _, value in good)), POLICY),
        ('nothing', b'', POLICY),
        ('JSON', b'{"iss":"x"}', POLICY),
        ('a token in the token', nested, POLICY),
        ('a token in the token, with the CWT tag', b'\xd8\x3d' + nested, POLICY),
        ('a claim with 127 levels', header(*good, (integer(9), cose.deep(127))), POLICY),
        ('a claim with 128 levels', header(*good, (integer(9), cose.deep(128))), POLICY),
    ]


def tokens(ed):
    """(name, token): about the tags, the headers and the signature. The claims are right."""
    a = (b'\x01', cose.EDDSA if ed else cose.ES256)
    new = (b'\x01', integer(-19 if ed else -9))
    other = (b'\x01', cose.ES256 if ed else cose.EDDSA)
    good = make(ed, claims())
    plain = good[1:]
    rows = [
        ('the tag 18', good), ('the tags 61 and 18', b'\xd8\x3d' + good), ('no tag', plain),
        ('the tag 61 and no other', b'\xd8\x3d' + plain), ('the tag 61 twice', b'\xd8\x3d\xd8\x3d' + good),
        ('the tags 18 and 61', b'\xd2\xd8\x3d' + plain), ('the tag 18 twice', b'\xd2' + good),
        ('the tags 61, 18 and 18', b'\xd8\x3d\xd2' + good), ('the tag 17', b'\xd1' + plain),
        ('the tags 61 and 17', b'\xd8\x3d\xd1' + plain), ('the tag 98', b'\xd8\x62' + plain), ('the tag 62', b'\xd8\x3e' + good),
        ('the tag 61 with a longer head', b'\xd9\x00\x3d' + good), ('the tags 55799 and 18', b'\xd9\xd9\xf7' + good),
        ('the tag 61 around nothing', b'\xd8\x3d'), ('the tag 61 around a number', b'\xd8\x3d\x00'), ('nothing', b''),
        ('one byte more', good + b'\x00'), ('one byte less', good[:-1]), ('the claims alone', claims()),
        ('no payload', cose.made(ed, header(a), payload=claims(), detached=True)),
        ('external data', cose.made(ed, header(a), payload=claims(), external=b'x')),
        ('no signature', good[:-66] + bstr(b'')),
        ('another signature', good[:-1] + bytes([good[-1] ^ 1])),
        ('claims that were not signed', good.replace(tstr('ann'), tstr('bob'))),
        ('the number of RFC 9864', make(ed, claims(), header(new))),
        ('the number for the other function', make(ed, claims(), header(other))),
        ('the algorithm outside', make(ed, claims(), b'', header(a))),
        ('no algorithm', make(ed, claims(), b'')),
        ('a key id', make(ed, claims(), None, header((b'\x04', bstr(b'k'))))),
        ('crit with the algorithm', make(ed, claims(), header(a, (b'\x02', array(b'\x01'))))),
        ('crit with typ', make(ed, claims(), header(a, (b'\x02', array(b'\x10')), (b'\x10', tstr('application/cwt'))))),
        ('typ', make(ed, claims(), header(a, (b'\x10', tstr('application/cwt'))))),
        ('crit with the claims of RFC 9597', make(ed, claims(), header(a, (b'\x02', array(b'\x0f')), (b'\x0f', claims())))),
        ('the claims of RFC 9597 inside', make(ed, claims(), header(a, (b'\x0f', claims())))),
        ('the claims of RFC 9597 outside', make(ed, claims(), None, header((b'\x0f', claims())))),
        ('the claims of RFC 9597 in both headers', make(ed, claims(), header(a, (b'\x0f', header())), header((b'\x0f', header())))),
        ('an empty map as the claims of RFC 9597', make(ed, claims(), header(a, (b'\x0f', header())))),
        ('the label -15', make(ed, claims(), header(a, (integer(-15), header())))),
        ('the label -16, whose argument is 15', make(ed, claims(), header(a, (integer(-16), header())))),
        ('the label "15"', make(ed, claims(), header(a, (tstr('15'), header())))),
        ('the claims of RFC 9597, and expired', make(ed, claims(exp=integer(1)), header(a, (b'\x0f', header())))),
        ('expired, and another signature', make(ed, claims(exp=integer(1)))[:-1] + b'\x00'),
    ]
    return rows


def official():
    """The tokens of RFC 8392 with the policy that fits them, and with others."""
    policy = (RFC_ISSUER, RFC_AUDIENCE, True, 0)
    rows = [(f'RFC 8392 A.3 at {now}', False, RFC_KEY, RFC_TOKEN, policy, now) for now in (NBF - 1, NBF, NBF + 1, EXP - 1, EXP)]
    rows += [(f'RFC 8392 A.3 at {now}, with a leeway of 60', False, RFC_KEY, RFC_TOKEN, (*policy[:3], 60), now)
             for now in (NBF - 61, NBF - 60, EXP + 59, EXP + 60)]
    rows += [
        ('RFC 8392 A.3 with the CWT tag', False, RFC_KEY, b'\xd8\x3d' + RFC_TOKEN, policy, NBF),
        ('RFC 8392 A.3 without a tag', False, RFC_KEY, RFC_TOKEN[1:], policy, NBF),
        ('RFC 8392 A.3, and the policy has no issuer', False, RFC_KEY, RFC_TOKEN, (None, RFC_AUDIENCE, True, 0), NBF),
        ('RFC 8392 A.3, and the policy has no audience', False, RFC_KEY, RFC_TOKEN, (RFC_ISSUER, None, True, 0), NBF),
        ('RFC 8392 A.3, and another audience', False, RFC_KEY, RFC_TOKEN, (RFC_ISSUER, RFC_ISSUER, True, 0), NBF),
        ('RFC 8392 A.3, and another issuer', False, RFC_KEY, RFC_TOKEN, (RFC_AUDIENCE, RFC_AUDIENCE, True, 0), NBF),
        ('RFC 8392 A.3 with another key', False, cose.POINT, RFC_TOKEN, policy, NBF),
        ('RFC 8392 A.3 with the function for Ed25519', True, cose.PUBLIC, RFC_TOKEN, policy, NBF),
        ('RFC 8392 A.4, which has a MAC', False, RFC_KEY, RFC_MAC, policy, NBF),
    ]
    return rows


def own():
    rows = []
    for ed in (True, False):
        key = cose.PUBLIC if ed else cose.POINT
        rows += [(name, ed, key, token, POLICY, NOW) for name, token in tokens(ed)]
    for number, (name, payload, policy, now) in enumerate(sets() + [(*row, NOW) for row in other_sets()]):
        ed = number % 2 == 0
        rows.append((name, ed, cose.PUBLIC if ed else cose.POINT, make(ed, payload), policy, now))
    return rows


def random_rows(random_, count):
    """Claims, policies and times near each other, so that each rule decides often. Some tokens are changed afterwards."""
    rows = []
    for number in range(count):
        ed = random_.random() < 0.5
        names = [tstr('a'), tstr('b'), tstr('ab'), bstr(b'a'), integer(1)]
        weights = [6, 3, 1, 0.2, 0.2]

        def name():
            return random_.choices(names, weights)[0]

        def when():
            return random_.choices([integer(random_.randrange(8)), b'\xf9\x3c\x00', integer(-1)], [20, 0.5, 0.5])[0]

        values = {1: name(), 2: name(), 3: name() if random_.random() < 0.6 else array(*(name() for _ in range(random_.randrange(4)))),
                  4: when(), 5: when(), 6: when(), 7: bstr(b'i'), 9: b'\xf5'}
        chosen = [(integer(key), value) for key, value in values.items() if random_.random() < 0.75]
        policy = (random_.choice((None, b'a', b'a', b'b')), random_.choice((None, b'a', b'a', b'b')), random_.random() < 0.5,
                  random_.randrange(4))
        token = make(ed, header(*chosen), tagged=random_.random() < 0.7)
        if token[0] == 0xd2 and random_.random() < 0.5:
            token = b'\xd8\x3d' + token
        if random_.random() < 0.15:
            token = cose.changed(random_, token)
        rows.append((f'random token {number}', ed, cose.PUBLIC if ed else cose.POINT, token, policy, random_.randrange(10)))
    return rows


# ---- Making tokens

SIGN_REASONS = ['', 'Room', 'Key']
NAMES = ('issuer', 'subject', 'audience', 'expires', 'not_before', 'issued_at', 'id')


def payload_of(given):
    """The claims that are given, by the keys 1 to 7. A `str` is a text, `bytes` are a byte string, and an `int` is a date."""
    encode = {str: tstr, bytes: bstr, int: integer}
    pairs = [(key, given[name]) for key, name in enumerate(NAMES, 1) if given.get(name) is not None]
    return bytes([0xa0 + len(pairs)]) + b''.join(bytes([key]) + encode[type(value)](value) for key, value in pairs)


def issue(ed, secret, given):
    """(reason, token, what was written to `work`) with buffers that are long enough."""
    payload = payload_of(given)
    protected = b'\xa1\x01' + (b'\x27' if ed else b'\x26')
    why, token, signed = cose.sign(ed, secret, protected, None, payload, False, True, b'', (), 10**6, 10**6)
    return why, token, payload + signed


def fitting(given):
    """A policy and a time that should let the token in, and whether they do. There is none for `exp` 0 or `nbf` not before `exp`."""
    exp, nbf = given.get('expires'), given.get('not_before')
    now = (nbf or 0) if exp is None else max(exp - 1, 0)
    texts = [None if given.get(name) is None else given[name].encode() for name in ('issuer', 'audience')]
    return (*texts, exp is not None, 0), now


RFC_GIVEN = {'issuer': RFC_ISSUER.decode(), 'subject': 'erikw', 'audience': RFC_AUDIENCE.decode(), 'expires': EXP, 'not_before': NBF,
             'issued_at': NBF, 'id': b'\x0b\x71'}
ES_SECRET = cose.SECRET.to_bytes(32, 'big')


def issued():
    """(name, Ed25519 or not, secret, public key, claims)."""
    rows = []

    def both(name, **given):
        rows.append((name, True, cose.SEED, cose.PUBLIC, given))
        rows.append((name, False, ES_SECRET, cose.POINT, given))

    rows.append(('the claims and the key of RFC 8392 A.3', False, RFC_SECRET, RFC_KEY, RFC_GIVEN))
    both('the claims of RFC 8392 A.1', **RFC_GIVEN)
    both('no claims')
    both('only exp', expires=NOW)
    for name, value in RFC_GIVEN.items():
        both(f'only {name}', **{name: value})
        both(f'all but {name}', **(RFC_GIVEN | {name: None}))
    for date in (0, 1, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**63, 2**64 - 1):
        both(f'the date {date} as exp', expires=date)
        both(f'the date {date} as nbf and iat', not_before=date, issued_at=date)
    both('exp is not after nbf', expires=NOW, not_before=NOW)
    both('empty texts', issuer='', subject='', audience='', id=b'')
    both('texts that are not ASCII', issuer='Zo\u00eb', subject='\u6771 \U0001f511', audience='\u00e9"\\')
    both('every byte as cti', id=bytes(range(256)))
    for name, value in (('0', 0), ('1', 1), ('n - 1', cose.p256.N - 1), ('n', cose.p256.N), ('n + 1', cose.p256.N + 1), ('2^256 - 1', 2**256 - 1)):
        right = 0 < value < cose.p256.N
        key = cose.p256.pair(*cose.p256.multiply(value, cose.p256.G)) if right else cose.POINT
        rows.append((f'the secret {name}', False, value.to_bytes(32, 'big'), key, RFC_GIVEN))
    return rows


def random_issued(random_, count):
    rows = []
    for number in range(count):
        ed = random_.random() < 0.5

        def text():
            return ''.join(random_.choice('ab/:\u00eb\u6771') for _ in range(random_.randrange(40)))

        def date():
            return random_.randrange(2**random_.randrange(1, 65))

        given = {'issuer': text(), 'subject': text(), 'audience': text(), 'expires': date(), 'not_before': date(), 'issued_at': date(),
                 'id': random_.randbytes(random_.randrange(40))}
        given = {name: value for name, value in given.items() if random_.random() < 0.7}
        rows.append((f'random claims {number}', ed, cose.SEED if ed else ES_SECRET, cose.PUBLIC if ed else cose.POINT, given))
    return rows


def long_rows():
    """(name, Ed25519 or not, the claim, its length). The claim is the letter a, again and again, and `exp` is there too."""
    rows = []
    for size in (23, 24, 255, 256, 65535, 65536):
        for name in ('issuer', 'subject', 'audience', 'id'):
            rows.append((f'{name} of {size} bytes', True, name, size))
        rows.append((f'issuer of {size} bytes', False, 'issuer', size))
    return rows


# ---- The Rattle cases

def string(text):
    return '"' + text.replace('\\', '\\\\').replace('"', '\\"') + '"'


def new_claims(given):
    shown = {str: string, bytes: literal, int: str}
    values = (given.get(name) for name in NAMES)
    return 'NewClaims { ' + ', '.join(f'{name}: ' + ('None' if value is None else f'Some({shown[type(value)](value)})')
                                      for name, value in zip(NAMES, values)) + ' }'


def issue_line(row):
    name, ed, secret, key, given = row
    why, token, work = issue(ed, secret, given)
    policy, now = fitting(given)
    fits = not why and verify(ed, key, token, policy, now)[0] == ''
    return name, (f'issues({str(ed).lower()}, {literal(secret)}, {literal(key)}, {new_claims(given)}, {SIGN_REASONS.index(why)}, '
                  f'{literal(token)}, {literal(work)}, {now}, {str(fits).lower()})')


def long_line(row):
    name, ed, claim, size = row
    content = 'a' * size
    why, token, work = issue(ed, cose.SEED if ed else ES_SECRET, {claim: content.encode() if claim == 'id' else content, 'expires': NOW})
    run = content.encode()
    (one, two), (front, middle, end) = token.split(run), work.split(run)
    if why or b'a' in (one[-1:], two[:1], front[-1:], middle[:1], middle[-1:], end[:1]):
        raise ValueError(f'{name}: {why}')
    return name, (f'long({str(ed).lower()}, {NAMES.index(claim) + 1}, {size}, {literal(one)}, {literal(two)}, {literal(front)}, '
                  f'{literal(middle)}, {literal(end)})')


def option(found):
    return 'None' if found is None else f'Some({found if isinstance(found, int) else literal(found)})'


def line(row):
    name, ed, key, token, (issuer, audience, required, leeway), now = row
    why, protected, payload, claims_, whole = verify(*row[1:])
    policy = (f'Policy {{ issuer: {option(issuer)}, audience: {option(audience)}, expiry_required: {str(required).lower()}, '
              f'leeway: {leeway} }}')
    expected = f'refusal({REASONS.index(why)})' if why else (
        f'Expected {{ why: 0, protected: {literal(protected)}, set: {literal(payload)}, issuer: {option(claims_.get(1))}, '
        f'subject: {option(claims_.get(2))}, expires: {option(claims_.get(4))}, not_before: {option(claims_.get(5))}, '
        f'issued_at: {option(claims_.get(6))}, id: {option(claims_.get(7))} }}')
    return name, f'checks({str(ed).lower()}, {literal(key)}, {literal(token)}, {policy}, {now}, {expected}, {literal(whole)})'


def groups():
    return [('official', official()), ('own', own()), ('random_cases', random_rows(random.Random(8392), 200))]


def signer_groups():
    return [('issued', issued(), issue_line), ('random_issued', random_issued(random.Random(8392), 40), issue_line),
            ('long_texts', long_rows(), long_line)]


def cases():
    out = ['//! Generated by cwt/tests/reference.py. The keys here are public: never use them.', '',
           'use super::{Expected, checks, issues, long, refusal};', 'use stack_cwt::{NewClaims, Policy};', '',
           '/// RFC 8392, appendix A.2.3: x and then y.',
           'pub const ES256_KEY: [u8; 64] = [' + ', '.join(map(str, RFC_KEY)) + '];', '',
           '/// RFC 8392, appendix A.3.', f'pub const RFC_TOKEN: &[u8] = {literal(RFC_TOKEN)};', '',
           '/// The secrets of the long texts.', f'pub const ED25519_SEED: &[u8] = {literal(cose.SEED)};',
           f'pub const ES256_SECRET: &[u8] = {literal(ES_SECRET)};', '']
    calls, count = [], 0
    for group, rows, shown in [(*group, line) for group in groups()] + signer_groups():
        count += len(rows)
        for start in range(0, len(rows), 20):
            name = f'{group}_{start // 20 + 1}'
            calls.append(name)
            body = ''.join(f'    // {title}\n    if !{text} {{ return false; }}\n' for title, text in map(shown, rows[start:start + 20]))
            out.append(f'fn {name}() -> bool {{\n{body}    true\n}}\n')
    out.append('/// Zero, or the number of the first group with a case that fails.\npub fn all() -> u8 {')
    out += [f'    if !{name}() {{ return {number}; }}' for number, name in enumerate(calls, 10)]
    out.append('    0\n}\n')
    return '\n'.join(out), count, len(calls)


# ---- The checks of the model itself

def check_model():
    for name, _, _, _, _, now in official()[:5]:
        why = verify(*official()[[row[0] for row in official()].index(name)][1:])[0]
        if why != ('TooEarly' if now < NBF else 'Expired' if now >= EXP else ''):
            raise ValueError(f'{name}: {why}')
    found = verify(False, RFC_KEY, RFC_TOKEN, (RFC_ISSUER, RFC_AUDIENCE, True, 0), NBF)
    if found[2] != RFC_CLAIMS or found[3] != {1: RFC_ISSUER, 2: b'erikw', 3: [RFC_AUDIENCE], 4: EXP, 5: NBF, 6: NBF, 7: b'\x0b\x71'}:
        raise ValueError('the claims of RFC 8392 A.3 are others')
    if cose.p256.pair(*cose.p256.multiply(int.from_bytes(RFC_SECRET, 'big'), cose.p256.G)) != RFC_KEY:
        raise ValueError('the private key of RFC 8392 A.2.3 has another public key')
    # The token of A.3 has a key id and another nonce. The payload is the same.
    if payload_of(RFC_GIVEN) != RFC_CLAIMS or RFC_CLAIMS not in issue(False, RFC_SECRET, RFC_GIVEN)[1]:
        raise ValueError('the payload of RFC 8392 A.3 is another one')
    for _, ed, secret, key, given in issued() + random_issued(random.Random(8392), 40):
        why, token, _ = issue(ed, secret, given)
        policy, now = fitting(given)
        exp, nbf = given.get('expires'), given.get('not_before', 0) or 0
        found = verify(ed, key, token, policy, now) if not why else None
        if found and (not found[0]) != (exp is None or nbf < exp):
            raise ValueError(f'{given}: {found[0]}')
    text = ' '.join((HERE.parent / 'lemmas/Examples.antt').read_text(encoding='utf-8').split())
    for name, data in (('payload', RFC_CLAIMS), ('token', RFC_TOKEN), ('signature', RFC_TOKEN[-64:]), ('issuer', RFC_ISSUER),
                       ('audience', RFC_AUDIENCE)):
        if f'{name} : List ℕ {name} = ' + ''.join(f'{byte} ∷ ' for byte in data) + '[]' not in text:
            raise ValueError(f'lemmas/Examples.antt has another {name}')


def main():
    check_model()
    text, count, number = cases()
    path = HERE / 'src/cases.rt'
    if sys.argv[1:] == ['--write']:
        path.write_text(text, encoding='utf-8')
    if path.read_text(encoding='utf-8') != text:
        sys.exit('cases.rt is stale. Run this with --write and read the changes.')
    reasons = {}
    for _, rows in groups():
        for row in rows:
            why = verify(*row[1:])[0] or 'accepted'
            reasons[why] = reasons.get(why, 0) + 1
    print('RFC 8392 A.3 is accepted from nbf until the second before exp.')
    print(f'outcomes: {reasons}')
    print(f'{count} cases in {number} groups. All are current.')


if __name__ == '__main__':
    main()
