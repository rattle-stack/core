#!/usr/bin/env python3
"""An independent model of stack_cbor, which makes and checks the cases in src/cases.rt.

It has two readers that share nothing. `strict` follows RFC 8949 section 4.2.1 byte by byte. `loose` takes any
well-formed item, and `encode` writes the deterministic form of what it read. A text is in deterministic form
exactly if `encode(loose(text))` gives the same text, so the two have to agree on every input.

    python3 -B cbor/tests/reference.py            check everything
    python3 -B cbor/tests/reference.py --write    write src/cases.rt again
"""
import random
import struct
import sys
from pathlib import Path

DEPTH = 128
KINDS = ('Unsigned', 'Negative', 'Bytes', 'Text', 'Array', 'Map', 'Tag')
SEVEN = {20: 'False', 21: 'True', 22: 'Null', 23: 'Undefined'}

# The encodings in appendix A of RFC 8949, in the order of its table 6.
APPENDIX_A = '''
00 01 0a 17 1818 1819 1864 1903e8 1a000f4240 1b000000e8d4a51000 1bffffffffffffffff c249010000000000000000
3bffffffffffffffff c349010000000000000000 20 29 3863 3903e7 f90000 f98000 f93c00 fb3ff199999999999a
f93e00 f97bff fa47c35000 fa7f7fffff fb7e37e43c8800759c f90001 f90400 f9c400 fbc010666666666666 f97c00
f97e00 f9fc00 fa7f800000 fa7fc00000 faff800000 fb7ff0000000000000 fb7ff8000000000000 fbfff0000000000000
f4 f5 f6 f7 f0 f8ff c074323031332d30332d32315432303a30343a30305a c11a514b67b0 c1fb41d452d9ec200000
d74401020304 d818456449455446 d82076687474703a2f2f7777772e6578616d706c652e636f6d 40 4401020304 60 6161
6449455446 62225c 62c3bc 63e6b0b4 64f0908591 80 83010203 8301820203820405
98190102030405060708090a0b0c0d0e0f101112131415161718181819 a0 a201020304 a26161016162820203
826161a161626163 a56161614161626142616361436164614461656145 5f42010243030405ff 7f657374726561646d696e67ff
9fff 9f018202039f0405ffff 9f01820203820405ff 83018202039f0405ff 83019f0203ff820405
9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff bf61610161629f0203ffff 826161bf61626163ff
bf6346756ef563416d7421ff
'''.split()

# The examples that are not well-formed, from appendix F.1 of RFC 8949.
APPENDIX_F = '''
18 19 1a 1b 1901 1a0102 1b01020304050607 38 58 78 98 9a01ff00 b8 d8 f8 f900 fa0000 fb000000 41 61
5affffffff00 5bffffffffffffffff010203 7affffffff00 7b7fffffffffffffff010203 81 818181818181818181 8200 a1
a20102 a100 a2000000 c0 5f4100 7f6100 9f 9f0102 bf bf01020102 819f 9f8000 9f9f9f9f9fffffffff
9f819f819f9fffffff 1c 1d 1e 3c 3d 3e 5c 5d 5e 7c 7d 7e 9c 9d 9e bc bd be dc dd de fc fd fe f800 f801 f818
f81f 5f00ff 5f21ff 5f6100ff 5f80ff 5fa0ff 5fc000ff 5fe0ff 7f4100ff 5f5f4100ffff 7f7f6100ffff ff 81ff
8200ff a1ff a1ff00 a100ff a20000ff 9f81ff 9f829f819f9fffffffff bf00ff bf000000ff 1f 3f df
'''.split()

# The examples of appendix A that are not in deterministic form, and why. All others are.
NOT_DETERMINISTIC = {
    'fa7f800000': 'infinity fits in half precision',
    'fa7fc00000': 'this NaN fits in half precision',
    'faff800000': 'minus infinity fits in half precision',
    'fb7ff0000000000000': 'infinity fits in half precision',
    'fb7ff8000000000000': 'this NaN fits in half precision',
    'fbfff0000000000000': 'minus infinity fits in half precision',
    '5f42010243030405ff': 'indefinite length',
    '7f657374726561646d696e67ff': 'indefinite length',
    '9fff': 'indefinite length',
    '9f018202039f0405ffff': 'indefinite length',
    '9f01820203820405ff': 'indefinite length',
    '83018202039f0405ff': 'indefinite length',
    '83019f0203ff820405': 'indefinite length',
    '9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff': 'indefinite length',
    'bf61610161629f0203ffff': 'indefinite length',
    '826161bf61626163ff': 'indefinite length',
    'bf6346756ef563416d7421ff': 'indefinite length',
}

# Our own cases, with the answer.
OWN = [
    ('', False, 'no item'),
    ('0000', False, 'two items'),
    ('1817', False, '23 in two bytes'),
    ('1818', True, '24'),
    ('1900ff', False, '255 in three bytes'),
    ('190100', True, '256'),
    ('1a0000ffff', False, '65535 in five bytes'),
    ('1a00010000', True, '65536'),
    ('1b00000000ffffffff', False, '2^32 - 1 in nine bytes'),
    ('1b0000000100000000', True, '2^32'),
    ('3817', False, '-24 in two bytes'),
    ('3b7fffffffffffffff', True, '-2^63'),
    ('3b8000000000000000', True, '-2^63 - 1'),
    ('1b7fffffffffffffff', True, '2^63 - 1'),
    ('1b8000000000000000', True, '2^63'),
    ('580100', False, 'the length of a byte string in two bytes'),
    ('780161', False, 'the length of a text string in two bytes'),
    ('980100', False, 'the length of an array in two bytes'),
    ('b8010000', False, 'the length of a map in two bytes'),
    ('d80100', False, 'the number of a tag in two bytes'),
    ('61ff', False, 'text that is not UTF-8'),
    ('62c080', False, 'an overlong character'),
    ('63eda080', False, 'half of a surrogate pair'),
    ('64f4908080', False, 'a character above U+10FFFF'),
    ('41ff', True, 'a byte string may hold any bytes'),
    ('8161ff', False, 'text that is not UTF-8, inside'),
    ('a10000', True, 'one pair'),
    ('a201020103', False, 'a key twice'),
    ('a201020102', False, 'a pair twice'),
    ('a203040102', False, 'keys in the wrong order'),
    ('a201020304', True, 'keys in order'),
    ('a2616200616100', False, 'text keys in the wrong order'),
    ('a2617a0062616100', True, 'a shorter text first, by its head'),
    ('a262616100617a00', False, 'a longer text first'),
    ('a20a00181800', True, '10, then 24'),
    ('a31864002000616100', True, '100, then -1, then a text, as in section 4.2.1'),
    ('a32000186400616100', False, 'the order of section 4.2.3, with shorter keys first'),
    ('a1a1000000', True, 'a map as a key'),
    ('a2a0008000', False, 'a map as a key before an array'),
    ('a28000a000', True, 'an array as a key before a map'),
    ('a281000082000000', True, 'arrays as keys'),
    ('a2f400f500', True, 'false, then true'),
    ('a200f6f93c00f6', True, 'the keys 0 and 1.0'),
    ('a2f90000f6f98000f6', True, 'the keys 0.0 and -0.0, which section 5.6.1 calls equal'),
    ('c0c100', True, 'a tag in a tag'),
    ('dbffffffffffffffff00', True, 'the largest tag'),
    ('e0', True, 'simple(0)'),
    ('f3', True, 'simple(19)'),
    ('f820', True, 'simple(32)'),
    ('f8f4', True, 'simple(244)'),
    ('f814', False, 'false in two bytes'),
    ('f9fe00', True, 'a NaN with its sign'),
    ('f97e01', True, 'a NaN with a payload'),
    ('f97c01', True, 'a signaling NaN'),
    ('f90000', True, '0.0'),
    ('fa00000000', False, '0.0 in single precision'),
    ('fa80000000', False, '-0.0 in single precision'),
    ('fb0000000000000000', False, '0.0 in double precision'),
    ('fa33800000', False, '2^-24, the smallest half'),
    ('fa33000000', True, '2^-25, which is no half'),
    ('fa33c00000', True, '1.5 times 2^-24, which is no half'),
    ('fa477fe000', False, '65504, the largest half'),
    ('fa47800000', True, '65536, which is no half'),
    ('fa7fc02000', False, 'a NaN that fits in half precision'),
    ('fa7fc00001', True, 'a NaN that does not'),
    ('fa00000001', True, 'the smallest single'),
    ('fb36a0000000000000', False, '2^-149, the smallest single'),
    ('fb3690000000000000', True, '2^-150, which is no single'),
    ('fb47efffffe0000000', False, 'the largest single'),
    ('fb47f0000000000000', True, '2^128, which is no single'),
    ('fb3ff0000000000000', False, '1.0 in double precision'),
    ('fb7ff0000020000000', False, 'a NaN that fits in single precision'),
    ('fb7ff0000000000001', True, 'a NaN that does not'),
    ('fb0000000000000001', True, 'the smallest double'),
    ('81' * 128 + '00', True, '128 levels'),
    ('81' * 129 + '00', False, '129 levels'),
    ('81' * 127 + '80', True, '128 levels, the last one empty'),
    ('81' * 128 + '80', False, '129 levels, the last one empty'),
    ('c1' * 128 + '00', True, '128 tags'),
    ('c1' * 129 + '00', False, '129 tags'),
    ('a100' * 128 + '00', True, '128 maps as values'),
    ('a100' * 129 + '00', False, '129 maps as values'),
    ('a1' * 128 + '00' * 129, True, '128 maps as keys'),
    ('a1' * 129 + '00' * 130, False, '129 maps as keys'),
    ('82' + '81' * 127 + '00' + '81' * 127 + '00', True, '128 levels twice'),
    ('9bffffffffffffffff', False, 'an array of 2^64 - 1 items'),
    ('bb8000000000000000', False, 'a map of 2^63 pairs'),
    ('bbffffffffffffffff00', False, 'a map of 2^64 - 1 pairs'),
    ('5bffffffffffffffff', False, 'a string of 2^64 - 1 bytes'),
]


class Refused(Exception):
    """The text is not an item."""


# ---- The strict reader

def take(text, at, count):
    if at + count > len(text):
        raise Refused('the text ends')
    return text[at:at + count], at + count


def strict_head(text, at):
    (first,), at = take(text, at, 1)
    major, info = first >> 5, first & 31
    if info < 24:
        return major, info, None, at
    if info > 27:
        raise Refused('a reserved head, or an indefinite length')
    extra, at = take(text, at, 1 << (info - 24))
    value = int.from_bytes(extra, 'big')
    if major != 7 and value < (24, 1 << 8, 1 << 16, 1 << 32)[info - 24]:
        raise Refused('a longer head than needed')
    return major, value, len(extra), at


def half_exists(bits):
    """Whether a half has the value of these bits of a single, by looking at every exponent of a half."""
    exponent, fraction = bits >> 23 & 255, bits & 0x7fffff
    if exponent == 255:
        return fraction & 0x1fff == 0
    if exponent == 0:
        return fraction == 0
    # The value is odd * 2^power. A half needs 2^-24 as a factor, at most 11 bits, and to be below 2^16.
    odd, power = fraction | 0x800000, exponent - 150
    while odd % 2 == 0:
        odd, power = odd // 2, power + 1
    return power >= -24 and odd < 1 << 11 and odd.bit_length() + power <= 16


def single_exists(bits):
    """The same for a single and the bits of a double."""
    exponent, fraction = bits >> 52 & 2047, bits & 0xfffffffffffff
    if exponent == 2047:
        return fraction & 0x1fffffff == 0
    if exponent == 0:
        return fraction == 0
    odd, power = fraction | 1 << 52, exponent - 1075
    while odd % 2 == 0:
        odd, power = odd // 2, power + 1
    return power >= -149 and odd < 1 << 24 and odd.bit_length() + power <= 128


def fits_half(bits):
    """The definition of the same name in specs/Defs.antt."""
    exponent, fraction = bits // 8388608 % 256, bits % 8388608
    if exponent == 0:
        return fraction == 0
    if exponent < 103:
        return False
    if exponent < 113:
        return fraction % 2 ** (126 - exponent) == 0
    return fraction % 8192 == 0 if exponent < 143 or exponent == 255 else False


def fits_single(bits):
    """The definition of the same name in specs/Defs.antt."""
    exponent, fraction = bits // 4503599627370496 % 2048, bits % 4503599627370496
    if exponent == 0:
        return fraction == 0
    if exponent < 874:
        return False
    if exponent < 897:
        return fraction % 2 ** (926 - exponent) == 0
    return fraction % 536870912 == 0 if exponent < 1151 or exponent == 2047 else False


def strict(text, at=0, depth=DEPTH):
    """The item at a place, as (kind, number, content or parts, encoding), and the place after it."""
    start = at
    major, value, size, at = strict_head(text, at)
    if major in (4, 5, 6) and depth == 0:
        raise Refused('too deep')
    parts = b''
    if major in (2, 3):
        parts, at = take(text, at, value)
        if major == 3:
            try:
                parts.decode('utf-8')
            except UnicodeDecodeError as error:
                raise Refused('not UTF-8') from error
    elif major in (4, 6):
        parts = []
        if major == 4 and value > len(text):
            raise Refused('too few items')
        for _ in range(value if major == 4 else 1):
            one, at = strict(text, at, depth - 1)
            parts.append(one)
    elif major == 5:
        parts, before = [], None
        if value > len(text):
            raise Refused('too few pairs')
        for _ in range(value):
            key, at = strict(text, at, depth - 1)
            if before is not None and key[3] <= before:
                raise Refused('the keys do not rise')
            before = key[3]
            one, at = strict(text, at, depth - 1)
            parts.append((key, one))
    kind = KINDS[major] if major < 7 else 'Float'
    if major == 7 and size in (None, 1):
        if size == 1 and value < 32:
            raise Refused('a simple value in two bytes')
        kind = SEVEN.get(value, 'Simple')
    elif major == 7 and (size == 4 and half_exists(value) or size == 8 and single_exists(value)):
        raise Refused('a shorter floating-point number has the value')
    return (kind, value, parts, text[start:at]), at


def parse(text):
    try:
        item, at = strict(text)
    except Refused:
        return None
    return item if at == len(text) else None


def front(text):
    """The length of the item at the front of a text."""
    try:
        return strict(text)[1]
    except Refused:
        return None


# ---- The loose reader, and the writer

def loose(text, at=0):
    (first,), at = take(text, at, 1)
    major, info = first >> 5, first & 31
    if info == 31 and major in (2, 3, 4, 5):
        chunks = []
        while text[at:at + 1] != b'\xff':
            one, at = loose(text, at)
            chunks.append(one)
        at += 1
        if major in (2, 3):
            # Only used to see that such a text differs from its deterministic form.
            return ('bytes' if major == 2 else 'text', repr(chunks).encode()), at
        if major == 4:
            return ('array', chunks), at
        if len(chunks) % 2:
            raise Refused('a key without a value')
        return ('map', list(zip(chunks[::2], chunks[1::2]))), at
    if info > 27:
        raise Refused('a reserved head')
    if info < 24:
        value, width = info, 0
    else:
        width = 1 << (info - 24)
        raw, at = take(text, at, width)
        value = struct.unpack({1: '>B', 2: '>H', 4: '>I', 8: '>Q'}[width], raw)[0]
    if major == 0:
        return ('int', value), at
    if major == 1:
        return ('int', -1 - value), at
    if major in (2, 3):
        raw, at = take(text, at, value)
        if major == 2:
            return ('bytes', raw), at
        try:
            return ('text', raw.decode('utf-8')), at
        except UnicodeDecodeError as error:
            raise Refused('not UTF-8') from error
    if major in (4, 5):
        if value > len(text):
            raise Refused('the text ends')
        items = []
        for _ in range(value * (major - 3)):
            one, at = loose(text, at)
            items.append(one)
        return (('array', items) if major == 4 else ('map', list(zip(items[::2], items[1::2])))), at
    if major == 6:
        one, at = loose(text, at)
        return ('tag', value, one), at
    if width < 2:
        if width == 1 and value < 32:
            raise Refused('a simple value in two bytes')
        return ('simple', value), at
    number = struct.unpack({2: '>e', 4: '>f', 8: '>d'}[width], raw)[0]
    if number != number:
        places = {2: 10, 4: 23, 8: 52}[width]
        sign = value >> (8 * width - 1)
        return ('nan', sign, (value & (1 << places) - 1) << (52 - places)), at
    return ('float', number), at


def encode_head(major, value):
    for info, size, most in ((24, 1, 1 << 8), (25, 2, 1 << 16), (26, 4, 1 << 32), (27, 8, 1 << 64)):
        if value < 24:
            return bytes([major * 32 + value])
        if value < most:
            return bytes([major * 32 + info]) + value.to_bytes(size, 'big')
    raise ValueError(value)


def encode(value):
    tag = value[0]
    if tag == 'int':
        return encode_head(0, value[1]) if value[1] >= 0 else encode_head(1, -1 - value[1])
    if tag == 'bytes':
        return encode_head(2, len(value[1])) + value[1]
    if tag == 'text':
        raw = value[1] if isinstance(value[1], bytes) else value[1].encode('utf-8')
        return encode_head(3, len(raw)) + raw
    if tag == 'array':
        return encode_head(4, len(value[1])) + b''.join(map(encode, value[1]))
    if tag == 'map':
        pairs = {encode(key): encode(one) for key, one in value[1]}
        return encode_head(5, len(pairs)) + b''.join(key + pairs[key] for key in sorted(pairs))
    if tag == 'tag':
        return encode_head(6, value[1]) + encode(value[2])
    if tag == 'simple':
        return encode_head(7, value[1])
    if tag == 'nan':
        for first, size, places in ((249, 2, 10), (250, 4, 23), (251, 8, 52)):
            if value[2] % (1 << 52 - places) == 0:
                exponent = (1 << 8 * size - 1 - places) - 1
                bits = (value[1] << 8 * size - 1) | exponent << places | value[2] >> 52 - places
                return bytes([first]) + bits.to_bytes(size, 'big')
    for first, form in ((249, '>e'), (250, '>f'), (251, '>d')):
        try:
            raw = struct.pack(form, value[1])
        except OverflowError:
            continue
        if struct.unpack(form, raw)[0] == value[1]:
            return bytes([first]) + raw
    raise ValueError(value)


def levels(value):
    """How many arrays, maps and tags stand around the deepest place."""
    if value[0] == 'array':
        return 1 + max(map(levels, value[1]), default=0)
    if value[0] == 'map':
        return 1 + max((levels(one) for pair in value[1] for one in pair), default=0)
    return 1 + levels(value[2]) if value[0] == 'tag' else 0


def deterministic(text):
    try:
        value, at = loose(text)
    except Refused:
        return False
    return at == len(text) and encode(value) == text and levels(value) <= DEPTH


# ---- Random texts

def random_value(random_, depth):
    pick = random_.randrange(13 if depth else 8)
    if pick < 2:
        number = random_.getrandbits(random_.choice((4, 5, 8, 9, 16, 17, 32, 33, 64)))
        return ('int', number if pick == 0 else -1 - number)
    if pick == 2:
        return ('bytes', random_.randbytes(random_.choice((0, 1, 2, 5, 23, 24, 30))))
    if pick == 3:
        return ('text', ''.join(random_.choice('ab\u00fc\u20ac\U0001f600') for _ in range(random_.randrange(9))))
    if pick == 4:
        return ('simple', random_.choice((0, 19, 20, 21, 22, 23, 32, 255)))
    if pick < 8:
        raw = random_.randbytes(8)
        if pick == 5:
            number = struct.unpack('>e', raw[:2])[0]
        elif pick == 6:
            number = struct.unpack('>f', raw[:4])[0]
        else:
            number = struct.unpack('>d', raw)[0]
        return ('float', number) if number == number else ('nan', 1, random_.getrandbits(52) | 1)
    count = random_.choice((0, 1, 2, 3, 4))
    if pick < 10:
        return ('array', [random_value(random_, depth - 1) for _ in range(count)])
    if pick < 12:
        return ('map', [(random_value(random_, random_.randrange(depth)), random_value(random_, depth - 1))
                        for _ in range(count)])
    return ('tag', random_.getrandbits(random_.choice((4, 8, 16, 64))), random_value(random_, depth - 1))


def changed(random_, text):
    """A text with one byte changed, left out, put in, or two parts exchanged."""
    at = random_.randrange(len(text))
    pick = random_.randrange(5)
    if pick == 0:
        return text[:at] + bytes([text[at] ^ 1 << random_.randrange(8)]) + text[at + 1:]
    if pick == 1:
        return text[:at] + text[at + 1:]
    if pick == 2:
        return text[:at] + random_.choice((b'\x00', b'\x01', b'\x18', b'\x81', b'\xff')) + text[at:]
    if pick == 3:
        return text[:at]
    middle, end = sorted((random_.randrange(at, len(text) + 1), random_.randrange(at, len(text) + 1)))
    return text[:at] + text[middle:end] + text[at:middle] + text[end:]


def check():
    for text in APPENDIX_A:
        if (parse(bytes.fromhex(text)) is not None) != (text not in NOT_DETERMINISTIC):
            sys.exit(f'appendix A: {text}')
    for text in APPENDIX_F:
        if front(bytes.fromhex(text)) is not None:
            sys.exit(f'appendix F: {text}')
    for text, answer, why in OWN:
        if (parse(bytes.fromhex(text)) is not None) != answer:
            sys.exit(f'own case: {text[:60]}, {why}')
    count = 0
    texts = [bytes.fromhex(text) for text in APPENDIX_A + APPENDIX_F + [one[0] for one in OWN]]
    texts += [bytes([a]) for a in range(256)] + [bytes([a, b]) for a in range(256) for b in range(256)]
    random_ = random.Random(8949)
    texts += [random_.randbytes(random_.randrange(3, 12)) for _ in range(100000)]
    for _ in range(40000):
        text = encode(random_value(random_, 4))
        if parse(text) is None:
            sys.exit(f'refused: {text.hex()}')
        texts += [text, changed(random_, text), changed(random_, text)]
    for bits in range(1 << 16):
        number = struct.unpack('>e', bits.to_bytes(2, 'big'))[0]
        if number == number:
            single = struct.pack('>f', number)
            near = int.from_bytes(single, 'big')
            texts += [b'\xfa' + single, b'\xfb' + struct.pack('>d', number), b'\xfa' + (near ^ 1).to_bytes(4, 'big'),
                      b'\xfa' + (near ^ 0x1000).to_bytes(4, 'big')]
    for _ in range(60000):
        single = random_.randbytes(4)
        number = struct.unpack('>f', single)[0]
        if number == number:
            double = int.from_bytes(struct.pack('>d', number), 'big')
            texts += [b'\xfa' + single, b'\xfb' + double.to_bytes(8, 'big'),
                      b'\xfb' + (double ^ 1 << random_.randrange(40)).to_bytes(8, 'big')]
    for sign_exponent in range(1 << 12):
        for place in range(53):
            for more in (0, 1 << place, random_.getrandbits(52) >> place << place):
                fraction = more % (1 << 52)
                bits = sign_exponent << 52 | fraction
                if fits_single(bits) != single_exists(bits):
                    sys.exit(f'fits_single: {bits:016x}')
                bits = (sign_exponent & 511) << 23 | fraction >> 29
                if fits_half(bits) != half_exists(bits):
                    sys.exit(f'fits_half: {bits:08x}')
    accepted = 0
    for text in texts:
        answer = parse(text) is not None
        if answer != deterministic(text):
            sys.exit(f'the two readers differ: {text.hex()}')
        count += 1
        accepted += answer
    return count, accepted


# ---- The cases

def literal(text):
    return 'b"' + ''.join(f'\\x{byte:02x}' for byte in text) + '"'


def item_line(text):
    kind, number, parts, _ = parse(text)
    content = parts if isinstance(parts, bytes) else b''
    if kind == 'Tag':
        content = parts[0][3]
    return f'item({literal(text)}, Kind::{kind}, {number}, {literal(content)})'


def steps_line(text):
    parts = parse(text)[2]
    flat = [one[3] for one in parts] if parse(text)[0] == 'Array' else [one[3] for pair in parts for one in pair]
    return f'steps({literal(text)}, &[{", ".join(map(literal, flat))}])'


def find_line(text, kind, key):
    found = None
    if parse(text)[0] == 'Map':
        raw = key if kind == 'Item' else encode(('int' if kind == 'Int' else 'text', key))
        found = next((one[3] for name, one in parse(text)[2] if name[3] == raw), None)
    shown = {'Item': lambda: literal(key), 'Int': lambda: str(key), 'Text': lambda: f'"{key}"'}[kind]()
    return f'finds({literal(text)}, Key::{kind}({shown}), {option(found)})'


def option(found):
    return 'None' if found is None else f'Some({literal(found)})'


def write_line(what, text, size, at):
    return f'writes({what}, {size}, {at}, {option(text if at + len(text) <= size else None)})'


def function(name, lines):
    body = '\n'.join(f'    if !{line} {{ return false; }}' for line in lines)
    return f'fn {name}() -> bool {{\n{body}\n    true\n}}\n'


def groups():
    hexes = [bytes.fromhex(text) for text in APPENDIX_A]
    good = [text for text in hexes if parse(text) is not None]
    own = [bytes.fromhex(one[0]) for one in OWN]
    own_good = [text for text in own if parse(text) is not None and len(text) < 40]
    yield 'appendix_a', [f'parses({literal(text)}, {str(parse(text) is not None).lower()})' for text in hexes]
    yield 'appendix_a_items', [item_line(text) for text in good]
    yield 'appendix_f', [f'parses({literal(bytes.fromhex(text))}, false)' for text in APPENDIX_F]
    yield 'own', [f'parses({literal(bytes.fromhex(text))}, {str(answer).lower()})' for text, answer, _ in OWN]
    yield 'own_items', [item_line(text) for text in own_good]
    both = [text for text in good + own_good if parse(text)[0] in ('Array', 'Map')]
    yield 'parts', [steps_line(text) for text in both]
    fronts = ['', '00', '0000', '8100ff', '81', '18ff00', '1817', 'a10203a1', '61616161', 'fa00000000', 'c1', 'ff']
    yield 'front', [f'fronts({literal(bytes.fromhex(text))}, {size_option(front(bytes.fromhex(text)))})'
                    for text in fronts]
    signed = ['00', '20', '1b7fffffffffffffff', '1b8000000000000000', '3b7fffffffffffffff', '3b8000000000000000',
              '1bffffffffffffffff', '3bffffffffffffffff', '3903e7', '40', 'f4', 'f93c00']
    yield 'signed', [signed_line(bytes.fromhex(text)) for text in signed]
    cose = encode(('map', [(('int', 1), ('int', 2)), (('int', 3), ('int', -7)), (('int', -1), ('int', 1)),
                           (('int', -2), ('bytes', b'xx')), (('int', -3), ('bytes', b'yy')),
                           (('text', 'fmt'), ('text', 'none')), (('text', ''), ('simple', 22))]))
    yield 'lookup', [
        find_line(cose, kind, key) for kind, key in (
            ('Int', 1), ('Int', 3), ('Int', -1), ('Int', -2), ('Int', -3), ('Int', -4), ('Int', 0), ('Int', 2),
            ('Int', 1 << 40), ('Int', -(1 << 63)), ('Text', 'fmt'), ('Text', 'fm'), ('Text', 'fmtt'), ('Text', ''),
            ('Item', b'\x01'), ('Item', b'\x63fmt'), ('Item', b''), ('Item', b'\x63'), ('Item', b'\x18\x01'))
    ] + [find_line(b'\x80', 'Int', 1), find_line(b'\xa0', 'Int', 1), find_line(b'\x01', 'Item', b'\x01')]
    yield 'writing', list(writing())
    random_ = random.Random(2020)
    lines = []
    while len(lines) < 120:
        text = encode(random_value(random_, 3))
        if len(text) > 60:
            continue
        other = changed(random_, text)
        lines += [f'parses({literal(text)}, true)', item_line(text)]
        if parse(text)[0] in ('Array', 'Map'):
            lines.append(steps_line(text))
        lines.append(f'parses({literal(other)}, {str(parse(other) is not None).lower()})')
    yield 'random_texts', lines


def size_option(size):
    return 'None' if size is None else f'Some({size})'


def signed_line(text):
    kind, number, _, _ = parse(text)
    value = {'Unsigned': number, 'Negative': -1 - number}.get(kind)
    fits = value is not None and -(1 << 63) <= value < 1 << 63
    return f'signed({literal(text)}, {size_option(value if fits else None)})'


def writing():
    numbers = [0, 23, 24, 255, 256, 65535, 65536, (1 << 32) - 1, 1 << 32, (1 << 64) - 1]
    for number in numbers:
        for name, major in (('Unsigned', 0), ('Negative', 1), ('Array', 4), ('Map', 5), ('Tag', 6)):
            yield write_line(f'Write::{name}({number})', encode_head(major, number), 16, 3)
    for number in (0, -1, 23, -24, -25, 1000, -1000, (1 << 63) - 1, -(1 << 63)):
        yield write_line(f'Write::Int({number})', encode(('int', number)), 16, 1)
    for text in ('', 'IETF', '\u6c34', 'a' * 24):
        yield write_line(f'Write::Text("{text}")', encode(('text', text)), 40, 2)
        raw = text.encode('utf-8')
        yield write_line(f'Write::Bytes({literal(raw)})', encode(('bytes', raw)), 40, 2)
    yield write_line('Write::Bool(false)', b'\xf4', 2, 1)
    yield write_line('Write::Bool(true)', b'\xf5', 2, 1)
    yield write_line('Write::Null', b'\xf6', 2, 0)
    # At the end of the buffer, one byte too few, and a place after the end.
    yield write_line('Write::Unsigned(1000)', encode(('int', 1000)), 5, 2)
    yield write_line('Write::Unsigned(1000)', encode(('int', 1000)), 4, 2)
    yield write_line('Write::Text("IETF")', encode(('text', 'IETF')), 9, 4)
    yield write_line('Write::Text("IETF")', encode(('text', 'IETF')), 8, 4)
    yield write_line('Write::Null', b'\xf6', 4, 4)
    yield write_line('Write::Null', b'\xf6', 4, 5)
    yield write_line('Write::Null', b'\xf6', 4, (1 << 32) - 1)
    yield write_line('Write::Null', b'\xf6', 0, 0)


def cases():
    out = ['//! Generated by cbor/tests/reference.py.\n',
           'use super::{Key, Write, finds, fronts, item, parses, signed, steps, writes};', 'use stack_cbor::Kind;\n']
    names = []
    for name, lines in groups():
        for start in range(0, len(lines), 40):
            names.append(f'{name}_{start // 40 + 1}')
            out.append(function(names[-1], lines[start:start + 40]))
    out.append('pub fn run() -> u8 {')
    out += [f'    if !{name}() {{ return {number}; }}' for number, name in enumerate(names, 1)]
    out.append('    0\n}\n')
    return '\n'.join(out)


def main():
    path = Path(__file__).parent / 'src' / 'cases.rt'
    if sys.argv[1:] == ['--write']:
        path.write_text(cases(), encoding='utf-8')
    elif sys.argv[1:]:
        sys.exit(__doc__)
    count, accepted = check()
    if path.read_text(encoding='utf-8') != cases():
        sys.exit('src/cases.rt is not what this file makes')
    print(f'{count} texts, {accepted} of them in deterministic form. Both readers agree, and src/cases.rt is right.')


if __name__ == '__main__':
    main()
