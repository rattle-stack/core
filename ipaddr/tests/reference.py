#!/usr/bin/env python3
"""An independent model of stack_ipaddr. It makes the cases in src/cases.rt and the lemmas in ../lemmas/Borders.antt, compares the
two registry tables in the library with its own, and compares itself with Python's module `ipaddress`.

The rules for texts and the tables are written here a second time. Nothing of `ipaddress` is used in the model. Every difference
between the two has to have a reason in `reason_to_read` or `reason_to_reach`, or the script fails.

    python3 -B ipaddr/tests/reference.py                     check everything
    python3 -B ipaddr/tests/reference.py --write             write src/cases.rt and ../lemmas/Borders.antt again
    python3 -B ipaddr/tests/reference.py --pages V4 V6       compare the tables with the two saved pages of IANA
"""
import html
import ipaddress
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

# ---- The registries, read on 2027-01-02. The third part is the column "Globally Reachable" without footnotes.

PAGES = {
    4: ('https://www.iana.org/assignments/iana-ipv4-special-registry/', '2026-12-08'),
    6: ('https://www.iana.org/assignments/iana-ipv6-special-registry/', '2025-10-09'),
}
REGISTRY4 = [
    ('0.0.0.0/8', '"This network"', 'False'),
    ('0.0.0.0/32', '"This host on this network"', 'False'),
    ('10.0.0.0/8', 'Private-Use', 'False'),
    ('100.64.0.0/10', 'Shared Address Space', 'False'),
    ('127.0.0.0/8', 'Loopback', 'False'),
    ('169.254.0.0/16', 'Link Local', 'False'),
    ('172.16.0.0/12', 'Private-Use', 'False'),
    ('192.0.0.0/24', 'IETF Protocol Assignments', 'False'),
    ('192.0.0.0/29', 'IPv4 Service Continuity Prefix', 'False'),
    ('192.0.0.8/32', 'IPv4 dummy address', 'False'),
    ('192.0.0.9/32', 'Port Control Protocol Anycast', 'True'),
    ('192.0.0.10/32', 'Traversal Using Relays around NAT Anycast', 'True'),
    ('192.0.0.170/32', 'NAT64/DNS64 Discovery', 'False'),
    ('192.0.0.171/32', 'NAT64/DNS64 Discovery', 'False'),
    ('192.0.2.0/24', 'Documentation (TEST-NET-1)', 'False'),
    ('192.31.196.0/24', 'AS112-v4', 'True'),
    ('192.52.193.0/24', 'AMT', 'True'),
    ('192.88.99.0/24', 'Deprecated (6to4 Relay Anycast)', ''),
    ('192.88.99.2/32', '6a44-relay anycast address', 'False'),
    ('192.168.0.0/16', 'Private-Use', 'False'),
    ('192.175.48.0/24', 'Direct Delegation AS112 Service', 'True'),
    ('198.18.0.0/15', 'Benchmarking', 'False'),
    ('198.51.100.0/24', 'Documentation (TEST-NET-2)', 'False'),
    ('203.0.113.0/24', 'Documentation (TEST-NET-3)', 'False'),
    ('240.0.0.0/4', 'Reserved', 'False'),
    ('255.255.255.255/32', 'Limited Broadcast', 'False'),
]
REGISTRY6 = [
    ('::1/128', 'Loopback Address', 'False'),
    ('::/128', 'Unspecified Address', 'False'),
    ('::ffff:0:0/96', 'IPv4-mapped Address', 'False'),
    ('64:ff9b::/96', 'IPv4-IPv6 Translat.', 'True'),
    ('64:ff9b:1::/48', 'IPv4-IPv6 Translat.', 'False'),
    ('100::/64', 'Discard-Only Address Block', 'False'),
    ('100:0:0:1::/64', 'Dummy IPv6 Prefix', 'False'),
    ('2001::/23', 'IETF Protocol Assignments', 'False'),
    ('2001::/32', 'TEREDO', 'N/A'),
    ('2001:1::1/128', 'Port Control Protocol Anycast', 'True'),
    ('2001:1::2/128', 'Traversal Using Relays around NAT Anycast', 'True'),
    ('2001:1::3/128', 'DNS-SD Service Registration Protocol Anycast', 'True'),
    ('2001:2::/48', 'Benchmarking', 'False'),
    ('2001:3::/32', 'AMT', 'True'),
    ('2001:4:112::/48', 'AS112-v6', 'True'),
    ('2001:10::/28', 'Deprecated (previously ORCHID)', ''),
    ('2001:20::/28', 'ORCHIDv2', 'True'),
    ('2001:30::/28', 'Drone Remote ID Protocol Entity Tags (DETs) Prefix', 'True'),
    ('2001:db8::/32', 'Documentation', 'False'),
    ('2002::/16', '6to4', 'N/A'),
    ('2620:4f:8000::/48', 'Direct Delegation AS112 Service', 'True'),
    ('3fff::/20', 'Documentation', 'False'),
    ('5f00::/16', 'Segment Routing (SRv6) SIDs', 'False'),
    ('fc00::/7', 'Unique-Local', 'False'),
    ('fe80::/10', 'Link-Local Unicast', 'False'),
]
WIDTH = {4: 32, 6: 128}


# ---- The model. An address is a pair: 4 or 6, and its number.

OCTET = re.compile('0|[1-9][0-9]{0,2}')
PIECE = re.compile('[0-9a-fA-F]{1,4}')


def read4(text):
    parts = text.split('.')
    if len(parts) != 4 or not all(OCTET.fullmatch(part) and int(part) < 256 for part in parts):
        return None
    return int.from_bytes(bytes(map(int, parts)), 'big')


def pieces(text, last):
    """The pieces of a text without "::". With `last` the end may be an IPv4 address. None if the text is not right."""
    if not text:
        return []
    found = []
    parts = text.split(':')
    for place, part in enumerate(parts):
        if last and place == len(parts) - 1 and '.' in part:
            number = read4(part)
            if number is None:
                return None
            found += [number >> 16, number & 0xffff]
        elif PIECE.fullmatch(part):
            found.append(int(part, 16))
        else:
            return None
    return found


def read6(text):
    halves = text.split('::')
    if len(halves) > 2:
        return None
    front, back = pieces(halves[0], len(halves) == 1), pieces(halves[-1], True)
    if front is None or back is None:
        return None
    if len(halves) == 2:
        if len(front) + len(back) > 7:
            return None
        front += [0] * (8 - len(front) - len(back)) + back
    if len(front) != 8:
        return None
    return sum(piece << 16 * (7 - place) for place, piece in enumerate(front))


def read(text):
    for kind, reader in ((4, read4), (6, read6)):
        number = reader(text)
        if number is not None:
            return kind, number
    return None


def write(address):
    """RFC 5952."""
    kind, number = address
    dotted = '.'.join(str(byte) for byte in (number & 0xffffffff).to_bytes(4, 'big'))
    if kind == 4:
        return dotted
    if number >> 32 == 0xffff:
        return '::ffff:' + dotted
    groups = [number >> 16 * (7 - place) & 0xffff for place in range(8)]
    runs = [(size, -start) for start in range(8) for size in range(2, 9 - start) if not any(groups[start:start + size])]
    words = [f'{group:x}' for group in groups]
    if not runs:
        return ':'.join(words)
    size, start = max(runs)
    return ':'.join(words[:-start]) + '::' + ':'.join(words[size - start:])


def network(text):
    """The first address and the prefix length."""
    before, slash, after = text.rpartition('/')
    start = read(before)
    if not slash or start is None or not OCTET.fullmatch(after) or int(after) > WIDTH[start[0]]:
        return None
    length = int(after)
    return (start, length) if start[1] % 2 ** (WIDTH[start[0]] - length) == 0 else None


def contains(net, address):
    (kind, start), length = net
    return kind == address[0] and f'{start:0{WIDTH[kind]}b}'[:length] == f'{address[1]:0{WIDTH[kind]}b}'[:length]


def unmapped(address):
    kind, number = address
    return (4, number & 0xffffffff) if kind == 6 and number >> 32 == 0xffff else address


TABLE = {kind: [(network(block), value == 'True') for block, _, value in rows] for kind, rows in ((4, REGISTRY4), (6, REGISTRY6))}
MULTICAST, UNICAST, TRANSLATED = network('224.0.0.0/4'), network('2000::/3'), network('64:ff9b::/96')


def reachable(address):
    kind, number = address
    if contains(MULTICAST, address):
        return False
    if contains(TRANSLATED, address):
        return reachable((4, number & 0xffffffff))
    rows = [(net[1], answer) for net, answer in TABLE[kind] if contains(net, address)]
    return max(rows)[1] if rows else kind == 4 or contains(UNICAST, address)


# ---- Texts and addresses for the cases

TEXTS4 = [
    '0.0.0.0', '127.0.0.1', '8.8.8.8', '255.255.255.255', '192.0.2.1', '1.22.133.244', '10.100.99.9', '0177.0.0.1', '010.8.8.8',
    '127.0.0.01', '127.0.0.00', '00.0.0.0', '08.8.8.8', '0x7f.0.0.1', '0x7f000001', '2130706433', '017700000001', '127.1', '127.0.1', '127',
    '', '.', '...', '1.2.3.', '.1.2.3', '1..2.3', '1.2.3.4.', '.1.2.3.4', '1.2.3.4.5', '256.1.1.1', '1.256.1.1', '1.1.1.256', '1.1.1.260',
    '1.1.1.299', '1.1.1.300', '1.1.1.999', '1.1.1.1000', '1.1.1.4294967297', '1.1.1.18446744073709551617', ' 1.2.3.4', '1.2.3.4 ',
    '1.2.3.4\n', '1.2.3.4\0', '1. 2.3.4', '+1.2.3.4', '-1.2.3.4', '1.2.3.-4', '1,2,3,4', '1.2.3.4/32', '1.2.3.4:80', '1.2.3.a',
    '\u0661.2.3.4', '\uff11.2.3.4', '1\u30022.3.4', '1.2.3./', '1.2.3.:', '100.200.250.255', '199.209.249.0',
]
TEXTS6 = [
    # RFC 4291, section 2.2
    'ABCD:EF01:2345:6789:ABCD:EF01:2345:6789', '2001:DB8:0:0:8:800:200C:417A', 'FF01:0:0:0:0:0:0:101', '0:0:0:0:0:0:0:1', '0:0:0:0:0:0:0:0',
    '2001:DB8::8:800:200C:417A', 'FF01::101', '::1', '::', '0:0:0:0:0:0:13.1.68.3', '0:0:0:0:0:FFFF:129.144.52.38', '::13.1.68.3',
    '::FFFF:129.144.52.38',
    # RFC 5952, sections 1, 2, 4 and 5
    '2001:db8:0:0:1:0:0:1', '2001:0db8:0:0:1:0:0:1', '2001:db8::1:0:0:1', '2001:db8::0:1:0:0:1', '2001:0db8::1:0:0:1', '2001:db8:0:0:1::1',
    '2001:db8:0000:0:1::1', '2001:DB8:0:0:1::1', '2001:db8:aaaa:bbbb:cccc:dddd:eeee:0001', '2001:db8:aaaa:bbbb:cccc:dddd:eeee:1',
    '2001:db8:aaaa:bbbb:cccc:dddd::1', '2001:db8:aaaa:bbbb:cccc:dddd:0:1', '2001:db8:0:0:0::1', '2001:db8:0:0::1', '2001:db8::1',
    '2001:db8::2:1', '2001:db8::1:1:1:1:1', '2001:db8:0:1:1:1:1:1', '2001:0:0:1:0:0:0:1', '::ffff:192.0.2.1', '::ffff:0:192.0.2.1',
    '64:ff9b::192.0.2.33',
    # "::" at each place, for one group and for none
    '1:2:3:4:5:6:7::', '::2:3:4:5:6:7:8', '1:2:3::5:6:7:8', '1:2:3:4:5:6::8', '1:2:3:4:5:6:7:8::', '::1:2:3:4:5:6:7:8', '1:2:3:4::5:6:7:8',
    '1:2:3:4:5::1.2.3.4', '1:2:3:4:5:6::1.2.3.4', '::1:2:3:4:5:1.2.3.4', '::1:2:3:4:5:6:1.2.3.4', '1::', '1:2::', '::0', '0::0', '0::',
    # Wrong ones
    ':', ':::', '::::', ':::1', '1:::2', '1:::', '1::2::3', '::1::', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7:8:', ':1:2:3:4:5:6:7:8',
    '1:2:3:4:5:6:7:', ':2:3:4:5:6:7:8', '::1:', ':1::', '12345::', '::00001', '::12345', '::g', '::G', '::-1', '::+1', '::0x1', ':: 1', ' ::1',
    '::1 ', '::1\n', '::1%eth0', 'fe80::1%1', 'fe80::1%', '[::1]', '::1/128', '::1#', '::/', '\uff11::', '::ffff:0177.0.0.1',
    '::ffff:127.0.0.01', '::ffff:127.1', '::ffff:127.0.0.1.1', '::ffff:256.0.0.1', '::ffff:127.0.0.1:1', '::127.0.0.1:1', '1.2.3.4::',
    '1.2.3.4::1', '::1.2.3.4::', '1:2:3:4:5:6:7:1.2.3.4', '1:2:3:4:5:1.2.3.4', '1:2:3:4:5:6:1.2.3.4', '::.1.2.3', '::1.2.3', '::1.2.3.4.',
    '::a.1.1.1', '1:2:3:4:5:6:1.2.3.4:', '::ffff:7f00:1', '::ffff:7f00:0001', '::FfFf:7F00:1', '0000:0000:0000:0000:0000:ffff:255.255.255.255',
    '0:0:0:0:0:ffff:7f00:1', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '::ffff:0.0.0.0', '::fffe:1.2.3.4', '::1:ffff:1.2.3.4', '::1.2.3.4',
    '::@', '::`', '::/1', 'a:b:c:d:e:f:A:F', '::F', '::f', '::9', '::a', '::A',
]
NETWORKS = [
    '10.0.0.0/8', '10.0.0.0/08', '10.0.0.0/008', '10.0.0.1/8', '10.0.0.0/33', '10.0.0.0/32', '10.0.0.0/', '10.0.0.0', '/8', '/', '', '10.0.0.0//8',
    '10.0.0.0/8/', '10.0.0.0/8/8', '/10.0.0.0/8', '10.0.0.0/8 ', '10.0.0.0/ 8', '10.0.0.0/+8', '10.0.0.0/-8', '10.0.0.0/0x8',
    '10.0.0.0/255.0.0.0', '10.0.0.0/0.255.255.255', '010.0.0.0/8', '10/8', '0.0.0.0/0', '0.0.0.0/00', '0.0.0.1/0', '128.0.0.0/1', '128.0.0.0/0',
    '1.2.3.4/32', '1.2.3.5/31', '1.2.3.4/31', '10.0.0.0/256', '10.0.0.0/264', '10.0.0.0/4294967304', '10.0.0.0/\uff18', '::/0', '::/128', '::/129', '::/255',
    '::/256', '::1/0', '::1/128', '::1/127', '::ffff:10.0.0.0/104', '::ffff:10.0.0.1/104', '::ffff:10.0.0.0/8', '2001:db8::/32', '2001:DB8::/032',
    '2001:db8::1/32', '2001:0DB8:0000:CD30:0000:0000:0000:0000/60', '2001:0DB8::CD30:0:0:0:0/60', '2001:0DB8:0:CD30::/60', '2001:0DB8:0:CD3/60',
    '2001:0DB8::CD30/60', '2001:0DB8::CD3/60', 'fe80::%1/10', 'fe80::/10%1', 'fe80::/10', '8000::/1', '8000::/0',
]
INSIDE = [
    ('10.0.0.0/8', ['10.0.0.0', '10.255.255.255', '11.0.0.0', '9.255.255.255', '::ffff:10.0.0.1', '::10.0.0.1', '::a00:1']),
    ('0.0.0.0/0', ['0.0.0.0', '255.255.255.255', '::', '::ffff:1.2.3.4']),
    ('::/0', ['::', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '0.0.0.0', '::ffff:1.2.3.4']),
    ('1.2.3.4/32', ['1.2.3.4', '1.2.3.5', '::ffff:1.2.3.4']),
    ('1.2.3.4/31', ['1.2.3.3', '1.2.3.4', '1.2.3.5', '1.2.3.6']),
    ('128.0.0.0/1', ['127.255.255.255', '128.0.0.0', '255.255.255.255']),
    ('::ffff:10.0.0.0/104', ['10.0.0.1', '::ffff:10.0.0.1', '::ffff:11.0.0.1']),
    ('::1/128', ['::1', '::', '::2', '0.0.0.1']),
    ('2001:db8::/32', ['2001:db8::', '2001:db8:ffff:ffff:ffff:ffff:ffff:ffff', '2001:db7:ffff:ffff:ffff:ffff:ffff:ffff', '2001:db9::']),
    ('2001:db8:0:cd30::/60', ['2001:db8:0:cd3f::1', '2001:db8:0:cd40::', '2001:db8:0:cd2f::']),
    ('2001:db8::/64', ['2001:db8::ffff:ffff:ffff:ffff', '2001:db8:0:1::']),
    ('2001:db8::/65', ['2001:db8::7fff:ffff:ffff:ffff', '2001:db8::8000:0:0:0']),
    ('8000::/1', ['7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '8000::']),
]
INNER = ['0.0.0.0', '10.0.0.1', '127.0.0.1', '8.8.8.8', '169.254.169.254', '192.0.0.9', '192.0.0.8', '224.0.0.1', '240.0.0.1', '255.255.255.255']
ALONE = [
    '1.1.1.1', '8.8.8.8', '169.254.169.254', '192.0.0.7', '192.0.0.11', '192.0.0.169', '192.0.0.172', '223.255.255.255', '224.0.0.0',
    '239.255.255.255', 'ff02::1', 'ff0e::1', 'fec0::1', 'fe80::1', 'fd00::1', '2000::', '1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '3fff:1000::',
    '3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', '4000::', '::2', '64:ff9b:1:ffff::1', '64:ff9b:2::', '2002:808:808::1', '2002:7f00:1::', '2001:0:808:808::1',
    '2606:4700:4700::1111', '2001:1::', '2001:1::4', '2001:4:111::', '2001:1ff::', '2001:200::', '2001:db8::1',
    'fd00:ec2::254', '168.63.129.16', '64:ff9b::168.63.129.16',
]


def borders(kind):
    """The first and the last address of each block, and the ones before and behind, with the title of the block."""
    extra = [('224.0.0.0/4', 'Multicast', '')] if kind == 4 else [('2000::/3', 'Global Unicast', ''), ('ff00::/8', 'Multicast', ''), ('fec0::/10', 'Site-Local', '')]
    seen = set()
    for block, name, _ in (REGISTRY4 if kind == 4 else REGISTRY6) + extra:
        (_, start), length = network(block)
        end = start + 2 ** (WIDTH[kind] - length) - 1
        for number in (start - 1, start, end, end + 1):
            if 0 <= number < 2 ** WIDTH[kind] and number not in seen:
                seen.add(number)
                yield (kind, number), f'{block} {name}'


def embedded():
    """IPv4 addresses in the IPv6 forms that hold one."""
    for text in INNER:
        number = read4(text)
        for form in (0xffff << 32, 0x64ff9b << 96, 0x64ff9b0001 << 80, 0):
            yield 6, form + number
        yield 6, 0x2002 << 112 | number << 80
        yield 6, 0x2001 << 112 | number << 64


def random_address(rng):
    if rng.random() < 0.3:
        return 4, rng.choice([rng.getrandbits(32), rng.getrandbits(8) << 24 | rng.getrandbits(4)])
    groups = [rng.choice([0, 0, 0, rng.getrandbits(4), rng.getrandbits(8), rng.getrandbits(12), rng.getrandbits(16)]) for _ in range(8)]
    return 6, sum(group << 16 * place for place, group in enumerate(groups))


def loose(address, rng):
    """A text for the address that is often not the one of RFC 5952, and is always right."""
    kind, number = address
    if kind == 4:
        return write(address)
    groups = [number >> 16 * (7 - place) & 0xffff for place in range(8)]
    words = [rng.choice([f'{group:x}', f'{group:X}', f'{group:04x}', f'{group:03X}']) for group in groups]
    if rng.random() < 0.3:
        words[6:] = [write((4, number & 0xffffffff))]
    size = len(words) - (1 if '.' in words[-1] else 0)
    runs = [(a, b) for a in range(size) for b in range(a + 1, size + 1) if not any(groups[a:b])]
    if runs and rng.random() < 0.7:
        a, b = rng.choice(runs)
        return ':'.join(words[:a]) + '::' + ':'.join(words[b:])
    return ':'.join(words)


def spoiled(text, rng):
    """The same text with one to three small changes. It may still be right."""
    for _ in range(rng.randint(1, 3)):
        place = rng.randrange(len(text) + 1)
        change = rng.randrange(4)
        letter = rng.choice('0123456789abcdefABCDEF::::....//g%x ')
        if change == 0:
            text = text[:place] + letter + text[place:]
        elif change == 1:
            text = text[:place] + letter + text[place + 1:]
        elif change == 2:
            text = text[:place] + text[place + 1:]
        else:
            text = text[:place] + text[max(0, place - 2):]
    return text


def random_texts(rng, count):
    for _ in range(count):
        address = random_address(rng)
        text = loose(address, rng)
        if read(text) != address:
            raise ValueError(f'the model does not read {text}')
        yield text
        yield spoiled(text, rng)


def random_networks(rng, count):
    for _ in range(count):
        kind, number = random_address(rng)
        length = rng.randint(0, WIDTH[kind])
        clear = number >> (WIDTH[kind] - length) << (WIDTH[kind] - length)
        yield f'{loose((kind, clear), rng)}/{length}'
        yield f'{loose((kind, number), rng)}/{length}'


def addresses(rng, count):
    """Addresses to write: each pattern of zeros, each length of a piece, and random ones."""
    for pattern in range(256):
        yield 6, sum((0 if pattern >> place & 1 else 0xa0b0 + place) << 16 * place for place in range(8))
    for group in (1, 0xf, 0x10, 0xff, 0x100, 0xfff, 0x1000, 0xffff, 0x10f, 0x1001):
        yield 6, group << 112 | group
    for number in (0, 9, 10, 99, 100, 109, 110, 255, 256, 0x0a64c8ff, 2 ** 32 - 1):
        yield 4, number
        yield 6, 0xffff << 32 | number
    for _ in range(count):
        yield random_address(rng)


# ---- Writing src/cases.rt and lemmas/Borders.antt

def literal(text):
    return 'b"' + ''.join(chr(byte) if 32 <= byte < 127 and byte not in b'"\\' else f'\\x{byte:02x}' for byte in text.encode()) + '"'


def shown(address):
    if address is None:
        return 'None'
    kind, number = address
    return f'Some(V{kind}(0x{number:x}))'


def groups():
    rng = random.Random(5952)
    yield 'ipv4', [f'reads({literal(text)}, {shown(read(text))})' for text in TEXTS4]
    yield 'ipv6', [f'reads({literal(text)}, {shown(read(text))})' for text in TEXTS6]
    yield 'random_text', [f'reads({literal(text)}, {shown(read(text))})' for text in random_texts(rng, 200)]
    yield 'written', [f'writes(V{kind}(0x{number:x}), {literal(write((kind, number)))})' for kind, number in addresses(rng, 100)]
    nets = []
    for text in NETWORKS + list(random_networks(rng, 80)):
        net = network(text)
        nets.append(f'network({literal(text)}, {shown(net and net[0])}, {net[1] if net else 0})')
    yield 'network', nets
    inside = []
    for block, rows in INSIDE:
        inside += [f'inside({literal(block)}, {literal(row)}, {str(contains(network(block), read(row))).lower()})' for row in rows]
    yield 'inside', inside
    reach = [address for kind in (4, 6) for address, _ in borders(kind)] + [read(text) for text in ALONE] + list(embedded())
    reach += [random_address(rng) for _ in range(60)]
    yield 'reach', [f'reaches(V{kind}(0x{number:x}), {str(reachable((kind, number))).lower()})' for kind, number in reach]


def cases():
    out = ['//! Generated by ipaddr/tests/reference.py.\n',
           'use super::{inside, network, reaches, reads, writes};\nuse stack_ipaddr::Address::{V4, V6};\n']
    calls, count = [], 0
    for group, rows in groups():
        count += len(rows)
        for start in range(0, len(rows), 20):
            name = f'{group}_{start // 20 + 1}'
            calls.append(name)
            body = ''.join(f'    if !{row} {{ return false; }}\n' for row in rows[start:start + 20])
            out.append(f'fn {name}() -> bool {{\n{body}    true\n}}\n')
    if len(calls) > 240:
        raise ValueError('too many groups for a u8')
    out.append('/// Zero, or the number of the first group with a case that fails.\npub fn all() -> u8 {')
    out += [f'    if !{name}() {{ return {number}; }}' for number, name in enumerate(calls, 10)]
    out.append('    0\n}\n')
    return '\n'.join(out), count, len(calls)


def lemmas():
    out = ['''-- Generated by ipaddr/tests/reference.py. For each block in the two registries, the answer at its first and its last address, and
-- at the addresses before and behind. The checker computes `global4` and `global6` for each.

from Prim.Native.Nat use ℕ
from Rattle.stack_ipaddr.specs.Registry use global4, global6, ip, ip6
from native.Bool use implb as unused
from std.Bool use Bool, cond, false, true, ◌&&◌
from std.List use List, [], ◌∷◌
from std.Path use refl, ◌≡◌

-- Whether a function gives the second part of each row for the first.
abbrev pub gives : (ℕ → Bool) → List (ℕ × Bool) → Bool
gives f [] = true
gives f (row ∷ rows) = cond row.1 (f row.0) (cond (f row.0) false true) && gives f rows
'''.replace('from native.Bool use implb as unused\n', '')]
    for kind in (4, 6):
        rows = list(borders(kind))
        previous = None
        lines = []
        for (_, number), block in rows:
            if block != previous:
                lines.append(f'  -- {block}')
                previous = block
            if kind == 4:
                value = 'ip ' + ' '.join(str(byte) for byte in number.to_bytes(4, 'big'))
            else:
                value = 'ip6 [ ' + ', '.join(f'0x{number >> 16 * (7 - place) & 0xffff:x}' for place in range(8)) + ' ]'
            lines.append(f'  {"" if not any(not line.startswith("  --") for line in lines) else "∷ "}({value}, {str(reachable((kind, number))).lower()})')
        out.append(f'abbrev pub borders{kind} : List (ℕ × Bool)\nborders{kind} =\n' + '\n'.join(lines) + '\n  ∷ []\n')
        out.append(f'pub borders{kind}-right : gives global{kind} borders{kind} ≡ true\nborders{kind}-right = refl\n')
    return '\n'.join(out)


# ---- The tables in the library

def check_tables():
    spec = (ROOT / 'specs/Registry.antt').read_text(encoding='utf-8')
    code = (ROOT / 'src/lib.rt').read_text(encoding='utf-8')
    for kind, rows in ((4, REGISTRY4), (6, REGISTRY6)):
        page, date = PAGES[kind]
        if not re.search(re.escape(page) + r'\s+last updated ' + date, spec):
            raise ValueError(f'specs/Registry.antt has another date for {page}')
        found = []
        body = spec.split(f'registry{kind} =\n')[1].split('∷ []')[0]
        for line in body.splitlines():
            if not line.strip():
                continue
            start, length, value, comment = re.fullmatch(r'\s*(?:∷ )?\((ip6? .*?), (\d+), (\S+)\)\s+-- (.*)', line).groups()
            if kind == 4:
                number = int.from_bytes(bytes(map(int, start.split()[1:])), 'big')
            else:
                parts = [int(part, 0) for part in re.findall(r'\b0x[0-9a-f]+|\b\d+', start[3:])]
                number = sum(part << 16 * (7 - place) for place, part in enumerate(parts))
            value = {'true': 'True', 'false': 'False', 'blank': '', 'n/a': 'N/A'}[value]
            found.append(((kind, number), int(length), value, ' '.join(comment.replace(', ', ' ').split())))
        expected = []
        for block, name, value in rows:
            (first, length) = network(block)
            expected.append((first, length, value, block + ' ' + ('(the same row)' if block == '192.0.0.171/32' else name)))
        if found != expected:
            raise ValueError(f'specs/Registry.antt: {[pair for pair in zip(found, expected) if pair[0] != pair[1]]}')
        body = re.search(rf'const REGISTRY{kind}: [^=]*= \[\n(.*?)\n\];', code, re.S)[1]
        found = re.findall(r'\((0x[0-9a-f_]+), (\d+), (true|false)\), // (\S+?),?\n', body + '\n')
        if [(int(a.replace('_', ''), 16), int(b), c, d) for a, b, c, d in found] != [
                (network(block)[0][1], network(block)[1], str(value == 'True').lower(), block) for block, _, value in rows]:
            raise ValueError(f'src/lib.rt has another REGISTRY{kind}')


def check_examples():
    """The texts that lemmas/Examples.antt refuses, and those that it reads."""
    text = (ROOT / 'lemmas/Examples.antt').read_text(encoding='utf-8')
    refused = re.findall(r'Refused([46]) \(bytes "([^"]*)"\)', text)
    if len(refused) < 20 or any((read4 if kind == '4' else read6)(one) is not None for kind, one in refused):
        raise ValueError('lemmas/Examples.antt refuses another text')


def check_pages(names):
    for (kind, rows), name in zip(((4, REGISTRY4), (6, REGISTRY6)), names):
        text = re.sub(r'\s+', ' ', Path(name).read_text(encoding='utf-8'))
        if not re.search(r'Last Updated\W*(?:<[^>]*>\s*)*' + PAGES[kind][1], text):
            raise ValueError(f'{name} has another date')
        found = []
        for row in re.findall(r'<tr[^>]*>(.*?)</tr>', text):
            cells = [re.sub(r'\s*\[\d+\]', '', html.unescape(re.sub(r'<[^>]*>', '', cell))).strip()
                     for cell in re.findall(r'<td[^>]*>(.*?)</td>', row)]
            if len(cells) == 10:
                found += [(block, cells[1], cells[8]) for block in cells[0].split(', ')]
        if found != rows:
            raise ValueError(f'{name}: {[pair for pair in zip(found, rows) if pair[0] != pair[1]]}')
        print(f'{len(rows)} blocks are those of {name}, last updated {PAGES[kind][1]}.')


# ---- Python's module. Each difference needs a reason.

OLD = sys.version_info < (3, 13)
NEWER = ['100:0:0:1::/64', '2001:1::3/128', '5f00::/16'] + (['3fff::/20', '2002::/16', '64:ff9b:1::/48', '192.0.0.0/24', '2001::/23'] if OLD else [])


def python(function, text):
    try:
        found = function(text)
    except ValueError:
        return None
    return found


def reason_to_read(text, mine, theirs):
    if mine is None and '%' in text:
        return 'Python reads a zone id'
    return None


def reason_for_network(text, mine, theirs):
    before, slash, after = text.rpartition('/')
    if mine is not None:
        return None
    if not slash:
        return 'Python reads an address without a length as a network'
    if '%' in text:
        return 'Python reads a zone id'
    if re.fullmatch('0[0-9]+', after):
        return 'Python takes a length with a zero in front'
    if '.' in after:
        return 'Python takes a mask for a length'
    return None


def reason_to_reach(address, mine, theirs):
    kind, number = address
    if unmapped(address) != address:
        return 'Python answers for the IPv4 address in an IPv4-mapped one'
    if contains(MULTICAST, address) or (kind == 6 and number >> 120 == 0xff):
        return 'Python calls multicast global'
    if contains(TRANSLATED, address):
        return 'Python calls all of 64:ff9b::/96 global'
    if contains(network('192.88.99.0/24'), address):
        return 'Python has no row for 192.88.99.0/24'
    if any(contains(network(block), address) for block in NEWER):
        return 'Python has an older table'
    if kind == 6 and not contains(UNICAST, address) and not any(contains(net, address) for net, _ in TABLE[6]):
        return 'Python calls an IPv6 address in no row global, also outside of 2000::/3'
    return None


def compare():
    """What differs, with the number of texts and one of them."""
    rng = random.Random(4291)
    found = {}

    def note(what, reason, thing, mine, theirs):
        if reason is None:
            raise ValueError(f'{what}: {thing!r} is {mine} here and {theirs} in Python')
        count, first = found.get((what, reason), (0, thing))
        found[what, reason] = count + 1, first

    texts = TEXTS4 + TEXTS6 + list(random_texts(rng, 50000))
    for text in texts:
        mine, theirs = read(text), python(ipaddress.ip_address, text)
        theirs = theirs and (theirs.version, int(theirs))
        if mine != theirs:
            note('reading', reason_to_read(text, mine, theirs), text, mine, theirs)
    nets = NETWORKS + list(random_networks(rng, 20000)) + [spoiled(text, rng) for text in random_networks(rng, 20000)]
    for text in nets:
        mine, theirs = network(text), python(ipaddress.ip_network, text)
        theirs = theirs and ((theirs.version, int(theirs.network_address)), theirs.prefixlen)
        if mine != theirs:
            note('networks', reason_for_network(text, mine, theirs), text, mine, theirs)
    numbers = [address for kind in (4, 6) for address, _ in borders(kind)] + [read(text) for text in ALONE] + list(embedded())
    numbers += list(addresses(rng, 50000)) + [(4, rng.getrandbits(32)) for _ in range(50000)] + [(6, rng.getrandbits(128)) for _ in range(20000)]
    for net, _ in TABLE[4] + TABLE[6]:
        (kind, start), length = net
        numbers += [(kind, start + rng.getrandbits(WIDTH[kind] - length)) for _ in range(200)]
    for address in numbers:
        kind, number = address
        other = (ipaddress.IPv4Address if kind == 4 else ipaddress.IPv6Address)(number)
        if read(write(address)) != address:
            raise ValueError(f'{address} is written as {write(address)}')
        if write(address) != str(other):
            reason = 'Python before 3.13 writes IPv4-mapped addresses without dots' if OLD and unmapped(address) != address else None
            note('writing', reason, write(address), write(address), str(other))
        if reachable(address) != other.is_global:
            note('is_global', reason_to_reach(address, reachable(address), other.is_global), write(address), reachable(address), other.is_global)
        for _ in range(2):
            length = rng.randint(0, WIDTH[kind])
            start = number >> (WIDTH[kind] - length) << (WIDTH[kind] - length)
            near = kind, number ^ 1 << rng.randrange(WIDTH[kind])
            their_net = (ipaddress.IPv4Network if kind == 4 else ipaddress.IPv6Network)((start, length))
            their_near = (ipaddress.IPv4Address if kind == 4 else ipaddress.IPv6Address)(near[1])
            if contains(((kind, start), length), near) != (their_near in their_net):
                raise ValueError(f'contains: {their_net} {their_near}')
    return len(texts), len(nets), len(numbers), found


def main():
    check_tables()
    check_examples()
    if sys.argv[1:2] == ['--pages']:
        check_pages(sys.argv[2:4])
        return
    text, count, number = cases()
    files = {HERE / 'src/cases.rt': text, ROOT / 'lemmas/Borders.antt': lemmas()}
    for path, whole in files.items():
        if sys.argv[1:] == ['--write']:
            path.write_text(whole, encoding='utf-8')
        if not path.exists() or path.read_text(encoding='utf-8') != whole:
            sys.exit(f'{path.name} is stale. Run this with --write and read the changes.')
    texts, nets, numbers, found = compare()
    print(f'Compared with ipaddress of Python {sys.version.split()[0]}: {texts} texts, {nets} networks and {numbers} addresses. Differences:')
    for (what, reason), (times, first) in sorted(found.items()):
        print(f'  {what}: {reason}. {times} times, such as {first!r}')
    print(f'{count} cases in {number} groups. All are current.')


if __name__ == '__main__':
    main()
