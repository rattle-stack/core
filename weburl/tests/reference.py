#!/usr/bin/env python3
"""An independent model of stack_weburl. It makes the cases in src/cases.rt, and compares itself with other readers of URLs:

  * the regular expression of RFC 3986, appendix B;
  * `urllib.parse.urlsplit` of the Python that runs it;
  * the class `URL` of Node, which follows the URL Standard of the WHATWG, if a `node` is installed.

A text that is accepted here must have the same parts for all of them. A text that is refused here has to have a reason in `REASONS`,
and the script prints how often each other reader accepts a text with that reason.

    python3 -B weburl/tests/reference.py             check everything
    python3 -B weburl/tests/reference.py --write     write src/cases.rt again
"""
import ipaddress
import json
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent

# ---- The model. It is one regular expression for the form, and a few rules for what the form cannot say.

LABEL = r'(?!-)[a-z0-9-]{1,63}(?<!-)'
PLAIN = r"A-Za-z0-9._~!$&()*+,;=:/\-"
PCT = r'%[0-9A-Fa-f]{2}'
URL = re.compile(
    rf'(https?)://((\[([0-9A-Fa-f:.]+)\]|{LABEL}(?:\.{LABEL})*)(?::([1-9][0-9]*))?)'
    rf"((?:/(?:[{PLAIN}']|{PCT})*)?)(?:\?((?:[{PLAIN}?]|{PCT})*))?(?:\#((?:[{PLAIN}'?]|{PCT})*))?", re.ASCII)
IPV4 = re.compile(r'(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?!$)|$)){4}', re.ASCII)
DOTS = re.compile(r'(?:\.|%2e){1,2}', re.ASCII | re.IGNORECASE)


def number_last(name):
    """Whether the last label is one that the URL Standard takes for a number."""
    return re.fullmatch(r'(?:.*\.)?(?:[0-9]+|0x[0-9a-fA-F]*)', name, re.ASCII) is not None


def read(text):
    """The parts of a URL: scheme, authority, host, port, whether that is written, path, query and fragment. None if it is none."""
    found = URL.fullmatch(text)
    if not found:
        return None
    scheme, authority, host, inside, port, path, query, fragment = found.groups()
    if inside is not None:
        try:
            host = 6, int(ipaddress.IPv6Address(inside))
        except ValueError:
            return None
    elif IPV4.fullmatch(host):
        host = 4, int(ipaddress.IPv4Address(host))
    elif len(host) > 253 or number_last(host):
        return None
    if port is not None and int(port) > 65535:
        return None
    if any(DOTS.fullmatch(segment) for segment in path.split('/')):
        return None
    number = int(port) if port is not None else {'http': 80, 'https': 443}[scheme]
    return scheme, authority, host, number, port is not None, path, query, fragment


# ---- Why a text is refused. The first rule that fits is the reason. Nothing here decides: `read` does.

def authority_of(text):
    """What stands between "://" and the next "/", "?", "#" or backslash."""
    found = re.match(r'[^:/?#\\]*:[/\\]*([^/?#\\]*)', text, re.DOTALL)
    return found.group(1) if found else ''


def host_of(text):
    """The host of that, without user info and port."""
    authority = authority_of(text).rpartition('@')[2]
    return re.sub(r':[^:\]]*$', '', authority)


def port_of(text):
    found = re.search(r':([^:\]]*)$', authority_of(text).rpartition('@')[2])
    return found.group(1) if found else None


def rest_of(text):
    """What stands behind the authority: path, query and fragment."""
    return re.fullmatch(r'[^:/?#\\]*:[/\\]*[^/?#\\]*([^?#]*)(\?[^#]*)?(#.*)?', text, re.DOTALL).groups('')


REASONS = [
    ('a control byte, a blank, or a byte of 128 or above', lambda t: re.search(r'[^!-~]', t)),
    ('no scheme http or https', lambda t: not re.match(r'https?:', t, re.IGNORECASE)),
    ('a backslash', lambda t: '\\' in t),
    ('not exactly two slashes before the host', lambda t: not re.match(r'[a-z]+://(?!/)', t, re.IGNORECASE)),
    ('an at sign', lambda t: '@' in t),
    ('no host', lambda t: host_of(t) == ''),
    ('capital letters in the scheme or the name', lambda t: re.match(r'[a-z]*[A-Z]', t) or '[' not in host_of(t) and re.search('[A-Z]', host_of(t))),
    ('an IPv6 zone id', lambda t: re.match(r'\[.*%', host_of(t))),
    ('a percent sign in the host', lambda t: '%' in host_of(t)),
    ('brackets without an IPv6 address', lambda t: re.search(r'[][]', authority_of(t)) and not good_bracket(host_of(t))),
    ('a dot at the end of the host', lambda t: host_of(t).endswith('.')),
    ('an IPv4 address in another spelling, or another name that ends in a number',
     lambda t: '[' not in host_of(t) and not IPV4.fullmatch(host_of(t)) and number_last(host_of(t))),
    ('an empty label', lambda t: '[' not in host_of(t) and '' in host_of(t).split('.')),
    ('a label that starts or ends with a hyphen', lambda t: '[' not in host_of(t) and re.search(r'(^|\.)-|-(\.|$)', host_of(t))),
    ('a byte in the host that is no letter, digit, hyphen or dot', lambda t: '[' not in host_of(t) and re.search(r'[^a-z0-9.-]', host_of(t))),
    ('a label above 63 bytes, or a name above 253', lambda t: '[' not in host_of(t) and (len(host_of(t)) > 253 or max(map(len, host_of(t).split('.'))) > 63)),
    ('an empty port', lambda t: port_of(t) == ''),
    ('a port that is no number', lambda t: port_of(t) is not None and not re.fullmatch('[0-9]+', port_of(t))),
    ('port 0', lambda t: port_of(t) is not None and int(port_of(t)) == 0),
    ('a zero in front of the port', lambda t: port_of(t) is not None and port_of(t).startswith('0')),
    ('a port above 65535', lambda t: port_of(t) is not None and int(port_of(t)) > 65535),
    ('a percent sign without two digits', lambda t: re.search(r'%(?![0-9A-Fa-f]{2})', t)),
    ('a byte that RFC 3986 allows nowhere, or brackets behind the host',
     lambda t: re.search(r'["<>^`{|}]', t) or re.search(r'[][]', ''.join(rest_of(t)))),
    ("an apostrophe in the query", lambda t: "'" in rest_of(t)[1]),
    ('a second # in the fragment', lambda t: '#' in rest_of(t)[2][1:]),
    ('a dot segment', lambda t: any(DOTS.fullmatch(segment) for segment in rest_of(t)[0].split('/'))),
]


def good_bracket(host):
    try:
        ipaddress.IPv6Address(host[1:-1])
    except ValueError:
        return False
    return host[0] == '[' and host[-1] == ']' and '%' not in host


def reason(text):
    for name, rule in REASONS:
        if rule(text):
            return name
    raise ValueError(f'{text!r} is refused, and no reason fits')


# ---- Other readers. Each gives scheme, host, port, path, query and fragment, or None.

APPENDIX_B = re.compile(r'^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?', re.DOTALL)


def appendix_b(text):
    groups = APPENDIX_B.match(text).groups()
    return groups[1], groups[3], groups[4], groups[6], groups[8]


def python(text):
    try:
        it = urlsplit(text)
        port = it.port
        host = it.hostname
    except ValueError:
        return None
    if it.scheme not in ('http', 'https') or not host:
        return None
    return it.scheme, host, port or {'http': 80, 'https': 443}[it.scheme], it.path, it.query, it.fragment


NODE = r'''
const texts = JSON.parse(require('fs').readFileSync(0, 'utf8'));
console.log(JSON.stringify(texts.map(text => {
  let it;
  try { it = new URL(text); } catch { return null; }
  if (it.protocol !== 'http:' && it.protocol !== 'https:') return null;
  return [it.href, it.protocol.slice(0, -1), it.hostname, Number(it.port) || (it.protocol === 'http:' ? 80 : 443), it.pathname, it.search,
    it.hash];
})));
'''


def node(texts):
    program = shutil.which('node')
    if not program:
        return None, None
    version = subprocess.run([program, '-p', 'process.version + ", ada " + process.versions.ada'], capture_output=True, text=True, check=True)
    done = subprocess.run([program, '-e', NODE], input=json.dumps(texts), capture_output=True, text=True, check=True)
    return version.stdout.strip(), json.loads(done.stdout)


def number_of(host):
    """A host as a number if it is an address, so that two spellings of it are the same."""
    try:
        it = ipaddress.ip_address(host.strip('[]'))
    except ValueError:
        return host
    return it.version, int(it)


# ---- Texts

LONG63 = 'a' * 63
NAME253 = '.'.join([LONG63, LONG63, LONG63, 'b' * 61])

# Texts with a meaning of their own: the examples of the README and of lemmas/Examples.antt, and well-known tricks.
GOOD = [
    'http://good.example', 'https://good.example/', 'https://good.example/hook?id=7', 'http://good.example?', 'http://good.example#',
    'http://good.example?#', 'http://good.example/?#', 'http://good.example?a=b', 'http://good.example#top', 'http://good.example#?',
    'http://good.example??', 'https://xn--bcher-kva.example:8443/a//b%2F/...;v=1?q=/../?&x=%00#it\'s?',
    'http://a', 'http://localhost/', 'http://1.example', 'http://1.2.3.4.example/', 'http://a.1b/', 'http://a.0xg/', 'http://0x.a/',
    'http://r3---sn-4g5e.example/', 'http://a0', 'http://0.0.0.0', 'http://255.255.255.255/', 'http://127.0.0.1:8080/',
    'http://169.254.169.254/latest/meta-data/', 'http://8.8.8.8', 'http://[::1]', 'http://[::1]:80', 'http://[::]/', 'http://[::ffff:127.0.0.1]/',
    'http://[::ffff:7F00:1]/', 'https://[2001:DB8:0:0:8:800:200c:417a]:65535/x', 'http://[1:2:3:4:5:6:7::]/', 'http://[1:2:3:4:5:6:1.2.3.4]',
    'http://good.example:1/', 'http://good.example:80', 'https://good.example:443/', 'http://good.example:443/', 'http://good.example:65535',
    'http://good.example:25/', 'http://good.example//', 'http://good.example//a//', 'http://good.example/...', 'http://good.example/..a/.b/c..', 'http://good.example/a.',
    'http://good.example/%2e%2e%2e', 'http://good.example/.%2f', 'http://good.example/%2E.%2e', 'http://good.example/%25%00%ff%Fe',
    "http://good.example/-._~!$&'()*+,;=:", 'http://good.example/?-._~!$&()*+,;=:/?', "http://good.example/#-._~!$&'()*+,;=:/?",
    'http://good.example/?/../.', 'http://good.example/#/../.', 'http://good.example?/..', f'http://{LONG63}.example/', f'http://{NAME253}:80/',
]
BAD = [
    '', 'h', 'http', 'http:', 'http:/', 'http://', 'https://', 'http:///', 'http://?', 'http://#', 'http://:80', 'http://.', 'http://-',
    'http://good.example@evil.example/', 'http://good.example:80@evil.example/', 'http://@evil.example/', 'http://:@evil.example/',
    'http://a@b@c/', 'http://good.example\\@evil.example/', 'http://good.example\\.evil.example/', 'http:\\\\evil.example/',
    'http://good.example#@evil.example/', 'http://good.example?@evil.example/', 'http://good.example/@evil.example/', 'http://good.example/\\',
    'http:/good.example/', 'http:good.example/', 'http:///good.example/', 'http:////good.example', '//good.example/', '/good.example',
    'good.example', 'ftp://good.example/', 'ws://good.example/', 'file:///etc/passwd', 'javascript:alert(1)', 'httpss://good.example/',
    'htt://good.example', 'xhttp://good.example', 'http ://good.example', 'HTTP://good.example/', 'Https://good.example/', 'http://Good.example/',
    'http://good.exampl%45/', 'http://%65vil.example/', 'http://good.example%00.evil.example/', 'http://good.example%2f.evil.example/',
    'http://good.example%23.evil.example/', 'http://good.example%40evil.example/', 'http://0x7f.1/', 'http://2130706433/', 'http://0177.0.0.1/',
    'http://127.1/', 'http://127.0.1/', 'http://0x7f000001/', 'http://0x7F.0.0.1/', 'http://127.0.0.1./', 'http://127.0.0.01/', 'http://127.0.0.1../',
    'http://1.2.3.4.5/', 'http://256.1.1.1/', 'http://1.2.3.256/', 'http://0/', 'http://0x/', 'http://08/', 'http://good.example.0x/',
    'http://good.example.0xab/', 'http://good.example.09/', 'http://good.example./', 'http://good.example.:80/', 'http://good..example/',
    'http://.good.example/', 'http://good_host.example/', 'http://_a.example/', 'http://-good.example/', 'http://good-.example/',
    'http://good.example-/', 'http://good.-example/', 'http://good.example:/', 'http://good.example:', 'http://good.example:0/',
    'http://good.example:00/', 'http://good.example:080/', 'http://good.example:0080/', 'http://good.example:000080/', 'http://good.example:65536/', 'http://good.example:65616/',
    'http://good.example:99999/', 'http://good.example:4294967376/', 'http://good.example:18446744073709551696/',
    'http://good.example:340282366920938463463374607431768211536/', 'http://good.example:+80/', 'http://good.example:-80/',
    'http://good.example: 80/', 'http://good.example:80 /', 'http://good.example:8a/', 'http://good.example:80:81/', 'http://good.example::80/',
    'http://good.example:\uff18\uff10/', 'http://[fe80::1%25eth0]/', 'http://[fe80::1%eth0]/', 'http://[fe80::1%251]/', 'http://::1/',
    'http://[::1/', 'http://::1]/', 'http://[::1]good.example/', 'http://good.example[::1]/', 'http://[[::1]]/', 'http://[::1]]/', 'http://[::1]:/',
    'http://[::1]:0/', 'http://[::1]80/', 'http://[]/', 'http://[', 'http://[]', 'http://]', 'http://[:]/', 'http://[127.0.0.1]/',
    'http://[good.example]/', 'http://[v1.a]/', 'http://[::1.2.3]/', 'http://[::1.2.3.04]/', 'http://[1:2:3:4:5:6:7:8:9]/', 'http://[1::2::3]/',
    'http://[1:2:3:4::5:6:7:8]/', 'http://[::12345]/', 'http://[:1:2:3:4:5:6:7]/', 'http://[::g]/', 'http://good.example/a/../b', 'http://good.example/.',
    'http://good.example/..', 'http://good.example/./', 'http://good.example/../', 'http://good.example/a/.', 'http://good.example/a/..?x',
    'http://good.example/a/.#x', 'http://good.example/%2e', 'http://good.example/%2E/', 'http://good.example/.%2e/b', 'http://good.example/%2E.',
    'http://good.example/%2e%2E/b', 'http://good.example/%', 'http://good.example/%4', 'http://good.example/%zz', 'http://good.example/%4g',
    'http://good.example/%%41', 'http://good.example/%u0041', 'http://good.example/?%', 'http://good.example/?%1', 'http://good.example/#%',
    'http://good.example/#%x1', "http://good.example/?'", 'http://good.example/#a#b', 'http://good.example/##', 'http://good.example/a b',
    'http://good.example/?a b', 'http://good.example/#a b', ' http://good.example/', 'http://good.example/ ', 'http://good.example ', 'http://good .example',
    'http://good.example/\t', 'http://good.exa\tmple/', 'ht\rtp://good.example/', 'http://good.example/\n', 'http://good.example\n.evil.example/',
    'http:/\t/good.example/', 'http://good.example\x00.evil.example/', 'http://good.example/\x00', '\x00http://good.example/', 'http://good.example/\x1f',
    'http://good.example/\x7f', 'http://good.example/\x0b', 'http://good.example/\r\nHost: evil.example', 'http://\uff11\uff12\uff17.0.0.1/',
    'http://127\u30020\u30020\u30021/', 'http://good\u3002example/', 'http://b\xfccher.example/', 'http://good.example\uff0fevil.example/',
    'http://good.example\u2100evil.example/', 'http://g\u00adood.example/', 'http://good.example/\xe9', 'http://good.example/?\xe9', 'http://good.example/\x80',
    *(f'http://good.example/{c}' for c in '"<>[]^`{|}'), *(f'http://good.example/?{c}' for c in '"<>[]^`{|}'), *(f'http://good.example/#{c}' for c in '"<>[]^`{|}'),
    *(f'http://good{c}.example/' for c in '!"$&\'()*+,;<=>^`{|}~'), f'http://a{LONG63}.example/', f'http://{NAME253}b/',
]

SCHEMES = ['http://'] * 12 + ['https://'] * 8 + ['HTTP://', 'http:/', 'http:', 'http:///', 'http:\\\\', '//', 'ftp://', 'http:/\\', 'hTTps://']
HOSTS = [
    'good.example', 'a', 'localhost', '127.0.0.1', '10.0.0.1', '[::1]', '[::ffff:10.0.0.1]', '[2001:db8::1]', 'xn--a.example', 'a-b.c-d', '1.2.3.4.example',
    'a.1b', 'a.0xg', '0.0.0.0', '255.255.255.255', 'x--y.z', 'good.example.', '127.1', '0x7f.1', '2130706433', '017700000001', 'a_b', '-a', 'a-', 'a..b', '',
    'GOOD.example', '[::1%25a]', '[::1', '::1', '%61', 'a%00b', '1.2.3.4.', 'a.0x', 'a.0xff', 'a.7', '256.1.1.1', '\uff11', 'b\xfc', 'a\u3002b', '[1.2.3.4]', 'a.0X1',
]
USERS = [''] * 16 + ['user@', 'good.example@', 'u:p@', '@', 'good.example\\@', 'good.example#@', 'good.example?@', 'good.example/@', 'a@b@']
PORTS = [''] * 12 + [':80', ':443', ':8080', ':1', ':65535'] * 2 + [':', ':0', ':080', ':65536', ':65616', ':8a', ':-1', ': 80', ':80:80', ':99999999999999999999']
PATHS = [
    '', '/', '/a', '/a/b', '//', '/a//b', '/...', '/.a', '/a.', "/it's", '/%41', '/%2f', '/%2e.a', '/a:b;c=d', '/(x)*!$&+,', '/~u', '/.', '/..', '/a/../b', '/./a',
    '/%2e', '/%2E%2e/', '/.%2e', '/%', '/%4', '/%zz', '/a b', '/"', '/[x]', '/{a}', '/|', '/^', '/`', '/\\', '/a\\..\\b', '/@', '/<', '/\xe9', '/\t', '/\n', '/\x00',
]
QUERIES = [''] * 6 + ['?', '?a=b', '?a=b&c=d', '??', '?/../', '?%27', '?a:b/c?d', "?'", '?%', '?%4', '?[]', '?"', '?a b', '?@', '?\\', '?|', '?\xe9']
FRAGMENTS = [''] * 8 + ['#', '#a', "#'", '#?/', '#%41', '#/../', '##', '#%', '#"', '#`', '#a b', '#@', '#\\', '#\xe9']
SPICE = list('/?#@:\\.-_%[]\'"<>^`{|}~!$&()*+,;= \t\r\n\x00\x01\x0b\x1f\x7f0129afxAFXz') + ['\x80', '\xad', '\xe9', '\uff0e', '\u3002', '\uff10', '\uff0f', '%2e', '%2E', '..', '://', '//']


def random_texts(rng, count):
    for _ in range(count):
        text = ''.join(map(rng.choice, (SCHEMES, USERS, HOSTS, PORTS, PATHS, QUERIES, FRAGMENTS)))
        yield text
        for _ in range(rng.randint(1, 2)):
            at = rng.randint(0, len(text))
            text = text[:at] + rng.choice(SPICE) + text[at + rng.randint(0, 1):]
        yield text


def good_texts(rng, count):
    """Texts that are accepted, built from what each part may have."""
    name = 'abcxyz0129'
    byte = [c for c in map(chr, range(33, 127)) if re.match(rf'[{PLAIN}]', c)]
    for _ in range(count):
        if rng.random() < 0.2:
            address = ipaddress.ip_address(rng.getrandbits(32) if rng.random() < 0.5 else rng.getrandbits(128) | 1 << 100)
            host = str(address) if address.version == 4 else f'[{rng.choice([address.compressed, address.exploded, address.compressed.upper()])}]'
        else:
            labels = [''.join(rng.choice(name + '-') for _ in range(rng.randint(1, 8))).strip('-') or 'a' for _ in range(rng.randint(1, 4))]
            host = '.'.join(labels) + rng.choice(['', 'a', '.example'])
        port = rng.choice(['', '', f':{rng.randint(1, 65535)}', ':80', ':443'])
        pieces = []
        for extra in ("'", '?', "'?"):
            size = rng.choice([0, 0, 1, 2, 5, 12])
            pieces.append(''.join(rng.choice([rng.choice(byte), rng.choice(byte), rng.choice(extra), f'%{rng.randrange(256):02{rng.choice("xX")}}']) for _ in range(size)))
        path, query, fragment = pieces
        text = f'{rng.choice(["http", "https"])}://{host}{port}' + rng.choice(['', '/' + path]) + rng.choice(['', '?' + query]) + rng.choice(['', '#' + fragment])
        if read(text):
            yield text


# ---- The comparison

def compare():
    rng = random.Random(20270102)
    texts = list(dict.fromkeys(GOOD + BAD + list(random_texts(rng, 60000)) + list(good_texts(rng, 40000))))
    version, theirs = node(texts)
    accepted = undecoded = 0
    table = {name: [0, 0, 0] for name, _ in REASONS}
    examples, split = {}, 0
    for i, text in enumerate(texts):
        mine, other = read(text), python(text)
        whatwg = theirs[i] if theirs else None
        if mine is None:
            why = reason(text)
            row = table[why]
            row[0] += 1
            row[1] += other is not None
            row[2] += whatwg is not None
            if other and whatwg and number_of(other[1]) != number_of(whatwg[2]):
                split += 1
                if why not in examples or len(repr(text)) < len(repr(examples[why][0])):
                    examples[why] = text, other[1], whatwg[2]
            continue
        accepted += 1
        scheme, authority, host, port, written, path, query, fragment = mine
        if appendix_b(text) != (scheme, authority, path, query, fragment):
            raise ValueError(f'{text!r}: RFC 3986, appendix B, has {appendix_b(text)}')
        if other is None:
            raise ValueError(f'{text!r} is refused by urlsplit')
        if (other[0], number_of(other[1])) + other[2:] != (scheme, host, port, path, query or '', fragment or ''):
            raise ValueError(f'{text!r} is {mine} here and {other} for urlsplit')
        if theirs:
            if whatwg is None and any(label.startswith('xn--') for label in authority.split(':')[0].split('.')):
                # Older versions decode such a label, and refuse the URL if it stands for nothing.
                undecoded += 1
                continue
            if whatwg is None:
                raise ValueError(f'{text!r} is refused by Node')
            shown = f'[{ipaddress.IPv6Address(host[1])}]' if host[0] == 6 else whatwg[2]
            if number_of(whatwg[2]) != host or host[0] != 6 and whatwg[2] != authority.split(':')[0]:
                raise ValueError(f'{text!r} has the host {whatwg[2]} for Node and {host} here')
            # The whole text that it writes. Only the three changes that the README names are allowed.
            shown = whatwg[2]
            usual = {'http': 80, 'https': 443}[scheme]
            whole = f'{scheme}://{shown}' + (f':{port}' if port != usual else '') + (path or '/')
            whole += ('' if query is None else '?' + query) + ('' if fragment is None else '#' + fragment)
            if whatwg[0] != whole or whatwg[3] != port:
                raise ValueError(f'{text!r} is {whatwg[0]!r} for Node and should be {whole!r}')
    print(f'{len(texts)} texts, {accepted} of them accepted here. Each of these has the same parts for the regular expression of RFC 3986,')
    print(f'for urlsplit of Python {sys.version.split()[0]}' + (f' and for URL of Node {version}.' if theirs else '. There is no Node, so the URL Standard was NOT compared.'))
    if theirs:
        print(f'Node refuses {undecoded} of them, all with a label that starts with xn--.')
    print('Refused here, and how many of them each other reader accepts:')
    print(f'  {"texts":>6} {"urlsplit":>8} {"Node" if theirs else "-":>6}')
    for name, (count, one, two) in table.items():
        print(f'  {count:6} {one:8} {two if theirs else "-":>6}  {name}')
    if theirs:
        print(f'For {split} of the refused texts urlsplit and Node read two different hosts. The shortest for each reason:')
        for why, (text, one, two) in examples.items():
            print(f'  {text!r}: {one!r} and {two!r} ({why})')


# ---- The cases

def literal(text):
    out = ''
    for byte in text.encode():
        char = chr(byte)
        out += {'\\': '\\\\', '"': '\\"'}.get(char) or (char if 32 <= byte < 127 else f'\\x{byte:02x}')
    return f'b"{out}"'


def case(text):
    it = read(text)
    if it is None:
        return f'none({literal(text)})'
    scheme, authority, host, port, written, path, query, fragment = it
    whole = f'Host::Name({literal(host)})' if isinstance(host, str) else f'Host::Address(Address::V{host[0]}({host[1]:#x}))'
    some = [f'Some({literal(part)})' if part is not None else 'None' for part in (query, fragment)]
    return (f'url({literal(text)}, WebUrl {{ scheme: Scheme::{scheme.capitalize()}, authority: {literal(authority)}, host: {whole}, port: {port}, '
            f'port_written: {str(written).lower()}, path: {literal(path)}, query: {some[0]}, fragment: {some[1]} }})')


def cases():
    rng = random.Random(7)
    good = GOOD + [text for text in good_texts(rng, 60) if len(text) < 120]
    some = [text for text in random_texts(rng, 400) if len(text) < 120 and read(text) is None]
    groups = {'right': good, 'wrong': BAD, 'mixed': some[:200]}
    text = '//! Generated by weburl/tests/reference.py.\n\nuse super::{none, url};\nuse stack_ipaddr::Address;\nuse stack_weburl::{Host, Scheme, WebUrl};\n'
    names = []
    count = 0
    for name, texts in groups.items():
        texts = list(dict.fromkeys(texts))
        count += len(texts)
        size = 10 if name == 'right' else 20
        for at in range(0, len(texts), size):
            names.append(f'{name}_{at // size + 1}')
            body = ''.join(f'    if !{case(t)} {{ return false; }}\n' for t in texts[at:at + size])
            text += f'\nfn {names[-1]}() -> bool {{\n{body}    true\n}}\n'
    text += '\npub fn all() -> u8 {\n' + ''.join(f'    if !{name}() {{ return {i + 3}; }}\n' for i, name in enumerate(names)) + '    0\n}\n'
    return text, count, len(names)


def main():
    for text in GOOD:
        if read(text) is None:
            sys.exit(f'{text!r} should be a URL')
    for text in BAD:
        if read(text) is not None:
            sys.exit(f'{text!r} should be none')
        reason(text)
    text, count, groups = cases()
    path = HERE / 'src/cases.rt'
    if sys.argv[1:] == ['--write']:
        path.write_text(text, encoding='utf-8')
    if not path.exists() or path.read_text(encoding='utf-8') != text:
        sys.exit('cases.rt is stale. Run this with --write and read the changes.')
    compare()
    print(f'{count} cases in {groups} groups. All are current.')


if __name__ == '__main__':
    main()
