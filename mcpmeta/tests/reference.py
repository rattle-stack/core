#!/usr/bin/env python3
"""An independent model of stack_mcpmeta. It makes the cases in src/cases.rt, and compares itself with other readers:

  * `urllib.parse.urlsplit` and `urllib.request.parse_http_list` of the Python that runs it;
  * the class `URL` and `JSON.parse` of Node, if a `node` is installed.

Each URL that is accepted or made here must have the same origin for both of them, and every document that is accepted must say the same
for both. A text that is refused here although Node reads it has to have a reason in `SPELLINGS`, and the script counts these.

    python3 -B mcpmeta/tests/reference.py             check everything
    python3 -B mcpmeta/tests/reference.py --write     write src/cases.rt again
"""
import ipaddress
import json
import random
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import parse_http_list

HERE = Path(__file__).resolve().parent

# ---- URLs. All texts are bytes, written as the characters 0 to 255.

PLAIN = r"[A-Za-z0-9._~!$&()*+,;=:/\-]|%[0-9A-Fa-f]{2}"
LABEL = r'(?!-)[a-z0-9-]{1,63}(?<!-)'
URL = re.compile(
    rf"(?P<origin>https://(?P<host>\[(?P<six>[0-9A-Fa-f:.]+)\]|{LABEL}(?:\.{LABEL})*)(?::(?P<port>[1-9][0-9]{{0,4}}))?)"
    rf"(?P<path>(?:/(?:{PLAIN}|')*)?)(?P<query>(?:\?(?:{PLAIN}|\?)*)?)", re.ASCII)
DOTS = re.compile(r'(?:\.|%2e){1,2}', re.ASCII | re.IGNORECASE)


def resource(text):
    """The parts of an https URL without a fragment, or None."""
    it = URL.fullmatch(text)
    if it is None or int(it['port'] or 1) > 65535 or any(DOTS.fullmatch(part) for part in it['path'].split('/')):
        return None
    try:
        if it['six'] is not None:
            ipaddress.IPv6Address(it['six'])
        else:
            ipaddress.IPv4Address(it['host'])
    except ValueError:
        # The URL Standard reads a name that ends in a number as an address, or refuses it.
        if it['six'] is not None or len(it['host']) > 253 or re.fullmatch(r'(?:.*\.)?(?:[0-9]+|0x[0-9a-f]*)', it['host']):
            return None
    return it


def issuer(text):
    it = resource(text)
    return it if it and not it['query'] else None


def resource_metadata_url(text):
    it = resource(text)
    return it and it['origin'] + '/.well-known/oauth-protected-resource' + ('' if it['path'] == '/' else it['path']) + it['query']


PLACES = ['OAuth', 'OpenIdInserted', 'OpenIdAppended']


def server_metadata_url(text, place):
    it = issuer(text)
    path = it and re.sub('/$', '', it['path'])
    return it and it['origin'] + {
        'OAuth': f'/.well-known/oauth-authorization-server{path}',
        'OpenIdInserted': f'/.well-known/openid-configuration{path}',
        'OpenIdAppended': f'{path}/.well-known/openid-configuration',
    }[place]


def discovery(text):
    """The places whose URLs differ."""
    return list({server_metadata_url(text, place): place for place in reversed(PLACES)}.values())[::-1] if issuer(text) else []


# ---- The header. One regular expression for an element of the list, which has to go up to a comma or to the end.

BLANK = r'[ \t]*'
TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
QUOTED = r'"(?:[\t !#-\[\]-~\x80-\xff]|\\[\t -~\x80-\xff])*"'
PARAM = rf'(?P<name{{0}}>{TOKEN}){BLANK}={BLANK}(?P<value{{0}}>{TOKEN}|{QUOTED})'
ELEMENT = re.compile(
    rf'{BLANK}(?:{PARAM.format(1)}|(?P<scheme>{TOKEN})(?: +(?:{PARAM.format(2)}|[A-Za-z0-9._~+/-]+=*))?)?{BLANK}(?:,|\Z)')


def challenges(lines):
    """A list of pairs of a scheme and its parameters, or None."""
    found = []
    for line in lines:
        at, more = 0, True
        while more:
            it = ELEMENT.match(line, at)
            if it is None:
                return None
            if it['scheme']:
                found.append((it['scheme'].lower(), []))
            name, value = (it['name1'], it['value1']) if it['name1'] else (it['name2'], it['value2'])
            if name:
                if not found:
                    return None
                found[-1][1].append((name.lower(), value[1:-1] if value[0] == '"' else value))
            at, more = it.end(), it[0].endswith(',')
    return found


def read_challenge(lines, asked, same_origin):
    """A pair of the two values, or the name of the refusal."""
    if not resource(asked):
        return 'Asked'
    found = challenges(lines)
    if found is None:
        return 'Malformed'
    bearers = [params for scheme, params in found if scheme == 'bearer']
    if len(bearers) != 1:
        return 'ManyBearers' if bearers else 'NoBearer'
    values = [[value for name, value in bearers[0] if name == wanted] for wanted in ('resource_metadata', 'scope')]
    if max(map(len, values)) > 1:
        return 'Repeated'
    url, scope = (value[0] if value else None for value in values)
    if '\\' in f'{url}{scope}':
        return 'Escape'
    if scope is not None and not re.fullmatch(r'[!#-\[\]-~]+(?: [!#-\[\]-~]+)*', scope):
        return 'Scope'
    if url is not None:
        if not resource(url):
            return 'Metadata'
        if same_origin and resource(url)['origin'] != resource(asked)['origin']:
            return 'OtherOrigin'
    return url, scope


# ---- Documents

class Members(list):
    """An object: its names and values, in their order."""

    def all(self, name):
        return [value for key, value in self if key == name]


def wrong_number(text):
    raise ValueError(text)


def depth(value):
    if isinstance(value, Members):
        return 1 + max((depth(it) for _, it in value), default=0)
    return 1 + max(map(depth, value), default=0) if isinstance(value, list) else 0


def read_json(text):
    """An object, or None."""
    try:
        value = json.loads(text.encode('latin-1').decode('utf-8'), object_pairs_hook=Members, parse_constant=wrong_number, parse_int=Number, parse_float=Number)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, Members) and depth(value) <= 128 else None


class Number(str):
    """A number as it is written."""


def said(value):
    """What a string says in UTF-8. The empty tuple for half of a surrogate pair. None for what is no string."""
    if not isinstance(value, str) or isinstance(value, Number):
        return None
    try:
        return value.encode().decode('latin-1')
    except UnicodeEncodeError:
        return ()


def one(members, name):
    found = members.all(name)
    return found[0] if len(found) == 1 else None


def written(value, right, room, wrong, long):
    text = said(value)
    if text is None:
        return f'!{wrong}'
    if text == () or len(text) > room:
        return f'!{long}'
    return text if right(text) else f'!{wrong}'


def read_resource(document, asked, place, room):
    """The issuer, or "!" and the name of the refusal."""
    if not resource(asked):
        return '!Expected'
    members = read_json(document)
    if members is None:
        return '!NoObject'
    if said(one(members, 'resource')) != asked:
        return '!OtherResource'
    servers = one(members, 'authorization_servers')
    if not isinstance(servers, list) or isinstance(servers, Members):
        return '!NoList'
    return written(servers[place], issuer, room, 'NoIssuer', 'TooLong') if place < len(servers) else '!NoServer'


PROMISE = 'authorization_response_iss_parameter_supported'


def check_server(document, expected):
    """A bool, or "!" and the name of the refusal."""
    if not issuer(expected):
        return '!BadIssuer'
    members = read_json(document)
    if members is None:
        return '!BadDocument'
    if said(one(members, 'issuer')) != expected:
        return '!OtherIssuer'
    methods = one(members, 'code_challenge_methods_supported')
    if not isinstance(methods, list) or isinstance(methods, Members) or 'S256' not in map(said, methods):
        return '!NoPkce'
    promise = members.all(PROMISE) or [False]
    return promise[0] if len(promise) == 1 and isinstance(promise[0], bool) else '!BadPromise'


ENDPOINTS = {'Authorization': 'authorization_endpoint', 'TokenEndpoint': 'token_endpoint', 'Registration': 'registration_endpoint'}


def read_endpoint(document, expected, endpoint, room):
    checked = check_server(document, expected)
    if isinstance(checked, str):
        return checked
    found = read_json(document).all(ENDPOINTS[endpoint])
    if len(found) != 1:
        return '!BadEndpoint' if found else '!NoEndpoint'
    return written(found[0], resource, room, 'BadEndpoint', 'LongEndpoint')


def check_iss(expected, promised, values):
    if len(values) > 1:
        return 'Many'
    return 'Missing' if not values and promised else 'NotSent' if not values else 'Same' if values == [expected] else 'Other'


# ---- Texts

MCP, AUTH = 'https://mcp.example.com/mcp', 'https://auth.example.com/tenant1'
META = 'https://mcp.example.com/.well-known/oauth-protected-resource'
URLS = [
    'https://resource.example.com', 'https://resource.example.com/resource1', 'https://example.com/issuer1', 'https://example.com', 'https://example.com/', MCP, AUTH,
    'https://mcp.example.com/mcp/', 'https://mcp.example.com/mcp//', 'https://mcp.example.com//', 'https://mcp.example.com/?a=/', 'https://mcp.example.com?', 'https://mcp.example.com/?',
    'https://mcp.example.com/mcp?a=b', 'https://mcp.example.com/mcp/?a', 'https://mcp.example.com:8443/server/mcp', 'https://mcp.example.com:443/', 'https://auth.example.com/tenant1/',
    'https://auth.example.com/a/b//', 'https://[::1]:8/x', 'https://[2001:db8::1]', 'https://192.0.2.1/a', "https://h/it's/%2F/%C3%A9", 'https://xn--bcher-kva.example/', 'https://localhost/',
    'https://h/' + 'a' * 250,
    # None of these is an identifier.
    '', 'https://', 'http://mcp.example.com/mcp', 'http://localhost:3000/mcp', 'HTTPS://mcp.example.com/', 'https://MCP.example.com/', 'https://mcp.example.com/mcp#', 'https://mcp.example.com/#a',
    'https://mcp.example.com@evil.example/', 'https://@evil.example', 'https://mcp.example.com\\@evil.example/', 'https:/mcp.example.com', 'https:mcp.example.com', '//mcp.example.com/mcp',
    'mcp.example.com', '/mcp', 'https://mcp.example.com/../mcp', 'https://mcp.example.com/%2e%2E', 'https://mcp.example.com/a b', 'https://mcp.example.com/mcp ', ' https://mcp.example.com/mcp',
    'https://mcp.example.com/\n', 'https://mcp.example.com/%', 'https://mcp.example.com/%4g', 'https://mcp.example.com/\xc3\xa9', 'https://mcp.example.com:/', 'https://mcp.example.com:0/',
    'https://mcp.example.com:0443/', 'https://mcp.example.com:65536/', 'https://127.1/', 'https://2130706433/', 'https://0x7f.1/', 'https://h./', 'https://h..example/', "https://h/?'", 'https://h/$(open a)',
    'https://h/"', 'https://h/`x`', 'javascript:alert(1)', 'file:///etc/passwd', 'https://h/|calc', 'https://h/{x}', 'https://*.example.com/', 'https://[::1', 'https://[::1%25lo]/', 'https://h_x/',
]
HEADERS = [
    # RFC 9728, section 5.1. RFC 6750, section 3. RFC 9110, section 11.6.1. The MCP specification.
    [f'Bearer resource_metadata="{META}"'], ['Bearer realm="example"'], ['Bearer realm="example", error="invalid_token", error_description="The access token expired"'],
    ['Basic realm="simple", Newauth realm="apps", type=1, title="Login to \\"apps\\""'], [f'Bearer resource_metadata="{META}", scope="files:read"'],
    [f'Bearer error="insufficient_scope", scope="files:read files:write user:profile", resource_metadata="{META}", error_description="Additional file write permission required"'],
    # Bearer behind another scheme, in front of one, and in another line.
    [f'Basic realm="a, Bearer scope=b", Bearer resource_metadata="{META}"'], [f'Bearer scope=a, DPoP algs="ES256", scope="admin", resource_metadata="{META}"'],
    ['Negotiate', f'Bearer resource_metadata="{META}"'], ['Negotiate YII=, Bearer scope=a'], ['Basic realm=x', 'DPoP algs=a', 'bEaReR SCOPE=a'], ['Bearer', 'scope=a'], ['Bearer realm=x,', ', scope=a,,'],
    # Names and words in other places.
    ['Bearer error_description="scope=admin", scope="read"'], ['Bearer error_description="\\", scope=admin", scope="read"'], ['Bearer xscope=a, scope_=b, x_resource_metadata=c, resource_metadatax=d'],
    ['Bearer error="resource_metadata=https://evil.example/"'], ['Bearer, scope=a'], ['BearerX scope=a'], ['XBearer scope=a'], ['Bearer2 scope=a, Bearer'], ['Bearer Bearer'], ['Bearer Bearer scope=a'],
    # Blanks.
    ['  Bearer   scope = a  ,\tresource_metadata\t=\t"' + META + '"\t'], ['Bearer\tscope=a'], ['Bearer \tscope=a'], ['Bearer scope= "a" '], ['Bearer '], [',,Bearer,,'],
    ['\tBearer scope=a'], ['Bearer \t'], ['Bearer scope="a" \t, realm="b" '], ['Bearer scope\t=\ta'], ['Bearer   scope=a'], ['Bearer , scope=a'], ['Bearer abc=, scope=a'],
    # No list of challenges.
    [], [''], [' , ,'], ['scope=a'], ['=a'], ['Bearer scope='], ['Bearer realm=a, scope='], ['Bearer scope=="a"'], ['Bearer scope="a'], ['Bearer scope="a', 'b"'], ['Bearer scope="a\\"'], ['Bearer scope="a"b'],
    ['Bearer scope="a" realm="b"'], ['Bearer scope=a b'], [f'Bearer resource_metadata={META}'], ['Bearer "a"'], ['"Bearer" scope=a'], ['Bearer: scope=a'], ['Bearer @'], ['Bearer scope="\n"'], ['Bearer scope="\x7f"'],
    ['Bearer scope=\xc3\xa9'], ['Bearer realm="\xc3\xa9\xff"'], ['Bearer a=b=c'], ['Bearer abc==='], ['Bearer ab=c='], ['Bearer abc= ='], ['Bearer realm=\'a, b\''], ['Bearer scope=a;realm=b'], ['Bearer', 'scope'],
    ['Bearer =a'], ['Bearer scope=a, =b'], ['Bearer =='], ['Bearer realm="a\\\\", scope=b'], ['Bearer realm="a\\\\\\", scope=b'],
    # Two of them.
    ['Bearer scope=a, Bearer scope=a'], ['Bearer', 'Bearer'], ['Bearer scope=a, scope=a'], ['Bearer scope=a', 'Scope=b'], [f'Bearer resource_metadata="{META}", resource_metadata="https://evil.example/"'],
    ['Bearer realm=a, realm=b'], ['Bearer scope=a, Basic scope=b'], ['Bearer scope=a, Basic realm=x, Bearer realm=y'], [f'Bearer resource_metadata="{META}", resource_metadata="{META}"'],
    # Two things wrong, and the first reason in the list counts.
    ['Bearer scope="a  b", resource_metadata="http://mcp.example.com/"'], ['Bearer scope="a  b", resource_metadata="https:\\/\\/mcp.example.com/"'], ['Bearer scope=a, scope=b, Bearer'],
    # Values that are not to be used.
    ['Bearer scope="\\a"'], ['Bearer resource_metadata="https:\\/\\/mcp.example.com/"'], ['Bearer realm="\\a", scope=b'], ['Bearer scope=""'], ['Bearer scope=" a"'], ['Bearer scope="a "'], ['Bearer scope="a  b"'],
    ['Bearer scope="a\tb"'], ['Bearer scope="a\xc3\xa9"'], ["Bearer scope=\"a'b!#~[]{}\""], ['Bearer resource_metadata=""'], ['Bearer resource_metadata="/.well-known/oauth-protected-resource"'],
    ['Bearer resource_metadata="http://mcp.example.com/"'], ['Bearer resource_metadata="http://169.254.169.254/latest/meta-data/"'], ['Bearer resource_metadata="https://mcp.example.com/#a"'],
    ['Bearer resource_metadata=a'], ['Bearer resource_metadata="javascript:alert(1)"'], ['Bearer resource_metadata="https://MCP.example.com/"'],
    # Other origins.
    ['Bearer resource_metadata="https://evil.example/m"'], ['Bearer resource_metadata="https://mcp.example.com.evil.example/"'], ['Bearer resource_metadata="https://mcp.example.com:443/"'],
    ['Bearer resource_metadata="https://mcp.example.com:8443/"'], ['Bearer resource_metadata="https://mcp.example.com@evil.example/"'], ['Bearer resource_metadata="https://10.0.0.1/"'],
    ['Bearer resource_metadata="https://mcp.example.com"'], ['Bearer resource_metadata="https://mcp.example.com?x"'], ['Bearer resource_metadata="https://mcp.example.co"'],
]


def text_of(value):
    return json.dumps(value, separators=(',', ':'))


def resource_documents():
    """Pairs of a document and the resource that was asked for."""
    good = {'resource': MCP, 'authorization_servers': [AUTH, 'https://example.com'], 'scopes_supported': ['a']}
    plain = text_of(good)
    yield plain, MCP
    for asked in [MCP + '/', 'https://mcp.example.com', 'https://evil.example/mcp', 'https://mcp.example.com/mc', MCP + '?', 'http://mcp.example.com/mcp', 'https://MCP.example.com/mcp', '']:
        yield plain, asked
    for changed in [{'resource': None}, {'resource': MCP + '/'}, {'resource': [MCP]}, {'resource': ''}, {'authorization_servers': None}, {'authorization_servers': AUTH}, {'authorization_servers': {}},
                    {'authorization_servers': []}, {'authorization_servers': [None, 1, 'http://auth.example.com']}, {'authorization_servers': ['', [AUTH], AUTH + '?a']},
                    {'authorization_servers': [AUTH + '#a', 'https://auth.example.com@evil.example', 'https://' + 'a' * 60 + '/' + 'b' * 200]}, {'authorization_servers': ['https://h/' + 'a' * 190, 'https://h/' + 'a' * 191]}]:
        yield text_of(dict(good, **changed)), MCP
    for name in ('resource', 'authorization_servers'):
        yield text_of({key: value for key, value in good.items() if key != name}), MCP
        yield plain[:-1] + f',"{name}":{text_of(good[name])}}}', MCP
        yield plain[:-1] + f',"\\u{ord(name[0]):04x}{name[1:]}":null}}', MCP
        yield plain.replace(f'"{name}"', f'"\\u{ord(name[0]):04X}{name[1:]}"'), MCP
    yield plain.replace('/', '\\/'), MCP
    yield plain.replace('https://auth', '\\ud800'), MCP
    yield plain.replace('tenant1', '\\u00e9'), MCP
    yield plain.replace('tenant1', '\xc3\xa9'), MCP
    yield plain.replace('"a"', '"\xff"'), MCP
    yield plain.replace('"a"', '"\\ud800"'), MCP
    yield from ((text, MCP) for text in broken(plain))
    yield text_of({'x': {'resource': MCP}, 'authorization_servers': [AUTH]}), MCP
    # The one slash that may be tried both ways, and a document at the root that names the full URL.
    for host in ('https://mcp.example.com', 'https://mcp.example.com/'):
        for told in ('https://mcp.example.com', 'https://mcp.example.com/', MCP):
            yield text_of(dict(good, resource=told)), host


def broken(plain):
    yield from ['', '{}', '[]', 'null', f'[{plain}]', plain[:-1], plain + 'x', plain + plain, plain[:-1] + ',}', "{'resource':1}", '\xef\xbb\xbf' + plain, plain[:-1] + ',"n":NaN}', plain[:-1] + ',"n":01}',
                plain[:-1] + ',"n":-1.5e+3}', f' \r\n\t{plain} ', plain + '\x0b', plain[:-1] + ',"c":"\n"}', plain[:-1] + ',/**/"c":1}', plain[:-1] + ',"d":' + '[' * 127 + ']' * 127 + '}',
                plain[:-1] + ',"d":' + '[' * 128 + ']' * 128 + '}']


def server_documents():
    good = {'issuer': AUTH, 'authorization_endpoint': AUTH + '/authorize', 'token_endpoint': AUTH + '/token?x=y', 'code_challenge_methods_supported': ['S256'], PROMISE: True}
    plain = text_of(good)
    for expected in [AUTH, AUTH + '/', 'https://auth.example.com', 'https://evil.example/tenant1', 'http://auth.example.com/tenant1', AUTH + '?', '']:
        yield plain, expected
    methods = [None, [], ['plain'], ['plain', 'S256'], ['s256'], ['S256 '], 'S256', {'S256': 1}, [['S256']], [None, 1, 'S256', 'S256']]
    values = ['', 'http://auth.example.com/token', 'https://evil.example/token', 'https://h/#a', 'https://h/$(calc)"', 'file:///bin/sh', 'https://h/a b', None, 5, [AUTH], AUTH + 'a' * 190, 'https://h/' + 'a' * 191]
    for changed in ([{'issuer': it} for it in (None, '', 'https://auth.example.com/tenant2', AUTH + '/', [AUTH])] + [{'code_challenge_methods_supported': it} for it in methods]
                    + [{PROMISE: it} for it in (False, None, 'true', 1, 0, [], {})] + [{'token_endpoint': it, 'registration_endpoint': it} for it in values]):
        yield text_of(dict(good, **changed)), AUTH
    for name in good:
        yield text_of({key: value for key, value in good.items() if key != name}), AUTH
        yield plain[:-1] + f',"{name}":{text_of(good[name])}}}', AUTH
    yield plain.replace('"S256"', '"\\u00532\\u00356"').replace('/', '\\/'), AUTH
    yield plain.replace('/token', '/\\udc00'), AUTH
    yield plain.replace('true', 'True'), AUTH
    yield from ((text, AUTH) for text in broken(plain))
    # With a slash at the end, for both texts of the issuer, and the form that names no tenant.
    for expected in (AUTH, AUTH + '/'):
        yield text_of(dict(good, issuer=AUTH + '/', code_challenge_methods_supported=['S256', 'plain'])), expected
    yield text_of(dict(good, issuer='https://auth.example.com/{tenantid}/v2.0')), 'https://auth.example.com/common/v2.0'


# ---- Other readers

NODE = r'''
const { urls, texts, documents } = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const bytes = text => Buffer.from(text, 'latin1');
const url = text => { try { const it = new URL(text); return [it.origin, it.href, it.username + it.password + it.hash, it.pathname, it.search]; } catch { return null; } };
const read = text => { try { return JSON.stringify(JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes(text)))); } catch { return null; } };
console.log(JSON.stringify({ urls: urls.map(url), texts: texts.map(url), documents: documents.map(read) }));
'''

# Why a text is refused that Node reads as an https URL without a fragment.
SPELLINGS = [
    ('a user in front', lambda t: re.match(r'[^/?#\\]*[/\\]*[^/?#\\]*@', t)),
    ('a byte that no URL has', lambda t: re.search(r'[^!-~]|["<>\\^`{|}]', t)),
    ('not "https://" in small letters', lambda t: not re.match(r'https://(?!/)', t)),
    ('an empty fragment', lambda t: t.endswith('#')),
    ('a percent sign without two digits', lambda t: re.search(r'%(?![0-9A-Fa-f]{2})', t)),
    ('a dot segment', lambda t: any(DOTS.fullmatch(part) for part in re.split(r'[/?]', t)[3:])),
    ('a byte that RFC 3986 has only in brackets, a quotation mark in the query, or "@" behind the host', lambda t: re.search(r"[\[\]@]|\?.*'", re.sub(r'^https://[^/?]*', '', t))),
    ('a port that is empty, or has a zero in front', lambda t: re.match(r'https://[^/?]*:(?:0\d*)?(?:[/?]|$)', t)),
    ('capital letters in the host', lambda t: re.match(r'https://[^/?]*[A-Z]', t)),
    ('another spelling of an IPv4 address', lambda t: re.match(r'https://[0-9a-fx.]+(?:[:/?]|$)', t)),
    ('a host that is no name of the DNS, or has a dot at its end', lambda t: re.match(r'https://[^/?:]*(?:[^a-z0-9.\-/?:]|\.(?:[.:/?]|$)|-(?:[.:/?]|$))', t)),
]


def node(**texts):
    program = shutil.which('node')
    if not program:
        return None, None
    version = subprocess.run([program, '--version'], capture_output=True, text=True, check=True).stdout.strip()
    done = subprocess.run([program, '-e', NODE], input=json.dumps(texts), capture_output=True, text=True, check=True, encoding='utf-8')
    return version, json.loads(done.stdout)


def random_url(rng):
    text = rng.choice(['https://'] * 8 + ['http://', 'https:/', 'HTTPS://', 'https:', 'https:\\\\'])
    text += rng.choice(['mcp.example.com', 'auth.example.com', 'h', '[::1]', '192.0.2.1', 'u@h', 'h:8443', 'h:443', 'h:', 'h:08', 'H', '1.2', 'a-.b', 'a.', 'x_y'])
    for _ in range(rng.randint(0, 4)):
        text += rng.choice(['/', '/', '/a', '/b%2Fc', '//', '/..', '/.', "/'", '?', '?q=/', '#', '/%2e', ':', '@', '%', '%zz', ' ', '/mcp', '/.well-known', '[', '|', '$', '\\', '\xc3\xa9', '\n', '^', '"'])
    return text


def compare_urls(theirs, version, urls):
    made, good, spellings = [], 0, Counter()
    for text in urls:
        it = resource(text)
        made += [(text, resource_metadata_url(text))] * bool(it) + [(text, server_metadata_url(text, place)) for place in PLACES if issuer(text)]
        good += bool(it)
        if it:
            split = urlsplit(text)
            if (split.scheme, split.fragment, split.username, split.path, f'https://{split.netloc}') != ('https', '', None, it['path'], it['origin']):
                raise ValueError(f'{text!r} is accepted, and urlsplit reads {split}')
    for text, new in made:
        if resource(new) is None or resource(new)['origin'] != resource(text)['origin'] or '/.well-known/' not in new:
            raise ValueError(f'{text!r} gives {new!r}')
    if theirs:
        for text, read in zip(urls, theirs['urls']):
            if resource(text):
                # Another spelling of an IPv6 address, the default port and an empty path are the only things that Node writes in another way.
                if read is None or read[2] or read[3:] != [resource(text)['path'] or '/', resource(text)['query'] if resource(text)['query'] != '?' else '']:
                    raise ValueError(f'{text!r} is accepted, and Node reads {read}')
            elif read and read[1].startswith('https://') and '#' not in read[1][:-1]:
                why = next((why for why, rule in SPELLINGS if rule(text)), None)
                if why is None:
                    raise ValueError(f'{text!r} is refused, Node reads {read}, and no reason fits')
                spellings[why] += 1
        origins = dict(zip(urls, theirs['urls']))
        for (text, new), read in zip(made, theirs['texts']):
            if read is None or read[0] != origins[text][0]:
                raise ValueError(f'{text!r} gives {new!r}, which has the origin {read} for Node')
    print(f'{len(urls)} texts as URLs, {good} accepted, and {len(made)} URLs of metadata made from these. The origin stays the same for urlsplit of Python')
    print(f'{sys.version.split()[0]}' + (f' and for URL of Node {version}. Refused here and read by Node:' if theirs else '. There is no Node, so the URL Standard was NOT compared.'))
    for why, count in spellings.items():
        print(f'  {count:6}  {why}')


def random_header(rng):
    parts = ['Bearer', 'bearer', 'Basic', 'scope', 'resource_metadata', 'realm', ' ', ' ', ' ', '=', '=', '=', ',', ', ', ', ', '"', '"', '"a b"', '"a, b"', '"a\\"b"', '\\', '\t', 'a', 'x/y', '==', f'"{META}"',
             ' scope="a"', ', Bearer ', ' realm=x', '@', '\n', '\xe9']
    return [''.join(rng.choice(parts) for _ in range(rng.randint(0, 9))) for _ in range(rng.choice([1, 1, 1, 2]))]


def compare_headers(rng):
    """The places of the commas against the list reader of urllib."""
    kinds, lists = Counter(), 0
    for lines in HEADERS + [random_header(rng) for _ in range(150000)]:
        answer = read_challenge(lines, MCP, True)
        kinds['Ok' if isinstance(answer, tuple) else answer] += 1
        if challenges(lines) is not None:
            lists += 1
            for line in lines:
                ours, at = [], 0
                while at < len(line):
                    it = ELEMENT.match(line, at)
                    ours.append(it[0][:-1].strip() if it[0].endswith(',') else it[0].strip())
                    at = it.end()
                theirs = [part.strip() for part in parse_http_list(line)]
                if [part for part in ours if part] != [part for part in theirs if part] and '\\' not in line:
                    raise ValueError(f'{line!r} is cut into {ours} here and into {theirs} by urllib')
    print(f'{sum(kinds.values())} headers, {lists} of them lists of challenges, which urllib cuts at the same commas. {dict(kinds.most_common())}')


def compare_documents(theirs, documents):
    good = 0
    for document, read in zip(documents, theirs['documents'] if theirs else []):
        members = read_json(document)
        if members is None:
            if read is not None and read.startswith('{') and '[' * 128 not in document:
                raise ValueError(f'{document!r} is refused, and Node reads it')
            continue
        good += 1
        other = json.loads(read)
        for name in ('resource', 'issuer', 'token_endpoint', PROMISE):
            if len(members.all(name)) == 1 and isinstance(members.all(name)[0], (str, bool)) and not re.search(r':-?\d', document) and other[name] != members.all(name)[0]:
                raise ValueError(f'{document!r} has another {name} for Node')
    print(f'{len(documents)} documents' + (f', {good} of them objects, with the same members for JSON.parse.' if theirs else '. There is no Node, so JSON.parse was NOT compared.'))


def check_examples():
    """The URLs in RFC 9728, section 3.1, RFC 8414, section 3.1, and the MCP specification."""
    right = {
        resource_metadata_url('https://resource.example.com'): 'https://resource.example.com/.well-known/oauth-protected-resource',
        resource_metadata_url('https://resource.example.com/resource1'): 'https://resource.example.com/.well-known/oauth-protected-resource/resource1',
        server_metadata_url('https://example.com', 'OAuth'): 'https://example.com/.well-known/oauth-authorization-server',
        server_metadata_url('https://example.com/issuer1', 'OAuth'): 'https://example.com/.well-known/oauth-authorization-server/issuer1',
        server_metadata_url(AUTH, 'OAuth'): 'https://auth.example.com/.well-known/oauth-authorization-server/tenant1',
        server_metadata_url(AUTH, 'OpenIdInserted'): 'https://auth.example.com/.well-known/openid-configuration/tenant1',
        server_metadata_url(AUTH, 'OpenIdAppended'): 'https://auth.example.com/tenant1/.well-known/openid-configuration',
    }
    for ours, wanted in right.items():
        if ours != wanted:
            raise ValueError(f'{ours} should be {wanted}')


# ---- The cases

def literal(text):
    out = ''
    for char in text:
        out += {'\\': '\\\\', '"': '\\"'}.get(char) or (char if ' ' <= char <= '~' else f'\\x{ord(char):02x}')
    return f'b"{out}"'


def option(text):
    return 'None' if text is None else f'Some({literal(text)})'


def texts_of(texts):
    return f'&[{", ".join(map(literal, texts))}]'


def result(answer, refusal):
    if isinstance(answer, bool):
        return f'Ok({str(answer).lower()})'
    return f'Err({refusal}::{answer[1:]})' if answer[:1] == '!' else f'Ok({literal(answer)})'


def header_case(lines, asked=MCP, same_origin=True):
    answer = read_challenge(lines, asked, same_origin)
    expected = f'Err(ChallengeRefusal::{answer})' if isinstance(answer, str) else f'Ok(({option(answer[0])}, {option(answer[1])}))'
    return f'challenge({texts_of(lines)}, {literal(asked)}, Reach::{"SameOrigin" if same_origin else "AnyHttps"}, {expected})'


ROOM = 200


def mixed(rng):
    """Random headers, and of these not more than 60 with the same result."""
    seen = Counter()
    for _ in range(20000):
        lines = random_header(rng)
        answer = read_challenge(lines, MCP, True)
        seen[answer if isinstance(answer, str) else ''] += 1
        if seen[answer if isinstance(answer, str) else ''] <= 60:
            yield lines


def cases():
    rng = random.Random(7)
    resources, servers = list(resource_documents()), list(server_documents())
    groups = {
        'urls': [f'resource_url({literal(t)}, {option(resource_metadata_url(t))}, {option(resource(t) and resource(t)["origin"])})' for t in URLS],
        'servers': [f'server_url({literal(t)}, Discovery::{place}, {option(server_metadata_url(t, place))})' for t in URLS for place in PLACES if issuer(t) or place == 'OAuth'],
        'places': [f'places({literal(t)}, &[{", ".join("Discovery::" + place for place in discovery(t))}])' for t in URLS],
        'headers': [header_case(lines) for lines in HEADERS] + [header_case(lines, same_origin=False) for lines in HEADERS if 'https' in ''.join(lines)],
        'asked': [header_case(HEADERS[0], asked) for asked in URLS[7:30] + ['https://mcp.example.com', 'https://mcp.example.com:443', 'https://mcp.example.co']],
        'mixed': list(map(header_case, mixed(rng))),
        'resources': [f'issuer_at({literal(document)}, {literal(asked)}, {place}, {result(read_resource(document, asked, place, ROOM), "ResourceRefusal")})'
                      for document, asked in resources for place in (0, 1, 2, 2 ** 64 - 1) if place == 0 or read_resource(document, asked, 0, ROOM) not in ('!Expected', '!NoObject', '!OtherResource', '!NoList')],
        'metadata': [f'server({literal(document)}, {literal(t)}, {result(check_server(document, t), "ServerRefusal")})' for document, t in servers],
        'endpoints': [f'endpoint({literal(document)}, {literal(t)}, Endpoint::{name}, {result(read_endpoint(document, t, name, ROOM), "ServerRefusal")})'
                      for document, t in servers for name in ENDPOINTS if name == 'TokenEndpoint' or not isinstance(check_server(document, t), str)],
    }
    values = [[], [AUTH], [AUTH + '/'], [AUTH[:-1]], [''], ['https://evil.example'], [AUTH.upper()], [AUTH, AUTH], [AUTH, 'https://evil.example'], ['https://evil.example', AUTH], [AUTH] * 3, ['', ''], [AUTH.replace('/', '%2F')]]
    groups['iss'] = []
    for expected in (AUTH, ''):
        for promised in (True, False):
            for some in values:
                answer = ['Same', 'NotSent', 'Missing', 'Many', 'Other'].index(check_iss(expected, promised, some))
                groups['iss'].append(f'sender({literal(expected)}, {str(promised).lower()}, {texts_of(some)}, {answer})')
    text = ('//! Generated by mcpmeta/tests/reference.py.\n\nuse super::{challenge, endpoint, issuer_at, places, resource_url, sender, server, server_url};\n'
            'use stack_mcpmeta::{ChallengeRefusal, Discovery, Endpoint, Reach, ResourceRefusal, ServerRefusal};\n')
    names = []
    for name, lines in groups.items():
        for at in range(0, len(lines), 20):
            names.append(f'{name}_{at // 20 + 1}')
            body = ''.join(f'    if !{line} {{ return false; }}\n' for line in lines[at:at + 20])
            text += f'\nfn {names[-1]}() -> bool {{\n{body}    true\n}}\n'
    text += '\npub fn all() -> u8 {\n' + ''.join(f'    if !{name}() {{ return {i + 3}; }}\n' for i, name in enumerate(names)) + '    0\n}\n'
    return text, {name: len(lines) for name, lines in groups.items()}, len(names), {' '.join(re.findall(r'\b\w+Refusal::\w+', line)[:1]) for lines in groups.values() for line in lines}


def main():
    check_examples()
    text, counts, groups, reasons = cases()
    path = HERE / 'src/cases.rt'
    if sys.argv[1:] == ['--write']:
        path.write_text(text, encoding='utf-8')
    if not path.exists() or path.read_text(encoding='utf-8') != text:
        sys.exit('cases.rt is stale. Run this with --write and read the changes.')
    rng = random.Random(20270102)
    urls = list(dict.fromkeys(URLS + [random_url(rng) for _ in range(60000)]))
    made = [new for text in urls if resource(text) for new in [resource_metadata_url(text)] + [server_metadata_url(text, place) for place in PLACES if issuer(text)]]
    documents = [document for document, _ in list(resource_documents()) + list(server_documents())]
    version, theirs = node(urls=urls, texts=made, documents=documents)
    compare_urls(theirs, version, urls)
    compare_headers(rng)
    compare_documents(theirs, documents)
    print(f'{sum(counts.values())} cases in {groups} groups, with {len(reasons - {""})} reasons of refusals and the five answers about iss. All are current. {counts}')


if __name__ == '__main__':
    main()
