#!/usr/bin/env python3
"""An independent model of stack_localgate. It makes the cases in src/cases.rt, and compares itself with other readers of URLs:

  * `urllib.parse.urlsplit` of the Python that runs it;
  * the class `URL` of Node, which follows the URL Standard of the WHATWG, if a `node` is installed.

Each Host and each Origin that is accepted here must be the server itself for both of them, or an entry of the list. A text that is
refused here although Node reads the server in it has to have a reason in `SPELLINGS`, and the script counts these.

    python3 -B localgate/tests/reference.py             check everything
    python3 -B localgate/tests/reference.py --write     write src/cases.rt again
"""
import json
import random
import re
import shutil
import subprocess
import sys
from collections import namedtuple
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent

# ---- The model. It makes the set of all right texts, and looks whether the value is in it.

Policy = namedtuple('Policy', 'scheme port names origins required', defaults=([], False))
LOCAL = ['localhost', '127.0.0.1', '[::1]']
USUAL = {'http': 80, 'https': 443}
HOST = r'(?:[a-z0-9._-]+|\[[0-9a-f:]+\])'
ORIGIN = re.compile(rf'([a-z][a-z0-9+.-]*)://{HOST}(?::([1-9][0-9]{{0,4}}))?', re.ASCII)


def local(port):
    return Policy('http', port, LOCAL)


def good_origin(text):
    found = ORIGIN.fullmatch(text)
    return found is not None and (found[2] is None or int(found[2]) < 65536 and int(found[2]) != USUAL.get(found[1]))


def sound(policy):
    return policy.port > 0 and all(re.fullmatch(HOST, name, re.ASCII) for name in policy.names) and all(map(good_origin, policy.origins))


def right_hosts(policy):
    """All texts that a Host may have, in small letters."""
    texts = {f'{name}:{policy.port}' for name in policy.names}
    return texts | set(policy.names) if policy.port == USUAL[policy.scheme] else texts


def right_origins(policy):
    port = '' if policy.port == USUAL[policy.scheme] else f':{policy.port}'
    return {f'{policy.scheme}://{name}{port}' for name in policy.names} | set(policy.origins)


def small(text):
    """Small letters for the capital ones of ASCII, and nothing else."""
    return re.sub('[A-Z]', lambda c: chr(ord(c[0]) + 32), text)


def admit(policy, hosts, origins=(), sites=()):
    """'Ok' or the name of the refusal."""
    if not sound(policy):
        return 'BadPolicy'
    if len(hosts) != 1:
        return 'ManyHosts' if hosts else 'NoHost'
    if small(hosts[0]) not in right_hosts(policy):
        return 'HostNotListed'
    if len(origins) > 1:
        return 'ManyOrigins'
    if origins:
        if origins[0] == 'null':
            return 'NullOrigin'
        return 'Ok' if origins[0] in right_origins(policy) else 'OriginNotListed'
    if policy.required:
        return 'NoOrigin'
    return 'Ok' if list(sites) in ([], ['same-origin'], ['none']) else 'OtherSite'


# ---- Cases with a meaning of their own

MCP = local(3000)
WEB = local(80)
TLS = Policy('https', 443, ['box.example', '[::1]'])
TLS_HIGH = Policy('https', 8443, ['box.example'])
APP = Policy('http', 8080, LOCAL, [
    'https://app.example', 'http://localhost:5173', 'https://app.example:8443', 'vscode-webview://0a1b2c', 'chrome-extension://abcdefghijklmnop',
    'http://[2001:db8::1]:81'])
STRICT = Policy('http', 8080, LOCAL, ['https://app.example'], True)
POLICIES = {'MCP': MCP, 'WEB': WEB, 'TLS': TLS, 'TLS_HIGH': TLS_HIGH, 'APP': APP, 'STRICT': STRICT}

CASES = [
    # What the suite of the MCP project sends: the same value in both fields. With a port, and for a server on port 80 without one.
    ('Ok', MCP, ['localhost:3000'], ['http://localhost:3000']),
    ('Ok', MCP, ['127.0.0.1:3000'], ['http://127.0.0.1:3000']),
    ('Ok', MCP, ['[::1]:3000'], ['http://[::1]:3000']),
    ('Ok', WEB, ['localhost'], ['http://localhost']),
    ('HostNotListed', MCP, ['evil.example.com'], ['http://evil.example.com']),
    ('HostNotListed', WEB, ['evil.example.com'], ['http://evil.example.com']),
    # Origin compared with Host alone: after rebinding both have the name of the attacker.
    ('HostNotListed', APP, ['rebind.example:8080'], ['http://rebind.example:8080']),
    ('HostNotListed', APP, ['rebind.example:8080'], ['http://rebind.example']),
    ('HostNotListed', APP, ['rebind.example:8080'], []),
    ('HostNotListed', APP, ['rebind.example:8080'], [], ['same-origin']),
    ('OriginNotListed', APP, ['localhost:8080'], ['http://attacker.example']),
    # A match of the start, of the end, or of a part.
    *(('OriginNotListed', APP, [host], [origin]) for host in ['localhost:8080'] for origin in [
        'http://localhost.attacker.com', 'http://localhost.attacker.com:8080', 'http://127.0.0.1.attacker.com', 'http://127.0.0.1.attacker.com:8080',
        'http://localhost:8080.attacker.com', 'http://localhost:80801', 'http://localhost:808', 'http://localhost:8080@attacker.com',
        'http://attacker.com/http://localhost:8080', 'http://attacker.com#http://localhost:8080', 'http://attacker-localhost:8080',
        'http://attacker.localhost:8080', 'https://app.example.attacker.com', 'https://attacker-app.example', 'https://app.example:84430']),
    *(('HostNotListed', APP, [host]) for host in [
        'localhost.attacker.com', 'localhost.attacker.com:8080', '127.0.0.1.attacker.com:8080', 'localhost:8080.attacker.com', 'attacker.localhost:8080',
        'notlocalhost:8080', 'localhost:80801', 'localhost:808', 'user@localhost:8080', 'localhost:8080@attacker.com', 'localhost:8080:8080']),
    # A Host of localhost is accepted from anybody. It is no proof that the client is on this computer.
    ('Ok', APP, ['localhost:8080']),
    # The port.
    ('HostNotListed', APP, ['localhost']), ('HostNotListed', APP, ['localhost:']), ('HostNotListed', APP, ['localhost:80']),
    ('HostNotListed', APP, ['localhost:08080']), ('HostNotListed', APP, ['localhost:8080 ']), ('HostNotListed', APP, ['localhost:73616']),
    ('HostNotListed', APP, ['localhost:+8080']), ('HostNotListed', APP, ['localhost:4294975376']), ('HostNotListed', APP, ['localhost;8080']),
    ('Ok', WEB, ['localhost:80']), ('Ok', WEB, ['[::1]']), ('HostNotListed', WEB, ['localhost:443']), ('HostNotListed', WEB, ['localhost:']),
    ('HostNotListed', WEB, ['localhost:080']), ('HostNotListed', WEB, ['localhost:0']),
    ('OriginNotListed', WEB, ['localhost'], ['http://localhost:80']), ('OriginNotListed', APP, ['localhost:8080'], ['http://localhost']),
    ('OriginNotListed', WEB, ['localhost'], ['https://localhost']),
    ('Ok', TLS, ['box.example'], ['https://box.example']), ('Ok', TLS, ['box.example:443'], ['https://[::1]']), ('Ok', TLS, ['Box.Example']),
    ('HostNotListed', TLS, ['box.example:80']), ('OriginNotListed', TLS, ['box.example'], ['http://box.example']),
    ('OriginNotListed', TLS, ['box.example'], ['https://box.example:443']),
    ('Ok', TLS_HIGH, ['box.example:8443'], ['https://box.example:8443']), ('HostNotListed', TLS_HIGH, ['box.example']),
    ('OriginNotListed', TLS_HIGH, ['box.example:8443'], ['https://box.example']),
    # Letters and other spellings of a name.
    ('Ok', APP, ['LocalHost:8080']), ('Ok', APP, ['LOCALHOST:8080'], ['http://localhost:8080']), ('OriginNotListed', APP, ['localhost:8080'], ['http://LocalHost:8080']),
    ('OriginNotListed', APP, ['localhost:8080'], ['HTTP://localhost:8080']), ('OriginNotListed', APP, ['localhost:8080'], ['https://App.example']),
    *(('HostNotListed', APP, [host]) for host in [
        'localhost.:8080', '127.0.0.1.:8080', '127.1:8080', '2130706433:8080', '0x7f.0.0.1:8080', '127.0.0.2:8080', '0.0.0.0:8080', '[::]:8080', '::1:8080',
        '[0:0:0:0:0:0:0:1]:8080', '[::ffff:127.0.0.1]:8080', '[::1%25lo0]:8080', '[::1:8080', '%6cocalhost:8080', 'locolhost:8080', 'localhos\x94:8080',
        'loc\xe1lhost:8080', 'localhost\x00:8080', '\u212aocalhost:8080', '*', '*:8080', '', ':8080', '[;:1]:8080', '127N0.0.1:8080']),
    # Lists in one value, and blanks.
    ('HostNotListed', APP, ['localhost:8080, evil.example']), ('HostNotListed', APP, [' localhost:8080']), ('HostNotListed', APP, ['localhost:8080\t']),
    ('OriginNotListed', APP, ['localhost:8080'], ['http://localhost:8080 http://evil.example']),
    ('OriginNotListed', APP, ['localhost:8080'], ['http://localhost:8080, http://localhost:8080']),
    # How many there are.
    ('NoHost', APP, []), ('NoHost', APP, [], ['http://localhost:8080']), ('ManyHosts', APP, ['localhost:8080', 'localhost:8080']),
    ('ManyHosts', APP, ['localhost:8080', 'evil.example']), ('ManyHosts', APP, ['evil.example', 'localhost:8080', 'localhost:8080'], ['null']),
    ('ManyOrigins', APP, ['localhost:8080'], ['http://localhost:8080', 'http://localhost:8080']),
    ('ManyOrigins', APP, ['localhost:8080'], ['http://localhost:8080', 'http://evil.example']), ('ManyOrigins', APP, ['localhost:8080'], ['null', 'null']),
    # An Origin that is none of the server's.
    ('NullOrigin', APP, ['localhost:8080'], ['null']), ('NullOrigin', STRICT, ['localhost:8080'], ['null']), ('NullOrigin', MCP, ['localhost:3000'], ['null'], ['same-origin']),
    *(('OriginNotListed', APP, ['localhost:8080'], [origin]) for origin in [
        '', 'NULL', 'null ', '*', 'localhost:8080', '//localhost:8080', 'http://localhost:8080/', 'http://localhost:8080/path', 'http://localhost:8080?', 'http://localhost:8080#',
        'http:/localhost:8080', 'http:localhost:8080', 'http://', 'http://user@localhost:8080', 'https://localhost:8080', 'ftp://localhost:8080', 'http://localhost.:8080',
        'http://localhost:8081', 'http://localhost:3000', 'https://app.example/', 'http://app.example', 'https://app.example:443', 'https://app.example.',
        'https://app.exampl', 'vscode-webview://0a1b2d', 'chrome-extension://abcdefghijklmnoq', 'file://', 'about:blank']),
    *(('Ok', APP, ['localhost:8080'], [origin], ['cross-site']) for origin in APP.origins),
    ('Ok', APP, ['127.0.0.1:8080'], ['http://localhost:8080'], ['cross-site']), ('Ok', APP, ['[::1]:8080'], ['http://127.0.0.1:8080']),
    # No Origin.
    ('Ok', APP, ['localhost:8080'], [], ['same-origin']), ('Ok', APP, ['localhost:8080'], [], ['none']),
    *(('OtherSite', APP, ['localhost:8080'], [], sites) for sites in [
        ['cross-site'], ['same-site'], [''], ['None'], ['same-origin '], ['same-origin;a'], ['same-origi'], ['same-origins'], ['none', 'none'], ['same-origin', 'cross-site'], ['none, none']]),
    ('NoOrigin', STRICT, ['localhost:8080']), ('NoOrigin', STRICT, ['localhost:8080'], [], ['same-origin']), ('NoOrigin', STRICT, ['localhost:8080'], [], ['cross-site']),
    ('Ok', STRICT, ['localhost:8080'], ['http://localhost:8080']), ('Ok', STRICT, ['localhost:8080'], ['https://app.example'], ['cross-site']),
    ('OriginNotListed', STRICT, ['localhost:8080'], ['https://evil.example']),
]

# Policies, and whether they are sound. Each is also given a request.
SOUND = [
    *POLICIES.values(), local(1), local(65535), Policy('http', 8080, []), Policy('http', 80, ['a']), Policy('http', 80, ['my_box.lan', '0.0.0.0', 'localhost.']),
    Policy('http', 80, ['[::ffff:7f00:1]']), Policy('http', 80, ['a'], ['http://a:1', 'http://a:65535', 'http://a:443', 'https://a:80', 'a+b.c-d9://x']),
]
UNSOUND = [
    local(0), *(Policy('http', 8080, ['localhost', name]) for name in [
        '', '*', 'localhost:8080', 'LocalHost', 'http://localhost', 'localhost/', ' localhost', 'a b', '::1', '[::1', '[::1]:8080', '[]', '[::1%lo0]', '[::1]a', '[[::1]]',
        '[::ffff:127.0.0.1]', '[::A]', 'b\xfccher.example', '*.example', 'a@b', 'a,b', ']', '[']),
    *(Policy('http', 8080, LOCAL, ['https://app.example', origin]) for origin in [
        '', '*', 'null', 'https://*', 'https://*.example', 'https://app.example/', 'https://app.example:443', 'http://app.example:80', 'https://app.example:', 'https://app.example:0',
        'https://app.example:08443', 'https://app.example:65536', 'https://App.example', 'HTTPS://app.example', 'app.example', '//app.example', '://app.example', 'https:/app.example',
        'https//app.example', 'https:app.example', 'https://', 'https://:8443', 'https://u@app.example', 'https://app.example?', '9p://a', '-a://b', 'a_b://c', 'https://a b',
        'https://[::1', 'https://[::1]x', 'https://::1', 'https://a:1:2', 'https:///a', 'https', 'https:', 'https:/', 'https://a, https://b', ' https://a', 'https://a ']),
]

# ---- Random requests

TEXTS = ['localhost', '127.0.0.1', '[::1]', 'box.example', 'app.example', 'evil.example', 'LOCALHOST', 'localhost.', '127.1', 'attacker', '', '[::', '0x7f.1', '[::0:1]', 'u@localhost']
PORTS = ['', '', ':', ':80', ':443', ':8080', ':3000', ':8443', ':08080', ':65536', ':0', ':8080x', ':5173', ':1']
STARTS = ['http://'] * 6 + ['https://'] * 3 + ['', 'HTTP://', 'http:/', 'vscode-webview://', 'ws://', 'null']
ENDS = [''] * 12 + ['/', '?', '#', ' ', '.evil.example', '@evil.example', '/x', '\\', ', http://localhost:8080']
SPICE = list('.:/@[]%*-_ ,;?#\\\t\x00azAZ019') + ['\x80', '\xad', '\uff0e', '\u3002', '\uff11', '\u212a', '\u017f']


def random_text(rng, origin):
    text = (rng.choice(STARTS) if origin else '') + rng.choice(TEXTS) + rng.choice(PORTS) + rng.choice(ENDS)
    if rng.random() < 0.3:
        at = rng.randint(0, len(text))
        text = text[:at] + rng.choice(SPICE) + text[at + rng.randint(0, 1):]
    return text


def many(rng, make):
    return [make() for _ in range(rng.choice([0, 1, 1, 1, 1, 1, 1, 2]))]


def random_request(rng):
    policy = rng.choice(list(POLICIES.values()))
    plain = f'{rng.choice(policy.names)}:{policy.port}'
    hosts = [plain] if rng.random() < 0.6 else many(rng, lambda: random_text(rng, False))
    sites = many(rng, lambda: rng.choice(['same-origin', 'none', 'cross-site', 'same-site', 'x']))
    return policy, hosts, many(rng, lambda: random_text(rng, True)), sites


# ---- Other readers

NODE = r'''
const texts = JSON.parse(require('fs').readFileSync(0, 'utf8'));
console.log(JSON.stringify(texts.map(text => {
  try { const it = new URL(text); return [it.origin, it.protocol + '//' + it.host, it.href]; } catch { return null; }
})));
'''

# Why a text is refused in which Node reads the server.
SPELLINGS = [
    ('a path, a question mark or a # behind it', lambda t: re.search(r'[/?#\\]', re.sub(r'^[a-zA-Z]+:[/\\]*', '', t))),
    ('a user in front', lambda t: '@' in t),
    ('a blank, a control byte, or a byte of 128 or above', lambda t: re.search(r'[^!-~]', t)),
    ('not exactly two slashes', lambda t: not re.match(r'[a-zA-Z]+://(?![/\\])', t)),
    ('a percent sign', lambda t: '%' in t),
    ('a zero in front of the port, or an empty port', lambda t: re.search(r':(0\d*)?$', t)),
    ('the default port, written', lambda t: re.fullmatch(r'http:.*:80|https:.*:443', t, re.IGNORECASE)),
    ('capital letters', lambda t: re.search('[A-Z]', t)),
    ('another spelling of the address', lambda t: re.match(r'https?://[\[0-9]', t)),
    ('a soft hyphen or the like', lambda t: False),
]


def node(texts):
    program = shutil.which('node')
    if not program:
        return None, None
    version = subprocess.run([program, '--version'], capture_output=True, text=True, check=True).stdout.strip()
    done = subprocess.run([program, '-e', NODE], input=json.dumps(texts), capture_output=True, text=True, check=True)
    return version, json.loads(done.stdout)


def compare(count=60000):
    """Each value alone, against what other programs read in it."""
    rng = random.Random(20270102)
    pairs = []
    for _ in range(count):
        policy = rng.choice(list(POLICIES.values()))
        pairs.append((policy, False, random_text(rng, False)))
        pairs.append((policy, True, random_text(rng, True)))
    pairs += [(policy, False, host) for _, policy, hosts, *_ in CASES for host in hosts]
    pairs += [(policy, True, origin) for _, policy, _, *rest in CASES if rest for origin in rest[0]]
    pairs = list(dict.fromkeys((POLICY_NAMES[id(policy)], is_origin, text) for policy, is_origin, text in pairs))
    texts = [text if is_origin else f'{POLICIES[name].scheme}://{text}' for name, is_origin, text in pairs]
    version, theirs = node(texts)
    accepted, other_spellings = 0, {}
    for i, (name, is_origin, text) in enumerate(pairs):
        policy = POLICIES[name]
        host = f'{policy.names[0]}:{policy.port}'
        good = admit(policy, [host], [text]) == 'Ok' if is_origin else admit(policy, [text]) in ('Ok', 'NoOrigin')
        whole = texts[i]
        known = right_origins(policy if is_origin else policy._replace(origins=[]))
        if good:
            accepted += 1
            it = urlsplit(whole)
            port = it.port or USUAL.get(it.scheme)
            shown = f'[{it.hostname}]' if ':' in it.hostname else it.hostname
            read = f'{it.scheme}://{shown}' + ('' if port in (None, USUAL.get(it.scheme)) else f':{port}')
            if read not in known or it.path or it.query or it.fragment or it.username is not None:
                raise ValueError(f'{text!r} is accepted, and urlsplit reads {it}')
        if theirs:
            # Node gives the origin null for the schemes that it does not know. Then the second field has scheme and host.
            origin = None if theirs[i] is None else theirs[i][0] if theirs[i][0] != 'null' else theirs[i][1]
            if good and origin != (text if is_origin else read):
                raise ValueError(f'{text!r} is accepted, and Node reads {origin!r}')
            if not good and origin in known:
                why = next((why for why, rule in SPELLINGS if rule(whole)), None)
                if why is None:
                    raise ValueError(f'{text!r} is refused, Node reads {origin!r}, and no reason fits')
                other_spellings.setdefault(why, []).append(text)
    print(f'{len(pairs)} values, {accepted} of them accepted. Each of these is the server or an entry of the list, and nothing else, for')
    print(f'urlsplit of Python {sys.version.split()[0]}' + (f' and for URL of Node {version}.' if theirs else '. There is no Node, so the URL Standard was NOT compared.'))
    if theirs:
        print('Refused here, although Node reads the server or an entry of the list in them:')
        for why, found in other_spellings.items():
            print(f'  {len(found):6}  {why}, such as {min(found, key=len)!r}')


# ---- The cases

def literal(text):
    out = ''
    for byte in text.encode('latin-1' if all(ord(c) < 256 for c in text) else 'utf-8'):
        char = chr(byte)
        out += {'\\': '\\\\', '"': '\\"'}.get(char) or (char if 32 <= byte < 127 else f'\\x{byte:02x}')
    return f'b"{out}"'


def texts_of(list_of_texts):
    return '&[' + ', '.join(map(literal, list_of_texts)) + ']'


def policy_text(policy):
    return (f'Policy {{ scheme: Scheme::{policy.scheme.capitalize()}, port: {policy.port}, names: {texts_of(policy.names)}, '
            f'origins: {texts_of(policy.origins)}, origin_required: {str(policy.required).lower()} }}')


POLICY_NAMES = {id(policy): name for name, policy in POLICIES.items()}


def request_case(expected, policy, hosts, origins=(), sites=()):
    request = f'&{POLICY_NAMES[id(policy)].lower()}(), {texts_of(hosts)}, {texts_of(origins)}, {texts_of(sites)}'
    return f'passes({request})' if expected == 'Ok' else f'refuses(Refusal::{expected}, {request})'


def cases():
    rng = random.Random(7)
    mixed = []
    while len(mixed) < 200:
        policy, *request = random_request(rng)
        mixed.append((admit(policy, *request), policy, *request))
    groups = {
        'request': [request_case(*case) for case in CASES],
        'sound': [f'sound(&{policy_text(policy)})' for policy in SOUND],
        'unsound': [f'unsound(&{policy_text(policy)})' for policy in UNSOUND],
        'mixed': [request_case(*case) for case in mixed],
    }
    text = '//! Generated by localgate/tests/reference.py.\n\nuse super::{passes, refuses, sound, unsound};\nuse stack_localgate::{Policy, Refusal, Scheme};\n'
    for name, policy in POLICIES.items():
        text += f"\nfn {name.lower()}() -> Policy<'static> {{\n    {policy_text(policy)}\n}}\n"
    names, count = [], 0
    for name, lines in groups.items():
        lines = list(dict.fromkeys(lines))
        count += len(lines)
        for at in range(0, len(lines), 20):
            names.append(f'{name}_{at // 20 + 1}')
            body = ''.join(f'    if !{line} {{ return false; }}\n' for line in lines[at:at + 20])
            text += f'\nfn {names[-1]}() -> bool {{\n{body}    true\n}}\n'
    text += '\npub fn all() -> u8 {\n' + ''.join(f'    if !{name}() {{ return {i + 3}; }}\n' for i, name in enumerate(names)) + '    0\n}\n'
    return text, count, len(names)


def main():
    for expected, policy, *request in CASES:
        if admit(policy, *request) != expected:
            sys.exit(f'{request} should be {expected} and is {admit(policy, *request)}')
    for policies, expected in ((SOUND, True), (UNSOUND, False)):
        for policy in policies:
            if sound(policy) != expected:
                sys.exit(f'{policy} should be {"sound" if expected else "unsound"}')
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
