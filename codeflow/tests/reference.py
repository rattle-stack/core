#!/usr/bin/env python3
"""An independent model of stack_codeflow. It makes the cases in src/cases.rt and checks itself:

  * against the example in appendix B of RFC 7636, the examples in section 7 of RFC 8252 and the two attacks in section 4.1 of RFC 9700;
  * against `urllib.parse.urlsplit` of the Python that runs it: what is let through differs from its entry in the port at most;
  * against hashlib and base64 for the challenges.

    python3 -B codeflow/tests/reference.py             check everything
    python3 -B codeflow/tests/reference.py --write     write src/cases.rt again
"""
import base64
import hashlib
import ipaddress
import random
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent

# ---- Redirect URIs. One regular expression for each kind, and a few rules for what these cannot say.

PLAIN = r"[A-Za-z0-9._~!$&()*+,;=:/\-]|%[0-9A-Fa-f]{2}"
TAIL = rf"(?P<path>(?:/(?:{PLAIN}|')*)?)(?:\?(?:{PLAIN}|\?)*)?"
PORT = r'(?::(?P<port>[1-9][0-9]{0,4}))?'
LABEL = r'(?!-)[a-z0-9-]{1,63}(?<!-)'
HTTPS = re.compile(rf'https://(?P<host>\[(?P<six>[0-9A-Fa-f:.]+)\]|{LABEL}(?:\.{LABEL})*){PORT}{TAIL}', re.ASCII)
LOOPBACK = re.compile(rf'(?P<front>http://(?:127\.0\.0\.1|\[::1\]|localhost)){PORT}(?P<tail>{TAIL})', re.ASCII)
PRIVATE = re.compile(rf"[a-z][a-z0-9-]*\.[a-z0-9.-]*:/(?!/)(?:{PLAIN}|['?])*", re.ASCII)
DOTS = re.compile(r'(?:\.|%2e){1,2}', re.ASCII | re.IGNORECASE)


def good_host(found):
    if found['six'] is not None:
        try:
            ipaddress.IPv6Address(found['six'])
        except ValueError:
            return False
        return True
    try:
        ipaddress.IPv4Address(found['host'])
        return True
    except ValueError:
        # The URL Standard reads a name that ends in a number as an address, or refuses it.
        return len(found['host']) <= 253 and not re.fullmatch(r'(?:.*\.)?(?:[0-9]+|0x[0-9a-f]*)', found['host'])


def good_rest(found):
    return int(found['port'] or 1) <= 65535 and not any(DOTS.fullmatch(part) for part in found['path'].split('/'))


def kind(text):
    if (found := HTTPS.fullmatch(text)) and good_host(found) and good_rest(found):
        return 'Https'
    if (found := LOOPBACK.fullmatch(text)) and good_rest(found):
        return 'Loopback'
    return 'Private' if PRIVATE.fullmatch(text) else None


def lets(entry, asked):
    if kind(entry) is None or kind(asked) is None:
        return False
    if entry == asked:
        return True
    one, other = LOOPBACK.fullmatch(entry), LOOPBACK.fullmatch(asked)
    return bool(one and other and one['front'] == other['front'] != 'http://localhost' and one['tail'] == other['tail'])


# ---- PKCE

VERIFIER = re.compile(r'[A-Za-z0-9._~-]{43,128}', re.ASCII)


def challenge_of(verifier):
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()


def is_challenge(text):
    """43 characters of the alphabet are 258 bits. The last two of them have to be zero."""
    return re.fullmatch(r'[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]', text, re.ASCII) is not None


def request(required, challenge, method):
    """What is stored, in a tuple, or the name of the refusal."""
    if challenge is None:
        return 'OnlyMethod' if method is not None else 'NoChallenge' if required else (None,)
    if method != 'S256':
        return 'Method'
    return (challenge,) if is_challenge(challenge) else 'Challenge'


ANSWERS = ['Verified', 'NotUsed', 'NoPkce', 'Downgrade', 'NoVerifier', 'Verifier', 'Mismatch']


def token(required, stored, verifier):
    if stored is None:
        return 'Downgrade' if verifier is not None else 'NoPkce' if required else 'NotUsed'
    if verifier is None:
        return 'NoVerifier'
    if not VERIFIER.fullmatch(verifier):
        return 'Verifier'
    return 'Verified' if stored == challenge_of(verifier) else 'Mismatch'


# ---- Texts

B_RANDOM = bytes([116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88,
                  83, 132, 141, 121])
B_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'
B_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM'

GOOD = {
    'Https': [
        'https://app.example.com/oauth2redirect/example-provider', 'https://good.example', 'https://good.example/', 'https://good.example/cb?a=b&c=%2F',
        'https://good.example?a', 'https://good.example:8443/cb', 'https://127.0.0.1/cb', 'https://[::1]:1/cb', 'https://localhost/cb', 'https://a/it\'s',
    ],
    'Loopback': [
        'http://127.0.0.1:51004/oauth2redirect/example-provider', 'http://[::1]:61023/oauth2redirect/example-provider', 'http://127.0.0.1', 'http://127.0.0.1/',
        'http://127.0.0.1?a=b', 'http://127.0.0.1:1/cb', 'http://127.0.0.1:65535/cb', 'http://[::1]', 'http://[::1]/cb?x=/../', 'http://localhost/cb',
        'http://localhost:8080/cb', 'http://127.0.0.1//evil.example',
    ],
    'Private': [
        'com.example.app:/oauth2redirect/example-provider', 'com.example.app:/cb', 'com.example.app:/', 'a.:/', 'a.b:/?x=y', 'com.example-1.app:/a//b', 'a..b:/../x',
        "a.b:/-._~!$&'()*+,;=:/?%00", 'http.a:/x',
    ],
}
BAD = [
    '', ':', ':/', '/', '//', '/cb', 'cb', '//good.example/cb', 'https:', 'https://', 'https:///cb', 'https:/good.example/cb', 'https:good.example',
    'https://good.example@evil.example/cb', 'https://good.example:443@evil.example/cb', 'https://@evil.example/cb', 'http://127.0.0.1@evil.example/cb',
    'http://127.0.0.1:80@evil.example/cb', 'http://localhost@evil.example/', 'http://[::1]@evil.example/', 'http://127.0.0.1.evil.example/cb',
    'http://localhost.evil.example/cb', 'http://localhostevil.example/cb', 'http://127.0.0.12/cb', 'http://127.0.0.1evil/cb', 'http://[::1]evil/cb',
    'http://[::1].evil.example/cb', 'https://good.example\\@evil.example/cb', 'https://good.example\\.evil.example', 'http://127.0.0.1\\@evil.example/cb',
    'https://good.example/cb#top', 'https://good.example/cb#', 'https://good.example#', 'http://127.0.0.1/cb#top', 'http://[::1]#', 'com.example.app:/cb#top',
    'com.example.app:/#', 'http://good.example/cb', 'http://good.example:8080/cb', 'http://10.0.0.1/cb', 'http://0.0.0.0/cb', 'http://127.0.0.2/cb', 'http://127.1/cb',
    'http://2130706433/cb', 'http://0x7f.0.0.1/cb', 'http://127.0.0.01/cb', 'http://127.0.0.1./cb', 'http://localhost./cb', 'http://LOCALHOST/cb', 'http://[::]/cb',
    'http://[0:0:0:0:0:0:0:1]/cb', 'http://[0::1]/cb', 'http://[::0001]/cb', 'http://[::ffff:127.0.0.1]/cb', 'http://::1/cb', 'http://[::1/cb', 'http://[::1%25lo]/cb',
    'http://127.0.0.1:/cb', 'http://127.0.0.1:0/cb', 'http://127.0.0.1:080/cb', 'http://127.0.0.1:65536/cb', 'http://127.0.0.1:99999/cb', 'http://127.0.0.1:+80/cb',
    'http://127.0.0.1:80a/cb', 'http://127.0.0.1:80:80/cb', 'http://127.0.0.1:18446744073709551617/cb', 'http://127.0.0.1:*/cb', 'https://*.good.example/cb',
    'https://good.example/a/../cb', 'https://good.example/%2e%2e/cb', 'https://good.example/%zz', 'https://good.example/cb ', ' https://good.example/cb',
    'https://good.example/cb\n', 'https://good.example/c\tb', 'https://good.example/\x00', 'https://good.example/\xe9', 'https://g\xf6\xf6d.example/', 'HTTPS://good.example/cb',
    'https://Good.example/cb', 'HTTP://127.0.0.1/cb', "https://good.example/?'", 'https://good.example/@cb', 'ftp://good.example/cb', 'file:///etc/passwd',
    'myapp:/cb', 'myapp://cb', 'javascript:alert(1)', 'javascript:/cb', 'data:text/html,x', 'data:/cb', 'urn:ietf:wg:oauth:2.0:oob', 'com.example.app://cb',
    'com.example.app:///cb', 'com.example.app:cb', 'com.example.app:', 'com.example.app', 'com.Example.app:/cb', 'Com.example.app:/cb', '1com.example:/cb', '.a:/cb',
    '-a.b:/cb', 'com.example+x:/cb', 'com_x.app:/cb', 'com.example.app:/@cb', 'com.example.app:/c b', 'com.example.app:/%', 'com.example.app:/%4', 'com.example.app:/%4g',
    'com.example.app:/\\evil.example', 'com.example.app:\\cb', 'com.example.app:/"', 'com.example.app:/[', 'com.example.app:/\x7f', 'com.example.app:/\xe9', 'a b.c:/cb',
]

ENTRIES = [
    'https://good.example/cb', 'https://good.example/cb?a=b', 'https://127.0.0.1/cb', 'http://127.0.0.1/cb', 'http://127.0.0.1:1/cb', 'http://127.0.0.1', 'http://127.0.0.1?a',
    'http://[::1]/cb', 'http://[::1]:2/cb?a=b', 'http://localhost/cb', 'http://localhost:3/cb', 'com.example.app:/cb', 'http://good.example/cb', 'myapp:/cb',
    'http://127.0.0.1/cb#x', 'https://*.good.example/cb', 'http://127.0.0.1:*/cb', 'https://good.example/',
    # The patterns in sections 4.1.1 and 4.1.2 of RFC 9700. The second is a URL with a star in the query, and lets only itself through.
    'https://*.somesite.example/*', 'https://client.somesite.example/cb?*',
]
# What an attacker asks for, for one entry or another.
ASKED = ENTRIES + [
    'https://good.example:443/cb', 'https://good.example:8443/cb', 'https://good.example/cb/', 'https://good.example/cb/x', 'https://good.example/cb?', 'https://good.example/CB',
    'https://good.example/%63b', 'https://good.example', 'http://good.example/cb', 'https://evil.example/cb', 'https://good.example@evil.example/cb', 'https://127.0.0.1:1/cb',
    'https://good.example.evil.example/cb', 'https://x.good.example/cb', 'https://evil.example/.good.example/cb', 'https://good.example/cb?a=b&c=d',
    'https://good.example/cb?redirect_to=https://evil.example', 'http://127.0.0.1:51004/cb', 'http://127.0.0.1:65535/cb', 'http://127.0.0.1:0/cb', 'http://127.0.0.1:65536/cb',
    'http://127.0.0.1:/cb', 'http://127.0.0.1:080/cb', 'http://127.0.0.1:1', 'http://127.0.0.1:1/', 'http://127.0.0.1:1?a', 'http://127.0.0.1:1/?a', 'http://127.0.0.1:1/cb/',
    'http://127.0.0.1:1/cb?a', 'http://127.0.0.1:1/cb#x', 'http://127.0.0.1:1/c%62', 'http://127.0.0.1:1@evil.example/cb', 'http://127.0.0.1@evil.example/cb',
    'http://127.0.0.1.evil.example/cb', 'http://127.0.0.2:1/cb', 'http://127.1:1/cb', 'http://[::1]:61023/cb', 'http://[::1]:61023/cb?a=b', 'http://[0::1]:2/cb',
    'http://localhost:51004/cb', 'http://LOCALHOST/cb', 'com.example.app:/cb/', 'com.example.app://cb', 'com.example.app:/cb?a', 'com.example.app2:/cb', 'com.evil.app:/cb', '',
    'https://attacker.example/.somesite.example', 'https://app.somesite.example/cb',
    'https://client.somesite.example/cb?redirect_to=https://attacker.example', 'https://client.somesite.example/cb?a',
]


def random_pairs(rng, count):
    """An entry, and the same text with one or two things changed."""
    fronts = ['http://127.0.0.1', 'http://[::1]', 'http://localhost', 'https://good.example', 'https://127.0.0.1', 'com.example.app:', 'http://127.0.0.2', 'http://good.example']
    ports = ['', ':1', ':80', ':443', ':8080', ':51004', ':65535', ':0', ':', ':65536', ':01', '@evil.example', '.evil.example']
    tails = ['', '/', '/cb', '/cb?a=b', '?a', '/cb/', '//cb', '/a/../cb', '/cb#a', '/%41', "/'", '/cb?', '/:1', '/cb?:80']
    spice = list('/?#@:\\.%0189aAzZ[]* \n\x00') + ['\xe9', '%2f', '..', '//', ':80']
    for _ in range(count):
        front, port, tail = (rng.choice(part) for part in (fronts, ports[:7], tails))
        entry = front + port + tail
        front, port, tail = (rng.choice(part) if rng.random() < chance else same for part, chance, same in
                             ((fronts, 0.1, front), (ports, 0.8, port), (tails, 0.15, tail)))
        asked = front + port + tail
        if rng.random() < 0.3:
            at = rng.randint(0, len(asked))
            asked = asked[:at] + rng.choice(spice) + asked[at + rng.randint(0, 1):]
        if rng.random() < 0.1:
            entry = asked
        yield entry, asked


def verifiers(rng):
    some = [challenge_of(str(rng.random())) for _ in range(5)]
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~'
    some += [alphabet, '~' * 43, 'a' * 128, '.' * 43, ''.join(rng.choice(alphabet) for _ in range(100))]
    wrong = ['', 'a', 'a' * 42, 'a' * 129, 'a' * 42 + '=', 'a' * 42 + '+', 'a' * 42 + '/', 'a' * 42 + ' ', 'a' * 43 + '\n', 'a' * 43 + '\x00', 'a' * 42 + '\xe9', 'a' * 300]
    return some, wrong


# ---- The checks

def check_examples():
    if base64.urlsafe_b64encode(B_RANDOM).rstrip(b'=').decode() != B_VERIFIER or challenge_of(B_VERIFIER) != B_CHALLENGE:
        sys.exit('The example of RFC 7636 is not right')
    for name, texts in GOOD.items():
        for text in texts:
            if kind(text) != name or not lets(text, text):
                sys.exit(f'{text!r} should be {name}')
    for text in BAD:
        if kind(text) is not None or lets(text, text):
            sys.exit(f'{text!r} should be none')


def check_split():
    """What is let through has the scheme, host, path and query of its entry for urlsplit too."""
    rng = random.Random(20270102)
    count = Counter()
    for entry, asked in list(random_pairs(rng, 200000)) + [(a, b) for a in ENTRIES for b in ASKED]:
        allowed = lets(entry, asked)
        count[allowed, entry == asked] += 1
        if kind(asked):
            it = urlsplit(asked)
            if it.fragment or it.username is not None or it.scheme == 'http' and it.hostname not in ('127.0.0.1', '::1', 'localhost'):
                sys.exit(f'{asked!r} is a redirect URI')
        if not allowed:
            if entry == asked and kind(entry):
                sys.exit(f'{entry!r} does not let itself through')
            continue
        one, other = urlsplit(entry), urlsplit(asked)
        if (one.scheme, one.hostname, one.path, one.query) != (other.scheme, other.hostname, other.path, other.query):
            sys.exit(f'{entry!r} lets {asked!r} through')
        if entry != asked and (one.scheme != 'http' or one.hostname not in ('127.0.0.1', '::1')):
            sys.exit(f'{entry!r} lets {asked!r} through')
    print(f'{sum(count.values())} pairs of an entry and a URI. {count[True, True]} are let through as the same text, and {count[True, False]} with another port.')
    print(f'{count[False, False] + count[False, True]} are refused. For urlsplit of Python {sys.version.split()[0]} nothing but the port differs in any pair that is let through.')


def check_challenges():
    """`is_challenge` against the decoder of base64."""
    rng = random.Random(3)
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    good = 0
    for i in range(50000):
        text = ''.join(rng.choice(alphabet) for _ in range(43 if i % 10 else rng.randint(40, 46)))
        raw = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4)) if len(text) % 4 != 1 else b''
        again = base64.urlsafe_b64encode(raw).rstrip(b'=').decode()
        if is_challenge(text) != (len(raw) == 32 and again == text):
            sys.exit(f'{text} is read in two ways')
        good += is_challenge(text)
    print(f'50000 texts as challenges, {good} of them right. The module base64 agrees.')


# ---- The cases

def literal(text):
    out = ''
    for byte in text.encode():
        char = chr(byte)
        out += {'\\': '\\\\', '"': '\\"'}.get(char) or (char if 32 <= byte < 127 else f'\\x{byte:02x}')
    return f'b"{out}"'


def option(text):
    return 'None' if text is None else f'Some({literal(text)})'


def policy(required):
    return 'Policy::Required' if required else 'Policy::Optional'


def request_case(required, challenge, method):
    it = request(required, challenge, method)
    answer = f'Err(RequestRefusal::{it})' if isinstance(it, str) else f'Ok({option(it[0])})'
    return f'request({policy(required)}, {option(challenge)}, {option(method)}, {answer})'


def token_case(required, stored, verifier):
    return f'token({policy(required)}, {option(stored)}, {option(verifier)}, {ANSWERS.index(token(required, stored, verifier))})'


def cases():
    rng = random.Random(7)
    right, wrong = verifiers(rng)
    groups = {
        'kinds': [f'kind({literal(text)}, Kind::{name})' for name, texts in GOOD.items() for text in texts],
        'nones': [f'none({literal(text)})' for text in BAD],
        'pairs': [f'lets({literal(a)}, {literal(b)}, {str(lets(a, b)).lower()})' for a in ENTRIES for b in ASKED if lets(a, b) or a[:12] == b[:12] or rng.random() < 0.2],
        'mixed': [f'lets({literal(a)}, {literal(b)}, {str(lets(a, b)).lower()})' for a, b in random_pairs(rng, 200)],
    }
    methods = [None, 'S256', 'plain', 's256', 'S256 ', 'S25', '', 'S512', 'S256\x00']
    challenges = [None, B_CHALLENGE, '', B_CHALLENGE + '=', B_CHALLENGE[:-1], B_CHALLENGE + 'A', B_CHALLENGE[:-1] + 'N', 'A' * 43, '.' * 43, 'a' * 128, B_CHALLENGE[:-1] + '+',
                  B_CHALLENGE[:-1] + '/', 'A' * 44, B_VERIFIER]
    groups['requests'] = [request_case(r, c, m) for r in (True, False) for c in challenges for m in methods if m in (None, 'S256', 'plain') or c in (None, B_CHALLENGE)]
    tokens = [(B_CHALLENGE, B_VERIFIER), (None, None), (None, B_VERIFIER), (None, ''), (None, 'a'), (B_CHALLENGE, None), ('', B_VERIFIER), ('', ''), ('', None),
              (B_VERIFIER, B_VERIFIER), (B_CHALLENGE, B_CHALLENGE), (B_CHALLENGE + '=', B_VERIFIER), (B_CHALLENGE[:-1], B_VERIFIER), (B_CHALLENGE + 'A', B_VERIFIER),
              (B_CHALLENGE[:-1] + 'N', B_VERIFIER), ('F' + B_CHALLENGE[1:], B_VERIFIER), (B_CHALLENGE, B_VERIFIER[:-1] + 'l'), (B_CHALLENGE, B_VERIFIER + 'A')]
    tokens += [(challenge_of(v), v) for v in right + wrong] + [(challenge_of(v), right[0] + 'x') for v in right]
    groups['tokens'] = [token_case(r, *pair) for r in (True, False) for pair in tokens]
    randoms = [B_RANDOM, bytes(32), b'\xff' * 32, bytes(range(32))] + [rng.randbytes(32) for _ in range(6)]
    texts = [base64.urlsafe_b64encode(raw).rstrip(b'=').decode() for raw in randoms]
    groups['made'] = [f'made(&[{", ".join(map(str, raw))}], {literal(v)}, {literal(challenge_of(v))})' for raw, v in zip(randoms, texts)]
    groups['not_made'] = [f'make_challenge({literal(v)}).is_none()' for v in wrong]
    text = ('//! Generated by codeflow/tests/reference.py.\n\nuse super::{kind, lets, made, none, request, token};\n'
            'use stack_codeflow::{Kind, Policy, RequestRefusal, make_challenge};\n')
    names = []
    for name, lines in groups.items():
        for at in range(0, len(lines), 20):
            names.append(f'{name}_{at // 20 + 1}')
            body = ''.join(f'    if !{line} {{ return false; }}\n' for line in lines[at:at + 20])
            text += f'\nfn {names[-1]}() -> bool {{\n{body}    true\n}}\n'
    text += '\npub fn all() -> u8 {\n' + ''.join(f'    if !{name}() {{ return {i + 3}; }}\n' for i, name in enumerate(names)) + '    0\n}\n'
    return text, sum(map(len, groups.values())), len(names)


def main():
    check_examples()
    text, count, groups = cases()
    path = HERE / 'src/cases.rt'
    if sys.argv[1:] == ['--write']:
        path.write_text(text, encoding='utf-8')
    if not path.exists() or path.read_text(encoding='utf-8') != text:
        sys.exit('cases.rt is stale. Run this with --write and read the changes.')
    check_split()
    check_challenges()
    print(f'{count} cases in {groups} groups. All are current.')


if __name__ == '__main__':
    main()
