#!/usr/bin/env python3
"""What a browser really sends. This starts two small servers on 127.0.0.1, opens pages of them in a browser without a window, and prints
Host, Origin and Sec-Fetch-Site of each request, with the answer of the model in reference.py. The browser gets a new profile in a temporary
folder, and a proxy that does not exist for every name but the ones used here, so nothing leaves this computer.

    python3 -B localgate/tests/browsers.py chromium PATH_OF_THE_PROGRAM
    python3 -B localgate/tests/browsers.py firefox PATH_OF_THE_PROGRAM
"""
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from reference import admit, local

NAMES = ['evil.example', 'localhost.evil.example']
SEEN = {}

# A page starts requests that are named after what they are. TARGET is the server that is asked.
PAGE = r'''<!doctype html><meta charset=utf-8><body><script>
const [target, tag] = [TARGET, TAG];
const url = name => `${target}/hit/${tag} ${name}`;
const quiet = promise => promise.catch(() => {});
quiet(fetch(url('fetch GET')));
quiet(fetch(url('fetch GET, no-cors'), {mode: 'no-cors'}));
quiet(fetch(url('fetch HEAD, no-cors'), {mode: 'no-cors', method: 'HEAD'}));
quiet(fetch(url('fetch POST, no-cors'), {mode: 'no-cors', method: 'POST', body: '{}'}));
quiet(fetch(url('fetch POST, no-cors, no-referrer'), {mode: 'no-cors', method: 'POST', body: '{}', referrerPolicy: 'no-referrer'}));
quiet(fetch(url('fetch POST with JSON'), {method: 'POST', body: '{}', headers: {'content-type': 'application/json'}}));
navigator.sendBeacon(url('beacon'), 'x');
new Image().src = url('image');
const script = document.createElement('script'); script.src = url('script'); document.body.append(script);
try { new WebSocket(url('WebSocket').replace('http', 'ws')); } catch {}
const frame = (html, sandbox) => {
  const it = document.createElement('iframe');
  if (sandbox) it.sandbox = sandbox;
  it.srcdoc = html; document.body.append(it);
};
const form = (name, method) => `<form method=${method} action="${url(name)}"><input name=a></form><script>document.forms[0].submit()<\/script>`;
frame(form('form POST', 'post')); frame(form('form GET', 'get')); frame(form('form POST, sandboxed', 'post'), 'allow-scripts allow-forms');
frame(`<script>fetch("${url('fetch POST, sandboxed')}", {mode: 'no-cors', method: 'POST', body: '{}'})<\/script>`, 'allow-scripts');
frame(`<script>location = "${url('link')}"<\/script>`);
</script>'''


class Server(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def answer(self):
        size = int(self.headers.get('content-length') or 0)
        self.rfile.read(size)
        path = self.path.split('?')[0].replace('%20', ' ')
        body = b''
        if path.startswith('/hit/'):
            fields = [self.headers.get_all(name) or [] for name in ('host', 'origin', 'sec-fetch-site')]
            SEEN.setdefault(f'{path[5:]} [{self.command}]', fields)
        elif path.startswith('/page/'):
            _, _, tag, target = path.split('/', 3)
            body = PAGE.replace('TARGET', repr('http://' + target)).replace('TAG', repr(tag)).encode()
        self.send_response(200)
        self.send_header('content-type', 'text/html')
        self.send_header('content-length', str(len(body)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    do_GET = do_POST = do_HEAD = do_OPTIONS = answer


def command(kind, program, folder, url):
    if kind == 'chromium':
        rules = ','.join(f'MAP {name} 127.0.0.1' for name in NAMES)
        return [program, '--headless', f'--user-data-dir={folder}', '--no-first-run', '--disable-background-networking', '--disable-component-update',
                '--disable-sync', '--proxy-server=http://127.0.0.1:9', f'--proxy-bypass-list={";".join(NAMES)}', f'--host-resolver-rules={rules}',
                '--remote-debugging-port=0', url]
    direct = ', '.join(['127.0.0.1', 'localhost', *NAMES])
    prefs = {
        'network.proxy.type': 1, 'network.proxy.http': '127.0.0.1', 'network.proxy.http_port': 9, 'network.proxy.ssl': '127.0.0.1', 'network.proxy.ssl_port': 9,
        'network.proxy.no_proxies_on': direct, 'network.proxy.allow_hijacking_localhost': False, 'network.dns.localDomains': ','.join(NAMES),
        'network.proxy.failover_direct': False, 'app.update.auto': False, 'app.update.disabledForTesting': True, 'app.update.background.enabled': False,
        'browser.shell.checkDefaultBrowser': False, 'datareporting.policy.dataSubmissionEnabled': False, 'network.captive-portal-service.enabled': False,
        'network.connectivity-service.enabled': False, 'network.trr.mode': 5, 'browser.safebrowsing.update.enabled': False, 'extensions.update.enabled': False,
        'services.settings.server': 'http://127.0.0.1:9', 'browser.aboutwelcome.enabled': False,
    }
    lines = [f'user_pref("{name}", {str(value).lower() if isinstance(value, bool) else repr(value).replace(chr(39), chr(34))});' for name, value in prefs.items()]
    Path(folder, 'user.js').write_text('\n'.join(lines), encoding='utf-8')
    return [program, '--headless', '--no-remote', '--profile', folder, url]


def main():
    kind, program = sys.argv[1:]
    version = subprocess.run([program, '--version'], capture_output=True, text=True, check=False).stdout.strip()
    servers = [ThreadingHTTPServer(('127.0.0.1', 0), Server) for _ in range(2)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    port, other = (server.server_address[1] for server in servers)
    pages = {
        'own page': f'http://localhost:{port}/page/own page/localhost:{port}',
        'own page, other name': f'http://127.0.0.1:{port}/page/own page, other name/localhost:{port}',
        'page on another port': f'http://localhost:{other}/page/page on another port/localhost:{port}',
        'page of another site': f'http://evil.example:{other}/page/page of another site/localhost:{port}',
        'name that starts alike': f'http://localhost.evil.example:{other}/page/name that starts alike/localhost:{port}',
        'after rebinding': f'http://evil.example:{port}/page/after rebinding/evil.example:{port}',
        'capital letters and a dot': f'http://LocalHost.:{port}/page/capital letters and a dot/LocalHost.:{port}',
        'short address': f'http://127.1:{port}/page/short address/127.1:{port}',
        'opened by the person': f'http://localhost:{port}/hit/opened by the person',
    }
    for url in pages.values():
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            it = subprocess.Popen(command(kind, program, folder, url), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(8)
            it.terminate()
            it.wait()
    print(f'{version}. The server is at port {port}, and the other pages at {other}.')
    for name, (host, origin, site) in sorted(SEEN.items()):
        answer = admit(local(port), host, origin, site)
        print(f'{name}: Host {host}, Origin {origin}, Sec-Fetch-Site {site}: {answer}')
        if answer == 'Ok' and not name.startswith(('own page', 'opened', 'short')):
            sys.exit('This request should have been refused.')
    admitted = sum(admit(local(port), *fields) == 'Ok' for fields in SEEN.values())
    print(f'{len(SEEN)} requests, {admitted} admitted, all of them from pages of the server itself or from the person.')
    if len({name.split(' [')[0] for name in SEEN}) < 100 or not admitted:
        sys.exit('The browser sent too few requests.')


if __name__ == '__main__':
    main()
