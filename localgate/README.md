# stack_localgate

Decides whether an HTTP request, which perhaps comes from a browser, may reach a server on a person's own computer. It is for MCP servers,
development servers and dashboards. Every web page that the person opens can send requests to `localhost`. With DNS rebinding, a page can
even read the answers: its own name suddenly stands for 127.0.0.1. This library looks at `Host`, `Origin` and `Sec-Fetch-Site`, and admits
only what fits a list that you write.

Each public function is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and nothing can panic.

**Read this before use.**

- **This is not authentication.** Whoever is not a browser can write any header. `Host: localhost:8080` can come from the other end of the
  world, and it is admitted. So bind to `127.0.0.1` or `::1` and never to `0.0.0.0`, and ask for a token too. Other programs and other users
  of the same computer can reach the port in any case. In a container the server has to listen on all addresses. Then publish the port on the
  loopback address only, as in `docker run -p 127.0.0.1:8080:8080`, and give the policy the port outside.
- **Behind a proxy, `Host` must be the one that the browser sent.** nginx puts its own in place of it, unless you write `proxy_set_header Host $http_host;`.
  So do development servers with `changeOrigin: true`. Then each request seems to ask for `localhost`, and DNS rebinding works again. Pass `Host` on
  unchanged, and put the name and the port outside into the policy, or ask `admit` in the proxy. Do not take the host from `X-Forwarded-Host`: anyone can write it.
- **Ask before anything else.** Call `admit` for every request, on every path, for `OPTIONS` and before you accept a WebSocket. A page that may not read your
  answer has still sent the request, and your server has still done what it says.
- **A `GET` must not change anything, and no script that you serve may hold a secret.** If your server needs no `GET`, like an MCP server of the version 2026-07-28, refuse it. Browsers send many `GET` and `HEAD` requests of other sites without an `Origin`: see
  [below](#requests-without-an-origin). `Sec-Fetch-Site` tells them apart, but old browsers do not send it, and no browser sends it to a name such as
  `http://box.lan`.
- **Give every value of each header**, one item for each field line, and not only the first. Do not join them, and do not change them.
  In Node, take `request.headersDistinct` and not `request.headers`, which drops a second `Host`. Values that are joined with a comma are refused.
- **This library does not answer CORS.** If a page on your list has to read the answer, send `Access-Control-Allow-Origin` with that origin, and only after `Ok`.
  For JSON the browser asks first, with `OPTIONS`. After `Ok`, answer that with `Access-Control-Allow-Methods` and `Access-Control-Allow-Headers` too, and send `Vary: Origin`.
  Put `admit` before the CORS part of your framework.
- **The library is not audited. No independent review.**

## Use

For an MCP server on `localhost`, `127.0.0.1` and `[::1]`:

```rattle
use stack_localgate::{Refusal, Request, admit, local};

fn status(port: u16, request: &Request<'_>) -> u16 {
    match admit(&local(port), request) {
        Ok(()) => 200, // Go on.
        Err(Refusal::NoHost) => 400,
        Err(Refusal::ManyHosts) => 400,
        // Your own mistake: ask `is_sound` when the server starts.
        Err(Refusal::BadPolicy) => 500,
        Err(_) => 403,
    }
}
// 200: Request { hosts: &[b"localhost:8080"], origins: &[], sites: &[] }
// 403: Request { hosts: &[b"evil.example:8080"], origins: &[b"http://evil.example:8080"], sites: &[] }
// 403: Request { hosts: &[b"localhost:8080"], origins: &[b"http://localhost.evil.example"], sites: &[] }
```

The [MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) says that a server must
answer 403 if `Origin` is there and invalid. RFC 9112 section 3.2 asks for 400 if there is no `Host` or more than one.

If a page elsewhere may call the server, write the policy yourself:

```rattle
Policy {
    scheme: Scheme::Http,
    port: 8080,
    names: &[b"localhost", b"127.0.0.1", b"[::1]"],
    origins: &[b"https://app.example", b"http://localhost:5173"],
    origin_required: false,
}
```

| Function | |
|---|---|
| `local(port) -> Policy` | `localhost`, `127.0.0.1` and `[::1]` on this port, by http. No other pages |
| `is_sound(&policy) -> bool` | Whether the port is not 0 and every entry has the right form. Ask when the server starts |
| `admit(&policy, &request) -> Result<(), Refusal>` | `Ok(())` exactly if the request is admitted |

| Field of `Policy` | |
|---|---|
| `scheme` | `Scheme::Http`, or `Scheme::Https` if clients reach the server by TLS |
| `port` | The port that clients connect to. With a forwarded port, that is the one outside |
| `names` | The names of the server, without a port |
| `origins` | The origins of other pages that may call it. The server's own pages need no entry |
| `origin_required` | Refuse each request without an `Origin` |

A request is admitted exactly if all of this holds:

1. The policy is sound.
2. There is one `Host`. It is a name on the list with the port behind it. If the port is 80 for http or 443 for https, it may be left out.
3. There is one `Origin`, and it is the scheme, a name on the list and the port, or an entry of `origins`, byte for byte. Or there is no `Origin`, the
   policy does not require one, and `Sec-Fetch-Site` is missing, `same-origin` or `none`.

Otherwise the reason is the first that fits, in this order:

| `Refusal` | |
|---|---|
| `BadPolicy` | The policy is not sound. No request is admitted |
| `NoHost`, `ManyHosts` | There is not exactly one `Host` |
| `HostNotListed` | The `Host` is not the server. This is what DNS rebinding looks like |
| `ManyOrigins` | There is more than one `Origin` |
| `NullOrigin` | The `Origin` is `null` |
| `OriginNotListed` | The `Origin` is neither the server nor on the list |
| `NoOrigin` | There is no `Origin`, and the policy requires one |
| `OtherSite` | There is no `Origin`, and `Sec-Fetch-Site` is there and is not `same-origin` or `none` |

## Why both headers

**`Origin` must never be compared with `Host` alone.** After DNS rebinding the page is `http://evil.example:8080`, and it asks
`evil.example:8080`. Both headers have the same name, and the name is the attacker's. Only a list that you wrote knows that this is not your server.

**`Host` alone is not enough.** A page of another site can ask `http://localhost:8080` without any trick. Then `Host` is right.

**`Origin` alone is not enough.** After rebinding, a `GET` of the page is a request to its own origin, and it has no `Origin`.

Compare whole values. A test of the start lets `http://localhost.attacker.com` through, and a test of the end lets `attacker-app.example` through.

Newer versions of Chrome and Firefox ask the person before a public page may reach this computer ([Local Network Access](https://wicg.github.io/local-network-access/)). Do not rely on it:
in Chrome links are not covered, one click on Allow ends it, and other browsers may not ask.

## Requests without an Origin

By the [Fetch Standard](https://fetch.spec.whatwg.org/#origin-header), a browser sends `Origin` with every request that is neither `GET` nor `HEAD`, with every
WebSocket, and with a `GET` of a script to another origin if the script wants to read the answer. It sends none with

- a `GET` or `HEAD` of a page to its own origin;
- a link, a typed address, and a form with the method `GET`;
- an image, a script or a `no-cors` request with `GET` or `HEAD`, **also if the page belongs to another site**.

Most programs that are not browsers never send one. `curl` and the `fetch` of Node did not when we tried them, and clients of AI agents may not
either. So for an MCP server leave `origin_required` off. Turn it on if only scripts in pages call the server, and only with requests that have an `Origin`. A dashboard cannot use it
for the page itself.

For the last kind in the list, browsers send [`Sec-Fetch-Site`](https://www.w3.org/TR/fetch-metadata/#sec-fetch-site-header). It is `same-origin`, `same-site`,
`cross-site`, or `none` if no page is the cause, as with a typed address or a bookmark. Without an `Origin`, `admit` refuses all but the first and the last. It looks at this header only then.
What it does not do:

- **It does not help against DNS rebinding.** For the browser such a page asks its own origin. `Host` stops it.
- **Browsers send it only to trustworthy addresses**: https, or `localhost`, `127.0.0.1` and `[::1]` ([Secure Contexts](https://www.w3.org/TR/secure-contexts/#is-origin-trustworthy)). To
  `http://box.lan` every link, frame, image, script and `GET` form of another site is admitted. Use https for such a name.
- **`none` does not prove that the person typed the address.** A link in a mail or in another program has it too.
- **It does not stop browser extensions.** One with the right to read `localhost` sends a `GET` without an `Origin`, as `none` or `same-origin`, and reads the answer.

## Decisions

| Value | Decision and reason |
|---|---|
| `Host: LocalHost:8080` | Accepted. By RFC 9110 section 4.2.3 letters do not matter in a host. A browser writes small letters, and `curl` sends what was typed |
| `Origin: http://LocalHost:8080` | Refused. A browser always writes small letters in the origins that you can list here |
| `Host: localhost` for port 8080 | Refused. Without a port, 80 is meant, or 443 for https |
| `Host: localhost:80` for port 80 | Accepted, as `localhost` is |
| `Origin: http://localhost:80` | Refused. RFC 6454 section 6.2 leaves the usual port out |
| `localhost:08080`, `localhost:` | Refused |
| `localhost.`, with a dot at the end | Refused, unless you put `localhost.` on the list. For a browser it is another name |
| `127.1`, `[0:0:0:0:0:0:0:1]` | Refused. A browser turns them into `127.0.0.1` and `[::1]` before it sends them |
| `0.0.0.0`, `127.0.0.2`, `app.localhost` | Refused, unless on the list |
| `Origin: null` | Refused, always. Any site can make it, with a sandboxed frame. An entry `null` makes the policy unsound. With the referrer policy `no-referrer`, Chrome and Firefox also send it for a `POST` form of your own page, and Firefox for a `no-cors` `POST`. Some frameworks set that policy by default, such as `helmet`. Use `same-origin` for your own pages |
| Two `Origin` headers, or two values in one | Refused. RFC 6454 section 7.3 forbids the first, and no browser sends the second any more |
| An `Origin` with a path or a slash at the end | Refused. It is no origin |
| A page of the server under another of its names | Accepted if it sends an `Origin`. If it loads an image or a script without one, browsers say `cross-site` or `same-site`, and it is refused. Use one name in your pages, or relative addresses |
| A page on another port of `localhost` | Refused, unless on the list |
| A page or a service worker that another server left at the same address | Accepted. For the browser it is the same origin. Use a port of your own, and ask for a token |
| `localhost` by https | `Scheme::Https`, also if a proxy in front of the server speaks TLS. The `Origin` is then `https://localhost:8443` |
| A policy without names | Sound, and admits nothing |
| A link to the server from another site | Refused as `OtherSite` if the browser sends `Sec-Fetch-Site`. This also meets a login that sends the browser back to `http://localhost:8080/callback`. For such a path alone, and only for `GET`, go on after `Err(Refusal::OtherSite)` too, and check `state`. Do not leave `admit` out: `OtherSite` is the last reason, so the `Host` was right |
| `chrome-extension://...`, `vscode-webview://...` | Put the whole origin on the list. Never admit all extensions. Only Chrome's is the same everywhere. `moz-extension://...` and `vscode-webview://...` are other ones on each computer, so let the person who runs the server enter them, or let the extension send the request itself and not its page. For a `GET` of an extension, see [above](#requests-without-an-origin) |
| `*` in the policy | Not sound. There are no patterns |
| Entries such as `https://app.example/`, `https://app.example:443`, `https://App.example`, or a name with a port | Not sound, because no browser sends them. You see the mistake at the start, and not by a page that does not work |
| Entries of the right form that no browser sends, such as the name `127.1` or `a..b` | Sound. `is_sound` looks at the form only. `127.1` as a name admits only `Host: 127.1`, and no browser sends that |
| HTTP/2 and HTTP/3 | Give the value of `:authority` as the `Host`. If a request has both, ask `admit` once with each, and go on only if both are admitted |
| `GET http://other.example/ HTTP/1.1` | By RFC 9112 section 3.2.2 the host in that line counts, and not the header. Give that one, or refuse such a request. Node gives the whole address in `request.url` |

A name may have small letters, digits, `-`, `.` and `_`, or it is an IPv6 address in brackets with digits, `a` to `f` and colons. Write names outside
of ASCII in their `xn--` form.

## For a proof that uses this library

- `Lemmas.Whole` says what the definition means in other words. `admitted-is` and `is-admitted`: which requests are admitted, in both directions. `one-reason` and
  `no-reason`: a refused request has exactly one reason, and an admitted one has none. `foreign-host`: if `Host` is not on the list, no `Origin` helps. `null-never`: no sound policy lists `null`.
- `Lemmas.Closing` has the two headers. `host-is` and `is-host`, and `own-is` and `is-own`: each text that is accepted, and that all of these are. `name-table`, `six-table` and
  `scheme-table` list the bytes.
- `Lemmas.Policies` has `sound-is` and `is-sound`: which policies are sound, in both directions.
- `Lemmas.Ports` has `port-text` and `number-port`: each port from 1 to 65535 has exactly one text.
- `Lemmas.Examples` has an attack by rebinding, the prefix, `null` and others, each computed by the checker of proofs.
- `Lemmas.Local` has the same for `local(port)`: three names, and no fourth.
- `status` in the [tests](tests/src/main.rt) is the first example above. It is proved from the contract of `admit` that it is 200 exactly if the request
  is admitted, and 400, 403 or 500 by the reason if not.

## Check the examples

From the Core root, run `python3 -B localgate/tests/reference.py`. It needs no Rattle compiler and no network. It has a model of its own, makes the
[cases](tests/src/cases.rt), and compares the model on 67,515 values with `urllib.parse.urlsplit` of the Python that runs it and with the class `URL` of Node, if
there is one. Few values are right, so only 49 of these are accepted. For Python 3.15.3 and 3.9.6 and for Node 24.20.0 each of them is the server or an entry of the list. [VECTORS.txt](tests/VECTORS.txt) says where the cases come from.

[browsers.py](tests/browsers.py) shows what a browser really sends. It opens pages of two small servers on 127.0.0.1, with names that exist only inside that browser, and gives
what arrives to the model. With Chrome for Testing 156 and Firefox 161 on macOS, without a window, we saw 121 requests each. All from the pages of other sites, of another
port and after rebinding were refused. 34 and 31 were admitted, all from the server's own pages or a typed address. Firefox sent the three others as `null`, because of `no-referrer`. With more kinds of requests, among them
redirects, frames, forms, service workers and WebSockets, no page of another site got one past `admit` to `localhost`, `127.0.0.1` or `[::1]`. We did not try Safari, phones, HTTP/2 or https.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //localgate/tests:localgate_vectors
bash localgate/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The [negative control](tests/wrong/src/lib.rt) trusts an
`Origin` that fits the `Host`. The prover has to refuse it, at the clause `admitted` and nowhere else.
