# stack_weburl

Reads absolute http and https URLs strictly, and gives their parts back. It is for a server that fetches an address which a user gave,
such as a webhook or a link preview. It accepts only texts that a reader by RFC 3986 and a reader by the
[URL Standard](https://url.spec.whatwg.org/) of the WHATWG take apart in the same way. So a program that follows one
of them finds the host that you checked. Do not rely on that alone: give the address that you checked to the program that connects, and
not the text. Use it together with [stack_ipaddr](../ipaddr/).

The public function is proved against a [definition](specs/Defs.antt) that quotes the standards, for every input and in both directions.
Nothing allocates and nothing can panic.

**Read this before use.**

- **An accepted URL is not a safe one.** `http://127.0.0.1/`, `http://169.254.169.254/` and `http://localhost/` are accepted. This library
  reads the text and does not judge where it leads.
- **It does not look names up.** If the host is a name, look it up once, give every address to `is_global(unmapped(address))` of
  stack_ipaddr, and connect to an address that passed. If you check a name and then give the name to an HTTP client, the client looks
  it up again and can get another address. This is called DNS rebinding. The [README of stack_ipaddr](../ipaddr/README.md) says
  more about it, and what `is_global` does not know.
- **Connect to the address, but keep the name.** Send `authority` as the `Host` header. For https, check the certificate against the name in
  `host`, and never turn this check off.
- **Turn proxies off.** A proxy looks the name up itself and connects to what it finds, and many HTTP clients take a proxy from the
  environment. Then your check of the address decides nothing.
- **Redirects stay with you.** Do all of this again for every redirect, or follow none. The target of a redirect may be relative, and this library
  reads only absolute URLs.
- **The port is not judged.** `http://good.example:25/` is a URL. Allow only the ports that you want, as the example below does.
- **An accepted URL can still do harm in other places.** `$`, `(`, `)`, `;`, `&`, `*` and the apostrophe are allowed. Never put a URL into a command
  of a shell. Escape it in HTML and in SQL as any other text.
- **The library is not audited. No independent review.**
- That both standards agree is tested and not proved: see [below](#check-the-examples). What is proved is the definition.

## Use

If a server may try to fetch what a user gave:

```rattle
use stack_ipaddr::{Address, is_global, unmapped};
use stack_weburl::{Host, WebUrl, read};

fn to_fetch(text: &[u8]) -> Option<WebUrl<'_>> {
    let url = read(text)?;
    // Or the ports that you want.
    if url.port != 80 && url.port != 443 { return None; }
    match url.host {
        Host::Address(address) => if may_connect(address) { Some(url) } else { None },
        // Look the name up once, give each address to may_connect, and connect to one that passed.
        Host::Name(_) => Some(url),
    }
}

fn may_connect(address: Address) -> bool {
    is_global(unmapped(address))
}
// to_fetch(b"https://good.example/hook?id=7") and to_fetch(b"http://8.8.8.8/") are Some.
// to_fetch(b"http://[::ffff:169.254.169.254]/"), to_fetch(b"http://2130706433/"), to_fetch(b"http://good.example:25/")
// and to_fetch(b"http://good.example\\@127.0.0.1/") are None.
```

`read(text) -> Option<WebUrl>` is the only function. It is `Some(url)` exactly if `specs.IsUrl url text`, and it has no `requires`. A `WebUrl`
borrows from the text:

| Field | For `https://good.example:8443/a?b=c#d` | |
|---|---|---|
| `scheme` | `Scheme::Https` | or `Scheme::Http` |
| `authority` | `good.example:8443` | Host and port as written |
| `host` | `Host::Name(b"good.example")` | or `Host::Address(address)`, with an `Address` of stack_ipaddr |
| `port` | `8443` | 80 or 443 if none is written |
| `port_written` | `true` | Whether the text has a port |
| `path` | `/a` | Empty or with a slash in front. **If it is empty, ask the server for `/`** |
| `query` | `Some(b"b=c")` | Without the question mark. `Some(b"")` for a question mark alone |
| `fragment` | `Some(b"d")` | Without the `#`. **Never send it to the server** |

Put together again, the parts are the text, byte for byte.

## Decisions

Everything in the first column is refused, unless the second says that it is accepted.

| Text | Decision and reason |
|---|---|
| `http://good.example\@evil.example/` | Refused, as every backslash. The URL Standard reads it as a slash, so the host is good.example. For Python's `urlsplit` the host is evil.example |
| `http://good.example@evil.example/` | Refused. RFC 9110 section 4.2.4 says about user info from an untrusted source: "treat its presence as an error" |
| `@` in the path, query or fragment | Refused too, though both standards allow it. So no reader can take what is in front of it for user info, as in `http://good.example#@evil.example/`. Write `%40` |
| Blanks, tabs, line ends, zero bytes, all bytes outside of ASCII | Refused. The URL Standard removes tabs and line ends and blanks at the ends. It reads `http://１２７。0。0。1/` as 127.0.0.1. Give names outside of ASCII in their `xn--` form |
| `http:/good.example/`, `http:good.example/`, `http:///good.example/` | Refused. The URL Standard reads good.example as the host, and RFC 3986 finds none |
| Relative URLs, other schemes | Refused |
| `HTTP://`, `Good.Example` | Refused. Both standards take them as the same URL, but the URL Standard writes small letters, and a program that compares the bytes of a name would miss it. Write small letters before you call |
| `http://%65vil.example/`, `http://good.example%00.evil.example/` | Refused: no percent sign in the host. Some readers decode it and others do not |
| `http://127.1/`, `http://0x7f.1/`, `http://2130706433/`, `http://0177.0.0.1/`, `http://127.0.0.01/` | Refused. The URL Standard reads 127.0.0.1, and RFC 3986 reads a name. An IPv4 address is four numbers from 0 to 255, without a zero in front |
| Every other name whose last label is a number, such as `a.7`, `a.0x` or `1.2.3.4.5` | Refused, because the URL Standard refuses it. `1.2.3.4.example`, `a.1b` and `a.0xg` are names |
| `http://good.example./`, `http://127.0.0.1./` | Refused. A dot at the end is a second spelling of the same server, and lists of names miss it. The URL Standard reads the second as 127.0.0.1 |
| `good_host`, `-a`, `a-`, `a..b` | Refused. They are no host names by RFC 1123. A DNS name may have an underscore, but the host in a URL is a host name |
| Long names | At most 63 bytes in a label and 253 in the name, which is what the 255 bytes of RFC 1034 leave for the text |
| `xn--...` | Accepted as any other label, and not decoded. Some of these labels stand for nothing, and a reader that decodes them may refuse the URL: Node 18, 20 and 22 refuse `http://xn--a.example/`, and Node 24 takes it. Use the name as it is written. Do not decode it and hand the result on: some labels decode to other writings of ASCII, such as full-width digits |
| `a.1b`, `1.2.3.4a` | Accepted. Both standards read a name. `java.net.URI` of Java 8 gives null as the host, without an exception |
| `localhost`, `a.localhost`, `intranet`, `db.internal` | Accepted. All are names, and each can lead inside. A list of names does not help: check the address that comes out |
| `http://[::1]/` | Accepted, in every form of RFC 4291, also with capital letters. `[::ffff:127.0.0.1]` stays an IPv6 address: call `unmapped` |
| `http://[fe80::1%25eth0]/`, `http://[v1.a]/` | Refused. The URL Standard has no zone ids and no later versions. A zone id has a meaning only inside one computer |
| `http://good.example:/`, `:080`, `:0`, `:65536` | Refused. RFC 3986 allows any digits. The URL Standard changes the first two and refuses the last. No server can be reached at port 0 |
| `http://good.example:80/` | Accepted. `port_written` tells it apart from the URL without a port |
| `/a/../b`, `/.`, `/%2e%2E/b` | Refused, in all twelve spellings of `.` and `..` as a segment. The URL Standard takes them away, also if the dots are written as `%2e`, and a program that does not sees another path. `/...` and `/.a` are accepted, and so is `/../` in a query or fragment |
| `//` in the path | Accepted, and not changed. **Never use the path alone as a relative URL.** `//evil.example/x` is a path here, and alone it is a URL with the host evil.example |
| `%zz`, `%4`, `%` | Refused: two hexadecimal digits must follow. The URL Standard leaves them as they are |
| `%00`, `%2f`, `%0d%0a` in path, query and fragment | Accepted, and not decoded. **If you decode a part, check what comes out.** `/..%2fb`, `/%252e%252e/b` and `/..;/b` are accepted too, and a server can see `..` in them |
| `"`, `<`, `>`, `[`, `]`, `^`, `` ` ``, `{`, the vertical bar, `}` behind the host | Refused. RFC 3986 does not allow them. The URL Standard encodes some of them and leaves others |
| `'` in the query | Refused, because the URL Standard writes `%27` for it there. In the path and the fragment it is accepted |
| `#top` | Accepted, because users paste such links. A second `#` is refused |

Three things in an accepted URL are still written in another way by a program that follows the URL Standard: an empty path becomes `/`, a
port that is the default of the scheme is left out, and an IPv6 address gets its shortest form. None of them leads to another server
or another file. Other programs change more. Some write `/A` for `/%41` or `%2F` for `%2f`, and some drop a question mark with nothing
behind it. So a signature has to be over the bytes that are really sent.

There is no limit for the length of the whole text. Set your own.

## For a proof that uses this library

- `Lemmas.Closing` says for every text what the definition means in other words. `url-one`: a text is at most one URL. `url-bytes`: every byte
  of a URL is from 33 to 126, and none is a quotation mark, `<`, `>`, `@`, `\`, `^`, a backtick, `{`, a vertical bar or `}`. `name-table`,
  `path-table`, `query-table` and `fragment-table` list the allowed bytes. `dots-all` and `path-no-dots`: no segment of the path is one of the
  twelve. `authority-ends` and `host-ends`: where host and port end. `label-is` and `is-label`, `name-is` and `is-name`, `number-is` and
  `number-known`: names, in both directions. `port-range`: a port is from 1 to 65535. `name-no-address`: a name is never an IPv4 address
  in the form a.b.c.d, and by `name-is` its last label is never a number.
- `Lemmas.Edges` says for every text what is accepted. `url-known`: if the host, the port, the path, the query and the fragment are right, the
  whole is a URL, of any length. `path-known`, `chars-byte` and `chars-escape`: which paths are right. `port-every`, `port-longer` and `port-first`:
  each port from 1 to 65535.
- `Lemmas.Checker` has `refuse`, to show that one text is no URL.
- `Lemmas.Examples` has six URLs with their parts, labels of 63 and 64 bytes, names of 253 and 254 bytes, and more than 60 texts that are
  proved to be no URL, most of them from the table above.
- `to_fetch` in the [tests](tests/src/main.rt) is the example above. It is proved from the contracts alone that it gives back only URLs with
  the port 80 or 443, and that an address in one is globally reachable by the definition of stack_ipaddr after `unmapped`.

## Check the examples

From the Core root, run `python3 -B weburl/tests/reference.py`. It needs no Rattle compiler and no network. It has a model of its own, makes
the [cases](tests/src/cases.rt), and compares the model on 158,782 texts with the regular expression in appendix B of RFC 3986, with
`urllib.parse.urlsplit` of the Python that runs it, and with the class `URL` of Node, if there is one.
[VECTORS.txt](tests/VECTORS.txt) says where the cases come from.

With Python 3.15.3 and 3.9.6 and Node 24.20.0, all 40,019 texts that the model accepts have the same scheme, host, port, path, query and fragment for
all of them, but for one thing: `urlsplit` does not tell an empty query or fragment from none. `URL` of Node made only the three changes above. Node 18.20.8, 20.20.2
and 22.24.0 say the same, but refuse 75 of these texts, all with a label that starts with `xn--` and stands for nothing. The other programs accept many of the texts that are refused here. The script gives a
reason for each and counts them. Examples with Python 3.15.3 and Node 24.20.0:

| Refused here | `urlsplit` | `URL` of Node |
|---|---|---|
| `http://good.example\@evil.example/` | Host evil.example | Host good.example |
| `http://0x7f.1/`, `http://2130706433/` | A name | 127.0.0.1 |
| `http://%65vil.example/` | A name with `%65` | evil.example |
| `http://127.0.0.1./` | A name | 127.0.0.1 |
| `http:/good.example/` | No host | good.example |
| `http://[fe80::1%25eth0]/` | Accepted | Refused |
| `http://good.example/%2e%2E/b` | Path as written | `/b` |
| `http://good.example/%zz` | Accepted | Accepted |
| `http://good.example:/`, `:0080` | Port 80 | Port 80 |

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //weburl/tests:weburl_vectors
bash weburl/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The
[negative control](tests/wrong/src/lib.rt) forgives a blank in front of a URL. The prover has to refuse it, at the clause `found` and nowhere
else.
