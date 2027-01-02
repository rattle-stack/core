# stack_mcpmeta

For a client of an OAuth protected resource, above all a client of the Model Context Protocol (MCP): the way from the 401 answer of a server to
the right authorization server, without being led to a wrong one. It reads the challenge, makes the well-known URLs, and checks the two metadata
documents and the `iss` of the authorization response. **It fetches nothing.** The rules are those of [RFC
9728](https://www.rfc-editor.org/rfc/rfc9728), [RFC 8414](https://www.rfc-editor.org/rfc/rfc8414), [RFC
9207](https://www.rfc-editor.org/rfc/rfc9207) and the [MCP specification of
2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

Each public function is proved against a [definition](specs/Defs.antt) that quotes these, for every input and in both directions. None has a
`requires`, nothing allocates, and nothing can panic.

**Read this before use.**

- **The library is not audited. No independent review.**
- **No theorem here is about security.** The proofs say that the checks are made as the standards write them. That a server at the other end is honest is another matter:
  an MCP server picks its authorization server itself, so show the person the host of the issuer and the host of the authorization endpoint before they sign in, and again when
  one of them changes (RFC 9728, [7.8](https://www.rfc-editor.org/rfc/rfc9728#section-7.8)).
- **This is not an OAuth client.** These things stay with you:

| What you do | Where it is said |
|---|---|
| **Keep client IDs, client secrets and refresh tokens by issuer, and send them only to the endpoints of that issuer.** If the issuer of a resource changes, register again. This went wrong most often, see [below](#what-has-gone-wrong) | MCP, [Authorization Server Binding](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration#authorization-server-binding) |
| **Keep access tokens by issuer and resource together, and send each only to the resource that it was asked for.** Any MCP server can name an honest issuer. If you look tokens up by issuer alone, it gets the one that you have for somebody else | RFC 8707, [2](https://www.rfc-editor.org/rfc/rfc8707#section-2), and RFC 9728, [7.4](https://www.rfc-editor.org/rfc/rfc9728#section-7.4) |
| Use `check_server` for **every** document of an authorization server: also in the fallback for old servers, and when a 403 asks for more scopes | RFC 8414, [3.3](https://www.rfc-editor.org/rfc/rfc8414#section-3.3) |
| Before you open the browser, store with `state`: the issuer, the promise about `iss`, the PKCE verifier, the token endpoint, the client ID, the redirect URI and the resource. Find them by the `state` of the response, take them out so that they work once, and refuse a response whose `state` you do not know. Fetch none of them again | MCP, [Authorization Response Validation](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#authorization-response-validation), and RFC 9700, [4.4](https://www.rfc-editor.org/rfc/rfc9700#section-4.4) |
| Fetch over TLS with a checked certificate. **Follow no redirect**, neither for the metadata nor for a request with a token, a code or a secret in it: another host would get it | RFC 9728, [7.3](https://www.rfc-editor.org/rfc/rfc9728#section-7.3), for the certificate. The redirect is our advice |
| Keep away from addresses inside your own network. All URLs here come from others. Check the address when you connect, for example with [stack_ipaddr](../ipaddr/), because a name can lead anywhere | RFC 9728, [7.7](https://www.rfc-editor.org/rfc/rfc9728#section-7.7) |
| Limit the size of a document and the time, and take one only from an answer with the status 200 and the type `application/json` | RFC 8414, [3.2](https://www.rfc-editor.org/rfc/rfc8414#section-3.2), and RFC 9728, [3.2](https://www.rfc-editor.org/rfc/rfc9728#section-3.2) |
| **Never give the URL of an endpoint to a shell.** `&`, `$`, `;`, `(` and `'` are allowed in URLs. Start the browser with the URL as one argument, without `cmd /c` or `sh -c` | See [below](#what-has-gone-wrong) |
| Send `resource` in the authorization request and in the token request: the URL that your requests go to, and not a shorter one. It helps only if the authorization server looks at it. Have no secret in that URL, such as `?api_key=`, because it goes to the authorization server and into the URL of the metadata. And send PKCE with `S256` ([stack_codeflow](../codeflow/) makes it) | RFC 8707, [2](https://www.rfc-editor.org/rfc/rfc8707#section-2), and the MCP specification |
| Form-decode the authorization response once. Hand over every `iss` in it | RFC 9207, [2.4](https://www.rfc-editor.org/rfc/rfc9207#section-2.4) |

## Use

After a 401. `lines` holds the values of all `WWW-Authenticate` lines, and `asked` is the URL that the request went to:

```rattle
use stack_mcpmeta::{Iss, Reach, check_iss, read_challenge};

fn named_metadata<'a>(lines: &[&'a [u8]], asked: &[u8]) -> Option<&'a [u8]> {
    match read_challenge(lines, asked, Reach::SameOrigin) {
        Ok(it) => it.resource_metadata,
        Err(_) => None,
    }
}
```

Then:

1. Fetch this URL. If there is none, or there is no document, try the one that `resource_metadata_url(asked, ..)` makes, and then the one that it makes for `origin(asked)`.
2. Give the document to `read_resource` with the identifier that the URL was made from: `asked` for the URL from the challenge and for the first of the two, and the
   origin for the last. It writes the issuer at place 0, 1, 2 and so on.
3. For this issuer, go through the places that `discovery` gives. Make each URL with `server_metadata_url`, and stop at the first that answers with a document.
4. `check_server(document, issuer)`, and `read_endpoint` for each endpoint. If it is refused, stop. Do not go on with the next place, and do not guess the endpoints.

**When to go on.** A document is an answer with the status 200 and the type `application/json`. "There is no document" means a status from 400 to 499, or a 200 with another type,
such as the HTML page that some servers send for each path. Only then try the next URL. If there is no answer at all, or a status from 500, stop and try later: else whoever can
disturb one request picks the way that you take. A document that is refused also ends the search. The [exceptions](#when-an-honest-server-is-refused) are below.

If the document for the origin was the only one, a token that is asked for with the origin as `resource` is good for everything on that host. Ask with the full URL. If the
authorization server does not take it, use the origin only if one owner has the whole host.

For the authorization response. `issuer` and `promised` were stored with the request. `own_redirect` tells that you gave this authorization server a redirect URI of its
own, that the response came there, and that no one else can register a client with it. **If you are not sure, give `false`.** RFC 9700 [4.4.2.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.4.2.2) says that
an attacker can get around this measure by registering a new client at the honest server with the redirect URI that you gave to the attacker's server. So it does not help where
everybody can register, or where one client ID metadata document lists all your redirect URIs.

```rattle
fn accept_response(issuer: &[u8], promised: bool, own_redirect: bool, iss: &[&[u8]]) -> bool {
    match check_iss(issuer, promised, iss) {
        Ok(Iss::Same) => true,
        Ok(Iss::NotSent) => own_redirect,
        Err(_) => false,
    }
}
```

The MCP specification lets a client go on for `NotSent` without that. Then nothing here stops a mix-up, which RFC 9700
[4.4](https://www.rfc-editor.org/rfc/rfc9700#section-4.4) describes. Many servers still do not promise `iss`: of eleven
well-known ones whose metadata we read on 2027-01-02, five did not. For those you have to choose between refusing and this risk. Both functions are in the [tests](tests/src/main.rt), with exact contracts of their own that are proved from the
contracts of this library.

| Function | What it does |
|---|---|
| `read_challenge(lines, asked, reach) -> Result<Challenge, ChallengeRefusal>` | `resource_metadata` and `scope` of the one `Bearer` challenge |
| `origin(resource) -> Option<&[u8]>` | `https://`, the host, and the port if one is written |
| `resource_metadata_url(resource, out) -> Result<usize, NoUrl>` | Writes the URL of RFC 9728, [3.1](https://www.rfc-editor.org/rfc/rfc9728#section-3.1), and returns its length |
| `read_resource(document, asked, place, out) -> Result<usize, ResourceRefusal>` | Checks `resource`, and writes one entry of `authorization_servers` |
| `discovery(issuer) -> &[Discovery]` | The places to ask, in the order of MCP |
| `server_metadata_url(issuer, place, out) -> Result<usize, NoUrl>` | Writes the URL for one of them |
| `check_server(document, issuer) -> Result<bool, ServerRefusal>` | Checks `issuer` and PKCE. The bool tells whether the server promises `iss` |
| `read_endpoint(document, issuer, endpoint, out) -> Result<usize, ServerRefusal>` | Does all that `check_server` does, and writes the URL of an endpoint |
| `check_iss(issuer, promised, values) -> Result<Iss, IssRefusal>` | Checks the authorization response, also one that reports an error |

Each refusal has one reason, the first that fits in the order of the list in the [source](src/lib.rt). If the two functions that make a URL refuse, `out` stays as it was. If
`read_resource` or `read_endpoint` refuses, **use nothing in `out`**. For `TooLong`, `NoIssuer`, `LongEndpoint` and `BadEndpoint` the refused text, or a part of it, may be there, such as
`http://evil.example`. For every other reason it is proved that `out` stays as it was (`kept`).

## Identifiers

A resource identifier is an https URL without a fragment, and an issuer identifier has no query either. Both have to be URLs that [stack_weburl](../weburl/) reads.
Its README says what it refuses, such as user info, `/../` and capital letters in the host.

| Text | Decision and reason |
|---|---|
| `http://localhost:3000/mcp` | Refused. The RFCs ask for https. See [below](#when-an-honest-server-is-refused) |
| `https://MCP.example.com/` | Refused. Write the host in small letters before you make the first request, and use that text everywhere |
| `https://mcp.example.com/mcp` and `https://mcp.example.com/mcp/` | Two resources, with two metadata URLs. Only a path that is one slash goes away (RFC 9728, 3.1) |
| `https://auth.example.com/tenant1/` | Gives the same URLs as without the slash (RFC 8414, [3.1](https://www.rfc-editor.org/rfc/rfc8414#section-3.1)). `issuer` in the document must still have it |
| `https://mcp.example.com` and `https://mcp.example.com/` | Two identifiers. Nothing is normalized: RFC 9728 and RFC 8414 ask for identical texts. Some servers leave out a slash or add one. See [below](#when-an-honest-server-is-refused) |

It is proved that every URL made here is again such an identifier, with the same host and port (`resource-url-good`, `server-url-good`).

## When an honest server is refused

A check that people switch off protects nobody. These are the cases that we found with real servers, and what to do without losing the check.

| What happens | What to do |
|---|---|
| The issuer in the list and the one in the document differ by one slash at the end | Call `check_server` once more with the other text. It is proved that both texts have the same metadata URLs (`server-slash`), so this is the document of that text too. From then on use the text in the document, also for `check_iss`. Try no other change |
| You asked for `https://host`, and `resource` is `https://host/`, or the other way round | The same with `read_resource` (`resource-slash`). It holds only if there is no path and no query: `/mcp` and `/mcp/` are two resources |
| The document at the root names the full URL, as at Asana and Figma | You may call `read_resource` once more with `asked`. **This is our choice and not the standard:** RFC 9728, [3.3](https://www.rfc-editor.org/rfc/rfc9728#section-3.3), says that such a document must not be used. What is left is that the host itself says it about the URL that you asked for |
| An old server has no metadata of RFC 9728, such as those of Atlassian and PayPal | Earlier versions of MCP took the origin of the MCP server as the issuer. Call `check_server` with `origin(asked)`, but only if all URLs of step 1 answered that there is no document. Never do it after a refusal or without an answer. If there is no document there either, stop. Do not guess `/authorize` and `/token` |
| `http://localhost:3000` | Let the person who develops it write down the exact origin, and take `http` only for this list. This library does not help there. Compare `resource`, `issuer` and `iss` in the same way, byte for byte |
| `NoPkce`, though the server may support PKCE, such as Microsoft | MCP says that a client must refuse. You get this reason only after the issuer was right, so you can say exactly what is missing. If you must use the server, write its issuer and its endpoints into your settings by hand, and send `S256` all the same |
| The document for `common` of Microsoft has the issuer `https://login.microsoftonline.com/{tenantid}/v2.0` | It names no issuer, and the refusal is right. Use the issuer of the tenant |

## The challenge

The header is read by the grammar of RFC 9110, [11](https://www.rfc-editor.org/rfc/rfc9110#section-11), as a list of challenges over all lines. The scheme and the names count in small and
capital letters. A word inside quotation marks is no parameter, and `x_scope` is not `scope`. Everything else that the grammar does not allow is `Malformed`.

- **On every refusal, go on with the well-known URLs and without a scope.** A broken header then costs nothing but a hint.
- **`Reach::SameOrigin` is the right choice for most.** RFC 9728 lets a server name any URL. A client that fetches it makes a request to a place that a stranger picked. With `SameOrigin`
  another origin is refused, compared as text: `https://h:443` is not `https://h`. `AnyHttps` lets each https URL through, also `https://10.0.0.1/`. Use it only if you check the address when
  you connect.
- **Two `Bearer` challenges, or one of the two parameters twice, are refused.** The RFCs do not say which one counts.
- **A backslash in one of the two values is refused.** Neither a URL nor a scope can have one, so nothing has to be unescaped.
- **A URL without quotation marks is `Malformed`**, because a token has no slash. RFC 9728 has quotation marks.
- **Our own choice:** a parameter after the next comma belongs to the scheme before it, also if that scheme had no parameter (`Bearer, scope=a`) or a token68 (`Bearer abc=, scope=a`). By the grammar of RFC 9110 both are wrong.
  It gives a server nothing that it could not write in the right form.
- **`Bearer scope=` has no scope.** By the grammar `scope=` alone is a token68, like `YII=`.
- **Only `Bearer` is read.** RFC 9728, [5.1](https://www.rfc-editor.org/rfc/rfc9728#section-5.1), allows `resource_metadata` for other schemes too, such as `DPoP`. Then you get `NoBearer`, and the well-known URLs still work.
- **A quoted string does not go on in the next line.**

For MCP, the scope in the challenge is the one to ask for. Without one, take `scopes_supported` from the metadata of the resource, which this library does not read. When a 403 asks for more, ask for the scopes
that you asked for before and these together. Show the person what you ask for: the MCP server picks these words, and a wide scope is good for more than this server.

## The documents

Both have to be JSON by [stack_json](../json/), with an object outside and at most 128 levels. A member that is read and is there twice is refused, also if the two are the same. Escapes are resolved, so
`"https:\/\/a.example"` says `https://a.example`.

- **`resource` has to be identical to what you asked for.** A server that copies the metadata of another resource would get a token for that one (RFC 9728, [7.3](https://www.rfc-editor.org/rfc/rfc9728#section-7.3)). Use nothing of a document that
  is refused here.
- **`issuer` has to be identical to the issuer that the URL was made from.** Take it from `read_resource` and not from the document itself, where the check would be empty.
- **`code_challenge_methods_supported` needs `S256`**, also for a document from OpenID Connect, which does not define the member. MCP says that a client must refuse without it.
- **An endpoint may have another host than the issuer.** The RFCs allow that, and large providers do it. It has to be https without a fragment.
- **Not read:** `signed_metadata`, `scopes_supported`, `protected_resources`, and whether the server supports the flow with a code.

## The authorization response

| Promised | `iss` in the response | Answer |
|---|---|---|
| yes or no | The issuer, byte for byte | `Ok(Iss::Same)` |
| yes or no | Something else | `Err(Other)`, **also if nothing was promised** |
| yes or no | Two or more, also if all are right | `Err(Many)` |
| yes | None | `Err(Missing)` |
| no | None | `Ok(Iss::NotSent)` |

- **The mistake that this table is about** is to compare `iss` only if the server has promised it.
- **You cannot skip the answer by accident.** `Iss` is not `Drop`, so a program that never looks at it does not compile. `Ok(_)`, `.is_ok()` and `let _ =` do not compile either.
- **If it is refused, use nothing of the response.** Do not show its `error_description` either: an attacker can write there.

## What has gone wrong

These are public, and were read on 2027-01-02.

| What happened | What helps here |
|---|---|
| The Rust SDK of MCP did not check `resource` ([GHSA-33f5-2c5q-wgwj](https://github.com/advisories/GHSA-33f5-2c5q-wgwj)) | `read_resource` |
| The [TypeScript](https://github.com/advisories/GHSA-6qxp-vccf-f47h) and [Python](https://github.com/advisories/GHSA-qx49-fqc8-xw99) SDKs and [FastMCP](https://github.com/advisories/GHSA-vqqp-x5qm-5qp4) sent credentials to another authorization server than the one that they belong to | `check_server` gives an issuer that can be trusted as a key. **Keeping the credentials by it, and access tokens by the resource too, is up to you** |
| The Rust SDK ([GHSA-c9xm-49cp-xcr9](https://github.com/advisories/GHSA-c9xm-49cp-xcr9)) and mcp-remote ([GHSA-8rrr-xx35-4q6h](https://github.com/advisories/GHSA-8rrr-xx35-4q6h)) fetched any URL in `resource_metadata` | `Reach::SameOrigin`. Redirects and addresses are up to you |
| mcp-remote gave the URL of `authorization_endpoint` to a shell ([GHSA-6xpm-ggf7-wc3p](https://github.com/advisories/GHSA-6xpm-ggf7-wc3p)) | `read_endpoint` refuses what is no https URL, such as `file:` or one with a quotation mark or a blank. **That is no protection in a shell** |
| Readers of the header missed `Bearer` behind another scheme, took `scope=` from inside a quoted string ([typescript-sdk 3391](https://github.com/modelcontextprotocol/typescript-sdk/issues/3391)), or found a name inside another name ([python-sdk 3009](https://github.com/modelcontextprotocol/python-sdk/issues/3009)) | `read_challenge` |

## Timing

Nothing about timing is proved. URLs, metadata and `iss` are no secrets, and they are compared with an early exit.

## For a proof that uses this library

- `Lemmas.Reasons`: what an accepted input has (`challenge-ok`, `resource-ok`, `server-ok`, `endpoint-ok`), and when each reason is given (`challenge-why`, `resource-why`, `server-why`, `endpoint-why`). `challenge-is`: a header that can be used is never refused.
- `Lemmas.Steps` and `Lemmas.Documents`: there is one result for each input (`at-url-once`, `iss-once`, `resource-result-once`, `server-result-once`, `endpoint-once`).
- `Lemmas.Closing`: the bytes of each class as tables, that a text is cut in one way only (`cut-whole`, `cut-front`, `cut-rest`, `cut-only`), the scopes (`scope-words`, `scope-bytes`), and the slash at the end.
- `Lemmas.Challenges`: for every URL and scope without a quotation mark and a backslash, the header in the form of RFC 9728 gives both back (`header-read`). And 32 headers with what they say.
- `Lemmas.Places`: the URLs that are made, and that one slash at the end changes none of them (`server-slash`, `resource-slash`). `Lemmas.Examples`: those of the standards, one challenge for each of the nine reasons, and the table for `iss`. `Lemmas.Real`: two
  documents, from the bytes to the results.

## Check the examples

From the Core root, run `python3 -B mcpmeta/tests/reference.py`. It needs no Rattle compiler and no network. It has a model of its own and makes the 1,005 [cases](tests/src/cases.rt). It compares
the model on 35,700 texts with `urllib.parse.urlsplit` and with `URL` of Node, on 150,110 headers with the list reader of `urllib`, and on 139 documents with `JSON.parse`. All agree with
Python 3.9, 3.10 and 3.12 to 3.15, and with Node 18, 20, 22 and 24. For each text that Node reads and this library refuses, the script gives a reason. [VECTORS.txt](tests/VECTORS.txt) says where the cases come from.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //mcpmeta/tests:mcpmeta_vectors
bash mcpmeta/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The first [negative control](tests/wrong/src/lib.rt) compares `iss` only if the
server has promised it. The prover has to refuse it, at the clause `told` and nowhere else. The [second](tests/wrong_skipped/src/lib.rt) never looks at the answer, and must not compile.
