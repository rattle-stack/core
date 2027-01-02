# stack_dpop

The server's check of a DPoP proof ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). A bearer token works for everybody who has it. A DPoP token is
tied to a key: the client signs a small proof for each request, and a stolen token is worth nothing without that key. This library does the checks of
section [4.3](https://www.rfc-editor.org/rfc/rfc9449#section-4.3), for a resource server and for an authorization server.

It is proved against a [definition](specs/Defs.antt) that quotes the RFC, for every input and in both directions: a proof passes exactly if it is
right, and the reason for a refusal is true and the first that fits. Nothing allocates and nothing can panic.

**Read this before use.**

- **The library is not audited. No independent review.**
- **No theorem here is about security.** That nobody can sign without the key, or find two texts with one hash, is an assumption.
- **A right proof can be sent twice.** Whoever sees a request can send it again until the proof is too old. Only a store can stop that, and it is yours.
- **A proof says nothing about the body of the request**, its query or its other headers.
- **The access token itself is not checked here.** Check its signature, dates, issuer and audience first, for example with [stack_jwt](../jwt/).

| What you do | Where it is said |
|---|---|
| Put `replay` in a store that all your servers share. Look and insert in **one atomic step**. Keep the entry **through** the second `until`, [with a margin](#the-store). If the store is full or does not answer, refuse the request | RFC 9449, [11.1](https://www.rfc-editor.org/rfc/rfc9449#section-11.1) |
| Do nothing for the request before `finish` has given the thumbprint: no change of data, no token, no code used up | [below](#the-store) |
| Pass **all** `DPoP` header fields of the request, one entry for each. If your framework joins them with a comma, or keeps only one, find out which. Joined proofs are refused. One that was dropped is not seen. In Node, `headers` joins them and keeps only the first `Authorization`: take `headersDistinct` | 4.3, 1 |
| Refuse a request with two `Authorization` headers, and one that has a token in another place too, with the status 400 and `invalid_request` | [7.2](https://www.rfc-editor.org/rfc/rfc9449#section-7.2), figure 19 |
| Take `origin` from your configuration, never from `Host` or `X-Forwarded-Host`, and `target` as the client sent it | [below](#the-url) |
| Refuse a token that is tied to a key if it comes as `Bearer` | 7.2 |
| If you ask by introspection, look first whether `active` is `true`. The answer for a dead token has no `cnf`, and `binding` calls it `NotBound` | [RFC 7662, 2.2](https://www.rfc-editor.org/rfc/rfc7662#section-2.2) |
| Tie the access token that you hand out to the thumbprint that `finish` gives: `"cnf":{"jkt":"..."}`, and `"token_type":"DPoP"` in the answer. For a public client, tie the refresh token too: that is a MUST | [5](https://www.rfc-editor.org/rfc/rfc9449#section-5), [6.1](https://www.rfc-editor.org/rfc/rfc9449#section-6.1) |
| If the authorization request had `dpop_jkt`, store it with the code and pass it as `Purpose::SameKey`. With pushed requests (PAR), do the same for the key of a `DPoP` header there, and refuse the request if it has both and they differ | [10](https://www.rfc-editor.org/rfc/rfc9449#section-10), [10.1](https://www.rfc-editor.org/rfc/rfc9449#section-10.1) |
| At the token endpoint, **a request without a `DPoP` header is no way around this**. Refuse it if the code or the refresh token is tied to a key, or if the client is registered with `dpop_bound_access_tokens` | 5, [5.2](https://www.rfc-editor.org/rfc/rfc9449#section-5.2), 10 |
| If you use nonces, always ask for them: a client that leaves the nonce out must be refused. They must be impossible to guess | [11.3](https://www.rfc-editor.org/rfc/rfc9449#section-11.3) |
| Keep your clock right | 11.1 |

## Use

At a protected resource, for a request with `Authorization: DPoP ...`. The name of the scheme has no case. `token` is the text behind it, and `claims` is the
JSON of **this** access token, which you have checked before:

```rattle
use stack_dpop::{Allowed, Binding, Bound, Expected, Nonces, Proof, Purpose, Refusal, Replay, binding, check};

pub enum Answer {
    /// `invalid_token`: the token is tied to another key, or to none. At the token endpoint `invalid_grant`.
    InvalidToken,
    /// `use_dpop_nonce`, and a new nonce in `DPoP-Nonce`.
    NewNonce,
    /// `invalid_dpop_proof`.
    InvalidProof,
}

fn protect(lines: &[&[u8]], token: &[u8], claims: &[u8], wanted: Expected<'_>) -> Result<Proof, Answer> {
    let Binding::ToKey(jkt) = binding(claims) else { return Err(Answer::InvalidToken); };
    match check(lines, Expected { purpose: Purpose::AccessToken(Bound { token, jkt: &jkt }), ..wanted }) {
        Ok(proof) => Ok(proof),
        Err(Refusal::OtherKey) => Err(Answer::InvalidToken),
        Err(Refusal::Nonce) => Err(Answer::NewNonce),
        Err(_) => Err(Answer::InvalidProof),
    }
}
```

With `Authorization: Bearer`, only a token that is tied to no key may pass. This is no check of the token: it is also true for `{"active":false}`. If all your clients
have to use DPoP, refuse every `Bearer` instead. An introspection answer with `"token_type":"DPoP"` and no `cnf` is a mistake of the other server: refuse it too.

```rattle
fn bearer(claims: &[u8]) -> bool {
    binding(claims) == Binding::NotBound
}
```

At the token endpoint. `tied` is the thumbprint of the refresh token, or the `dpop_jkt` of the code. None is for a request in which nothing is tied to a key, and
for nothing else: with None, a thief of the refresh token signs with a key of their own and gets a good access token. So if you look the thumbprint up
and the lookup fails, refuse the request. Refresh tokens of confidential clients are not tied to a key (section 5), since these clients have to log in:

```rattle
fn token_request(lines: &[&[u8]], tied: Option<&[u8]>, wanted: Expected<'_>) -> Result<Proof, Answer> {
    let purpose = match tied {
        Some(jkt) => Purpose::SameKey(jkt),
        None => Purpose::NewKey,
    };
    match check(lines, Expected { purpose, ..wanted }) {
        Ok(proof) => Ok(proof),
        Err(Refusal::OtherKey) => Err(Answer::InvalidToken),
        Err(Refusal::Nonce) => Err(Answer::NewNonce),
        Err(_) => Err(Answer::InvalidProof),
    }
}
```

The last step is the same for both. Insert `proof.replay()` in your store, to be kept [through `proof.until()`](#the-store). `new` is whether it was not there before.
Serve the request only if a thumbprint comes back:

```rattle
fn finish(proof: Proof, new: bool) -> Option<[u8; 43]> {
    proof.finish(if new { Replay::First } else { Replay::Seen })
}
```

What `wanted` holds, for a server that asks for no nonce:

```rattle
Expected {
    method: b"POST",
    origin: b"https://server.example.com",   // from your configuration, without a slash at the end
    target: b"/token",                       // the path, as the client sent it
    time,                                    // now, in seconds since 1970
    past: 300,
    future: 60,                              // how far the clock of a client may be ahead
    allowed: Allowed::Either,
    nonce: Nonces::NotAsked,
    purpose: Purpose::NewKey,
}
```

All these functions are in the [tests](tests/src/main.rt), with contracts of their own that are proved from the contracts of this library: when each
answer is given, and that it is given in no other case.

| Function | What it does |
|---|---|
| `check(lines, expected) -> Result<Proof, Refusal>` | All checks of 4.3, for the values of all `DPoP` header fields |
| `Proof::replay(&self) -> [u8; 32]` | What to remember: the SHA-256 hash of the thumbprint and `jti` |
| `Proof::until(&self) -> u64` | The last second at which the proof can still pass. In this second it does, if it has no `exp` that ends before |
| `Proof::finish(self, Replay) -> Option<[u8; 43]>` | The thumbprint of the key. None for `Replay::Seen` |
| `binding(claims) -> Binding` | The key that an access token is tied to: `NotBound`, `ToKey(jkt)`, or `Otherwise`. Also for the answer to an introspection request, if `active` is true |

None of them has a `requires`.

**You cannot forget the replay by accident.** `Proof` is not `Drop`, and it gives the thumbprint only for an answer about the replay. A program that
drops it does not compile. If you decide to keep no store, write `Replay::NotChecked`. Then everybody who reads your code sees it.

## What is checked

In this order. The first check that fails is the answer.

| Refusal | When |
|---|---|
| `Missing`, `Repeated` | There is no `DPoP` header, or more than one |
| `Malformed`, `Header` | It does not start with a base64url header of at most 1024 bytes and a dot, or that is no JSON object |
| `Algorithm` | `alg` is not `ES256` or `EdDSA`, or not allowed by you |
| `NoKey`, `BadKey(why)` | There is not exactly one `jwk`, or it is no public key for this algorithm. `BadKey(Private)`: there is a `d` in it |
| `WeakKey` | An Ed25519 key of small order, for which everybody can sign |
| `Jwt(why)` | The signature is wrong, `typ` is not `dpop+jwt`, or the token breaks a rule of [stack_jwt](../jwt/). `Jwt(Claim)`: `jti`, `iat`, `exp` or `nbf` is of the wrong kind, or there twice |
| `Jti`, `Method`, `Url` | `jti` is missing or is no readable text, `htm` is another method, `htu` is another URL |
| `Nonce` | You asked for a nonce, and this is none of yours |
| `NoTime`, `Old`, `Early` | `iat` is missing, more than `past` seconds ago, or more than `future` seconds ahead |
| `TokenHash` | `ath` is not the hash of the access token |
| `OtherKey` | The key is not the one that the token is tied to |

Inside `BadKey` and `Jwt`, the reason is true, but another one may be true too.

**What to answer.**

| | At a resource | At the token endpoint |
|---|---|---|
| Form | 401 with `WWW-Authenticate: DPoP error="...", algs="ES256 EdDSA"` ([7.1](https://www.rfc-editor.org/rfc/rfc9449#section-7.1)) | 400 with `{"error":"..."}` ([RFC 6749, 5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2)) |
| `InvalidProof` | `invalid_dpop_proof` | `invalid_dpop_proof` |
| `NewNonce` | `use_dpop_nonce`, with one `DPoP-Nonce` header | The same |
| `InvalidToken` | `invalid_token`, as in [figure 16](https://www.rfc-editor.org/rfc/rfc9449#figure-16) | The RFC names no code. We suggest `invalid_grant` |
| `finish` gives None | The RFC names no code. We suggest `invalid_dpop_proof` | The same |

A request without any token gets the challenge without `error`. Answers with a `DPoP-Nonce` should not be cached. For clients in a browser, name `WWW-Authenticate`
and `DPoP-Nonce` in `Access-Control-Expose-Headers`, or they never see them. The draft for MCP asks for `invalid_dpop_proof` for every check of 4.3. There, answer that
for `OtherKey` too if you read it strictly.

## The store

- **In the second `until` the proof still passes.** So an entry may go only when the time is **greater** than `until`. A lifetime of `until - now` seconds is too short: take
  `until - now + 1`, and add as many seconds as the clocks of your servers and of the store can differ.
- `until` is `iat + past`, and a client can have a clock that is ahead. So an entry can have to stay for `past + future` seconds.
- All servers that share the store need the same `past`. If you make it longer, or set a clock back, entries that are gone may be needed again. For a longer `past`, first keep new
  entries for the longer time, and change `past` when the old time is over.
- **Insert only after `check` has passed**, or everybody can fill the store. At the token endpoint anybody can make a key and right proofs, so let the client log in
  and limit requests first. A store that throws out old entries when it is full is no store for this.
- **Insert before you do anything.** If the insert fails, or you do not know whether it worked, refuse. The client has to make a new proof for each try
  ([7.3](https://www.rfc-editor.org/rfc/rfc9449#section-7.3)).
- At the token endpoint, check the proof before you use up the code or the refresh token. A client that gets `use_dpop_nonce` comes again with the same code.
- If a gateway and the server behind it both check the proof with one store, the second one sees `Seen`. Let one of them do it.
- Several resource servers can share one store. An entry has the key and the `jti` in it and not the URL, and a client that uses a new `jti` each time, as 4.2 asks, never notices.
- A proof that was refused is not used up. If it was `Early`, whoever saw it can send it again when its time has come.

**Without a store**, a proof that somebody saw works again until `until`, for the same method and URL and with any body. **Without nonces**, whoever can use the key for a moment can
sign proofs for next year: `iat` is what they write. Then give out short-lived access tokens, since `ath` ties a proof to one of them
([11.2](https://www.rfc-editor.org/rfc/rfc9449#section-11.2)).

## The URL

4.3 asks that `htu` "matches the HTTP URI value" of the request without query and fragment, and that servers **should** normalize both first, by
syntax and by scheme. This library does that, with one step left out:

| `htu` for `https://server.example.com` and `/token` | Decision and reason |
|---|---|
| `https://server.example.com/token?a#b` | Right. The query and the fragment are cut off, on both sides |
| `HTTPS://Server.Example.com:443/token` | Right. Scheme and host have no case, and 443 is the port of https |
| `https://server.example.com/%74oken` | Right. `%74` is `t`, and an escape of a letter, a digit, `-`, `.`, `_` or `~` means the character |
| `https://server.example.com/a%2fb` for `/a%2Fb` | Right. The case of the two digits does not count |
| `https://server.example.com/a/b` for `/a%2Fb` | Refused. An escaped slash is never a slash |
| `https://server.example.com` for `/` | Right. An empty path is a slash |
| `https://server.example.com/Token`, `/token/`, `//token` | Refused. A path has case, and each slash counts |
| `https://server.example.com/x/../token` | Refused. **Dot segments are not taken away**, which is the step that is left out. The same text on both sides is right. Programs resolve dots in different ways, and the class `URL` of a browser or of Node takes them away before it sends the request |
| `http://server.example.com/token`, another port, a user in front, an empty port | Refused |

We chose this and not a comparison of bytes, because the RFC asks for it, and a client that writes `:443` is not wrong. Of 40,000 random pairs, all that are the
same here are the same for the class `URL` of Node too, except that Node takes away a blank at the end.

**Behind a proxy** your program sees another URL than the client. So you say what the client wrote:

- `origin` is the public name of the server, from your configuration. If you took it from `Host` or `X-Forwarded-Host`, the sender would
  choose it, and a proof that was made for another server would pass here. If you have several names, look the request's name up in your own list, and pass the entry of the list.
  A name that is not in the list is refused: no default. It has to be the name by which the request was given to its tenant.
- `target` is the path before the proxy changed it. If the proxy takes `/api` away, put it back. Pass the path as it was sent, with its escapes and all its slashes. With nginx, `proxy_pass`
  without a path [passes it on unchanged](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_pass), and with one it sends the decoded and merged form.
- **Your router has to read the same path as the check.** For the check, `/files/a%2Fb` and `/files/a/b` are two URLs, and so are `//a` and `/a`. If your router takes them for one, a
  proof fits the text that was sent and does not say what you really serve. Refuse paths with `%2F`, `//` or dot segments if you do not need them.
- Behind a `#` nothing is looked at. No right request has one in its target, but some servers hand it on: the http module of Node does. Refuse it with 400 before the check.
- A target that is a whole URL, or `*`, is refused. If your server takes the form `GET https://...`, cut the path out yourself.
- A wrong `origin`, such as one with a slash or a dot at its end, or with a `_` in the name, refuses every proof. It lets nothing through. Try one right proof when your program starts.

`http` is allowed in `origin`, for a server on your own computer. In public, use https.

## Decisions

- **Only ES256 and EdDSA with Ed25519**, since these are the two that we can check with proved code. RS256, PS256 and the others are `Algorithm`. So name what you take:
  `dpop_signing_alg_values_supported` in the metadata, and `algs="ES256 EdDSA"` in `WWW-Authenticate`. The name `Ed25519` of RFC 9864 is refused, because stack_jwt
  does not know it yet.
- **The key comes from the proof, and that is right here.** Everywhere else a `jwk` in a token is a trap. A DPoP proof shows that the sender has this key,
  and no more. What gives it a meaning is `OtherKey`. With `Purpose::NewKey` every key is right: use it only if nothing is tied yet.
- **The window** is closed on both ends: a proof passes if `time <= iat + past` and `iat <= time + future`. The sums cannot overflow. The RFC speaks of "seconds or
  minutes". MCP wants at most 5 minutes in both directions.
- **`exp` and `nbf`** are not needed. If they are there, they count, with `future` as the leeway. A proof with `aud` is refused, and so are `crit` and an `iat` with a
  fraction. So is a name that is there twice in the header, and in the claims one that is read. Another claim that is there twice changes nothing and passes.
- **Nonces.** `Nonces::OneOf` takes a list, because the RFC asks servers to accept recent ones. An empty list refuses every proof. A server without a
  store can use the HMAC of the current time slot under a key of its own, and accept this slot and the one before. The nonces of the authorization server and of a resource server
  are different ones. The nonce is checked before the time, so a client with a nonce that is too old gets a new one and not `Old`.
- **A certificate in `cnf`** (`x5t#S256`, RFC 8705) is not looked at. With a `jkt` next to it the answer is `ToKey`, and the certificate is yours to check. Alone it is `Otherwise`.
- **What to remember** is 32 bytes, however long `jti` is. The key is in it, so one client cannot use up the `jti` of another. The URL is not, which is
  stricter than the RFC asks. The same key and `jti` always give the same 32 bytes (`same-replay`). After `until`, the same header is refused, if you have not made `past` longer since (`stale`).
- **The payload** may have 4096 bytes and the header 1024. The RFC wants servers to refuse a `jti` that is too long.
- **`htm`** is compared by its bytes. Methods have case.
- **There is nothing for clients.** The text to sign is two short JSON objects, and [stack_jws](../jws/) signs them. What is hard there is to keep the key, and we cannot
  help with that. A client that makes a mistake is refused at once.

## Honest clients that are refused

A check that people switch off protects nobody. These are the harmless reasons, and what to do:

| Refusal | What it can be | What to do |
|---|---|---|
| `Early` | The clock of the client is ahead by more than `future` | Take 60 and not 5. The RFC speaks of "seconds or minutes". The store then has to keep entries longer |
| `Early`, always | `iat` in milliseconds | A mistake of the client |
| `Old` | The clock is behind, or the proof was made once and used for many requests | Take 300 for `past`. The client can read your time in the `Date` header of the answer |
| `Jwt(Claim)` | `iat` with a fraction, such as `1562262616.5` or `.0`, or in quotes | RFC 7519 allows a fraction, and we do not read it. The client has to round |
| `Algorithm` | The name `Ed25519` of RFC 9864, which for example the JavaScript client [dpop](https://github.com/panva/dpop) sends. Or RS256 or PS256 | Name `ES256` first in the metadata and in `algs`. This client can sign with it too |
| `Url`, for all | `origin` is wrong, or the proxy changes the path | [Above](#the-url) |
| `Url`, for some | A slash at the end, `/./` or `/../`, or the name of another entrance | Name one URL in your documents and metadata. A redirect does not help: a proof is for one URL |
| `Nonce` | The first request, or a nonce that is too old | This is no error: the client comes again |
| `finish` gives None | The client sent the same proof again after a network error | It needs a new proof for each try |
| `Jwt(Audience)`, `Jwt(Critical)` | `aud` or `crit` in the proof | The RFC has neither in a proof. The client has to leave them out |

Count the refusals by reason in your logs, without the proofs and tokens.

## What went wrong elsewhere

Public and fixed errors in other libraries, and what stops them here:

| What happened | Here |
|---|---|
| The key in the proof was accepted with its private part: liboauth2 before 2.3.0 ([GHSA-3pf6-g4x4-jm46](https://github.com/advisories/GHSA-3pf6-g4x4-jm46)) | `BadKey(Private)` |
| A `jwk` with the public part of the victim and the private part of the attacker: PyJWT before 2.15.0 ([GHSA-x33g-cr3x-6449](https://github.com/advisories/GHSA-x33g-cr3x-6449)) | `BadKey(Private)`, and the thumbprint is made from the bytes that checked the signature |
| A field that the sender chooses was compared, not the hash of the key: Solid identity-token-verifier before 0.5.2 ([GHSA-xmh9-rg6f-j3mr](https://github.com/advisories/GHSA-xmh9-rg6f-j3mr)) | The same |
| `cnf` was not checked well enough: Duende IdentityServer before 7.0.8 ([GHSA-v9xq-2mvm-x8xc](https://github.com/advisories/GHSA-v9xq-2mvm-x8xc)) | `binding` has a third answer, `Otherwise`, for a `cnf` that it cannot read |
| The list of seen `jti` had a fixed size, so an attacker could push entries out: Spring Security ([GHSA-3488-4mh8-47j4](https://github.com/advisories/GHSA-3488-4mh8-47j4)) | **Not stopped here.** It is your store |
| A huge RSA key in the proof kept the server busy: web-token jwt-framework ([GHSA-9q9p-8vpf-7266](https://github.com/advisories/GHSA-9q9p-8vpf-7266)) | No RSA, and sizes have limits |

## MCP

On 2027-01-02, the authorization pages of the specification 2026-07-28 do not mention DPoP. There is an optional [draft of an extension](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/experimental/dpop.mdx).
It asks servers for the checks of 4.3, and for at most 300 for `past` and `future`. Most MCP requests are a `POST` to one URL, so `htm` and `htu` tell
little apart there, and the replay matters more. It does not
ask for a store: then whoever sees a request can send it again for up to ten minutes, with another body. It can change.

## Timing

Nothing about timing is proved. Nothing here is secret from the sender: the proof, the access token and the nonce come from them, and a thumbprint is public.
The comparisons stop at the first difference.

## For a proof that uses this library

- `Lemmas.Rules`: `plain` says what a right proof has, in the words of the other libraries, and `enough-ES256` and `enough-EdDSA` what is enough for one.
  `stale`, `same-replay` and `replay-apart` are about the store, `after-first`, `after-unchecked` and `after-seen` about `finish`.
- `Lemmas.Once`: one answer for one request (`accepted-once`), and never an answer and a refusal (`accepted-never`).
- `Lemmas.Reasons`: two true reasons have the same place in the order (`reason-once`). `nonce-stage` and `other-key-stage`: for these two it is the same reason.
  `stages` and `order-is` write the order out. `why-bad-key` and `why-jwt` say what the inner reasons mean.
- `Lemmas.Urls`: `url-is` and `is-url` say for a URL in parts when it is the right one, in both directions. Under them are the tables of characters, `cut-url`, `units-plain`, `units-apart`
  and `units-broken`, `origin-is` and `is-origin`, `host-same`, and examples.
- `Lemmas.Bindings`: `tied-to`, `stands` and `print-is`, `free` and `is-free`, and `binding-once`.
- `Lemmas.Steps` is for the code of this crate.

## Check the examples

From the Core root, run `python3 -B dpop/tests/reference.py`. It needs no Rattle compiler and no network. It has a model of its own, with ES256 and Ed25519 in
plain Python, and makes the 218 [cases](tests/src/cases.rt), with the three proofs that the RFC prints. If there is a `node`, its crypto module checks 312
signatures and thumbprints, and its class `URL` 40,000 pairs of URLs. This was run with Python 3.9, 3.10, 3.12, 3.13, 3.14 and 3.15, and with Node 18, 20, 22 and 24.
[VECTORS.txt](tests/VECTORS.txt) says where the cases come from.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //dpop/tests:dpop_vectors
bash dpop/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The first
[negative control](tests/wrong/src/lib.rt) looks at the key and forgets the hash of the access token. The prover has to refuse it, at the clause `right` and nowhere
else. The [second](tests/wrong_skipped/src/lib.rt) never says whether the proof was used before, and must not compile.
