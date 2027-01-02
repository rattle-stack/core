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
| Put `replay` in a store that all your servers share, and keep it until `until` is over. Look and insert in **one atomic step**. The store must not throw entries away early when it is full: refuse the request then | RFC 9449, [11.1](https://www.rfc-editor.org/rfc/rfc9449#section-11.1) |
| Pass **all** `DPoP` header fields of the request, one entry for each. If your framework joins them with a comma, or keeps only one, find out which. Joined proofs are refused. One that was dropped is not seen | 4.3, 1 |
| Take `origin` from your configuration, never from `Host` or `X-Forwarded-Host` | [below](#the-url) |
| Refuse a token that is tied to a key if it comes as `Bearer` | [7.2](https://www.rfc-editor.org/rfc/rfc9449#section-7.2) |
| Tie the access token that you hand out to the thumbprint that `finish` gives: `"cnf":{"jkt":"..."}`, and `"token_type":"DPoP"` in the answer. For a public client, tie the refresh token too | [5](https://www.rfc-editor.org/rfc/rfc9449#section-5), [6.1](https://www.rfc-editor.org/rfc/rfc9449#section-6.1) |
| If the authorization request had `dpop_jkt`, store it with the code and pass it as `Purpose::SameKey` | [10](https://www.rfc-editor.org/rfc/rfc9449#section-10) |
| If you use nonces, always ask for them: a client that leaves the nonce out must be refused | [11.3](https://www.rfc-editor.org/rfc/rfc9449#section-11.3) |
| Keep your clock right | 11.1 |

## Use

At a protected resource, for a request with `Authorization: DPoP ...`. `claims` is the JSON of the access token, which you have checked before:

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

With `Authorization: Bearer`, only a token that is tied to no key may pass:

```rattle
fn bearer(claims: &[u8]) -> bool {
    binding(claims) == Binding::NotBound
}
```

At the token endpoint. `tied` is the thumbprint of the refresh token, or the `dpop_jkt` of the code:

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

The last step is the same for both. Insert `proof.replay()` in your store, to be kept until `proof.until()`. `new` is whether it was not there before:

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
    target: b"/token",                       // the path that the client asked for
    time,                                    // now, in seconds since 1970
    past: 300,
    future: 5,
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
| `Proof::until(&self) -> u64` | The last second at which the proof would still pass |
| `Proof::finish(self, Replay) -> Option<[u8; 43]>` | The thumbprint of the key. None for `Replay::Seen` |
| `binding(claims) -> Binding` | The key that an access token is tied to: `NotBound`, `ToKey(jkt)`, or `Otherwise`. Also for the answer to an introspection request |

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
| `Jwt(why)` | The signature is wrong, `typ` is not `dpop+jwt`, or the token breaks a rule of [stack_jwt](../jwt/) |
| `Jti`, `Method`, `Url` | `jti` is missing or no string, `htm` is another method, `htu` is another URL |
| `Nonce` | You asked for a nonce, and this is none of yours |
| `NoTime`, `Old`, `Early` | `iat` is missing, more than `past` seconds ago, or more than `future` seconds ahead |
| `TokenHash` | `ath` is not the hash of the access token |
| `OtherKey` | The key is not the one that the token is tied to |

Inside `BadKey` and `Jwt`, the reason is true, but another one may be true too.

**What to answer.** RFC 9449 has `invalid_dpop_proof` for a wrong proof and `use_dpop_nonce` for `Nonce`. Its example for a key that does not match
([figure 16](https://www.rfc-editor.org/rfc/rfc9449#figure-16)) has `invalid_token`. At the token endpoint it names no code for that, and we suggest `invalid_grant`. The draft for MCP asks for `invalid_dpop_proof` for every check of 4.3. There, answer that for `OtherKey` too
if you read it strictly.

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
- `target` is the path before the proxy changed it. If the proxy takes `/api` away, put it back. Pass the path as it was sent, with its escapes.
- A wrong `origin`, such as one with a slash at its end, refuses every proof. It lets nothing through.

`http` is allowed in `origin`, for a server on your own computer. In public, use https.

## Decisions

- **Only ES256 and EdDSA with Ed25519**, since these are the two that we can check with proved code. RS256, PS256 and the others are `Algorithm`. So name what you take:
  `dpop_signing_alg_values_supported` in the metadata, and `algs="ES256 EdDSA"` in `WWW-Authenticate`. The name `Ed25519` of RFC 9864 is refused, because stack_jwt
  does not know it yet.
- **The key comes from the proof, and that is right here.** Everywhere else a `jwk` in a token is a trap. A DPoP proof shows that the sender has this key,
  and no more. What gives it a meaning is `OtherKey`. With `Purpose::NewKey` every key is right: use it only if nothing is tied yet.
- **The window** is closed on both ends: a proof passes if `time <= iat + past` and `iat <= time + future`. The sums cannot overflow. The RFC speaks of "seconds or
  minutes". MCP wants at most 5 minutes in both directions.
- **`exp` and `nbf`** are not needed. If they are there, they count, with `future` as the leeway. A proof with `aud` is refused, and so are `crit`, an `iat` with a
  fraction and a name that is there twice.
- **Nonces.** `Nonces::OneOf` takes a list, because the RFC asks servers to accept recent ones. An empty list refuses every proof. A server without a
  store can use the HMAC of the current time slot under a key of its own, and accept this slot and the one before.
- **What to remember** is 32 bytes, however long `jti` is. The key is in it, so one client cannot use up the `jti` of another. The URL is not, which is
  stricter than the RFC asks. The same key and `jti` always give the same 32 bytes (`same-replay`). After `until`, the same header is refused, if you have not made `past` longer since (`stale`).
- **The payload** may have 4096 bytes and the header 1024. The RFC wants servers to refuse a `jti` that is too long.
- **`htm`** is compared by its bytes. Methods have case.
- **There is nothing for clients.** The text to sign is two short JSON objects, and [stack_jws](../jws/) signs them. What is hard there is to keep the key, and we cannot
  help with that. A client that makes a mistake is refused at once.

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
little apart there, and the replay matters more. It can change.

## Timing

Nothing about timing is proved. Nothing here is secret from the sender: the proof, the access token and the nonce come from them, and a thumbprint is public.
The comparisons stop at the first difference.

## For a proof that uses this library

- `Lemmas.Rules`: `plain` says what a right proof has, in the words of the other libraries, and `enough-ES256` and `enough-EdDSA` what is enough for one.
  `stale`, `same-replay` and `replay-apart` are about the store, `after-first`, `after-unchecked` and `after-seen` about `finish`.
- `Lemmas.Once`: one answer for one request (`accepted-once`), and never an answer and a refusal (`accepted-never`).
- `Lemmas.Reasons`: two true reasons have the same place in the order (`reason-once`). `nonce-stage` and `other-key-stage`: for these two it is the same reason.
- `Lemmas.Urls`: the tables of characters, `cut-url`, `units-plain` and `units-apart`, `origin-is` and `is-origin`, and examples.
- `Lemmas.Bindings`: `tied-to` and `stands`, `free`, and `binding-once`.
- `Lemmas.Steps` is for the code of this crate.

## Check the examples

From the Core root, run `python3 -B dpop/tests/reference.py`. It needs no Rattle compiler and no network. It has a model of its own, with ES256 and Ed25519 in
plain Python, and makes the 198 [cases](tests/src/cases.rt), with the three proofs that the RFC prints. If there is a `node`, its crypto module checks 300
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
