# stack_codeflow

Two checks for an OAuth 2.0 authorization server, for the flow with an authorization code: whether the redirect URI of a request is one that
the client has registered, and whether PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) is right. [RFC
9700](https://www.rfc-editor.org/rfc/rfc9700), the advice on OAuth security, served as the checklist, with [RFC
8252](https://www.rfc-editor.org/rfc/rfc8252) for apps. For clients, it makes the verifier and the challenge.

Each public function is proved against a [definition](specs/Defs.antt) that quotes the RFCs, for every input and in both directions. Nothing
allocates and nothing can panic.

**Read this before use.**

- **The library is not audited. No independent review.**
- **The proofs cover the output, not timing or other side channels.** See [below](#timing).
- **No theorem here is about security.** That nobody finds a verifier for a challenge is an assumption about SHA-256 and your random bytes.
- **This is not an authorization server.** These things stay with you:

| What you do | Where it is said |
|---|---|
| Use each code once. If it comes again, refuse the request, and revoke the tokens that came from it if you can | RFC 6749, [4.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2) and [10.5](https://www.rfc-editor.org/rfc/rfc6749#section-10.5) |
| Let a code expire soon. At most 10 minutes are recommended | RFC 6749, 4.1.2 |
| Store the client, the redirect URI and the challenge with the code. Refuse a code from another client | RFC 6749, 4.1.2 and [4.1.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3) |
| At the token endpoint, compare `redirect_uri` with the one in the authorization request. **Compare the bytes there, and do not call `redirect_allowed`**, which lets another port through. If it is missing although the authorization request had one, refuse, except for a client that you know to follow OAuth 2.1: that draft has no `redirect_uri` here and relies on PKCE | RFC 6749, 4.1.3, and the [draft of OAuth 2.1](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18), 10.2 |
| Authenticate confidential clients. PKCE does not replace that | RFC 6749, [3.2.1](https://www.rfc-editor.org/rfc/rfc6749#section-3.2.1), and RFC 9700, [2.5](https://www.rfc-editor.org/rfc/rfc9700#section-2.5) |
| If the redirect URI is wrong, show an error and **never redirect to it** | RFC 6749, [3.1.2.4](https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2.4) |
| Never answer a request that may carry a password with the status 307. Use 303 | RFC 9700, [4.12](https://www.rfc-editor.org/rfc/rfc9700#section-4.12) |
| Know which clients are native apps, and accept `Kind::Loopback` and `Kind::Private` only from them | RFC 9700, [2.6](https://www.rfc-editor.org/rfc/rfc9700#section-2.6), and RFC 8252, [8.4](https://www.rfc-editor.org/rfc/rfc8252#section-8.4) |
| Decode the parameters once, before you call. Take one without a value as missing, and refuse one that is there twice | RFC 6749, [3.1](https://www.rfc-editor.org/rfc/rfc6749#section-3.1) and [3.2](https://www.rfc-editor.org/rfc/rfc6749#section-3.2) |
| Say that you support PKCE: publish `code_challenge_methods_supported` with `S256`. Some clients refuse to go on without it | RFC 9700, [2.1.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1) |
| If you keep the challenge in the code itself, encrypt it. Others must not be able to read it there | RFC 7636, [4.4](https://www.rfc-editor.org/rfc/rfc7636#section-4.4) |
| Keep `state` or the protection against forged requests in the client, and the defense against mix-ups | RFC 9700, [2.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1) |

## Use

When a client is registered:

```rattle
use stack_codeflow::{Kind, Pkce, Policy, check_request, check_token, redirect_allowed, redirect_kind};

fn may_register(native: bool, uri: &[u8]) -> bool {
    match redirect_kind(uri) {
        Some(Kind::Https) => true,
        Some(Kind::Loopback) | Some(Kind::Private) => native,
        None => false,
    }
}
```

At the authorization endpoint. Store what comes back with the code:

```rattle
/// What to do with a request that is refused.
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Refused {
    /// Show an error to the person. Never send them to this URI.
    ShowError,
    /// The redirect URI is right, and PKCE is not. Send `invalid_request` to the client at this URI.
    TellClient,
}

fn authorize<'a>(registered: &[&[u8]], redirect: &[u8], challenge: Option<&'a [u8]>, method: Option<&[u8]>) -> Result<&'a [u8], Refused> {
    if !redirect_allowed(registered, redirect) {
        return Err(Refused::ShowError);
    }
    match check_request(Policy::Required, challenge, method) {
        Ok(Some(stored)) => Ok(stored),
        Ok(None) => Err(Refused::TellClient),
        Err(_) => Err(Refused::TellClient),
    }
}
```

At the token endpoint, when you have looked the code up, it is not used or too old, and it belongs to this client:

```rattle
fn redeem(stored: Option<&[u8]>, verifier: Option<&[u8]>, redirect_before: &[u8], redirect_now: Option<&[u8]>, may_leave_out: bool) -> bool {
    let same = match redirect_now {
        Some(uri) => redirect_before == uri,
        None => may_leave_out,
    };
    match check_token(Policy::Required, stored, verifier) {
        Ok(Pkce::Verified) => same,
        Ok(Pkce::NotUsed) => false,
        Err(_) => false,
    }
}
```

`may_leave_out` is true only for a client that follows OAuth 2.1. All three are in the [tests](tests/src/main.rt), with contracts of their own that are proved from the contracts of this library.

| Function | What it does |
|---|---|
| `redirect_kind(uri) -> Option<Kind>` | `Https`, `Loopback` or `Private`, or None if the text must not be registered |
| `redirect_allowed(registered, asked) -> bool` | Whether one of the entries lets the URI through |
| `check_request(policy, challenge, method) -> Result<Option<&[u8]>, RequestRefusal>` | Checks `code_challenge` and `code_challenge_method`, and gives back what to store |
| `check_token(policy, stored, verifier) -> Result<Pkce, TokenRefusal>` | Checks `code_verifier` against what was stored |
| `make_verifier(random: &[u8; 32]) -> [u8; 43]` | For a client. The random bytes are yours: from a secure generator, and new for each request (RFC 7636, [7.1](https://www.rfc-editor.org/rfc/rfc7636#section-7.1)) |
| `make_challenge(verifier) -> Option<[u8; 43]>` | For a client. None if the verifier does not have the right form |

None of them has a `requires`.

## Redirect URIs

**The rule.** `redirect_allowed` is true exactly if an entry and the URI are the same bytes, or if they are the same but for the port and both
start with `http://127.0.0.1` or both with `http://[::1]`. In both cases `redirect_kind` must accept the two texts. So an entry that should never have
been registered lets nothing through.

For every pair that is let through it is proved that scheme, host, path and query are the same and that there is no fragment (`only-port`). If the texts
differ at all, both are http URLs with the same one of the two addresses (`only-home`). In the other direction, every port from 1
to 65535 and no port are let through for these two (`any-port-four`, `any-port-six`), as RFC 8252 [7.3](https://www.rfc-editor.org/rfc/rfc8252#section-7.3) asks.

| Text | Decision and reason |
|---|---|
| `https://good.example/cb` | `Https`. Every https URL that [stack_weburl](../weburl/) reads, without a fragment. Its README says what it refuses, such as capital letters in the host and `/../` |
| `https://good.example:443/cb` for the entry without a port | Not let through. RFC 9700 2.1 asks for the same string, so nothing is normalized |
| `https://good.example/cb/` or `https://good.example/CB` for the entry `https://good.example/cb` | Not let through, for the same reason. The host alone and the host with `/` are two texts too |
| `https://good.example@evil.example/cb`, and `@` anywhere else | Refused. In front of the host it is user info, and the host is evil.example. Write `%40` in a path |
| `https://*.good.example/cb` | Refused. There are no patterns. A star in a path or query is a star: `https://good.example/cb?*` lets only itself through |
| `https://good.example/cb#top`, `#` alone at the end | Refused: RFC 6749 [3.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2) |
| `http://good.example/cb` | Refused: RFC 9700 2.6 |
| `http://127.0.0.1/cb`, `http://[::1]:8080/cb` | `Loopback`, with any port |
| `http://127.0.0.2/cb`, `http://[0:0:0:0:0:0:0:1]/cb`, `http://127.1/cb` | Refused. RFC 8252 7.3 gives the two addresses in one form each |
| `http://localhost/cb` | `Loopback`, but **only the same port is let through**. RFC 8252 [8.3](https://www.rfc-editor.org/rfc/rfc8252#section-8.3) does not recommend the name, and 7.3 asks for any port only for the addresses. A name can lead to another computer. A tool that takes a free port each time should register `http://127.0.0.1/cb`. If you must let it use the name with any port, do so only for native apps and with `Policy::Required`: if both texts start with `http://localhost`, write `http://127.0.0.1` for it in both and call `redirect_allowed` |
| `https://127.0.0.1/cb` | `Https`, so the port must be the same |
| `com.example.app:/cb` | `Private`: small letters, digits, hyphens and dots, with a letter first and at least one dot (RFC 8252 [7.1](https://www.rfc-editor.org/rfc/rfc8252#section-7.1) and 8.4). It has no host. libcurl with `CURLU_NON_SUPPORT_SCHEME` still takes `cb` for one |
| `myapp:/cb`, `javascript:/cb`, `data:/cb` | Refused: no dot in the scheme |
| `com.example.app://cb` | Refused. RFC 8252 7.1 has a single slash. Some apps use two: they have to change, or you have to compare these yourself |
| `com.Example.app:/cb`, `com.example+x:/cb` | Refused. No domain name has a plus sign, and capital letters would be a second spelling |
| `/cb`, an empty text | Refused: not absolute |

Two apps can register the same private scheme on one phone, and any program on a computer can listen on a loopback port. So RFC 8252
([6](https://www.rfc-editor.org/rfc/rfc8252#section-6) and [8.1](https://www.rfc-editor.org/rfc/rfc8252#section-8.1)) asks for PKCE for public native apps: use `Policy::Required`.

**Clients that register themselves** (RFC 7591, or a document at the URL of the client) say what they want. That such a client calls itself native
proves nothing, and the right redirect URI can belong to an attacker. So let the person sign in first, show the host of the redirect URI, and redirect without a question only if you trust it, also
with an error (RFC 9700 [4.11.2](https://www.rfc-editor.org/rfc/rfc9700#section-4.11.2)). RFC 7591 [5](https://www.rfc-editor.org/rfc/rfc7591#section-5) has `exampleapp://oauth_redirect` as an example. This library refuses it: no dot, and two slashes.

A URI that is let through can still be a bad one. If the client sends people on from there to where a parameter says, a code can
leak (RFC 9700 [4.11.1](https://www.rfc-editor.org/rfc/rfc9700#section-4.11.1)). Apostrophes, `&` and `$` are allowed, so escape the URI in HTML.

## PKCE

| Stored challenge | Verifier in the request | Answer |
|---|---|---|
| Some | The right one | `Ok(Pkce::Verified)` |
| Some | Another one, in the right form | `Err(Mismatch)` |
| Some | Not 43 to 128 letters, digits, `-`, `.`, `_`, `~` | `Err(Verifier)` |
| Some | None | `Err(NoVerifier)`, **also with `Policy::Optional`** |
| None | Some | `Err(Downgrade)`, **with both policies** |
| None | None | `Err(NoPkce)` if PKCE is required, and otherwise `Ok(Pkce::NotUsed)` |

- **The mistake that this table is about.** A server that looks at the verifier only if a challenge was stored can be tricked. An attacker takes the challenge
  out of an authorization request of their own, and brings the code to the victim's client. That client sends its verifier, and the server
  does not look at it. RFC 9700 [4.8](https://www.rfc-editor.org/rfc/rfc9700#section-4.8) describes the attack. The opposite mistake is to skip the check if the token request has no verifier.
- **You cannot skip the answer by accident.** `Pkce` is not `Drop`, so a program that never looks at it does not compile. `Ok(_)`, `.is_ok()` and `let _ =` do not compile either.
  What you do for `Pkce::NotUsed` is still up to you.
- **`None` for the stored challenge means that the authorization request had none.** Never give None because a code was not found, or because
  your database has no such field.
- **`Policy::Required` is the right choice for most servers.** Public clients must use PKCE. Confidential clients should, and with OpenID Connect
  they may use the nonce instead (RFC 9700 [2.1.1](https://www.rfc-editor.org/rfc/rfc9700#section-2.1.1)). `Policy::Optional` is for these only. Take the policy from what you know about the client, never from the
  request.
- **`plain` is refused.** With it the challenge is the verifier, so whoever sees the authorization request has both. RFC 7636
  [7.2](https://www.rfc-editor.org/rfc/rfc7636#section-7.2) says that it should not be used in new implementations, unless they cannot support S256, the draft of OAuth 2.1 takes it out, and RFC 9700 2.1.1 calls S256 the only method that does not expose the verifier. **A challenge
  without a method is refused too**, because then the method is `plain` (RFC 7636 [4.3](https://www.rfc-editor.org/rfc/rfc7636#section-4.3)).
- **A challenge must be the base64url text of 32 bytes:** 43 characters, and the two bits left over are zero. RFC 7636 allows 43 to 128 characters,
  for other methods. Nothing else can come from S256, so a client with such a challenge learns it at once and not at the token endpoint.
- **A challenge that is always the same is not noticed.** RFC 9700 2.1.1 encourages servers to look for that. This library sees one request at a time.

A method without a challenge is `OnlyMethod`, also if PKCE is required. Each refusal has a true reason, and there is one answer to each request (`request-once`, `token-once`). For the client, all four of `RequestRefusal`
are `invalid_request` (RFC 7636 [4.4.1](https://www.rfc-editor.org/rfc/rfc7636#section-4.4.1) and RFC 6749 [4.1.2.1](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1)). `Verifier` and `Mismatch` are `invalid_grant` ([4.6](https://www.rfc-editor.org/rfc/rfc7636#section-4.6)). For the other three the RFCs name no code. We suggest `invalid_grant`.

## Timing

Nothing about timing is proved. This is what matters:

- **Redirect URIs** are not secret. They are compared with an early exit.
- **The challenge** has been in the address bar of a browser, so it is no secret, and the comparison is between two hashes. It uses
  [stack_tagcmp](../tagcmp/) all the same, which reads every byte.
- **The verifier** comes from the sender at the server. In a client it is secret until it is sent. `make_challenge` looks at each of its
  characters with branches, so the time can depend on how many of them are letters, digits or signs. `make_verifier` has no branch of its own on the
  random bytes, and its base64url comes from [stack_jws](../jws/).

## For a proof that uses this library

- `Lemmas.Redirects`: `kind-once`, `redirect-bytes` and the tables of allowed bytes, `only-port` and `only-home`, `https-exact`, `private-exact` and
  `localhost-exact`, `exact-fits`, `any-port-four` and `any-port-six`, `https-known` and `private-known`. `member-allowed` and `allowed-member`: the
  list, in both directions. `allowed-right`: what is let through could be registered.
- `Lemmas.Answers`: `no-downgrade` and `no-skip`. `passed`: what is true if a token request goes through. `required`: with that policy it is
  always `Verified`. `kept`: what is stored. `challenge-is` and `is-challenge`, `verifier-is` and `is-verifier`. `right-passes`,
  `right-request`, `challenge-right` and `verifier-made`: an honest client always gets through. `verifier-differs`: other random bytes, another verifier.
- `Lemmas.Edges`: which http URLs are `Loopback`, with any port, path and query (`loopback-is`, `loopback-known`). Where a percent sign may stand (`chars-byte`, `chars-escape`, `escape-whole`). The
  answer to each request with its reason: seven lemmas `request-` and seven `token-`.
- `Lemmas.Checker` has `refuse`, to show that one text is no redirect URI.
- `Lemmas.Examples` has the example in appendix B of RFC 7636, the three URIs in section 7 of RFC 8252, and 32 texts that are refused.

## Check the examples

From the Core root, run `python3 -B codeflow/tests/reference.py`. It needs no Rattle compiler and no network. It has a model of its own, makes
the 1,057 [cases](tests/src/cases.rt), and compares the model on 201,420 pairs of an entry and a URI with `urllib.parse.urlsplit`, and on 50,000
challenges with the module `base64`. With Python 3.15.3 and 3.9.6, scheme, host, path and query are the same in every pair that is let through.
[VECTORS.txt](tests/VECTORS.txt) says where the cases come from.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //codeflow/tests:codeflow_vectors
bash codeflow/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The first
[negative control](tests/wrong/src/lib.rt) looks at the verifier only if a challenge was stored. The prover has to refuse it, at the clause `told`
and nowhere else. The [second](tests/wrong_skipped/src/lib.rt) never looks at the answer, and must not compile.
