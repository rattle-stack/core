# stack_jwt

Checks JSON Web Tokens ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)) that are signed with HS256, with
Ed25519 or with ES256 (ECDSA on P-256 with SHA-256): the signature, the header and the registered claims. [RFC
8725](https://www.rfc-editor.org/rfc/rfc8725), the advice on using them safely, served as the checklist.

Each public function is proved against a [definition](specs/Defs.antt), for every input. Nothing allocates and
nothing can panic. Signatures come from [`stack_jws`](../jws) and JSON from [`stack_json`](../json).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.**
- **No theorem here is about security.** That HMAC, Ed25519 and ECDSA are hard to forge is an assumption.
- RSA tokens, ECDSA tokens other than ES256 (such as ES384), encrypted tokens (JWE), making tokens, and fetching keys
  are not here. To make a token, use the signers of `stack_jws`.
- **Ed25519 keys of small order are not refused.** For such a key anyone can write a token that `verify_ed25519` accepts. If you take public keys
  from people you do not know, refuse a key for which `stack_ed25519::has_small_order` is true.
- Each key must belong to one algorithm. Never call `verify_hs256` with a public key.

## Use

```rattle
use stack_jwt::{Policy, verify_hs256};

let policy = Policy::new(Some(b"https://login.example"), Some(b"my-api"));
let Ok(claims) = verify_hs256(&key, token, &policy, now, &mut out) else { return false; };
// The payload is out[..claims.length]. Read other claims from it with stack_json.
```

With Ed25519, and with a key id that picks the key:

```rattle
use stack_jwt::{key_id, verify_ed25519};

let Some(size) = key_id(token, &mut name) else { return false; };
// Anyone can have written name[..size]. Only look it up in your own list of public keys.
let Ok(claims) = verify_ed25519(&public_key, token, &policy, now, &mut out) else { return false; };
```

| Function | Contract |
|---|---|
| `verify_hs256(key, token, policy, now, out) -> Result<Claims, Refusal>` | `Ok(claims)` exactly if `specs.AcceptedHS256` holds for these claims and a payload that fits in `out`. Then `out` starts with that payload. `Err(why)` only if `specs.BecauseHS256 why` holds. `NoRoom` only if `out` is shorter than the token |
| `verify_ed25519(public_key, token, policy, now, out) -> Result<Claims, Refusal>` | The same for `specs.AcceptedEdDSA` and `specs.BecauseEdDSA` |
| `verify_es256(public_key, token, policy, now, out) -> Result<Claims, Refusal>` | The same for `specs.AcceptedES256` and `specs.BecauseES256`. The key has 64 bytes, x and then y |
| `key_id(token, out) -> Option<usize>` | `Some` exactly if the header is a JSON object of at most 1024 bytes with one `kid`, which is a string and fits in `out`. Then `out` starts with it, and the bytes after it are unchanged. Other names may occur twice here. **It checks no signature** |
| `Policy::new(issuer, audience) -> Policy` | The type `JWT` if the token names one, `exp` required, no leeway |

None of them has a `requires`. `now` is the time in whole seconds since 1970, from the caller. `Claims` has the
length of the payload and the values of `exp`, `nbf` and `iat`. `MAX_HEADER` is 1024, and the clause `limits` of `key_id`
says so.

## What makes a token right

`specs.Accepted` is a record, and each line of it can be read on its own. In words:

- **Signature.** `specs.HS256`, `specs.EdDSA` or `specs.ES256` of `stack_jws` holds for the decoded header and the
  payload. HS256 wants a key of at least 32 bytes, and ES256 one that is a point on the curve. An ES256 signature is r
  and then s, in 64 bytes. One in DER is refused.
- **Header.** At most 1024 bytes, which is a limit of this library. It is a JSON object, and all its names are
  different after escapes are read. The order of its members and white space do not matter, and members that are not
  in this list have no effect.
- **`alg`** is `HS256`, `EdDSA` or `ES256`, the one that belongs to the function, in exactly these letters. The
  function that you call decides, never the token.
- **`crit`** is absent. This library has no extensions, so a token with `crit` is refused, and with it any that
  uses `b64` as RFC 7797 demands. A `b64` without `crit` has no effect.
- **`typ`** is the media type in the policy. Letters are compared without regard to ASCII case, and a name without a
  slash stands for `application/` and the name, as RFC 7515 section 4.1.9 says. So `JWT`, `jwt` and
  `application/jwt` are the same. Parameters are not read. A token without `typ` is right unless
  `typ_required` is set.
- **`cty`** does not say `JWT`, compared in the same way as `typ`. With `JWT` the payload would be a token itself, by RFC
  7519 sections 5.2 and 7.2, and this library does not open a token in a token. The refusal is `Typ`. Every other
  `cty` has no effect, also one that is not a string, and `application/jwt;x=1`, since parameters are not read.
- **`kid`** is absent or a string, as RFC 7515 section 4.1.4 demands. The refusal is `Header`. What the string says has no
  effect. For the types of `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `x5t#S256` and `cty` the RFC has no MUST, so they are
  not checked.
- **Payload.** A JSON object that nests at most 128 deep. None of the claims `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`
  and `jti` occurs twice. `iss`, `sub` and `jti` are strings, and `aud` is a string or a list of strings.
- **Dates** are whole numbers below 2^64, written without a fraction or an exponent. RFC 7519 allows
  `1300819380.5`, and this library refuses it.
- **`exp`**: `now < exp + leeway`. It has to be there, unless `expiry_required` is false.
- **`nbf`**: `nbf <= now + leeway`. Both are stated in natural numbers, and the code cannot overflow.
- **`iss`** is the issuer in the policy, byte for byte. Without an issuer in the policy, **every issuer passes**.
  RFC 8725 section 3.8 wants the key to belong to the issuer, so then your program has to see to that.
- **`aud`** names the audience in the policy. Without an audience in the policy, a token with any `aud` is
  refused, as RFC 7519 section 4.1.3 demands.

## What is left to you

- `sub`, `jti` and all claims of your own. Nothing remembers a `jti`, so a token can be used again until it expires.
- `iat` is returned and compared with nothing.
- Claims that are not registered can occur twice. `get` of `stack_json` tells you so.
- Strings that should be URIs are not checked for that.
- A token inside a token is refused. Its `cty` says `JWT`, and without that its payload is not an object.
- A large leeway keeps old tokens alive. A few minutes are usual.
- The text of a token is not its identity. An ES256 signature (r, s) can be changed by anyone to (r, n - s), and the
  token is still right. Use `jti`.
- Use `out` only after `Ok`. A token that is signed rightly and then refused leaves its payload there.

## Refusals and order

The code checks the signature before it reads any JSON, in the header or the payload. Before that it only finds
the first dot, decodes the header, and works out the length of the payload.

A contract speaks of what goes in and what comes out, so it cannot state that order. It does state this:

- Every refusal other than `Malformed`, `NoRoom` and `Signature` means that the signature is right. So the
  answer to a token without a right signature says nothing about your policy.
- `written`: either `out` is unchanged, or it starts with a payload whose signature is right, and the bytes after
  that are unchanged.

One effect of this: a token with `"alg":"none"` and no signature gets `Signature` and not `Algorithm`.

If several things are wrong, the contract says that the reason given is true, not that it is the first one.
Each reason is defined in `specs.Because`. Tell the sender only that the token was refused.

## For a proof that uses this library

- `Lemmas.Rules` has `right-once` (a header and payload have one set of claims) and `right-faultless` (no reason
  for a refusal fits a right token). `same-algorithm`: a token that is right in two ways names the same algorithm in
  both. So `not-EdDSA-and-ES256`: no token is right under both, whatever the keys are.
- `Lemmas.Examples` has `a1-accepted` and `a1-expired`: the token of RFC 7519 section 3.1 is right at the second
  1300819379 and at 1300819380 no longer, by the definitions alone.
- `live` in the [tests](tests/src/main.rt) is a small program that proves, from the contracts, that what it
  lets in has not expired.

## Check the examples

From the Core root, run `python3 -B jwt/tests/reference.py`. It needs no Rattle compiler. It checks the [generated
cases](tests/src/cases.rt) against a model that uses Python's `json`, `base64`, `hmac` and `hashlib`, and the models
of [`ed25519/tests`](../ed25519/tests/reference.py) and [`p256/tests`](../p256/tests/reference.py). The cases are the
tokens of RFC 7519 section 3.1, RFC 7515 appendix A.3 and RFC 8037 appendix A.4, and tokens made with test keys:
`none` and other algorithms, `cty` in several forms, key ids that are not strings, a token of each algorithm given to
the functions for the others, ES256 signatures in DER and with r or s of 0 or n, repeated and escaped names, `crit`,
types, audiences, dates at their boundary seconds, and JSON that is broken or too deep. The test keys are public, so
never use them for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //jwt/tests:jwt_vectors
bash jwt/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The
[negative control](tests/wrong/src/lib.rt) lets an expired token in. The prover has to refuse it, at the clause
`accepted` and nowhere else.
