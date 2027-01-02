# stack_jws

Makes and checks signed tokens in the compact form of JWS
([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)), the outer layer of JSON Web Tokens:

```text
base64url(header).base64url(payload).base64url(signature)
```

Three algorithms: HS256, which is HMAC with SHA-256 ([RFC 7518](https://www.rfc-editor.org/rfc/rfc7518)
section 3.2), EdDSA with Ed25519 ([RFC 8037](https://www.rfc-editor.org/rfc/rfc8037)), and ES256, which is ECDSA
on the curve P-256 with SHA-256 (RFC 7518 section 3.4). Each public function is proved against a
[definition](specs/Defs.antt), for every input. Nothing allocates and nothing can panic. HMAC comes from
[`stack_hmac`](../hmac), Ed25519 from [`stack_ed25519`](../ed25519), and ECDSA from [`stack_p256`](../p256) for
checking and [`stack_p256sign`](../p256sign) for signing.

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.** The code is written so that no branch,
  index, shift amount or division depends on a key, a seed or a correct MAC, and the whole MAC is compared
  without an early exit. No theorem says so. The [timing test](../timing/jws/) runs the compiled HS256 functions
  with six secrets and compares the steps, and [another](../timing/es256sign/) does so for `sign_es256`. They leave out
  `sign_ed25519`, which checks its own public signature. See [below](#es256).
- **The payload is not interpreted.** It comes back as bytes. Nothing here checks when a token expires
  (`exp`, `nbf`), whom it is for (`aud`), who issued it (`iss`), or that it is JSON at all. Your program has
  to do that after the check, or use [`stack_jwt`](../jwt), which does both.
- **The header has to be one that you list**, byte for byte. See below.
- **No theorem here is about security.** That HMAC, Ed25519 and ECDSA are hard to forge is an assumption.
- **Ed25519 keys of small order are not refused.** `verify_ed25519` does what RFC 8032 says, and for such a key anyone can write a token that is
  right. If you take public keys from people you do not know, refuse a key for which `stack_ed25519::has_small_order` is true.
- Nothing erases keys from memory.

## Use

```rattle
use stack_jws::{sign_hs256, verify_hs256, HS256_JWT};

let Some(size) = sign_hs256(&key, &HS256_JWT, payload, &mut token) else { return false; };

let Some(count) = verify_hs256(&key, &HS256_JWT, token_text, &mut out) else { return false; };
// The payload is out[..count]. Now read it, and check its expiry, audience and issuer.
```

| Function | Contract |
|---|---|
| `verify_hs256(key, header, token, out) -> Option<usize>` | `Some` exactly if `specs.HS256 key header payload token` holds for a payload that fits in `out`. Then `out` starts with that payload, and the result is its length |
| `verify_ed25519(public_key, header, token, out) -> Option<usize>` | The same for `specs.EdDSA public_key header payload token` |
| `verify_es256(public_key, header, token, out) -> Option<usize>` | The same for `specs.ES256 public_key header payload token`. The key has 64 bytes, x and then y |
| `sign_hs256(key, header, payload, out) -> Option<usize>` | Writes the one token with `specs.HS256 key header payload token`. `None` only if the key is shorter than 32 bytes or `out` is too short |
| `sign_ed25519(seed, header, payload, out) -> Option<usize>` | Writes the token with the signature of RFC 8032, and `specs.EdDSA` holds for it and the public key of the seed. See below for `None` |
| `sign_es256(secret, header, payload, out) -> Option<usize>` | Writes the one token `specs.signed_es256 secret header payload`, with the signature of FIPS 186-5 and the nonce of RFC 6979. `specs.ES256` holds for it and the public key of the secret, without a condition. `None` only if `out` is too short or there is no such token. See [ES256](#es256) |
| `hs256_len(header, payload)`, `ed25519_len(header, payload)`, `es256_len(header, payload) -> Option<usize>` | The length of a token, from the lengths of its header and payload in bytes. `None` if it does not fit a `usize` |
| `payload_len(token) -> Option<usize>` | The length of the payload, to make room for it. It says nothing about whether the token is right |
| `encode(input, out)`, `decode(text, out) -> Option<usize>`, `encoded_len(n)` | Base64url without padding |

None of them has a `requires`. Bytes of `out` after the result are never changed. Where a function returns
`None`, `out` is unchanged, with one exception in `sign_ed25519`.

The definition of a right HS256 token is short:

```text
HS256 key header payload token =
  (32 ≤ length key) × Bytes payload × (token ≡ token_of header payload (hmac key (signing_input header payload)))
```

`specs.EdDSA` says that the token is `token_of header payload signature` for some signature of 64 bytes that
Ed25519 accepts for the signing input. `specs.ES256` says the same with the signature check of `stack_p256`.

## What the contracts rule out

- **The token does not choose the algorithm.** The function that you call does. There is no `none`, and
  `verify_ed25519` and `verify_es256` never compute a MAC, so a public key is never used as the key of one. Keep to one
  function per key: calling `verify_hs256` with a public key would be the old mistake again. The
  [negative control](tests/wrong/src/lib.rt) is a program that makes it, and the prover refuses it.
- **One text per content.** Padding, an unused bit that is set, a character outside the alphabet, white space,
  a fourth part or a missing one are all refused. For given parts there is one token.
- **A short or cut signature is refused.** HS256 wants all 32 bytes, and Ed25519 and ES256 all 64.
- **Keys of less than 32 bytes are refused for HS256**, as RFC 7518 section 3.2 demands. The length is all
  that is checked. A password of 32 characters is still a bad key.

## The header

This library has no JSON reader. Instead you give the exact bytes of the header that you accept, and a token
is right only if its header is the base64url text of those bytes. `HS256_JWT` is
`{"alg":"HS256","typ":"JWT"}`, `EDDSA_JWT` is `{"alg":"EdDSA","typ":"JWT"}` and `ES256_JWT` is
`{"alg":"ES256","typ":"JWT"}`.

- JSON with the same meaning and other bytes is refused: the members in another order, a space, a line break.
  Look at a token from your issuer and use the header that it has.
- A header with a key id (`kid`) is another header. List one for each key.
- For a few headers, call the function once for each. A refused call leaves `out` as it was.
- Nothing checks that the header you give names the algorithm of the function. If you sign with
  `sign_hs256` and a header that says `none`, you get such a token.
- Header members such as `crit` have no effect here. If you list a header with `crit`, you have to
  understand what it asks for.

## Ed25519

Nothing here proves that a signature made by `sign` always passes `verify`, since that needs the mathematics
of the curve. Instead `sign_ed25519` checks its own signature before it writes it. If that fails, which would
mean that the computer made a mistake, the result is `None`, and `out` starts with the signing input and holds
no signature. `None` for lack of room leaves `out` unchanged.

The check uses the RFC's equation with the factor 8. For a public key or signature with a point of small
order, other verifiers can decide otherwise. The [Ed25519 library](../ed25519/README.md) has the details.

Whoever holds the seed can make more than one signature that verifies for the same payload. So do not use the
text of a token as its identity. Use a claim such as `jti`.

## ES256

Sign with ES256 if the receiver asks for it, as many login and push services do. If you can choose, Ed25519 is
simpler.

- **The secret** is a number from 1 to n - 1 in 32 bytes, the highest first. `None` comes back if it is 0 or not below
  n, and if `out` is too short. By the definition it also comes back if 8 candidates for the nonce in a row are refused. The chance
  of one is about 1 in 2^32, and nobody has seen 8. `out` is unchanged after every `None`.
- **No random numbers.** The nonce comes from the secret and the text, so the same arguments give the same token.
- **One secret, one use.** Do not sign anything else with it, and use it with no other algorithm. If somebody else
  chooses bytes that you sign, they can choose the signing input of a token.
- **Check each token before it goes out**, with `verify_es256` and the public key that you stored when you made the secret.
  If the computer makes a mistake while it signs, for example through a memory error, a wrong signature can give the
  secret away. `sign_es256` does not do this check for you, and the proofs assume a computer without mistakes.
- **What is not proved:** that ES256 is hard to forge, and anything about timing. The only branch of this library that
  depends on the secret is whether there is a signature. Read the
  [notes on timing](../p256sign/README.md) of the signer too.
- **Who should use it:** people who try it out or build on the proofs. It is not audited, so do not sign with a secret
  that protects something real.
- The public key is x and then y, and the signature is r and then s. Each number has 32 bytes, the highest first.
  A signature in DER, the form that many crypto libraries give, is refused.
- The key is checked each time. A token is refused if the key is not a point on the curve.
- If (r, s) is a right signature, then (r, n - s) is one too, and anyone can compute it. Both are accepted, as the
  standard says. So here too the text of a token is not its identity.

## For a proof that uses this library

- The round trip for HS256 follows from the contracts: what `sign_hs256` writes, `verify_hs256` accepts with
  the same key and header, and it gives the payload back. `round_trip` in the
  [tests](tests/src/main.rt) states and proves it.
- The same holds for ES256, and `round_trip_es256` there proves it. `Lemmas.Signing` has the reasons: `made-right` (each
  token of the signer is right for the public key of the secret), `no-token` (a secret out of range gives none), and
  `token-for-each` and `length-made`, which leave no other reason for a missing token and no other length.
- `Lemmas.RoundTrip` has `decode-encode`, `encode-decode`, `encode-injective` and `valid-iff`.
- `Lemmas.Tokens` has `token-unique`: a token has one header, one payload and one signature. `one-algorithm`:
  no token is right under both HS256 and EdDSA, whatever the keys and headers. `one-algorithm-ES256` says it for
  HS256 and ES256. Signatures of EdDSA and ES256 have the same length, so nothing like it is proved for those two
  here. In `stack_jwt` it follows from `alg`. `never-unsigned-HS256`, `never-unsigned-EdDSA` and
  `never-unsigned-ES256`: a token with an empty signature is right under none of them.
- `Lemmas.Examples` has three tokens of the RFCs. The checker computes the MAC of the first from the
  definition. It does not compute the signature equations of the Ed25519 and ES256 tokens.

## Check the examples

From the Core root, run `python3 -B jws/tests/reference.py`. It needs no Rattle compiler. It checks the
[generated cases](tests/src/cases.rt) and `lemmas/Examples.antt` against a model that uses Python's `base64`,
`hmac` and `hashlib`, and the models of [`ed25519/tests`](../ed25519/tests/reference.py) and
[`p256/tests`](../p256/tests/reference.py). What `sign_es256` has to write comes from the model of
[`p256sign/tests`](../p256sign/tests/reference.py). The signature in appendix A.3 has a random nonce, so for its key and
text our token is another one, and both are right. The cases are the tokens of RFC 7515 appendix A.1 and A.3 and RFC
8037 appendix A.4, and tokens made with test keys: the algorithm `none`, swapped algorithms, a public key used
as a MAC key, ES256 tokens to make, also with secrets out of range, ES256 signatures in DER and with r or s of 0 or n, padding, unused bits, too few and too many
parts, white space, cut signatures and other headers. The test keys are public, so never use them for anything
else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //jws/tests:jws_vectors
bash jws/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The first negative
control lets a token choose its algorithm. The prover has to refuse it, at the clause `accepted` and nowhere
else. The [second](tests/wrong_header/src/lib.rt) signs with its usual header in place of the one that the caller gave,
and is refused at the clause `signed`.
