# stack_paseto

Makes and checks tokens of [PASETO version 4](https://github.com/paseto-standard/paseto-spec/blob/master/docs/01-Protocol-Versions/Version4.md),
a signed or encrypted alternative to JSON Web Tokens:

```text
v4.public.base64url(message || signature).base64url(footer)
v4.local.base64url(nonce || ciphertext || tag).base64url(footer)
```

`v4.public` signs with Ed25519, and everyone can read the message. `v4.local` encrypts with XChaCha20 and
authenticates with keyed BLAKE2b. Both can have a footer, which everyone can read, and an implicit assertion,
which is authenticated and not in the token. Each public function is proved against a
[definition](specs/Defs.antt), for every input. Nothing allocates and nothing can panic.

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.** The code is written so that in `v4.local`
  no branch, index, shift amount or division depends on a key, a message or a correct tag, and the whole tag is
  compared without an early exit. No theorem says so. A [timing program](../timing/paseto/src/main.rt) for the
  compiled `v4.local` functions is included. It leaves out `sign_public`, which checks its own public signature.
- **JSON keys can repeat.** The [standard](https://github.com/paseto-standard/paseto-spec/blob/master/docs/02-Implementation-Guide/01-Payload-Processing.md)
  says that PASETO libraries must make sure that the keys of a JSON object are
  unique. This library does not read the message, so that is left to you. Two programs that read `{"a":1,"a":2}`
  can otherwise see different claims.
- **The message is bytes.** Nothing here reads the JSON claims or checks that the message is JSON. Nothing checks
  when a token expires (`exp`, `nbf`), whom it is for (`aud`) or who issued it (`iss`). Your program has to do
  that after the check. [`stack_json`](../json) reads JSON.
- **The nonce of `encrypt_local` has to be 32 new bytes from a secure random generator for every token.** The
  library has no random generator and cannot notice a repeated nonce.
- **No theorem here is about security.** That Ed25519 and BLAKE2b are hard to forge and that XChaCha20 hides the
  message are assumptions.
- `SecretKey` and `LocalKey` derive `Drop`, but no theorem says that a key is gone from memory. Copies on the stack
  are not erased.

## Use

```rattle
use stack_paseto::{decrypt_local, encrypt_local, LocalKey};

let key = LocalKey::from_bytes(key_bytes);
let Some(size) = encrypt_local(&key, &nonce, message, footer, implicit, &mut work, &mut token) else { return false; };

let Some(count) = decrypt_local(&key, token_text, footer, implicit, &mut work, &mut out) else { return false; };
// The message is out[..count]. Now read it, and check its expiry, audience and issuer.
```

Empty slices stand for no footer and no implicit assertion.

| Function | Contract |
|---|---|
| `verify_public(key, token, footer, implicit, work, out) -> Option<usize>` | `Some` only if `specs.Public key footer implicit message token` holds for the message that `out` then starts with. If it holds for a message that fits in `out`, and `work` has `public_work_len`, the result is `Some` of its length |
| `decrypt_local(key, token, footer, implicit, work, out) -> Option<usize>` | The same for `specs.Local` and `local_work_len`. The tag is checked before anything is decrypted |
| `sign_public(key, message, footer, implicit, work, out) -> Option<usize>` | Writes `specs.signed_public`, and `specs.Public` holds for it. See [below](#limits) for `None` |
| `encrypt_local(key, nonce, message, footer, implicit, work, out) -> Option<usize>` | Writes `specs.sealed`, and `specs.Local` holds for it. `None` only if a buffer is too short or the message is longer than 2^38 bytes |
| `read_footer(token, out) -> Option<usize>` | `Some` only if `specs.HasFooter token footer` holds for the footer that `out` then starts with: a version, a purpose and a body, whatever they are, and this footer. `None` only if that holds for no footer that fits in `out`. **Nobody has checked the footer** |
| `public_len`, `local_len` | The length of a token, from the lengths of its message and footer |
| `public_message_len`, `local_message_len` | The length of the message, from the lengths of the token and its footer, to make room for it. `None` exactly if no message has a token and a footer of these lengths. It says nothing about whether the token is right |
| `public_work_len`, `local_work_len` | The length of `work` |

None of them has a `requires`. Bytes of `out` after the result are never changed, and where a function returns
`None`, `out` is unchanged.

`work` holds what the library joins or decodes, and the contracts of three functions say what is left in it:

- `sign_public`: what was signed, and over its start the message and the signature. If it returns `None`, `work` is
  unchanged or holds what was signed. That is the header, message, footer and **implicit assertion**, which is not in
  the token. If yours is secret, clear `work`.
- `encrypt_local`: the body of the token. The rest is unchanged, and all of it is if the function returns `None`.
- `decrypt_local`: the footer that the token ends with, and over its start the body if the token has the right form.
  Nothing of the message or the key is left there, also not for a wrong token.

`verify_public` has nothing secret to leave, and its contract says nothing of `work` but its length. It holds the
body of the token and what the signature was checked for, with the implicit assertion.

The definition of a right `v4.local` token says that it is what the sender makes of the message with some nonce:

```text
Local key footer implicit message token =
  (nonce : List ℕ) × SomeBytes 32 nonce × Bytes message × (length message ≤ max_message)
  × (token ≡ sealed key nonce footer implicit message)
```

`specs.Public` says that the body is the message and 64 bytes, which Ed25519 accepts as a signature of the
header, message, footer and implicit assertion, joined by the standard's pre-authentication encoding. It also says
that the public key has no [small order](../ed25519/README.md#what-verify-accepts).

## What the contracts rule out

- **The token does not choose what happens to it.** The function that you call does, and the keys have types of
  their own: a `PublicKey` cannot be given to `decrypt_local`. `one-purpose` is the theorem that no token is right as
  both `v4.public` and `v4.local`. But the types cannot know where bytes come from. Whoever makes a `LocalKey` of the
  32 bytes of a public key accepts tokens that anyone can make. The official vector 4-F-1 is such a token.
- **The footer and the implicit assertion are part of the check.** You give the ones that you expect, and a token with
  others is refused. The [negative control](tests/wrong/src/lib.rt) is a program that forgets the implicit assertion,
  and the prover refuses it.
- **A key of small order has no right token.** Anyone could sign for it. The standard names libsodium's
  `crypto_sign_verify_detached` for the check, and that refuses such a key too.
- **One text per content.** Padding, an unused bit that is set, a character outside the alphabet, white space, a dot
  too many and an empty footer with its dot are all refused.
- **Other versions are refused.** Only `v4` is here.

## The footer

Often the footer names the key (`kid`), and you need it before you can check the token. `read_footer` gives it
without a check, so use it for nothing but the choice of a key from your own list. Then give the same bytes to
`verify_public` or `decrypt_local`, which check them.

Never put a secret in the footer.

## Limits

- A message of `v4.local` has at most 2^38 bytes (256 GiB). The standard names no limit. That is where the block counter
  of RFC 8439 ends.
- Nothing proves that a signature made by Ed25519's `sign` always passes `verify`, or that the public key of a seed
  never has small order. Both need the mathematics of the curve. So `sign_public` checks its own signature and
  its own public key first. `None` with enough room means that one of them failed, and `out` holds nothing of it. The
  clause `refused` says so: then `specs.Public` is false for that token. Whenever `sign_public` gives a token,
  `verify_public` accepts it. That is proved, as `signed_round_trip` in the [tests](tests/src/main.rt).
- The public keys that `verify_public` refuses are those that libsodium refuses: a point of small order, bytes that are
  no point, and a y-coordinate of 2^255 - 19 or more. Two differences stay, and nobody meets them with an honest signer.
  libsodium also refuses a signature whose R has small order. And its releases up to 1.0.22 use the equation without
  the factor 8, so they can refuse a token that this library accepts, if a point of small order is a part of the key
  or of R. The [Ed25519 library](../ed25519/README.md) has the details.
- A secret key is the 32-byte seed. Where a key has 64 bytes, the seed is the first half.
- Keys are raw bytes. The standard's text form for keys, PASERK, is not here, and neither are PEM files.

## For a proof that uses this library

- `Lemmas.Local`: `open-sealed` says that a token of the sender is right. `one-message` says that a token has one message
  under a key. `round_trip` in the [tests](tests/src/main.rt) states that decrypting what was encrypted gives the
  message back, and it is proved from the contracts.
- `Lemmas.Tokens`: `PAE-injective` says that two lists of pieces with the same encoding are the same list, if there
  are fewer than 2^63 pieces and each has fewer than 2^63 bytes. Beyond that the standard clears the top bit of a
  length, and it would be false. `token-unique` says that a token with a given header has one body and one footer.
- `Lemmas.Cipher`: `encrypt-twice`, `length-encrypt` and `length-tag`.
- `Lemmas.Examples`: the checker computes the definitions on the examples of Common.md, on the HChaCha20 example
  of the [XChaCha draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) and on the official vector
  4-E-7, from its key to its text. It does not compute the signature equation of a `v4.public` token.

HChaCha20 and XChaCha20 are defined and proved in this folder, and they are not public functions.

## Check the examples

From the Core root, run `python3 -B paseto/tests/reference.py`. It needs no Rattle compiler. It checks the
[generated cases](tests/src/cases.rt) and `lemmas/Examples.antt` against a separate model. The cases are all
official vectors for version 4, with those that must fail, and tokens made with test keys: each part changed, other keys,
footers and implicit assertions, padding, unused bits, dots, other versions, short bodies and the eight keys of small order.
[VECTORS.txt](tests/VECTORS.txt) says where the vectors are from. The test keys are public, so never use them for
anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //paseto/tests:paseto_vectors
bash paseto/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The prover has to
refuse the negative control at the clause `accepted` and nowhere else.
