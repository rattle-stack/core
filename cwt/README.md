# stack_cwt

Checks CBOR Web Tokens (CWT, [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392)) that are signed as COSE_Sign1 with Ed25519 or
with ES256, which is ECDSA on P-256 with SHA-256: the signature, the header and the registered claims. It is the CBOR sibling
of [`stack_jwt`](../jwt), and the rules for the claims are the same where CBOR allows it.

Each public function is proved against a [definition](specs/Defs.antt) that quotes the RFC, for every input. Nothing allocates
and nothing can panic. The signed message comes from [`stack_cose`](../cose) and CBOR from [`stack_cbor`](../cbor).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.**
- **No theorem here is about security.** That Ed25519 and ECDSA are hard to forge is an assumption.
- **Only deterministic CBOR.** RFC 8392 does not ask issuers for that, so some right tokens from other programs are refused.
  See [below](#only-deterministic-cbor).
- **Without an issuer in the policy, every issuer passes**, and tokens without one. Then your program has to see to it that
  the key belongs to the issuer.
- **The bytes of a token do not identify it.** Anyone can change the unprotected header, and with ES256 also the signature,
  and the token is still right. Use `cti` if you have to recognise a token. Nothing here remembers one.
- **Limit the size of what you read.** Nothing here does, and the time grows with it.
- Making tokens is not here, and neither are tokens with a MAC or encrypted tokens.

## Use

```rattle
use stack_cwt::{Policy, verify_es256};

let policy = Policy::new(Some(b"coap://as.example.com"), Some(b"coap://light.example.com"));
let mut work = [0u8; 512];
let Ok(claims) = verify_es256(&public_key, token, &policy, now, &mut work) else { return false; };
// claims.subject, claims.expires and claims.id are checked. Read other claims with claims.set.get_int(-70000).
```

| Function | Contract |
|---|---|
| `verify_ed25519(public_key: &[u8; 32], token, policy, now, work) -> Result<Claims, Refusal>` | `Ok(claims)` only if `specs.AcceptedEd25519` holds for the token and these claims. Every token for which it holds is accepted, with these claims, if `work` is long enough. `Err(why)` only if `specs.BecauseEd25519 why` holds |
| `verify_es256(public_key: &[u8; 64], token, policy, now, work) -> Result<Claims, Refusal>` | The same for `specs.AcceptedEs256` and `specs.BecauseEs256`. The key is x and then y, each in 32 bytes, the highest first |
| `work_len(token) -> Option<usize>` | A length of `work` that is always enough for a token of this length. None if it does not fit a `usize` |
| `Policy::new(issuer, audience) -> Policy` | `exp` is required, and there is no leeway |

None of them has a `requires`. `now` is the time in whole seconds since 1970, from the caller. `Policy` has the fields
`issuer`, `audience`, `expiry_required` and `leeway`, and you can fill them in yourself.

`Claims` borrows from the token and copies nothing. It has `issuer`, `subject`, `expires`, `not_before`, `issued_at` and `id`, each
`None` if the claim is not there. `set` is the whole map and `protected` is the protected header, both as a `Value` of
`stack_cbor`. All of it was signed.

## What makes a token right

`specs.Accepted` is a record, and each line of it can be read on its own. In words:

- **Tags.** The token is a COSE_Sign1 message in the tag 18, or that in the CWT tag 61, or the message without a tag. Behind
  the tag 61 the tag 18 has to follow, as section 6 demands. Every other tag is refused, and so is a tag too many.
- **Signature and header.** `specs.Signed` of `stack_cose` holds, with the payload in the message and without external data. The
  protected header names the algorithm of the function that you call: -8 or -19 for Ed25519, -7 or -9 for ES256. The function
  decides, never the token. `crit` may list only the labels 1 and 2.
- **No claims in a header.** See the table below.
- **Payload.** A map in deterministic CBOR. So no key is there twice, whatever the key is.
- **Claims.** They are found by the integer keys 1 to 7. `iss` (1) and `sub` (2) are texts, `aud` (3) is a text or an array of
  texts, `exp` (4), `nbf` (5) and `iat` (6) are unsigned integers, and `cti` (7) is a byte string. Every other claim is
  ignored, as section 3 demands.
- **`exp`**: `now < exp + leeway`. It has to be there, unless `expiry_required` is false.
- **`nbf`**: `nbf <= now + leeway`. Both are stated in natural numbers, and the code cannot overflow.
- **`iss`** is the issuer in the policy, byte for byte.
- **`aud`** names the audience in the policy. Without an audience in the policy, a token with any `aud` is refused, as RFC 7519
  section 4.1.3 demands.

## Decisions

| Question | Decision and reason |
|---|---|
| Dates with the tag 1 | Refused. Section 2 says that the tag MUST be left out |
| Dates as floating-point numbers | Refused, also 1.0. **The RFC allows them**, and its example A.7 has one. Whole seconds can be compared without rounding. An issuer that sends them cannot be used with this library |
| Negative dates | Refused. The RFC allows integers, and these are before 1970 |
| `aud` as an array | Accepted. Section 3.1.3 speaks of an array of texts, and the table in section 4 names only the text. If one member of the array is no text, the token is refused, also if the audience is there |
| A claim twice | Refused as `Payload`, because the payload is no right map then |
| Claims in a header ([RFC 9597](https://www.rfc-editor.org/rfc/rfc9597), label 15) | Refused as `HeaderClaims`, in both headers. That RFC says that a receiver MUST compare them with the payload, unless the application has other rules. This library does not compare them, so it does not let them pass in silence |
| `typ` (label 16, [RFC 9596](https://www.rfc-editor.org/rfc/rfc9596)) | Not checked. If you accept more than one kind of token with a key, look at `claims.protected.get_int(16)` |
| A key id | Not used. Take it from `stack_cose::read` if you need it, and only look it up in your own list. For a token with the tag 61, pass what is inside of it |
| A token in a token | Refused as `Payload`, because the payload is no map |
| `iat` | Its type is checked, and it is returned. It is not compared with the time |
| Texts that should be URIs | Not checked for that |
| COSE_Mac0, COSE_Encrypt0, COSE_Sign and the others | Not here. With their tags they are refused as `Cose(Tag)`. Without a tag a COSE_Mac0 looks like a COSE_Sign1, and the algorithm in its header refuses it |
| Making tokens | Not here. Write the map with `stack_cbor` and sign it with `stack_cose` |

## Only deterministic CBOR

The token, its protected header and the payload have to be in the form of RFC 8949 section 4.2.1. Refused are:

- a map whose keys are not in order, also one inside of a claim that nobody knows. **This is the likely one**: an issuer that
  writes the claims in the order of its program, for example `exp` before `iss`, cannot be used. The order is that of the
  encoded bytes, so -1 comes after 7, and texts come after all integers.
- a number or length with a longer head than it needs, such as a date in 8 bytes that fits in 4
- arrays, maps and strings of indefinite length

The issuer signs the bytes of the payload, so you cannot put them in order yourself. Try tokens of your issuer. They fail
with `Payload` or `Cose(Cbor)`, not with a wrong result. The signed example of the RFC, A.3, is deterministic and is accepted.

Arrays, maps and tags may be 128 levels deep. In the payload that counts from the claims map.

## Refusals

| `Refusal` | What is proved about the token |
|---|---|
| `Cose(why)` | The message in the token is not right for the key, or `work` is too short, for this [reason](../cose/README.md) of `stack_cose` |
| `HeaderClaims` | One of the headers has the label 15 |
| `Payload` | The payload is not a map in deterministic CBOR |
| `Claim` | A registered claim has the wrong type |
| `NoExpiry` | `exp` is missing, and the policy requires it |
| `Expired` | `now` is not before `exp` and the leeway |
| `TooEarly` | `now` and the leeway are before `nbf` |
| `Issuer` | `iss` is missing or another one |
| `Audience` | `aud` does not name the audience, or is missing, or is there and the policy has none |

Every refusal other than `Cose` means that the signature is right. That is part of the contract. So the answer to a token
without a right signature says nothing about your policy. If several things are wrong, the contract says that the reason
given is true, and not that it is the first one. Tell the sender only that the token was refused.

The lemma `accepted-because` proves that no reason can hold for a right token with a buffer that is long enough. So a token is
never both right and refused.

`work` starts with the text that was signed afterwards, or is unchanged. The clause `left` says so. If the claims are secret,
clear it.

## For a proof that uses this library

- `Lemmas.Rules`: `accepted-same` says that a token has one protected header, one payload and one set of claims, and
  `accepted-because` is above.
- `Lemmas.Borders` has each rule on its own. `exp-rule`, `nbf-rule`, `iss-rule`, `aud-rule` and the others say what an accepted
  token has under the keys 1 to 7, with the keys written as numbers. The others are about single values: the second of `exp`,
  tagged, negative and floating-point dates, lists of audiences, and tags.
- `Lemmas.Examples`: `token-right` says that the token of appendix A.3 is right from `nbf` until the second before `exp`, by the
  definitions alone, if its signature is right. `tagged-right` is the same with the tag 61, and `token-expired` is about the
  second of `exp`. The checker does not compute the signature. The compiled tests do.
- `live` in the [tests](tests/src/main.rt) is a small function that proves, from the contracts, that what it lets in has not
  expired.

## Check the examples

From the Core root, run `python3 -B cwt/tests/reference.py`. It needs no Rattle compiler. It has a model of its own for the rules
of RFC 8392. For COSE, CBOR, Ed25519 and P-256 it uses the models in the tests of those libraries. It makes the
[cases](tests/src/cases.rt) and compares `Lemmas.Examples` with the official bytes. [VECTORS.txt](tests/VECTORS.txt) says where they
come from.

The official cases are the signed CWT of appendix A.3 at the seconds around `nbf` and `exp`, with and without tags and with
policies that do not fit, and the CWT with a MAC of A.4, which is refused. Our own cases cover the edges of the dates, wrong types
for each claim, audiences, keys, tags, headers and payloads that are not deterministic, and 200 random tokens. The test keys are
public, so never use them for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //cwt/tests:cwt_vectors
bash cwt/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The
[negative control](tests/wrong/src/lib.rt) lets an expired token in. The prover has to refuse it, at the clause `accepted` and
nowhere else.

No independent review.
