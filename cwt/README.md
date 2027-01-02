# stack_cwt

Checks and makes CBOR Web Tokens (CWT, [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392)) that are signed as COSE_Sign1 with
Ed25519 or with ES256, which is ECDSA on P-256 with SHA-256: the signature, the header and the seven claims of RFC 8392. It is the
CBOR sibling of [`stack_jwt`](../jwt), and the rules for the claims are the same where CBOR allows it.

Each public function is proved against a [definition](specs/Defs.antt) that quotes the RFC, for every input. Nothing allocates
and nothing can panic. The signed message comes from [`stack_cose`](../cose) and CBOR from [`stack_cbor`](../cbor).

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.** The [timing test](../timing/cwtsign/) runs the compiled
  `sign_es256` with six secrets and two sets of claims, and compares the steps. `sign_ed25519` checks its own signature, and the steps of that check
  depend on the public key. The [signer](../timing/ed25519/) that it uses has a test of its own.
- **No theorem here is about security.** That Ed25519 and ECDSA are hard to forge is an assumption.
- **Only deterministic CBOR.** RFC 8392 does not ask issuers for that, so some right tokens from other programs are refused.
  See [below](#only-deterministic-cbor).
- **Without an issuer in the policy, every issuer passes**, and tokens without one. Then your program has to see to it that
  the key belongs to the issuer. With more than one issuer, keep a list of your own with the keys of each. Take the key from it,
  by the issuer that you expect or by the key id, and put the issuer that belongs to this key in the policy. Never take a key
  because the token says so.
- **A token can be sent again until it expires**, by everybody who has seen it. It is signed and not encrypted. To take each one
  once, remember the issuer and `cti` together until `exp` and the leeway are over, and refuse a token without `cti`: it is
  optional, and then `claims.id` is `None`.
- **The time is yours.** With a clock that stands at 0 nothing expires, so refuse every token until the clock is set. Seconds,
  not milliseconds. A large leeway keeps old tokens alive, and a few minutes are usual. There is no limit on how far away `exp`
  is: compare it yourself if you want one.
- **A claim that is ignored may be one that limits the token.** With `cnf` (8, [RFC 8747](https://www.rfc-editor.org/rfc/rfc8747))
  the sender has to prove that they have a key, and this library does not ask for that. Look in `claims.set` for what your
  issuer uses. Parameters in the headers that nobody knows are ignored too, unless `crit` lists them.
- **That a token is right for a key does not show that the key's owner made it.** From one ES256 token anyone can compute a
  second public key for which it is right too. If people can register keys with you, ask for a signature with the key first.
- **The bytes of a token do not identify it.** Anyone can change the unprotected header, and with ES256 also the signature,
  and the token is still right. Use `cti` if you have to recognise a token. Nothing here remembers one.
- **Limit the size of what you read.** Nothing here does, and the time grows with it.
- **Check a new ES256 token before you send it**, with `verify_es256` and the public key that you stored when you made the secret.
  If the computer makes a mistake while it signs, a wrong signature can give the secret away. `sign_es256` does not check itself.
- **Nothing erases the secret.** Copies of it, and with ES256 the nonce, from which the secret can be computed, stay on the stack
  after a call.
- **A token without `exp` never expires.** `NewClaims::until(exp)` sets one. Without it you have to write `expires: None` yourself.
- Tokens with a MAC and encrypted tokens are not here, neither checking nor making them.

## Use

```rattle
use stack_cwt::{Policy, verify_es256};

let policy = Policy::new(Some(b"coap://as.example.com"), Some(b"coap://light.example.com"));
let mut work = [0u8; 512];
let Ok(claims) = verify_es256(&public_key, token, &policy, now, &mut work) else { return false; };
// All claims were signed. exp, nbf, iss and aud were compared with the policy and the time.
// sub, iat and cti were not: that is up to you. Read other claims with claims.set.get_int(-70000).
```

And to make one:

```rattle
use stack_cwt::{NewClaims, sign_es256};

let Some(end) = now.checked_add(600) else { return false; };
let mut claims = NewClaims::until(end);
claims.issuer = Some("coap://as.example.com");
claims.audience = Some("coap://light.example.com");
// A server whose clock is behind refuses the token until this time, unless its policy has a leeway.
claims.not_before = Some(now);
let mut work = [0u8; 512];
let mut out = [0u8; 512];
let Ok(size) = sign_es256(&secret, &claims, &mut work, &mut out) else { return false; };
let (token, _) = out.split_at(size);
```

| Function | Contract |
|---|---|
| `verify_ed25519(public_key: &[u8; 32], token, policy, now, work) -> Result<Claims, Refusal>` | `Ok(claims)` only if `specs.AcceptedEd25519` holds for the token and these claims. Every token for which it holds is accepted, with these claims, if `work` is long enough. `Err(why)` only if `specs.BecauseEd25519 why` holds |
| `verify_es256(public_key: &[u8; 64], token, policy, now, work) -> Result<Claims, Refusal>` | The same for `specs.AcceptedEs256` and `specs.BecauseEs256`. The key is x and then y, each in 32 bytes, the highest first |
| `work_len(token) -> Option<usize>` | A length of `work` that is always enough for a token of this length. None if it does not fit a `usize` |
| `Policy::new(issuer, audience) -> Policy` | `exp` is required, and there is no leeway |
| `sign_ed25519(seed: &[u8; 32], claims, work, out) -> Result<usize, SignRefusal>` | `out` starts with the token `specs.token_ed25519`, the result is its length, and the rest of `out` is unchanged. `specs.AcceptedEd25519` holds for it, the public key of the seed, these claims, and every policy and time with `specs.Suits`. With `Err(why)`, `specs.BecauseSignEd25519 why` holds and `out` is unchanged |
| `sign_es256(secret: &[u8; 32], claims, work, out) -> Result<usize, SignRefusal>` | The same for `specs.token_es256`, `specs.AcceptedEs256` and `specs.BecauseSignEs256`. The secret is a number from 1 to n - 1, the highest byte first |
| `token_len(claims) -> Option<usize>` | The exact length of the token. None if it does not fit a `usize` |
| `sign_work_len(claims) -> Option<usize>` | The length of `work` that the signers need, also exact. This is not `work_len` |
| `NewClaims::until(expires) -> NewClaims` | Only `exp` is given |

None of them has a `requires`. `now` is the time in whole seconds since 1970, from the caller. `Policy` has the fields
`issuer`, `audience`, `expiry_required` and `leeway`, and you can fill them in yourself.

`Claims` borrows from the token and copies nothing. It has `issuer`, `subject`, `expires`, `not_before`, `issued_at` and `id`, each
`None` if the claim is not there. `set` is the whole map and `protected` is the protected header, both as a `Value` of
`stack_cbor`. All of it was signed.

## Making tokens

`NewClaims` has the fields `issuer`, `subject`, `audience`, `expires`, `not_before`, `issued_at` and `id`. Each is an `Option`, and
`None` leaves the claim out. Texts are `&str`, so they are UTF-8. `audience` is one text, not a list.

The token is a COSE_Sign1 message in the tag 18, as in appendix A.3 of the RFC. Its protected header is {1: -8} for Ed25519 and
{1: -7} for ES256, and its unprotected header is empty. The payload is the map of the claims in deterministic CBOR. The same secret
and claims always give the same token.

**What is made here is accepted here.** The clause `accepted` of each signer says that `verify_*` has to accept the token, with the
public key of the same secret, whenever `specs.Suits` holds for the policy and the time. It then gives back the issuer, subject,
dates and id that went in, and the payload. The audience is in the payload, and it is the one in the policy. `Suits` has five lines:

- `now < exp + leeway`, if there is an `exp`
- `nbf <= now + leeway`, if there is an `nbf`
- there is an `exp`, if the policy requires one
- the issuer is the one in the policy, if the policy has one
- the audience is the one in the policy, and there is none if the policy has none

`accepted-suits` in `Lemmas.Making` proves that none of them can be left out. The signers do not compare the claims with each other
or with a clock. They also sign claims that nobody will accept, such as an `exp` before `nbf`.

`out` needs `token_len(&claims)` bytes, and `work` needs `sign_work_len(&claims)`. One byte less gives `Room`. Afterwards `work`
is unchanged, or it starts with the payload, or with the payload and then the text that was signed. No part of the secret is in it.
The clause `left` says so. If the claims are secret, clear it.

| `SignRefusal` | What is proved |
|---|---|
| `Room` | `work` or `out` is too short. Both buffers are unchanged |
| `Key` | `sign_es256`: there is no signature, because the secret is 0 or not below n. The definition also gives none if 8 candidates for the nonce in a row are refused, which nobody has seen. `sign_ed25519`: the public key has small order |
| `Signature` | Only `sign_ed25519`: its check of its own signature failed. That this never happens for a right computer is not proved here. `sign_es256` never gives this reason |

With every refusal `out` is unchanged.

## What makes a token right

`specs.Accepted` is a record, and each line of it can be read on its own. In words:

- **Tags.** The token is a COSE_Sign1 message in the tag 18, or that in the CWT tag 61, or the message without a tag. Behind
  the tag 61 the tag 18 has to follow, as section 6 demands. Every other tag is refused, and so is a tag too many.
- **Signature and header.** `specs.Signed` of `stack_cose` holds, with the payload in the message and without external data. The
  protected header names the algorithm of the function that you call: -8 or -19 for Ed25519, -7 or -9 for ES256. The function
  decides, never the token. `crit` may list only the labels 1 and 2.
- **No claims in a header.** See the table below.
- **Payload.** A map in deterministic CBOR. So no key is there twice, except for floating-point keys: RFC 8949
  section 5.6.1 calls 0.0 and -0.0 equal, and two NaNs that differ only in the sign, and this library does not. None of the
  claims 1 to 7 can be there twice.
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
| `typ` (label 16, [RFC 9596](https://www.rfc-editor.org/rfc/rfc9596)) | Not checked. If the key signs anything else than this one kind of token, compare `claims.protected.get_int(16)` with the type that you expect, and refuse the token if it is another one or missing. It is a number or a text. A `typ` in the unprotected header is not allowed by section 2. It is not signed, and you are not told about it. Better still, use a key for one purpose only |
| A key id | Not used. Take it from `stack_cose::read` if you need it, and only look it up in your own list. For a token with the tag 61, pass what is inside of it |
| A token in a token | Refused as `Payload`, because the payload is no map |
| `iat` | Its type is checked, and it is returned. It is not compared with the time |
| Texts that should be URIs | Not checked for that |
| COSE_Mac0, COSE_Encrypt0, COSE_Sign and the others | Not here. With their tags they are refused as `Cose(Tag)`. Without a tag a COSE_Mac0 looks like a COSE_Sign1, and the algorithm in its header refuses it |
| Making tokens | Here, with the seven claims and nothing else. For a key id, a `typ`, a list of audiences, the tag 61 or a claim of your own, write the map with `stack_cbor` and sign it with `stack_cose` |
| A token without `exp` | Can be made, because the RFC leaves every claim to the caller. `Policy::new` refuses it |
| The numbers -8 and -7 in new tokens | [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864) has deprecated them, and says that new deployments SHOULD use -19 and -9. These signers write the older ones, which are those of the examples in RFC 8392. For the new ones, write the map with `stack_cbor` and sign it with `stack_cose`. The checks here accept both |

## Only deterministic CBOR

The token, its protected header and the payload have to be in the form of RFC 8949 section 4.2.1. Refused are:

- a map whose keys are not in order, also one inside of a claim that nobody knows. **This is the likely one**: an issuer that
  writes the claims in the order of its program, for example `exp` before `iss`, cannot be used. The order is that of the
  encoded bytes, so -1 comes after 7, and texts come after all integers.
- a number or length with a longer head than it needs, such as a date in 8 bytes that fits in 4
- a floating-point number that fits in fewer bytes, such as 1.5 in 8 bytes, also in a claim that nobody knows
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
| `Claim` | One of the seven claims has the wrong type |
| `NoExpiry` | `exp` is missing, and the policy requires it |
| `Expired` | `now` is not before `exp` and the leeway |
| `TooEarly` | `now` and the leeway are before `nbf` |
| `Issuer` | `iss` is missing or another one |
| `Audience` | `aud` does not name the audience, or is missing, or is there and the policy has none |

Every refusal other than `Cose` means that the signature is right. That is part of the contract. So the answer to a token
without a right signature says nothing about your policy. If several things are wrong, the contract says that the reason
given is true, and not that it is the first one. Tell the sender only that the token was refused:
another reason than `Cose` is an answer about your policy or your clock.

The lemma `accepted-because` proves that no reason can hold for a right token with a buffer that is long enough. So a token is
never both right and refused.

Afterwards `work` is unchanged, or it starts with the text that the signature has to be for, also if the token was refused. That
text has the claims in it. The clause `left` says so. If the claims are secret, clear it.

## For a proof that uses this library

- `Lemmas.Rules`: `accepted-same` says that a token has one protected header, one payload and one set of claims, and
  `accepted-because` is above.
- `Lemmas.Borders` has each rule on its own. `exp-rule`, `nbf-rule`, `iss-rule`, `aud-rule` and the others say what an accepted
  token has under the keys 1 to 7, with the keys written as numbers. The others are about single values: the second of `exp`,
  tagged, negative and floating-point dates, lists of audiences, and tags.
- `Lemmas.Examples`: `token-right` says that the token of appendix A.3 is right from `nbf` until the second before `exp`, by the
  definitions alone, if its signature is right. `tagged-right` is the same with the tag 61, and `token-expired` is about the
  second of `exp`. The checker does not compute the signature. The compiled tests do.
- `Lemmas.Closing` has the definitions once more, in both directions and with the numbers of the RFCs. `accepted-whole` and
  `typed-seven` say what every accepted token is like, and `enough-accepted` says that nothing else is asked for. `for-only` says
  that an audience is that text or a list with it, and that there is no wildcard. `ed25519-is` and `es256-is` say that the key is
  the caller's. `said-each`, `refused-each` and `left-each` are about the claims that you get, the reasons and the buffer.
- `Lemmas.Making`: `payload-map` and `payload-says` say that the payload of a new token is a right map and says what the caller
  gave, and nothing of a claim that was not given. `accepted-suits` is above. `rfc-payload` says that the claims of appendix A.1
  give exactly the bytes of that appendix, and `rfc-suits` that they suit the policy of the example from `nbf` until the second
  before `exp`.
- `Lemmas.Made` has the same for new tokens as `Lemmas.Closing` has for the checks: `payload-spelled` gives every byte of the
  payload, with the keys as numbers, `ed25519-spelled` and `es256-spelled` every byte of the token, `saying-each` what comes back,
  `token-size` and `work-size` the lengths, and others each reason and what is left in `work`.
- `there_and_back` and `there_and_back_es256` in the [tests](tests/src/main.rt) make a token and check it. They prove from the
  contracts that what suits is accepted, and that the claims come back as they were.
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

For the signers, the model makes the same token byte by byte, and the same bytes in `work`. With the claims and the private key of
the RFC the payload is that of A.3. The whole token is not: the one in the RFC has a key id, and its nonce is another one. Our own
cases have each claim alone and left out, texts of 0, 23, 24, 255, 256, 65535 and 65536 bytes, dates at each length of a CBOR number
up to 2^64 - 1, secrets at the borders of the range, and 40 random sets of claims. Except for the long texts, each is made with long
buffers and with exact ones, is refused with one byte less in either of them, and is then checked with `verify_*`.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //cwt/tests:cwt_vectors
bash cwt/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group with one that fails. The
[negative control](tests/wrong/src/lib.rt) lets an expired token in. The prover has to refuse it, at the clause `accepted` and
nowhere else.

No independent review.
