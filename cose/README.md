# stack_cose

Checks and makes signed messages in the form COSE_Sign1, as [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052) defines
it. CBOR Web Tokens (CWT) are often in this form, and [`stack_cwt`](../cwt) checks them.

The algorithms are EdDSA with Ed25519, and ES256, which is ECDSA on P-256 with SHA-256
([RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)). Both can also be checked and made under the newer names Ed25519 and
ESP256 of [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864). ES256 signatures are made by [`stack_p256sign`](../p256sign).

Each public function is proved against a [definition](specs/Defs.antt) that quotes the RFC, for every input. Nothing
allocates and nothing can panic. CBOR comes from [`stack_cbor`](../cbor).

**Read this before use.**

- **Only deterministic CBOR.** The whole message has to be in the form that [`stack_cbor`](../cbor) reads. RFC 9052 does
  not ask senders for that, so some right messages from other programs are refused. See [below](#only-deterministic-cbor).
- **Nobody signs the unprotected header.** Anyone on the way can change it. `verify_*` therefore gives back only the
  protected header and the payload. `read` shows the other header, for example to find the key that the message names,
  and nothing that `read` gives is checked.
- **The payload is not interpreted.** Nothing here checks when a token expires, whom it is for or who issued it, or
  that the payload is CBOR.
- **The bytes of a message do not identify it.** Anyone can change the unprotected header, and the signature is still right,
  also with Ed25519. Nothing here stops a message that is sent twice. If that matters, put a number or an id into the
  payload or into `protected`, and remember that. A hash of the message is not enough.
- **One key, one use.** If a key also signs bytes that somebody else chooses, for example in a login, they can choose the
  text that a message needs, and then the signature is right here. RFC 9864 also says that a key MUST be used with a
  single algorithm, unless more is proven secure.
- **Check each ES256 message before it goes out**, with `verify_es256` and the public key that you stored when you made
  the secret. If the computer makes a mistake while it signs, a wrong signature can give the secret away. `sign_es256`
  does not do this check for you, and the proofs assume a computer without mistakes.
- **Check the key before you pass it.** The functions take only its bytes. For a COSE_Key, RFC 9053 says what `kty` and `crv`
  have to be, and that `alg` and `key_ops`, if they are there, have to match. So compare the key's `alg` with
  `it.protected.get_int(1)`.
- **`Ok` says that the key fits, and not who sent the message.** Take the name of the sender from your own list of keys. A
  `kid` is a hint. More than one key may have it, so set a limit to how many you try.
- **Limit the size of what you read.** Nothing here does, and the time grows with it. See [below](#what-it-costs).
- **The proofs cover the output, not timing or other side channels.** See [below](#timing).
- **The library is not audited.** Do not protect real secrets with it.
- **No theorem here is about security.** That Ed25519 and ECDSA are hard to forge is an assumption. Nothing erases
  seeds from memory.

## Use

```rattle
use stack_cose::{Context, ED25519, Form, Place, sign_ed25519, verify_ed25519};

// Use another text for each kind of message, so that one cannot be taken for the other.
let context = Context { form: Form::Tagged, external: b"example.org/v1/order", understood: &[] };
let mut work = [0u8; 512];
let mut out = [0u8; 512];

let Ok(size) = sign_ed25519(&seed, &ED25519, Some(b"key-1"), b"hello", Place::Inside, context, &mut work, &mut out)
else { return false; };
let message = out.split_at(size).0;

let Ok(it) = verify_ed25519(&public_key, message, None, context, &mut work) else { return false; };
// it.payload and it.protected were signed.
```

`Context` is what both sides have to agree on and what is not in the message:

| Field | Meaning |
|---|---|
| `form` | `Tagged` if the message has to stand in the CBOR tag 18, and `Untagged` if it must have no tag |
| `external` | The `external_aad` of section 4.3: bytes that are signed and not sent. Empty if there are none. If you put more than one thing into it, write the length of each, or "ab" and "c" give the same bytes as "a" and "bc" |
| `understood` | The header parameters that your program processes itself, as `Label::Int(7)` or `Label::Text("exp")`. A message may name them in `crit` |

| Function | Contract |
|---|---|
| `verify_ed25519(key: &[u8; 32], message, detached, context, work) -> Result<Verified, Refusal>` | `Ok` only if `specs.Signed` holds for the message, the protected header and the payload that come back. Every message for which it holds is accepted if `work` is long enough. `Err` gives a reason that is true |
| `verify_es256(key: &[u8; 64], message, detached, context, work) -> Result<Verified, Refusal>` | The same for ES256. The key is x and then y, each in 32 bytes, the highest first |
| `read(message, form) -> Result<Unverified, Refusal>` | The two headers, the payload if it is there, and the signature. `Ok` only for a well-formed message (`specs.WellFormed`), and `Err` with a true reason. The signature is not checked |
| `sign_ed25519(seed, protected, kid, payload, place, context, work, out) -> Result<usize, Refusal>` | `out` starts with the message that the RFC describes, with the signature of RFC 8032. The result is its length, and the rest of `out` is unchanged. `specs.Signed` holds for the message and the public key of the seed. With `Err`, all of `out` is unchanged |
| `sign_es256(secret, protected, kid, payload, place, context, work, out) -> Result<usize, Refusal>` | The same for ES256: `out` starts with `specs.signed_message_es256`, whose signature is that of FIPS 186-5 with the nonce of RFC 6979. `specs.Signed` holds for the message and the public key of the secret, without a condition. With `Err`, `specs.BecauseSignEs256` holds for the reason, and all of `out` is unchanged |
| `work_len(protected, external, payload) -> Option<usize>` | The length of `work`. None if it does not fit a `usize` |
| `message_len(form, protected, kid, payload) -> Option<usize>` | The length of `out`, from the lengths of the parts |

None of them has a `requires`.

`detached` is `None` if the payload has to be in the message. Otherwise it is the payload, and the message has to have nil
in its place. `protected` for `sign_ed25519` is a map in deterministic CBOR that names EdDSA or Ed25519.
`EDDSA` and `ED25519` are the smallest ones. For `sign_es256` it names ES256 or ESP256, and the smallest ones are `ES256` and
`ESP256`. With `stack_cbor` you can write others.

**The secret for `sign_es256`** is a number from 1 to n - 1 in 32 bytes, the highest first. The nonce comes from the secret
and the text, so no random numbers are needed, and the same arguments give the same message. Use a secret here only if the
receiver asks for ES256. If you can choose, Ed25519 is simpler. People who try it out or build on the proofs
should use it, and nobody who has something real to protect, because it is not audited.

**Which number?** Sign with `&ED25519`, which is -19, if the receiver knows it. RFC 9864 recommends it and deprecates -8.
Otherwise use `&EDDSA`. In the same way, `&ESP256` is -9 and `&ES256` is the older -7. To see which one a message has, look label 1 up in the header that was signed:
`it.protected.get_int(1)` gives the value, and its `as_i64()` is `Some(-8)` or `Some(-19)`, or for ES256 `Some(-7)` or
`Some(-9)`.

**Buffers.** For a check, `work_len(message.len(), external.len(), n)` is always enough, where `n` is the length of the
detached payload or 0. Afterwards `work` starts with the text that the signature has to be for, or is unchanged, and the
contract `left` says so. If the payload or the external data is secret, clear `work`. Nothing of the seed is left in it.

**Reasons.** Checks run in this order, and the first that fails gives the reason. Proved is that the reason is true, and not
that it is the first one:

| `Refusal` | What is proved about the message |
|---|---|
| `Cbor` | It is no item in deterministic CBOR with at most 128 levels |
| `Tag` | It does not have the tag 18 and has to, or it has a tag and must not |
| `Structure` | It is not an array of a byte string, a map, a byte string or nil, and a byte string |
| `Header` | The protected header is no map in deterministic CBOR |
| `Parameter` | A label is neither an integer nor a text, or a parameter has a value of the wrong type, or there are an IV and a Partial IV |
| `Twice` | A label is in both headers |
| `Algorithm` | The protected header names neither of the two numbers of the function: -8 and -19 for `verify_ed25519` and `sign_ed25519`, -7 and -9 for `verify_es256` and `sign_es256` |
| `Critical` | `crit` is in the unprotected header, is no list, is empty or has more than 64 labels, or lists a label that is not in the protected header or that nobody understands |
| `Payload` | The payload is in the message and the caller gave one too, or it is in neither |
| `Room` | `work` is too short, or `out` when signing |
| `Key` | The Ed25519 key has [small order](../ed25519/README.md#what-verify-accepts). From `sign_es256`: there is no signature, because the secret is 0 or not below n. The definition also gives none if 8 candidates for the nonce in a row are refused, which nobody has seen |
| `Signature` | The signature does not have 64 bytes, or it is wrong for this key and text |

The lemma `signed-because` proves that none of these reasons can hold for a right message with a buffer that is long
enough. So a message is never both right and refused. For `sign_es256`, `made-because` in `Lemmas.Signing` proves the same: with a header
that may be signed, enough room and a signature, no reason can hold. `signer-says` and `signer-says-header` in `Lemmas.Closing` say
what each reason means there, and that `Signature`, `Payload`, `Cbor`, `Tag` and `Structure` never come.

## Decisions

| Question | Decision and reason |
|---|---|
| Who chooses the algorithm? | You do, with the function. The protected header has to name it: -8 or -19 for Ed25519, and -7 or -9 for P-256. If the message could choose, an attacker could. An algorithm that stands only in the unprotected header is refused, because nobody signed it. Section 3.1 wants it authenticated, by the protected header or by the external data. This library takes only the first way. One right official example, `sign-pass-01`, is refused for this |
| Two numbers for each function | RFC 9864 deprecates -8 and -7, which leave the curve open, in favour of -19 (Ed25519) and -9 (ESP256). With the key of the function, the old and the new number mean the same signature, so the message chooses nothing that matters. The number is signed too. Nothing else is accepted, such as -51 (ESP384), -52 (ESP512) or -53 (Ed448) |
| Parameters in the unprotected header | They have to be well-formed, and they have no effect. `verify_*` does not return them |
| `crit` | Labels 1 and 2 are processed here. Any other label has to be in `understood`. Section 3.1 calls it a fatal error if a listed label is not in the protected header. The same goes for a label that nobody processes. Senders SHOULD leave out 0 to 7. If one of 3 to 7 is listed all the same, it has to be in `understood` too, because this library does nothing with it. The list may have at most 64 labels. The RFC names no limit, and [the cost](#what-it-costs) is the reason for this one |
| `understood` | It is your promise that your program looks at the parameter. The library cannot check that. A parameter that is not in `crit` may be unknown, so look for those that matter to you in `it.protected`, and decide what it means if one is missing. A message with an expiry only in the unprotected header is right here, and anyone can put it there or take it away |
| A label in both headers | Refused. The RFC says that a label that appears more than once makes the message malformed, and SHOULD for this check |
| A label twice in one header | Refused by the CBOR reader, as `Cbor` or `Header` |
| Labels that are neither integers nor texts | Refused. Section 1.5 lets an application fail or ignore them |
| The type of a value | Checked for alg, content type, kid, IV and Partial IV. For the content type the grammar in the RFC says `int` and its table says `uint`. We take the table, which IANA has too. The text of a content type is not checked |
| Tag 18 | You say whether it has to be there. Section 2 leaves the choice to the protocol, and a message that passes as both is a source of confusion. Any other tag around it is refused, also the CWT tag 61 |
| Detached payload | You say so by giving it. A message with a payload and a second one from the caller is refused, because it would be unclear which one was checked |
| An empty protected header | `h''` and `h'a0'` are both read, as section 3 demands. Neither names an algorithm, so `verify_*` refuses both |
| Ed25519 keys of small order | Refused, for checking and signing. Anyone can sign for such a key. RFC 8032 does not refuse it |
| ES256 with a key that is no point on the curve | Every signature is wrong, so the reason is `Signature` |
| (r, n - s) in place of (r, s) | Accepted, as ECDSA says. Anyone can compute it |
| More than one key for an ES256 message | For each message anyone can compute a second public key for which it is right too, without knowing a secret for that key. If people can register keys with you, ask for a signature with the key first, or sign the public key itself as a part of `external` or `protected` |
| `typ` (label 16, [RFC 9596](https://www.rfc-editor.org/rfc/rfc9596)) | Not checked. It says what kind of message this is, and it MUST NOT be in an unprotected header. Look for it in `it.protected` |
| CWT claims (label 15, [RFC 9597](https://www.rfc-editor.org/rfc/rfc9597)) | Not checked. If a claim is in the payload too, you have to check that the two are identical, unless your application has other rules for it |
| `cose-type` | An untagged message of the media type `application/cose` needs this parameter (section 2). Your program has to look at it |
| Countersignatures (labels 7, 9, 11 and 12) | Not checked. They are parameters like any other. Section 3.1 wants new implementations to understand label 7, and this one does not |
| COSE_Sign, encryption and MACs | Not here |
| What the signers write outside of the protected header | Nothing, or the key id. Put all else into `protected`, where it is signed |

`sign_ed25519` checks its own public key and message before it writes `out`. That a signature of RFC 8032 always passes
needs the mathematics of the curve, which is not proved here. `Key` or `Signature` from it would mean that the computer
made a mistake. For P-256 that mathematics is proved, in [`stack_p256sign`](../p256sign), so `sign_es256` has no such check
and never gives `Signature`. Check its messages yourself, as above.

## Only deterministic CBOR

RFC 9052 asks for deterministic CBOR only in the text that is signed (section 9). This library asks for it in the
message and in the protected header too, because that is what `stack_cbor` reads. Refused are: a longer head than needed,
an array, map or string of indefinite length, and maps whose keys are not in order, also those inside a header value. The
payload and the detached payload are only bytes here, so their content may have any form.

How often does that matter? We counted in the official examples. Of the 21 COSE_Sign1 messages, 18 are deterministic. The
other 3 have a countersignature, and the keys in their unprotected header are out of order. Of the 285 other messages
there, such as COSE_Sign and COSE_Encrypt, 125 are not, most of them for the order of keys as well. So small headers are
usually fine, and the risk is a sender that writes two or more header parameters in the order of its program. Look at
messages from your sender. They fail with `Cbor` or `Header`, not with a wrong result.

There is no way around it for the protected header: a sender signs its bytes, so you cannot put them in order yourself.
The unprotected header and the outer array can be written again without touching the signature.

## What it costs

A check reads the message once for its form, walks through the headers a few times and then checks one signature. All
this happens for messages that nobody has checked yet, so the walk through both headers for a label that is in both
takes one pass. A message of 64 KB with 8,000 labels in each header took 4 ms to read on one machine.

Each label in `crit` is looked up in the protected header. So that a large message cannot list one label again and again,
`crit` may have at most 64 labels. Each of them is also compared with your list `understood`.

The slowest messages that we found name one understood label 64 times in `crit`, behind values with many levels. Without
proofs in the build and on a busy machine, 64 KB took up to 40 ms and 1 MB up to 0.4 s, and nobody needs a key to send one.
With an empty `understood` it was about 5 ms and 41 ms. These are measurements and not a bound.

The CBOR reader uses about 6 KB of stack.

## Timing

Checking has only public inputs, and it branches on them. In signing, no branch or index of this library depends on the
seed. At its end `sign_ed25519` checks its own message with the public key, and that check branches on the public key and the
signature. They are public, but they change with the seed. In `sign_es256` the only branch of this library on the secret is
whether there is a signature. Read the [notes on timing](../p256sign/README.md) of the signer too. No theorem says any of this.
The [timing test](../timing/es256sign/) runs the compiled `sign_es256` with six secrets and compares the steps.

We ran a compiled program that signs with `sign_ed25519`, with six seeds, and compared each instruction and memory address, except inside of
those two calls (`has_small_order` and `verify`). They were the same. A control with a branch on the seed was caught. That
covers one build and the lengths that ran. `sign_es256` was not in it.

## For a proof that uses this library

- `Lemmas.Messages`: `signed-same` says that a message has one payload and one protected header. `signed-because` says that
  no reason holds for a right message. `named-header` says that a header which names an algorithm is not empty, so the
  rule for empty headers in section 4.4 never matters.
- `Lemmas.Writing`: `input-length`, `made-length` and `enough`, which is about `work_len`.
- `Lemmas.Making`: `made-shape` says that what the signer writes has the shape of a message.
- `Lemmas.Signing`: `made-right` says that what `sign_es256` writes is right for the public key of its secret, and `right-for`
  says it for a key that you already have. `no-message`, `message-for-each` and `made-because` say when there is a message.
  `round_trip_es256` in the [tests](tests/src/main.rt) proves that `verify_es256` takes each message of `sign_es256`.
- `Lemmas.Borders`: what `crit` may list, where the payload may come from, and the types of labels and values. 13 changes to
  the definition passed everything else, and each of them fails here.
- `Lemmas.Examples`: the definitions on official texts, and on texts that they have to refuse. The checker does not compute
  a signature there. The tests do.

## Check the examples

From the Core root, run `python3 -B cose/tests/reference.py`. It needs no Rattle compiler. It has a model of its own for
the rules of RFC 9052. For CBOR, Ed25519 and P-256 it uses the models in the tests of those libraries. It makes the
[cases](tests/src/cases.rt) and compares `Lemmas.Examples` with the official texts. What `sign_es256` has to write comes from
the model of `stack_p256sign`. The official ES256 examples have random nonces, so they are only for checking.

There are 21 [official examples](tests/examples.json), and 16 of them use our algorithms. 6 of these pass. 6 have to fail
and do. 4 are right and are refused: `sign-pass-01`, and the 3 that are not deterministic, which pass once the keys in their
unprotected header are in order. [VECTORS.txt](tests/VECTORS.txt) says where they come from. Our own cases cover
every reason, changed bytes, and headers, tags, payloads, keys and signatures that are wrong in one way each.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //cose/tests:cose_vectors
bash cose/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first group that fails. The first negative
control takes the algorithm from the unprotected header if the protected one has none. The prover has to refuse it, at
the clause `named` and nowhere else. The [second](tests/wrong_external/src/lib.rt) leaves the external data out of the signature,
and is refused at the clause `made`.

No independent review.
