# stack_httpsig

Checks and makes HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) with Ed25519. A server can
check that a request comes from a bot or an agent whose key it knows, and an agent can sign its requests. The IETF drafts
on [Web Bot Auth](https://datatracker.ietf.org/wg/webbotauth/documents/) use such signatures.

Each public function is proved against a [definition](specs/Defs.antt), for every input. None has a `requires`. Nothing
allocates and nothing can panic. Signatures come from [`stack_ed25519`](../ed25519), and [`stack_base64`](../base64)
reads and writes them.

**Read this before use.**

- **The library is not audited. Do not protect real secrets with it.**
- **The proofs cover the output, not timing or other side channels.**
- **A right signature says nothing about what it does not cover.** Mark what you need as `required`, and look at
  `covered` for the rest.
- **It does not read HTTP.** You take the components from the message. If you take a wrong value, the proofs do not help.
- **It does not stop replays.** Cover enough of the request, keep `max_age` small, and remember nonces.
- **No theorem here is about forgery by someone without the key.** That Ed25519 resists this is an assumption.

## Use

```rattle
use stack_httpsig::{Component, Parameters, read, sign, verify};

let components = [
    Component { identifier: b"\"@authority\"", value: b"example.com", required: true },
    Component { identifier: b"\"@method\"", value: b"GET", required: true },
    Component { identifier: b"\"signature-agent\";key=\"sig1\"", value: b"\"https://bot.example\"", required: false },
];

// A server. First find the key: nothing is checked yet.
let Ok(claimed) = read(b"sig1", signature_input) else { return false; };
// ... look up `claimed.keyid` among the keys that you trust ...
let mut work = [0u8; 1024];
let mut covered = [false; 3];
let Ok(said) = verify(&key, b"sig1", signature_input, signature, &components, now, 300, 5, &mut work, &mut covered)
    else { return false; };
// Now compare `said.tag`, and use component 2 only if `covered[2]` is true.

// An agent.
let parameters = Parameters { created: now, expires: Some(now + 60), nonce: Some(nonce), keyid: Some(keyid),
    tag: Some(b"web-bot-auth") };
let Ok((n, m)) = sign(&seed, b"sig1", &components, &parameters, &mut work, &mut input_out, &mut signature_out)
    else { return false; };
```

| Function | Contract |
|---|---|
| `verify(key, label, signature_input, signature, components, now, max_age, tolerance, work, covered) -> Result<Parameters, Refusal>` | `Ok(parameters)` only if `specs.Right` holds for them, and then `covered` says for each component whether the signature covers it. If `specs.Right` holds and the buffers are long enough, the result is `Ok`. `Err(why)` only if `specs.Because why` holds, and then `covered` has only `false` |
| `sign(seed, label, components, parameters, work, signature_input, signature) -> Result<(usize, usize), Refusal>` | `Ok((n, m))` only if the buffers start with the two texts of `specs.input_text` and `specs.signed_text`, which have these lengths, and `specs.Made` holds: the headers are right for the public key of the seed, say these parameters, and cover every component. `Err(why)` only if `specs.BecauseSign why` holds, and then `signature` has only zeros |
| `read(label, signature_input) -> Result<Parameters, Refusal>` | `Ok` exactly if `specs.InputRight` holds and there is a `created`. The parameters are those of the header. **No signature was checked** |
| `label_at(signature_input, place) -> Option<&[u8]>` | The label at this place, counted from 0, or `None` if there are fewer |

`MAX_TIME` is 999999999999999, the largest integer of a structured field. The clause `limits` states it. If several things
are wrong, the contract says that the reason given is true, and not that it is the first one.

`sign` can answer `Signature`, which means that the headers that it made do not pass its own check. No test
has met this. We have not proved that it cannot happen, because that needs the group law of the curve.

## The signature base

The main risk is a value that looks like another line of the text that is signed. So:

- **A value may have only the bytes 32 to 126 and the tab.** A line feed, a carriage return, a zero byte, or a byte from
  127 on is refused, as `Components`.
- An identifier has to have the form of a field name or of a derived component, in quotes.
  `"@signature-params"` is refused as a component.
- `Signature-Input` may have only the bytes 32 to 126, and no backslash.

`message-once` in [`Lemmas.Forgery`](lemmas/Forgery.antt) proves what this is for. If two messages that pass these checks have
the same signature base, then they have the same covered components, the same parameters, and the same value for each
covered component.

## What makes a signature right

Where the RFC leaves something open, this library takes the strict reading. These are the choices.

**Components.** You give triples: the identifier as it stands in the header, with its quotes; the value; and whether it is
required.

- The signature has to cover every required component, and may cover others that you gave a value for.
- If it covers one that you gave no value for, the result is `Unknown`. Nothing can be checked then.
- A component that is covered twice is `Repeated`. One that is twice in your list is `Components`.
- An identifier has at most one parameter: `;sf`, `;bs`, `;tr`, `;req`, `;key="..."` or `;name="..."`. So two identifiers are the
  same component exactly if they are the same text. With two parameters, as in `"x";req;key="a"`, you get `Components`.
- A signature that covers nothing is refused. The RFC allows it.

**Parameters.**

- `created` has to be there. Without it the result is `Created`.
- `created <= now + tolerance` and `now <= created + max_age + tolerance`. Both edges are in, and nothing can overflow.
- `expires` may be missing. Then only `max_age` limits the signature, and `expires` is `None` in the result, so you can
  refuse it. If it is there, `now <= expires + tolerance`.
- `alg` may be missing, since the key says what it is for. Anything but `ed25519` is refused.
- `nonce`, `keyid` and `tag` may be missing. You get them as they are, and **you have to compare them**.
- Another parameter, or one that is there twice, is `Parameter`.

**The headers.**

- The label has to be there exactly once in each header. If a message has several headers of one name, join their values
  with a comma and a space.
- The member of `Signature-Input` has to be written exactly as RFC 8941 writes it: one space between two items, no space
  around a semicolon, no zero in front of a number. Then its text is the text that was signed. A space in front of the
  comma after it is refused.
- Strings with a backslash are refused, also in other members of the header.
- Other members are not read. RFC 8941 would ignore the whole header if one of them has the wrong form.
- The member of `Signature` is 88 characters of Base64 between two colons, with padding and nothing after it.

**The key.** Keys of small order are refused, since anyone can sign for them. RFC 8032 does not ask for that. The equation is
the one with the factor 8, as in `stack_ed25519`.

## Buffers

- `work` holds the signature base. For each covered component it needs the lengths of the identifier and of the value, and
  3 bytes. Then 22 bytes, and the length of the member without its label and equals sign.
- `covered` has one place for each component.
- For `sign`, `signature` needs 91 bytes more than the label has.

If one is too short, you get `Room`. The contracts say that `work`, and for `sign` also `signature_input`, have at most the
front of the text that belongs there, and are otherwise unchanged. So nothing of the seed is in them. The values of
your components are in `work`.

## What `sign` writes

`created`, `expires`, `nonce`, `keyid` and `tag`, in this order, without `alg`. It covers every component of the list, whatever
`required` says. An empty list, a time above `MAX_TIME`, an `expires` before `created`, and a string that would need an
escape are refused.

By construction, no branch or index in this library depends on the seed. Only `stack_ed25519` uses it, and a
[timing test](https://github.com/rattle-stack/core/tree/main/timing) covers its signing. That test cannot cover `sign`
here: it checks its own signature, and how long that takes depends on the signature, which is public. No contract states
any of this. Nothing is erased from memory.

## What is left to you

- The values of the components, by section 2 of the RFC: names in small letters, no white space at the ends of a field,
  fields that occur twice joined. This library does not see a space too many, but then the signature does not fit.
- The body. A signature covers it only through a field such as `content-digest`, and you have to compare that digest.
- Which keys you trust, and which label to check. The RFC says that a label means nothing. Use `label_at` to go through them.
- Remembering nonces, for at least `max_age` and twice the tolerance.
- For Web Bot Auth: the drafts also ask for `expires`, a `keyid` that is the thumbprint of the key, and the tag
  `web-bot-auth`. They name the components that have to be covered, and say how to find a key. None of that is here.

## For a proof that uses this library

- `Lemmas.Forgery` has `message-once`, described above.
- `Lemmas.Signing` has `right-faultless`: no reason for a refusal fits a right signature. And `signed-says`: a member says only
  one set of parameters.
- `Lemmas.Examples` evaluates the definitions on the RFC's example. They give the published signature base and the published
  header.
- `admits` in the [tests](tests/src/main.rt) is a small program that proves, from the contracts, that a request that it lets
  in was signed with this key, covers what is required, and is at most 65 seconds old.

## Check the examples

From the Core root, run `python3 -B httpsig/tests/reference.py`. It needs no Rattle compiler. It checks the [generated
cases](tests/src/cases.rt) against a model with its own Ed25519. Three signatures are published ones, and
[VECTORS.txt](tests/VECTORS.txt) has their sources. The first is the RFC's example, appendix B.2.6, which `sign` gives byte
for byte. The other cases are our own: every refusal, values that would forge a line, both edges of each time, and headers
with one altered byte. The key is public, so never use it for anything else.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //httpsig/tests:httpsig_vectors
bash httpsig/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The
[negative control](tests/wrong/src/lib.rt) says that a component is signed because the signature is right, without looking at
`covered`. The prover has to refuse it, at the clause `covered` and nowhere else.

No independent review.
