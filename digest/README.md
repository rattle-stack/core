# stack_digest

Checks and writes the HTTP fields `Content-Digest` and `Repr-Digest` ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530))
with SHA-256 and SHA-512. An [HTTP message signature](../httpsig) covers the body of a message only through such a field.

Each public function is proved against a [definition](specs/Defs.antt), for every input. None has a `requires`. Nothing
allocates and nothing can panic. The hashes come from [`stack_sha256`](../sha256) and [`stack_sha512`](../sha512), and
[`stack_base64`](../base64) reads and writes the digests.

**Read this before use.**

- **The library is not audited.**
- **A digest alone proves nothing about the sender.** Whoever changes the body can change the field too. Against an
  attacker you need a signature that covers the field, and then compare the same field with the body.
- **It does not read HTTP.** You give it the value of the field and the bytes of the body. If you take the wrong ones, the
  proofs do not help.
- **No theorem here says that two bodies cannot have the same digest.** That SHA-256 and SHA-512 resist this is an
  assumption.

## Use

```rattle
use stack_digest::{Algorithms, Checker, check, write};

// A server that has the whole body.
if check(content_digest, body).is_err() { return false; }

// One that gets it in pieces. Use no part of the body before `finish` says Ok.
let Ok(mut checker) = Checker::new(content_digest) else { return false; };
checker.update(first);
checker.update(second);
if checker.finish().is_err() { return false; }

// A client. 154 bytes are enough for both digests.
let mut out = [0u8; 154];
let Some(n) = write(body, Algorithms::OnlySha256, &mut out) else { return false; };
// The value of the field is the first n bytes of `out`.
```

| Function | Contract |
|---|---|
| `check(header, body) -> Result<Digests, Refusal>` | `Ok(digests)` exactly if `specs.Fits` holds: every member has the right form, there is a `sha-256` or a `sha-512`, none of them twice, and each that is there is the digest of the body. The digests are those of the field. `Err(why)` only if `specs.Because why` holds |
| `Checker::new(header)`, `update(bytes)`, `finish()` | The same for a body in pieces of any size. `new` refuses a bad field before the body is there, and `finish` can only say `Mismatch`. The contract of `finish` holds for fewer than 2^125 bytes |
| `read(header) -> Result<Digests, Refusal>` | `Ok` exactly if `specs.Readable` holds, which is all that can be seen without the body. **Nothing was compared** |
| `write(body, algorithms, out) -> Option<usize>` | `Some(n)` only if `out` starts with the `n` bytes of `specs.header_text` and is otherwise unchanged. `None` only if `out` is shorter than that text, and then it is unchanged. The clause `right` says that the text fits the body |

`LONGEST` is 154, the length of the field with both digests. One with SHA-256 has 54 bytes, and one with SHA-512 has 98. The
clause `limits` states the 154, and that no field is longer. If several things are wrong, the contract says that the reason
given is true, and not that it is the first one.

## Which digests count

- **Only `sha-256` and `sha-512`.** They are the two with the status "Active" in the registry of RFC 9530, section 7.2.
- **`md5`, `sha`, `unixsum`, `unixcksum`, `adler` and `crc32c` are never enough**, and neither is a name that is not in the
  registry. They have no effect, also if their digest is wrong. If there is nothing else, the result is `Missing`.
- **If both are there, both have to fit.** One wrong digest is a `Mismatch`. To ignore it would leave "the possibility of a
  downgrade attack" (section 6.7). The RFC lets a recipient ignore digests.
- **A `sha-256` or a `sha-512` that is there twice is `Repeated`**, also if the two are equal. RFC 8941 would take the last one,
  and another program may take the first. An unknown name may occur twice.
- A `sha-256` that has not 32 bytes, or a `sha-512` that has not 64, is `Size`.
- An empty field, or one with only spaces, is `Missing`.
- If you accept only SHA-512, look whether `sha512` in the result is `Some`.

## The form

The field is a dictionary of RFC 8941 whose values are byte sequences: `sha-256=:...:, sha-512=:...:`. **Every member is
read, and one with a wrong form spoils the field**, whatever its name is. Then the result is `Malformed`. So a field that
this library reads has the same members for every reader that follows RFC 8941. In these points it is stricter than that RFC:

- A value that is no byte sequence is refused, also for an unknown name, and so is a parameter such as `;q=1`.
- The Base64 needs its padding, and unused bits have to be zero.
- Spaces may stand before a member. A tab, or a space before a comma or at the end, is refused.

RFC 8941 itself refuses a comma at the end and names with capitals.

These definitions are our own small ones, and not those of `stack_httpsig`. That library splits at commas outside
of quotes, since its members can have strings. Here no member with a quote is right, so a plain split says the same, and
nobody who wants a hash needs the signature code.

## Cost

The field is judged before anything is hashed, in time linear in its length. In our test, the slowest field of 64 KB
took 0.3 milliseconds. Only the hashes that the field names are computed, so a field with both costs two.

The comparison can stop at the first byte that differs. Nothing in it is secret. No contract states anything about time.

## What is left to you

- **Take the same value for the signature and for `check`.** If a message has more than one header of the name, join their
  values with a comma and a space.
- The right bytes. For `Content-Digest` they are the content as it came, without the chunks of a transfer coding and before
  a `Content-Encoding` is undone. For `Repr-Digest` they are the whole selected representation, which is not the content if
  the response is partial or answers `HEAD`.
- **`Content-Type` and `Content-Encoding`.** A digest covers the bytes and not what they mean. Someone who changes one of these
  two fields leaves the body right, and your program reads it in another way. Let the signature cover `content-type`, and
  `content-encoding` if the request has one, and refuse a request that has one of them uncovered. See RFC 9530, section 6.3.
- A limit on the length of the body. Check a signature first, so that a stranger with no signed request cannot make you hash
  much. Someone who has copied one still can.
- `Want-Content-Digest` and `Want-Repr-Digest` are not here.

## With a signature

[`examples/signed_request`](../examples/signed_request/) joins this library and `stack_httpsig` as a server would. Its
function `admits` proves that a request is let in only if the signature is right for the method, the authority, the path,
the query, `content-type` and `content-digest`, only if it covers all of them and is recent, and only if that same
`content-digest` fits the body. The program also tries a changed body, a changed body with a new digest, and a signature that
does not cover the digest.

## For a proof that uses this library

- `Lemmas.Rules` has `one-digest`: if one field fits two bodies, the two have the same SHA-256 or the same SHA-512. And
  `faultless`: no reason for a refusal fits a field that fits the body.
- `Lemmas.Written` has `written-fits`, the clause `right` of `write`.
- `Lemmas.Borders` has the names, edges and bytes that a wrong definition would get wrong.
- `Lemmas.Examples` evaluates the definitions on two published fields: they give the field from the body, byte for byte.
- `fits_in_two` in the [tests](tests/src/main.rt) is a small function that proves what it says from the contracts of
  `Checker`.

## Check the examples

From the Core root, run `python3 -B digest/tests/reference.py`. It needs no Rattle compiler. It checks the [generated
cases](tests/src/cases.rt) against two models: a strict one, and one that follows the steps of RFC 8941. 18 cases are examples
of RFC 9530, and [VECTORS.txt](tests/VECTORS.txt) has their places. In some of them the RFC's digest is not the one of its
body, or not right Base64, and the cases say so. The other cases are our own: every refusal, the lengths where the padding of
the hashes changes, and altered fields.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer, its negative control and the example.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //digest/tests:digest_vectors
bash digest/tests/negative.sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //examples/signed_request
```

The consumer and the example return zero if every case passes, and otherwise the number of the first that fails. The
[negative control](tests/wrong/src/lib.rt) is content with a right `sha-256` and does not look at the `sha-512` beside it. The
prover has to refuse it, at the clause `accepted` and nowhere else.

No independent review.
