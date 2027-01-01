# Base32 into caller-owned buffers

`//base32:stack_base32` writes and reads the Base32 text of RFC 4648
section 6, the form in which authenticator apps show their secrets. The
[library](src/lib.rt) needs no other Core crate and does not use `std`.
Nothing is allocated. A call that fails leaves the output unchanged.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. Buffers are not erased after use.

Five bytes become eight characters of `A-Z 2-7`. One to four bytes left at
the end become two, four, five or seven characters, and with padding `=`
fills them up to eight.

| Bytes | With padding | Without |
| --- | --- | --- |
| (none) | (none) | (none) |
| `f` | `MY======` | `MY` |
| `fo` | `MZXQ====` | `MZXQ` |
| `foo` | `MZXW6===` | `MZXW6` |
| `foob` | `MZXW6YQ=` | `MZXW6YQ` |
| `fooba` | `MZXW6YTB` | `MZXW6YTB` |
| `foobar` | `MZXW6YTBOI======` | `MZXW6YTBOI` |

## Strict: for text that a program wrote

```rust
use stack_base32::{decode, encode};

let mut text = [0u8; 16];
let (n, ok) = encode(b"foobar", &mut text);      // (16, true), text is "MZXW6YTBOI======"
let mut back = [0u8; 6];
let (m, good) = decode(&text[..n], &mut back);   // (6, true), back is "foobar"
```

| Call | Success | Failure |
| --- | --- | --- |
| `encoded_len(n)` | `(8 * ceil(n / 5), true)` | `(0, false)` if that does not fit a `usize` |
| `encoded_len_unpadded(n)` | `(ceil(8 * n / 5), true)` | The same |
| `encode(input, output)`, `encode_unpadded(input, output)` | Writes the text at the start of `output` and returns `(its length, true)` | `(0, false)` if `output` is too short. `output` is unchanged. |
| `decoded_len(text)`, `decoded_len_unpadded(text)` | `(number of bytes, true)` | `(0, false)` if the decoder of that form would not accept the text |
| `decode(text, output)`, `decode_unpadded(text, output)` | Writes the bytes at the start of `output` and returns `(their number, true)` | `(0, false)` if the text is not well formed or `output` is too short. `output` is unchanged. |

What follows the written part of `output` stays as it was. A buffer as long
as the text is always long enough for its bytes.

`decode` accepts exactly the texts that `encode` writes, and
`decode_unpadded` exactly those that `encode_unpadded` writes. So there is
one text of each form for each list of bytes. Small letters, spaces, line
breaks, `0`, `1`, `8` and `9`, a missing or wrong padding, and `MZ======`,
which has an unused bit that is not zero, are all rejected.

`encode_hex`, `encode_hex_unpadded`, `decode_hex` and `decode_hex_unpadded`
are the same four functions for the alphabet `0-9 A-V` of section 7, which
RFC 4648 calls base32hex. Python's `b32hexencode` uses it too.

## Lenient: for a secret that a person typed

```rust
use stack_base32::decode_lenient;

let mut key = [0u8; 20];
let (n, ok) = decode_lenient(b"gezd gnbv gy3t qojq gezd gnbv gy3t qojq", &mut key);
// (20, true), and key is "12345678901234567890", the SHA-1 key of RFC 6238 appendix B.
```

The bytes are those that [`otp`](../otp/) takes as the key:
`totp(Hash::Sha1, &key[..n], now, 30, 6)`.

`decode_lenient` first changes the text, and then reads it as `decode` does:

1. Spaces and hyphens are left out, wherever they are.
2. Small letters `a-z` become capitals.
3. If there is no `=` at all, the padding is added.

Nothing else is forgiven. With some `=` the padding has to be complete, so
`my=` is rejected. Tabs, line breaks and other characters are rejected, and
so are unused bits that are not zero. It does not read `0` as `O` or `1` as
`I`. An empty text, or one of only spaces and hyphens, is accepted and gives
no bytes: check for that before you store a secret. `decoded_len_lenient`
tells how many bytes there will be.

Nothing is stored in between, so the output is unchanged after a failure
here too. Every text that `decode` or `decode_unpadded` accepts,
`decode_lenient` accepts with the same bytes.

## What is proved

The definitions are in [specs/Defs.antt](specs/Defs.antt), with the section
numbers of the RFC. Every function is `#[total]`: it does not panic, does
not read or write out of bounds, and returns.

- **Encoders.** What is written is exactly `specs.encode` or
  `specs.encode_unpadded` of the input. They fail exactly if the text does
  not fit.
- **Strict decoders.** The clause `exact` says that the result is `true`
  exactly if the text is the encoder's text for some bytes that fit in the
  output. The clause `round_trip` says that the bytes written are then those
  bytes. The clause `valid` says the same as a test on the text:
  `specs.valid` holds and the bytes fit.
- **The lenient decoder.** It has the same clauses, with
  `specs.normalise text` in place of the text. `normalise` is the three steps
  above. So its answer is the one that `decode` gives for the normalised
  text.
- **Failure and the rest.** Each contract says that the buffer keeps its
  length, that what follows the written part is unchanged, and that a failed
  call changes nothing.

Lemmas for a proof that uses this library, as
`Rattle.stack_base32.specs.Lemmas.NAME`. The first argument `hex` picks the
alphabet.

- [`RoundTrip`](lemmas/RoundTrip.antt): `decode-encode` and `valid-encode`
  (the text of any bytes is well formed and gives them back),
  `encode-decode` (encoding the bytes of a well-formed text gives that text),
  `valid-iff` (well formed exactly if it is the text of some bytes), the same
  four with `_unpadded`, and the lengths.
- [`Typed`](lemmas/Typed.antt): `normalise-valid` and
  `normalise-valid_unpadded` (a strict text with padding is normalised to
  itself, and one without to the same with padding).
- [`Packing`](lemmas/Packing.antt): bytes to five-bit values and back, without
  an alphabet. `bytes_from_items` gives `Bytes list` from what a function's
  goals know of a `&[u8]`.
- [`Alphabet`](lemmas/Alphabet.antt): one character.
- [`Examples`](lemmas/Examples.antt): the definitions computed by the proof
  checker on all vectors of RFC 4648 section 10 for both alphabets, on the key
  of RFC 6238, on texts that are not well formed, and on typed texts.

## Timing

No contract states what follows. It is how the code is written. A compiler
may still turn a comparison into a branch, so the [timing test](../timing/)
writes and reads six secrets with the compiled code and compares the steps.
That is a test and not a proof.

- No branch, index or shift amount depends on the bytes or on the value of a
  character. A character is converted with comparisons, products and sums, and
  there is no table. The only divisions are by constant powers of two.
- If the length and the number of `=` can be right, the decoders check every
  character, also after a wrong one. One last branch tells whether the text
  was well formed. Only then are the bytes written, in
  a second pass.
- Public are the lengths of the input and the output, and the number of `=`,
  which in a well-formed text only tells the length of the bytes. In the
  lenient decoder the places of spaces and hyphens are public too: the code
  branches on them.

## What is not covered

- There is no line wrapping, no checksum, and no alphabet other than the two
  of RFC 4648, such as Crockford's.
- The `otpauth://` link around a secret is not read. Take the secret out of it
  first.
- The input and the output are two separate slices. Nothing works in place.
- That the definitions agree with the RFC is checked on its vectors and, for a
  model in Python, on many texts. It can't be proved.

## Check the examples

From the Core root, run `python3 -B base32/tests/reference.py`. It is a
separate model in Python. It generates [the cases](tests/src/cases.rt) and
`lemmas/Examples.antt`, and compares the model with Python's `base64` on some
3,300 inputs and 6.7 million short texts. This step needs Python 3.10 or later
and no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer
and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //base32/tests:base32_vectors
bash base32/tests/negative.sh
```

The [consumer](tests/src/main.rt) returns zero if every case passes, and
otherwise the number of the first that fails. Two of its functions prove for
every input that what is encoded comes back, one of them through
`encode_unpadded` and `decode_lenient`. `tests/wrong` holds a copy of the
conversion of a value to its character with the digits off by one. Its proof
must fail, at the clause `digits` and nowhere else.
