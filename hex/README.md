# Hexadecimal text

Add `//hex:stack_hex` to a Rattle target's dependencies. From another
Bazel module use `@rattlestack_core//hex:stack_hex`. The
[implementation](src/lib.rt) uses no other Core crate and allocates nothing.
The caller owns both buffers.

## Bytes to text and back

```rust
use stack_hex::{decode, encode};

let mut text = [b'.'; 9];
let (digits, fits) = encode(&[0x00, 0x7f, 0x80, 0xff], &mut text);

let mut bytes = [0u8; 4];
let (count, valid) = decode(&text[..digits], &mut bytes);
```

`encode` returns `(8, true)` and `text` holds `007f80ff.`. The ninth
byte is untouched. `decode` returns `(4, true)` and `bytes` holds the
four input bytes again.

| Call | Result | Buffer after |
| --- | --- | --- |
| `encode(&[0xde, 0xad], four)` | `(4, true)` | `dead` |
| `encode(&[0xde, 0xad], three)` | `(0, false)` | unchanged |
| `encode(&[], any)` | `(0, true)` | unchanged |
| `decode(b"DeAd", two)` | `(2, true)` | `de ad` |
| `decode(b"dea", two)` | `(0, false)` | unchanged, odd length |
| `decode(b"0g", two)` | `(0, false)` | unchanged, `g` is no digit |
| `decode(b"0011zz", three)` | `(0, false)` | unchanged, also the first two bytes |
| `decode(b"dead", one)` | `(0, false)` | unchanged, too short |
| `decode(b"", any)` | `(0, true)` | unchanged |

Check the flag before using the count. A count of zero with `true` is
an empty input, not a failure.

`encode` writes lower case. `decode` accepts both cases. There is no
`0x` prefix, no separator and no white space: each of those is a byte
that is no hex digit, and the text is refused.

`decode` reads the text twice. The first pass checks every digit, and
only then does the second pass write. That is what lets a bad digit at
the end leave the whole buffer alone.

## One digit, and a whole text checked

```rust
use stack_hex::{all_hex, decode_nibble, encode_nibble};

let digit = encode_nibble(11);          // b'b'
let (value, ok) = decode_nibble(b'B');  // (11, true)
let (zero, bad) = decode_nibble(b'g');  // (0, false)
let clean = all_hex(b"09afAF");         // true
```

`encode_nibble` takes any `u8` and uses its low four bits, so
`encode_nibble(0xb7)` is `b'7'`. `all_hex` of an empty slice is true, and
it says nothing about the length being even.

## What the contracts promise

The [definitions](specs/Defs.antt) say what hex text means on lists of
numbers: `digit`, `value`, `is_hex`, `encode`, `all_hex`, `bytes_of`
and `decode`, which gives `Some bytes` or `None`.

- `encode_nibble(value)` is exactly `digit (value % 16)`. It is a hex
  digit, and its value is `value % 16`.
- `decode_nibble(byte)` is exactly `(value byte, is_hex byte)`. The value
  is at most 15, and it is 0 when the flag is false.
- `all_hex(input)` is exactly `all_hex` of the definitions.
- `encode` succeeds exactly when `2 * input.len() <= output.len()`. On
  success the count is twice the input length, the first `count` bytes
  of `output` are `encode input`, and the bytes after them are as they
  were. On failure the count is 0 and `output` is as it was. On success
  the written digits decode to the input: `decode (take count output) ≡ Some input`.
- `decode` succeeds exactly when the length is even, every byte is a hex
  digit, and `input.len() / 2 <= output.len()`. On success the first
  `count` bytes of `output` are `bytes_of input`, the same list as in
  `decode input ≡ Some ..`, and the bytes after them are as they were.
  On failure the count is 0 and `output` is as it was.
- The round trip, as a clause of `decode`: if `input` is `encode bytes`
  for any list of bytes, and `output` has room, the call succeeds with
  `bytes.len()` and the first bytes of `output` are `bytes`.

Both buffers keep their length. No function panics, and all terminate.

## Lemmas for other crates

[`lemmas/RoundTrip.antt`](lemmas/RoundTrip.antt), imported as
`Rattle.stack_hex.specs.Lemmas.RoundTrip`:

| Lemma | Statement |
| --- | --- |
| `decode-encode` | `Bytes bytes → decode (encode bytes) ≡ Some bytes` |
| `bytes_of-encode` | `Bytes bytes → bytes_of (encode bytes) ≡ bytes` |
| `all_hex-encode` | `Bytes bytes → all_hex (encode bytes) ≡ true` |
| `length-encode` | `length (encode bytes) ≡ 2 * length bytes` |
| `encode-append` | `encode (front ++ back) ≡ encode front ++ encode back` |
| `value-digit`, `is_hex-digit` | a value below 16 survives `digit` |
| `value-le` | `value byte ≤ 15` |
| `bytes_of-bytes` | `Bytes (bytes_of text)` |
| `length-bytes_of` | `length (bytes_of text) ≡ length text / 2` |
| `bytes_from_items` | items below 256 make `Bytes` |

`Bytes bytes` says that each number of the list is below 256. Lists in
clauses hold natural numbers, so the round trip needs it. A function's
goals know it of every `&[u8]`, and `bytes_from_items` turns that fact
into `Bytes`. [`lemmas/Examples.antt`](lemmas/Examples.antt) has small
texts on which the definitions are computed.

## What is not covered

- The other direction is not stated. `encode (bytes_of text)` is the
  text in lower case, not the text, and there is no lemma about it.
- Nothing says that `encode` is the only text of a list, or that two
  lists with the same text are equal. The second follows from
  `decode-encode` but is not written down.
- `decode` has no clause for a text that comes in pieces. Decode a whole
  even-length text in one call.
- The contracts say nothing about time. `encode` and `decode` have no branch on
  the value of a digit, and the [timing test](../timing/) writes and reads six
  secrets with them. `decode` stops at the first byte that is no hex digit, so the
  time does show where a bad text goes wrong.
- The definitions are the meaning. If they are wrong, the proofs prove
  the wrong thing. The [Python model](tests/reference.py) compares them
  with `binascii` on the test cases, and nothing more.

## Check the contracts and examples

The [consumer](tests/src/main.rt) has three functions with contracts of
their own: `there_and_back` encodes and decodes through two buffers and
proves that the input comes back, `dead` proves the exact bytes of one
example, and `digit_and_back` does one digit.

From the Core root, run the following commands. The Python check compares
the checked-in [cases](tests/src/cases.rt) with `binascii` offline. The
remaining commands require Bazel, Rattle and `RATTLE_HOME`.

```sh
python3 -B hex/tests/reference.py
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //hex:stack_hex //hex/tests:hex_vectors
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //hex/tests:hex_vectors
bash hex/tests/negative.sh
```

The executable returns zero on success or the number of the first
failing case. Cases 1 to 11 are in `main.rt`, and 106 generated cases
follow. The [negative control](tests/wrong/src/lib.rt) is a copy of
`encode_nibble` that writes upper case letters. The script expects only
`returns-clause-digit` to remain open for `upper_nibble`.
