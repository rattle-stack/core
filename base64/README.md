# Base64 into caller-owned buffers

Use `//base64:stack_base64`. The [library](src/lib.rt) needs no other
Core crate and does not use `std`. Nothing is allocated. A call that
fails leaves the output unchanged.

This is the Base64 of RFC 4648 section 4: the alphabet `A-Z a-z 0-9 + /`
and `=` padding. Three bytes become four characters. One or two bytes
left at the end become two or three characters and then `=` up to four.

| Bytes | Text |
| --- | --- |
| (none) | (none) |
| `f` | `Zg==` |
| `fo` | `Zm8=` |
| `foo` | `Zm9v` |
| `foobar` | `Zm9vYmFy` |
| `14 fb 9c 03 d9 7e` | `FPucA9l+` |

## Whole buffers

```rust
use stack_base64::{decode, decoded_len, encode, encoded_len};

let (need, fits) = encoded_len(6);            // (8, true)
let mut text = [0u8; 8];
let (n, ok) = encode(b"foobar", &mut text);   // (8, true), text is "Zm9vYmFy"

let (bytes, valid) = decoded_len(&text[..n]); // (6, true)
let mut back = [0u8; 6];
let (m, done) = decode(&text[..n], &mut back); // (6, true), back is "foobar"
```

| Call | Success | Failure |
| --- | --- | --- |
| `encoded_len(n)` | `(4 * ceil(n / 3), true)` | `(0, false)` if that does not fit a `usize` |
| `encode(input, output)` | Writes the text at the start of `output` and returns `(its length, true)` | `(0, false)` if `output` is too short. `output` is unchanged. |
| `decoded_len(text)` | `(number of bytes, true)` | `(0, false)` if the text is not well formed |
| `decode(text, output)` | Writes the bytes at the start of `output` and returns `(their number, true)` | `(0, false)` if the text is not well formed or `output` is too short. `output` is unchanged. |

Both `encode` and `decode` leave the rest of `output`, after what they
wrote, as it was.

A text is well formed when all of this holds:

- Its length is a multiple of four.
- Every character is in the alphabet, except that the last group may end in `=` or `==`.
- The bits that the last character before `=` does not use are zero. So `Zg==`
  is accepted and `Zh==` is not, although both would give the byte `f`.

So `decode` accepts exactly the texts that `encode` can write. There is
one text for each list of bytes. Line breaks, spaces, missing padding
and the URL-safe characters `-` and `_` are all rejected.

`decode` reads the text twice: once to check it and count the bytes,
once to write them. That is what lets a failure leave `output` alone.

## One character, one group

```rust
use stack_base64::{decode_group, decode_sextet, encode_group, encode_sextet};

let c = encode_sextet(26);                           // b'a'
let (v, ok) = decode_sextet(b'/');                   // (63, true)
let (w, x, y, z) = encode_group(0x14, 0xfb, 0x9c);   // b'F', b'P', b'u', b'c'
let (d, e, f, read) = decode_group(b'A', b'9', b'l', b'+'); // (0x03, 0xd9, 0x7e, true)
```

| Call | Result |
| --- | --- |
| `encode_sextet(value)` | The character for a value below 64. A value of 64 or more gives 0, which is no character. |
| `decode_sextet(byte)` | `(value, true)` for a character of the alphabet, `(0, false)` for any other byte, `=` included |
| `encode_group(a, b, c)` | The four characters for three bytes |
| `decode_group(w, x, y, z)` | `(a, b, c, true)`, or `(0, 0, 0, false)` if any of the four is outside the alphabet |

`decode_group` knows nothing of padding. Use `decode` for a text that may end in `=`.

## What is proved

Every function is `#[total]`: it does not panic, does not read or write
out of bounds, and returns. The contracts say more than that.

- **Characters.** The contracts of `encode_sextet` and `decode_sextet` give the
  exact result for each range of the alphabet, written as comparisons. `decode_sextet`
  on the character of any value below 64 gives that value back (clause `round_trip`),
  and a character that it accepts is the character of its value (clause `inverse`).
- **Groups.** The contracts of `encode_group` and `decode_group` are in arithmetic:
  `a / 4`, `a % 4 * 16 + b / 16` and so on. `decode_group` on the four characters of
  any three bytes gives those bytes back (clause `round_trip`), and four characters
  that it accepts are the characters of its three bytes (clause `canonical`).
- **Lengths.** `encoded_len` returns `4 * ((n + 2) / 3)` exactly when that is below
  `2 ^ usize_bits`, for a 32-bit and a 64-bit `usize` alike.
- **Whole buffers.** `encode` writes exactly `specs.encode input` and `decode` writes
  exactly `specs.decode input`, where the two specs are short recursive definitions on
  lists in [specs/Defs.antt](specs/Defs.antt). `decode` succeeds exactly when
  `specs.valid input` holds and the bytes fit. Each contract also says that the buffer
  keeps its length, that what follows the written part is unchanged, and that a failed
  call changes nothing.
- **The round trip.** `decode` on the text of any bytes, with room for them, succeeds and
  gives those bytes back. This is the clause `round_trip` of `decode`, and the lemmas
  `decode-encode` and `valid-encode` in [lemmas/RoundTrip.antt](lemmas/RoundTrip.antt).
- **The other round trip.** Encoding the bytes of a well-formed text gives that text back,
  so two well-formed texts with the same bytes are equal: `encode-decode` and
  `decode-injective` in [lemmas/Canonical.antt](lemmas/Canonical.antt).
- **Examples.** [lemmas/Examples.antt](lemmas/Examples.antt) computes the specs on the
  test vectors of RFC 4648 section 10 and on six bad texts. The proof checker does the
  computing, so the specs are tied to the RFC's own examples.

The lemmas are `Rattle.stack_base64.specs.Lemmas.RoundTrip`, `.Canonical` and `.Examples`.
The lemmas about bytes ask for `Bytes list` (every item below 256).
`bytes_from_items` in `RoundTrip` gives it from what a function's goals know of a `&[u8]`.
The [tests crate](tests/src/main.rt) has a function `round_trip` that encodes into one
buffer and decodes into another, and proves from the contracts that this gives the input back.

## What is not covered

- Only this one alphabet and only padded text. There is no URL-safe alphabet, no
  unpadded form, and no skipping of line breaks as MIME needs.
- `encode` and `decode` take two separate slices. Nothing works in place.
- The proofs do not cover timing. `encode` and `decode` have no branch on the value
  of a character, and the [timing test](../timing/) writes and reads six secrets
  with them. The time does show the length, the padding, and where a bad text goes
  wrong, because `decode` stops there.
- The specs are the definition of Base64 here. They agree with RFC 4648's test
  vectors and with Python's `base64` module on the cases in `tests/reference.py`,
  but that agreement is tested, not proved.

## Tests

`tests/reference.py` is a separate model in Python. It generates
`tests/src/cases.rt` and `lemmas/Examples.antt`, and checks its model
against Python's `base64` on every character, a grid of groups, some
8,700 inputs and about two million short texts. Run it with no
arguments to check that the generated files are current.

`//base64/tests:base64_vectors` runs the cases and returns 0, or the
number of the first case that fails. `tests/wrong` holds a copy of
`encode_sextet` with the lowercase offset off by one. Its proof must
fail, and `tests/negative.sh` checks that it fails at the clause `lower`
and nowhere else.
