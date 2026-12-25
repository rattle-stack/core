# Variable-length integers (unsigned LEB128)

Use `//varint:stack_varint` in Core. The [library](src/lib.rt) needs no
other Core crate. It reads from and writes into a caller-owned byte
slice at a cursor and allocates nothing.

## Wire format

This is the varint of Protocol Buffers and the unsigned LEB128 of
WebAssembly and DWARF. A number is cut into groups of seven bits, low
group first. Each group is one byte. Every byte but the last has its
high bit set.

| Value | Bytes in hexadecimal |
| --- | --- |
| 0 | `00` |
| 127 | `7f` |
| 128 | `80 01` |
| 300 | `ac 02` |
| 624485 | `e5 8e 26` |
| 4294967295 | `ff ff ff ff 0f` |
| 18446744073709551615 | `ff ff ff ff ff ff ff ff ff 01` |

A `u32` takes 1 to 5 bytes and a `u64` takes 1 to 10.

## Write, read and measure

```rust
use stack_varint::{encoded_len_u32, read_u32, write_u32};

let mut packet = [0xaau8, 0, 0, 0xbb];
let size = encoded_len_u32(300);
let (end, written) = write_u32(&mut packet, 1, 300);
let (next, value, read) = read_u32(&packet, 1);
```

The size is 2. The packet becomes `aa ac 02 bb`. Both cursors are 3 and
the value read is 300. Check each flag before using the other results.

| Call | Success | Failure |
| --- | --- | --- |
| `encoded_len_u32(value)`, `encoded_len_u64(value)` | The number of bytes the writer needs | Cannot fail |
| `write_u32(&mut bytes, cursor, value)`, `write_u64(..)` | Writes the bytes and returns `(next, true)` | `(cursor, false)` and the whole buffer is unchanged |
| `read_u32(&bytes, cursor)`, `read_u64(..)` | `(next, value, true)` | `(cursor, 0, false)` |

A write fails only when the bytes do not fit after the cursor. Five
bytes of room are always enough for a `u32`, and ten for a `u64`.

A read fails in three cases.

- The slice ends before a byte below `80` arrives. `80` alone and the
  empty slice are both truncated. If more input may come, keep the bytes
  and retry at the same cursor.
- The value takes more than 5 bytes (`u32`) or 10 bytes (`u64`).
- The value has bits beyond the width. `ff ff ff ff 10` is 2^32 plus
  2^28 minus 1, so `read_u32` rejects it and `read_u64` returns it.

The readers accept padded encodings that stay within the width, as
Protocol Buffers readers do: `80 00` reads as 0 and uses two bytes. The
writers never produce them. A caller that needs the shortest form can
compare `next - cursor` with `encoded_len_u32(value)`.

A cursor at or past the end, including `usize::MAX`, is a safe failure
for both directions.

## What is proved

The [specification](specs/Defs.antt) defines four functions on numbers
and lists of bytes.

- `encode n` is the list of bytes of a number.
- `decode list` is the number that the first varint in a list stands for.
- `span list` is how many bytes that varint takes.
- `ends list` says whether some byte below 128 ends it.

`Fits width bits list` says that the list starts with a whole varint of
at most `width` bytes and a value below `2 ^ bits`.

The contracts tie the code to these.

- `encoded_len_u32(value)` equals `length (encode value)`, and is from 1
  to 5. The 64-bit one is from 1 to 10.
- `write_u32` succeeds exactly when `cursor + length (encode value)` is
  within the buffer, so five bytes of room always do (ten for
  `write_u64`). Then the new buffer is the old bytes before the
  cursor, then `encode value`, then the old bytes after it, and the
  returned cursor is past the encoding. On failure the buffer and the
  cursor are unchanged.
- `read_u32` succeeds exactly when `Fits 5 32` holds for the bytes from
  the cursor (`Fits 10 64` for `read_u64`). Then the value is `decode`
  of those bytes and the cursor advances by `span`. On failure it
  returns the cursor and 0.
- Round trip, as a contract: if the bytes at the cursor start with
  `encode n` for an `n` of the right width, the reader returns
  `(cursor + length (encode n), n, true)`, whatever follows. The writer
  promises exactly that about the bytes it leaves (`readable`), so
  reading where a value was written returns it.

The lemmas other crates may import are in [`lemmas/`](lemmas), as
`Rattle.stack_varint.specs.Lemmas.RoundTrip` and `.Encode`.

| Lemma | Statement |
| --- | --- |
| `decode-encode` | `decode (encode n) ≡ n` |
| `decode-encode-append` | `decode (encode n ++ rest) ≡ n` |
| `span-encode-append` | `span (encode n ++ rest) ≡ length (encode n)` |
| `ends-encode-append` | `ends (encode n ++ rest) ≡ true` |
| `encode-injective` | `encode a ≡ encode b → a ≡ b` |
| `encode-small`, `encode-step` | One step of `encode`, below 128 and from 128 up |
| `length-exact` | `128 ^ m ≤ n → n < 128 ^ suc m → length (encode n) ≡ suc m` |
| `length-u32`, `length-u64` | The length is 1 to 5 below `2 ^ 32`, and 1 to 10 below `2 ^ 64` |

## What is not proved

- The other direction, `encode (decode list) ≡ list`, is false for
  padded encodings and is not stated for the shortest ones.
- Nothing says that the bytes of `encode n` are below 256 or that only
  the last is below 128. The writer's casts to `u8` are proved in the
  code, and the round trip does not need the fact.
- There are no signed (zigzag or SLEB128) integers.
- The contracts cover one call. A stream of several values is the
  caller's loop.
- `encode` is defined with a step budget of `n`, which `lemmas/Encode`
  shows is always enough. Use `encode-small` and `encode-step` to reason
  about it, not the budget.

## Check the example

From the Core root, run `python3 -B varint/tests/reference.py`. Its
[Python model](tests/reference.py) builds the bytes by shifting and
masking, checks them against published examples, and checks the
[91 generated cases](tests/src/cases.rt) and about 17,000 values around
every boundary. Use `--emit` to print the expected cases. This step
needs no Rattle compiler.

On a Linux proof host, run the consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //varint/tests:varint_vectors
bash varint/tests/negative.sh
```

The [consumer](tests/src/main.rt) asks Rattle to prove, from the two
contracts alone, that a write followed by a read at the same cursor
returns the value. Its executable then checks the actual bytes. Zero
means all 98 checks passed. A nonzero result is the number of the first
failed case.

The [deliberately wrong reader](tests/wrong/src/lib.rt) is a copy of
the 32-bit loop without the check on the fifth byte. The negative check
requires its two overflow goals and its `accept` clause to stay open,
and nothing else.
