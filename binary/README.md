# Read and write packet fields

Add `//binary:stack_binary` to a Rattle target's dependencies. From a different
Bazel module, use `@rattlestack_core//binary:stack_binary`. The only other Core
crate it uses is [stack_bytes](../bytes/src/lib.rt). For the new 16-bit
and 32-bit writers, use [this checkout](../README.md#use-just-one-library). Core
v0.2.0 includes all four readers.

## Write a field without disturbing its neighbors

The first and last bytes of this reply belong to other fields. Write the
two-byte value at offset 1, then read it back from the same starting offset.

```rust
use stack_binary::{read_u16_be, write_u16_be};

let mut reply = [0xaau8, 0, 0, 0xbb];
let (next, written) = write_u16_be(&mut reply, 1, 0x1234);
let (end, value, valid) = read_u16_be(&reply, 1);
```

The write returns `(3, true)`. The read returns `(3, 0x1234, true)`.
Use `write_u16_le` with `read_u16_le` for little-endian fields.

| Initial bytes | Write at offset 1 | Final bytes | Result |
| --- | --- | --- | --- |
| `aa 00 00 bb` | `write_u16_be` with `0x1234` | `aa 12 34 bb` | `(3, true)` |
| `aa 00 00 bb` | `write_u16_le` with `0x1234` | `aa 34 12 bb` | `(3, true)` |
| `aa 00` | Either writer with `0x1234` | `aa 00` | `(1, false)` |

All writers take a mutable byte slice, a `usize` cursor and a `u16` or
`u32` value. They return `(usize, bool)`. Each checks that the entire
field fits before the first store, even at
`usize::MAX`. On failure, retry at the returned offset after making room.
The entire packet stays unchanged. On success, the `packet` clause in
each [contract](src/lib.rt) specifies the complete output as two or four
byte replacements in the original slice. The `readable` clause gives the
matching reader's word directly. Writing zero succeeds whenever the field fits.

## Write a message type and sequence number

```rust
use stack_binary::{write_u16_be, write_u32_le};

let mut packet = [0u8, 0, 0, 0, 0, 0];
let (next, has_type) = write_u16_be(&mut packet, 0, 0x01ff);
let (end, has_sequence) = write_u32_le(&mut packet, next, 0x12345678);
```

The resulting bytes are `01 ff 78 56 34 12`. For a big-endian sequence,
`write_u32_be` writes `12 34 56 78` instead. If only three bytes remain
after the type, the second call returns `(2, false)` and leaves those
three bytes untouched. Each write protects one field. A successful
earlier write stays in the packet.

## Decode a message type and sequence number

```rust
use stack_binary::{read_u16_be, read_u32_le};

let packet = [0x01u8, 0xff, 0x78, 0x56, 0x34, 0x12];
let (next, kind, has_kind) = read_u16_be(&packet, 0);
let (end, sequence, has_sequence) = read_u32_le(&packet, next);
```

Reading the big-endian type gives `(2, 0x01ff, true)`. Reading the little-endian
sequence number at byte 2 gives `(6, 0x12345678, true)`. If only the
first four bytes have arrived, the second read returns `(2, 0, false)`.
Keep the buffered bytes and retry at 2 once the rest arrives.

## Choose a width and byte order

All four [readers](src/lib.rt) take a slice and a byte offset of any
`usize` value. Each returns `(next cursor, word, success)`. For example,
starting at offset 1 in the bytes `ff 12 34 56 78` gives these results.

| Reader | Word type | Bytes read | Result |
| --- | --- | --- | --- |
| `read_u16_be` | `u16` | `12 34` | `(3, 0x1234, true)` |
| `read_u16_le` | `u16` | `12 34` | `(3, 0x3412, true)` |
| `read_u32_be` | `u32` | `12 34 56 78` | `(5, 0x12345678, true)` |
| `read_u32_le` | `u32` | `12 34 56 78` | `(5, 0x78563412, true)` |

If a word is incomplete or the offset is past the end, the result is
`(original cursor, 0, false)`. Check the flag before using the value.
An all-zero word succeeds when every byte is present. The 32-bit readers check the
cursor before subtracting it from the slice length, then check that
four bytes fit before adding offsets. Even `usize::MAX` is valid.
The additions in the contracts use mathematical integers.

## Check the contracts and examples

From the Core root, check both sets of expected values offline. Use
`--emit` with either command to print the generated Rattle cases.

```sh
python3 -B binary/tests/reference.py
python3 -B binary/tests/writer/reference.py
```

The first check uses `int.from_bytes` for the [32-bit reader vectors](tests/src/cases.rt).
The [writer check](tests/writer/reference.py) compares `int.to_bytes` with
`struct.pack_into` for all 65,536 16-bit words and a sample of 65,536
32-bit words in both orders at one offset. It also regenerates the
[64 writer cases](tests/writer/src/cases.rt).
These Python checks test the expectations. Run the executables below to
test the Rattle implementations.

With [the Rattle toolchain](../README.md#build-and-check) and `RATTLE_HOME`
set, run the [contribution checks](../CONTRIBUTING.md#change-a-library).
`bash verify.sh` runs both consumers as part of the full Core build.
To run just the two executables and inspect their dependencies, use the
individual Bazel commands.

```sh
bash verify.sh
bash binary/tests/negative.sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //binary/tests:binary_vectors
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //binary/tests/writer:writer_vectors
bazel --ignore_all_rc_files query --override_module="rattle=$RATTLE_HOME/rattle" --noimplicit_deps 'filter("^//[^:]+:stack_", deps(//binary/tests:binary_vectors + //binary/tests/writer:writer_vectors))'
```

The [reader consumer](tests/src/main.rt) asks Rattle to prove the field values and final cursor for
every packet of at least six bytes in the mixed-width example. The
executable returns the first failing case number or zero if all 43 pass.
It covers both byte orders, every short length, retrying with more data,
zero, all ones and offsets through `usize::MAX`. The query should list
only `//binary:stack_binary` and `//bytes:stack_bytes`.

The [writer consumer](tests/writer/src/main.rt) asks Rattle to prove that
each matching reader recovers the word whenever it fits. Its executable
checks both cursors, both flags, the decoded word and every output byte.
Comparing the raw bytes catches an endianness error even if the writer
and reader make the same mistake. The exit code identifies the first
failed case, or is zero on success.

Each negative control must leave exactly one proof obligation open.

* [Reusing a stale cursor](tests/wrong/src/lib.rt) reads the first field
  twice and fails `returns-clause-count`.
* [Consuming half a word](tests/partial/src/lib.rt) advances two bytes
  when only two or three remain and fails `returns-then-not-second-clause-kept`.
* [Writing one byte early](tests/early/src/lib.rt) turns `aa 00` into
  `aa 12` before the writer can report a short field at offset 1.
  The script expects only `returns-clause-unchanged` to remain open.
* [Writing the high half first](tests/half_write/src/lib.rt) returns the
  original cursor and `false` when only two or three bytes fit. It still
  changes the first two bytes and fails `returns-clause-unchanged`.
