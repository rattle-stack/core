# Read 16-bit and 32-bit words from a byte slice

Add `//binary:stack_binary` to a Rattle target's dependencies. From a different
Bazel module, use `@rattlestack_core//binary:stack_binary`. The only other Core
crate it uses is [stack_bytes](../bytes/src/lib.rt). For the 32-bit readers,
use [this checkout](../README.md#use-just-one-library). The v0.1.0 archive
contains the 16-bit readers only.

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

## Check the example

From the Core root, `python3 -B binary/tests/reference.py` checks the
[32-bit test vectors](tests/src/cases.rt) against Python's `int.from_bytes`
offline. Use `--emit` to print the generated cases.

With [the Rattle toolchain](../README.md#build-and-check) and `RATTLE_HOME`
set, run the [cross-crate consumer](tests/src/main.rt) and negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //binary/tests:binary_vectors
bash binary/tests/negative.sh
bazel --ignore_all_rc_files query --override_module="rattle=$RATTLE_HOME/rattle" --noimplicit_deps 'filter("^//[^:]+:stack_", deps(//binary/tests:binary_vectors))'
```

The consumer asks Rattle to prove the field values and final cursor for
every packet of at least six bytes in the mixed-width example. The
executable returns the first failing case number or zero if all 39 pass.
It covers both byte orders, every short length, retrying with more data,
zero, all ones and offsets through `usize::MAX`. The query should list
only `//binary:stack_binary` and `//bytes:stack_bytes`.

Each negative control must leave exactly one proof obligation open.

* [Reusing a stale cursor](tests/wrong/src/lib.rt) reads the first field
  twice and fails `returns-clause-count`.
* [Consuming half a word](tests/partial/src/lib.rt) advances two bytes
  when only two or three remain and fails `returns-then-not-second-clause-kept`.
