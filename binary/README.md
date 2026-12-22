# Reading 16-bit words from a byte slice

Add `//binary:stack_binary` to a Rattle target's dependencies. From a different
Bazel module, use `@rattlestack_core//binary:stack_binary`. The only other Core
crate it uses is [stack_bytes](../bytes/src/lib.rt).

```rust
use stack_binary::{read_u16_be, read_u16_le};

let packet = [0xa5u8, 0x12, 0x34, 0xcd, 0xab];
let (next, id, has_id) = read_u16_be(&packet, 1);
let (end, count, has_count) = read_u16_le(&packet, next);
```

The first read skips the tag at byte 0 and returns `(3, 0x1234, true)`.
The second starts at byte 3 and returns `(5, 0xabcd, true)`.

Both [readers](src/lib.rt) accept `(&[u8], usize)` and return
`(usize, u16, bool)`. The cursor is a byte offset and can be any `usize`.
Their contracts specify the next cursor, decoded word and success flag.

| Bytes available at the cursor | Next cursor | Word | Success |
| --- | --- | --- | --- |
| At least two | Cursor + 2 | The next two bytes in the chosen order | `true` |
| Zero or one, or cursor past the end | Unchanged | 0 | `false` |

Check the flag before using a value. Two zero bytes decode successfully.
The code tests each index before incrementing it, so even `usize::MAX` is
a valid input. The additions in the contracts use mathematical integers.

## Check the example

From the Core root with `RATTLE_HOME` set, run the [cross-crate consumer](tests/src/main.rt)
and the [negative control](tests/wrong/src/lib.rt).

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //binary/tests:binary_vectors
bash binary/tests/negative.sh
```

The consumer proves the offsets and values of both fields for every packet
of at least five bytes. Its executable checks 13 cases and returns the number
of the first failure, or zero on success. The negative control deliberately
reads the count at offset 1. Both reads are in bounds, but the example packet
would return `0x3412` for the count. The script expects only the
`returns-clause-count` obligation to remain open.
