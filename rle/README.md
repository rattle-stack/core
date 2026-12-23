# Run-length encoding for byte streams

Use `//rle:stack_rle` in Core or `@rattlestack_core//rle:stack_rle` in
a release that includes this target. The [library](src/lib.rt) needs
no other Core crate. All four functions take constant time per call
and allocate no storage.

## Wire format

Each record consists of **two bytes**. The first is a count from 1
through 255. The second is the byte to repeat. All 256 byte values are
valid, including zero. Concatenate records to form a stream. There is
no header, terminator or padding. The caller supplies the stream length.

| Input | Wire bytes in hexadecimal |
| --- | --- |
| Empty input | Empty stream |
| Three `A` bytes followed by two zero bytes | `03 41 02 00` |
| 256 copies of `A` | `ff 41 01 41` |
| `ABC` | `01 41 01 42 01 43` |

Adjacent records may have the same value. The streaming encoder splits
long runs at 255. A count of zero is malformed. A final count without a
value is truncated. The format works well for long constant regions
such as repeated tile IDs. Alternating values can double the input size.

## One complete record

```rust
use stack_rle::{read_run, write_run};

let mut packet = [0xaau8, 0, 0, 0xbb];
let (end, written) = write_run(&mut packet, 1, 3, b'A');
let (next, count, value, read) = read_run(&packet, 1);
```

The packet becomes `aa 03 41 bb`. Both cursors are 3. Reading returns
count 3 and value 65. Check the flags before using either outcome.

| Operation | Success | Failure |
| --- | --- | --- |
| `write_run(&mut wire, cursor, count, value)` | Writes both bytes and returns `(cursor + 2, true)` | `(cursor, false)` and the entire buffer stays unchanged |
| `read_run(&wire, cursor)` | `(cursor + 2, count, value, true)` | `(cursor, 0, 0, false)` |

Both accept arbitrary byte offsets, even after an unrelated packet
header. The writer accepts a `usize` count and rejects zero or any
count above 255 before converting it to a byte. Neither operation
advances past a partial record. A short buffer, a cursor past the end,
and a cursor of `usize::MAX` are all safe failures.

## Compress and expand one byte at a time

Start with `used = 0` and a caller-owned buffer. Pass each input byte
to `push_byte(&mut wire, used, value)` and keep the returned
`(new_used, accepted)`. Only consume input when `accepted` is true.

For the first example stream, a four-byte buffer is sufficient.

| Input byte | Committed bytes after the call | Returned length |
| --- | --- | --- |
| `41` | `01 41` | 2 |
| `41` | `02 41` | 2 |
| `41` | `03 41` | 2 |
| `00` | `03 41 01 00` | 4 |
| `00` | `03 41 02 00` | 4 |

The fifth byte extends the final run even though the buffer is full.
A different byte or a full 255-byte run needs two more slots. If there
is insufficient room, the length and all bytes stay intact. Preserve
the committed prefix in a larger buffer and retry the same input byte.

Keep `used` with the buffer that produced it. The stream begins at byte
zero. An odd length, a length beyond capacity or a zero count in the last
record fails. The encoder inspects only the tail. Validate earlier
records separately when accepting an existing stream from another source.

To expand, pass **only the committed bytes**. Begin with
`(cursor, consumed) = (0, 0)`. Each successful
`next_byte(&wire, cursor, consumed)` returns
`(next_cursor, next_consumed, value, true)`. Deliver one `value` and
carry both returned positions into the next call. For `03 41 02 00`
the successive positions are `(0, 1)`, `(0, 2)`, `(2, 0)`, `(2, 1)`
and `(4, 0)`. The last position is the clean end of this stream.

On failure the decoder returns the input positions, zero and `false`.
At the exact end with zero consumed, stop. With one count byte left,
retain it and retry when its value arrives. Reject a zero count or a
consumed offset at or above the count. Set an application output limit
for untrusted input. Each two-byte record can expand to 255 bytes.

## Check the example

From the Core root, run `python3 -B rle/tests/reference.py`. Its
[Python oracle](tests/reference.py) uses `itertools.groupby` and
`struct` to check the [50 generated cases](tests/src/cases.rt), all
65,280 valid count/value pairs, and 3,286 streams including long runs
on both sides of the 255-byte boundary. Use `--emit` to inspect the
expected cases. This step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //rle/tests:rle_vectors
bash rle/tests/negative.sh
```

The [consumer](tests/src/main.rt) asks Rattle to prove that writing and
reading one nonempty run recovers its count and byte at any offset with
room for a record. Its executable checks the actual encoded bytes and
incremental decoding, including a 256th repeat. Zero means all 57 checks
passed. A nonzero result identifies the first failed case. The complete
stream examples are runtime tests. The public contracts cover individual
calls.

The [deliberately incorrect caller](tests/wrong/src/lib.rt) discards a
count byte on a failed read. The negative check requires the named
`retry` postcondition alone to remain open. A setup error fails the check.
