# A byte queue in a caller-owned buffer

Use `//queue:stack_queue` in Core or `@rattlestack_core//queue:stack_queue`
from another Bazel module. This [library](src/lib.rt) needs no other Core
crate. It stores bytes in first-in, first-out order. Each operation takes
constant time and allocates no memory.

Start with `head = 0` and `used = 0`. Keep those two values with the
same buffer. `head` is the physical slot of the oldest byte. `used` is
the number of live bytes. This lets a single-byte buffer hold one item.

## Retry a full queue

The buffer below holds `A`, `B`, `C` in that order. The oldest item is
in the last slot. A new byte `D` must wait until the reader makes room.

```rust
use stack_queue::{peek_byte, pop_byte, push_byte};

let mut storage = [b'B', b'C', b'A'];
let (head, used, accepted) = push_byte(&mut storage, 2, 3, b'D');
let (front, left, oldest, read) = pop_byte(&storage, head, used);
let (next, count, written) = push_byte(&mut storage, front, left, b'D');
let (newest, found) = peek_byte(&storage, next, count, 2);
```

| Operation | Return value | Physical slots | Live bytes in order |
| --- | --- | --- | --- |
| Try to append D | `(2, 3, false)` | B C A | A B C |
| Pop the oldest byte | `(0, 2, b'A', true)` | B C A | B C |
| Retry D | `(0, 3, true)` | B C D | B C D |
| Peek at offset 2 | `(b'D', true)` | B C D | B C D |

Use the returned head and count after **each** push or pop. Check the
flag before reading a value. A valid byte can be zero. Pop advances
the logical queue without clearing the old slot. A removed byte remains
in storage until a later push overwrites it.

## What the contracts cover

* `push_byte(&mut storage, head, used, byte)` returns the same head, the
  new count and a flag. If there is space, it changes exactly the tail
  slot and increases the count by one. A full queue keeps every byte
  and both state values unchanged.
* `pop_byte(&storage, head, used)` returns the next head, remaining
  count, oldest byte and flag. At the last slot it wraps to zero. Popping
  an empty queue preserves the state and returns zero and `false`.
* `peek_byte(&storage, head, used, offset)` returns a byte and a flag.
  Offset zero reads the oldest byte. An offset at or beyond `used`
  returns `(0, false)`, even if the physical slot still holds old data.

An empty storage slice, a head outside the buffer or a count above
capacity rejects every operation without changing any byte or cursor.
The implementation compares offsets with the space remaining after the
head before adding. It handles `usize::MAX` inputs without overflow.

These functions validate positions and counts. The caller is responsible
for keeping the buffer and state together and coordinating shared access.

## Run the checks

From the Core root, `python3 -B queue/tests/reference.py` checks
[25 generated cases](tests/src/cases.rt). The [Python oracle](tests/reference.py)
rotates slot indices with `collections.deque` and checks all eight-step
push/pop histories at capacities one through six, from every starting
slot. Use `--emit` to inspect the expected Rattle cases.

On a [Linux proof host](../README.md#build-and-check), run the library
consumer and negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //queue/tests:queue_vectors
bash queue/tests/negative.sh
```

The [consumer](tests/src/main.rt) asks Rattle to prove that two arbitrary
bytes survive a wrap in their original order in any buffer of length at
least two. It executes 30 cases, returning the first failed case number or
zero on success. The [deliberately incorrect writer](tests/wrong/src/lib.rt)
always wraps to zero. With four slots, head 3 and two live bytes, it would
overwrite a live item at slot 0 instead of using slot 1. The negative
check requires only `returns-clause-wrapped` to remain open.
