# Find a delimiter inside one field

Add `//text:stack_text` to a Rattle target. From another Bazel module use
`@rattlestack_core//text:stack_text`. This library takes byte slices and
has no dependency on another Core crate.

## Keep the next field out of the search

A tag byte precedes two fields, `id=42;` and `id=;`. The first delivery
ends just before the first semicolon. The parser must wait for that
delimiter before advancing to the next field.

```rust
use stack_text::{consume_prefix, find_byte};

let packet = [0xffu8, b'i', b'd', b'=', b'4', b'2', b';', b'i', b'd', b'=', b';'];
let (value, matched) = consume_prefix(&packet, 1, 6, &[b'i', b'd', b'=']);
let (retry, ready) = find_byte(&packet, value, 6, b';');
let (stop, found) = find_byte(&packet, retry, 11, b';');
```

The prefix consumes three bytes and returns `(4, true)`. The first search
returns `(4, false)` because offset 6 is outside its window. Once the
caller makes more bytes available, the second search returns `(6, true)`.
It stops at the first semicolon even though another occurs at offset 10.

Check the flag before consuming anything. The [field parser](tests/src/main.rt)
shows how to retry the whole field at offset 1 if either operation fails.
On success it advances past the semicolon. It accepts an empty value.

## Window and cursor rules

Both [operations](src/lib.rt) take a slice, a start offset, an exclusive
end and a search value. They return an absolute byte offset and a success
flag. A valid window has `start <= end <= bytes.len()`. Reversed windows
and out-of-range endpoints return `(start, false)` without inspecting
packet bytes. The caller can pass any `usize`, including `usize::MAX`.

| Search within `;a;;b;` | Result | Reason |
| --- | --- | --- |
| Find `;` in `[0, 6)` | `(0, true)` | A match at zero |
| Find `:` in `[0, 6)` | `(0, false)` | No match anywhere in the window |
| Find `;` in `[1, 6)` | `(2, true)` | Offset 2 precedes matches at 3 and 5 |
| Find `;` in `[1, 2)` | `(1, false)` | Both adjacent delimiters are outside |
| Find `;` in `[0, 7)` | `(0, false)` | The requested end exceeds the slice |
| Consume `a;` in `[1, 3)` | `(3, true)` | The prefix fits exactly |
| Consume `a;` in `[1, 2)` | `(1, false)` | The final byte falls outside the field |
| Consume an empty prefix in `[6, 6)` | `(6, true)` | Empty prefixes match any valid window |

`find_byte` takes a `u8`. The [loop invariant](proofs/Invariants.antt)
tracks the part already scanned. The compiler's
[`Lacks` predicate](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/library/core/specs/Text/Bytes.antt)
excludes the target at every position in that part. The `first` clause
covers all bytes before a match. On a miss, `absent` covers the entire
valid window.

`consume_prefix` takes a `&[u8]`. It checks the remaining capacity before
adding the prefix length. On a match it returns the first position after
the prefix. Both operations are allocation-free and accept arbitrary
bytes, including zero and bytes outside ASCII. They perform no Unicode
conversion or case folding.

## Check the examples

From the Core root, compare the [generated vectors](tests/src/cases.rt)
with Python's `bytes.find` and `bytes.startswith`. The
[reference check](tests/reference.py) also enumerates short strings
over three byte values and tests valid and invalid windows. Use
`--emit` to print the proposed fixture.

```sh
python3 -B text/tests/reference.py
```

On the [Linux proof host](../README.md#build-and-check), run the native
consumer and the [negative control](tests/wrong/src/lib.rt).

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //text/tests:text_vectors
bash text/tests/negative.sh
```

The executable returns zero after 37 cases or the first failing case
number. The deliberately incorrect search skips offset zero. With two
adjacent delimiters it finds a real delimiter at offset 1. The negative
check requires exactly the open `returns-clause-first` proof obligation.
