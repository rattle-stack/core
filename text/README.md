# Search byte fields and decode UTF-8

Add `//text:stack_text` to a Rattle target. From another Bazel module use
`@rattlestack_core//text:stack_text`. This library takes byte slices and
has no dependency on another Core crate.

## Decode one Unicode scalar

`decode_utf8(bytes, cursor)` returns `(next, value, valid)` with a
`usize` byte offset and a `u32` code point. It checks only the scalar
starting at the requested offset. A tag before it or malformed data
after it does not affect a successful read.

```rust
use stack_text::decode_utf8;

let bytes = [0xffu8, 0xe2, 0x82, 0xac, 0];
let (retry, missing, short) = decode_utf8(&bytes[..3], 1);
let (next, euro, valid) = decode_utf8(&bytes, retry);
let (end, nul, present) = decode_utf8(&bytes, next);
```

The first call returns `(1, 0, false)`. The final byte of the euro sign
has yet to arrive. The second call returns `(4, 0x20ac, true)` and the
third returns `(5, 0, true)`. Always check the flag because U+0000 is
valid.

| Input at the cursor | Outcome |
| --- | --- |
| `c2 80` | U+0080, the smallest two-byte scalar |
| `c0 80` | Rejected as an overlong NUL |
| `ed 9f bf` | U+D7FF, immediately before the surrogate range |
| `ed a0 80` | Rejected as a surrogate |
| `f4 8f bf bf` | U+10FFFF, the largest scalar |
| `f4 90 80 80` | Rejected as out of range |

An empty input, invalid offset, malformed encoding or truncated scalar
returns `(cursor, 0, false)`. If the input is incomplete, keep the bytes
and retry after more arrive. The same failure also covers permanent
errors, so a loop must have an error or end-of-input policy.

The [byte-range specification](specs/Lib.antt) follows the
[UTF-8 encoding grammar](https://www.rfc-editor.org/rfc/rfc3629.html#section-4).
The [contracts](src/lib.rt) specify both which sequences succeed and
which bytes each successful width requires. A successful scalar consumes
one to four bytes. The decoder does no normalization, case folding or
whole-string validation. A byte order mark decodes to U+FEFF.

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

Both [search operations](src/lib.rt) take a slice, a start offset, an exclusive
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
python3 -B text/tests/utf8/reference.py
```

The [UTF-8 reference](tests/utf8/reference.py) generates 54 boundary cases
using Python's strict codec. It checks a separate bit model against all
1,112,064 encodable scalar values, all 2,048 surrogate encodings and
all 65,536 possible first-byte pairs with two fixed continuations. The
Python sweep checks the model. Use the Rattle executable for the library.

On the [Linux proof host](../README.md#build-and-check), run both native
consumers and the negative controls.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //text/tests:text_vectors
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //text/tests/utf8:utf8_vectors
bash text/tests/negative.sh
```

The executables return the first failing case number or zero on success.
The search consumer checks 37 cases. The [UTF-8 consumer](tests/utf8/src/main.rt)
checks 60 cases, including a reader that can accept only a single UTF-16
code unit. It must preserve the cursor for a supplementary scalar.

* The [incorrect search](tests/wrong/src/lib.rt) skips offset zero. With
  adjacent delimiters it finds a real match at 1 and fails
  `returns-clause-first`.
* The [incorrect decoder](tests/utf8/wrong/src/lib.rt) accepts every
  continuation after `ed`, including the surrogate U+D800. It fails
  `returns-clause-scalar`.

Each negative check requires just its named proof obligation to remain open.
