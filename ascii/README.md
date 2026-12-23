# ASCII digits and decimal lengths

Add `//ascii:stack_ascii` to a Rattle target's dependencies. From another
Bazel module use `@rattlestack_core//ascii:stack_ascii` with a checkout
containing this library. The [implementation](src/lib.rt) uses no other
Core crate.

## Read a length across two chunks

Suppose a stream ends one chunk with `4` and starts the next with `2,`.
Pass each ASCII digit to the same accumulator and stop at the delimiter.

```rust
use stack_ascii::{decimal_digit, hex_digit, push_decimal_u32};

let (prefix, first) = push_decimal_u32(0, b'4');
let (length, second) = push_decimal_u32(prefix, b'2');
let (kept, accepted) = push_decimal_u32(length, b',');
```

The first two steps return `(4, true)` and `(42, true)`. The comma
returns `(42, false)`. In a parser, check the flag after every step.
Only advance on success. Inspect the current byte to decide whether it
is an allowed delimiter. A rejected decimal digit means the value overflowed.
Track whether you have seen a digit if an empty field must be rejected.

| Call | Result | Meaning |
| --- | --- | --- |
| `decimal_digit(b'0')` | `(0, true)` | A valid zero |
| `decimal_digit(b'+')` | `(0, false)` | Signs are outside the digit range |
| `hex_digit(b'A')` | `(10, true)` | Uppercase hex |
| `hex_digit(b'f')` | `(15, true)` | Lowercase hex |
| `hex_digit(b'g')` | `(0, false)` | Outside both letter ranges |
| `push_decimal_u32(429496729, b'5')` | `(4294967295, true)` | Exactly `u32::MAX` |
| `push_decimal_u32(429496729, b'6')` | `(429496729, false)` | Overflow preserves the prefix |

All three functions accept every byte. The digit decoders return a
`(u8, bool)` with a value bounded by 9 or 15. The accumulator takes any
`u32` prefix and returns a `(u32, bool)`. It computes the candidate in
`u64` before narrowing. No allocation or input buffer is required.

## Check the contracts and examples

The [cross-crate consumer](tests/src/main.rt) decodes a pair of hex digits
and appends two decimal bytes as one operation. If the second byte
overflows, it restores the original prefix so the caller can retry.

From the Core root, run the following commands. The Python check compares
the checked-in [fixtures](tests/src/cases.rt) with Python's integer parser
offline. The remaining commands require Bazel, Rattle and `RATTLE_HOME`.

```sh
python3 -B ascii/tests/reference.py
bazel --ignore_all_rc_files build --override_module="rattle=$RATTLE_HOME/rattle" //ascii:stack_ascii //ascii/tests:ascii_vectors
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //ascii/tests:ascii_vectors
bash ascii/tests/negative.sh
```

The executable returns zero on success or the number of the first
failing case. It includes eight consumer examples, 38 decimal and hex
comparisons and 29 accumulation steps. The [negative control](tests/wrong/src/lib.rt)
intentionally resets the prefix after a failed append. The script expects
only `returns-clause-kept` to remain open for `reset_on_failure`.
