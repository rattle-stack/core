# SLIP framing (RFC 1055)

Use `//slip:stack_slip` in Core. The [library](src/lib.rt) needs no
other Core crate. It takes caller-owned slices and allocates nothing.
Each function reads its input once or twice and does no other work.

## Wire format

SLIP puts packets on a byte stream, such as a serial line. A frame is
the stuffed body of a packet followed by one END byte.

| Name | Byte | Meaning |
| --- | --- | --- |
| `END` | `c0` | Closes a frame |
| `ESC` | `db` | Starts a two-byte escape |
| `ESC_END` | `dc` | After `ESC`, stands for `c0` |
| `ESC_ESC` | `dd` | After `ESC`, stands for `db` |

| Packet | Frame |
| --- | --- |
| Empty | `c0` |
| `41 42` | `41 42 c0` |
| `c0` | `db dc c0` |
| `db` | `db dd c0` |
| `01 c0 db dc dd 02` | `01 db dc db dd dc dd 02 c0` |

`dc` and `dd` are ordinary bytes unless they follow an `ESC`.
This library writes no END before a frame. RFC 1055 allows a sender
to add one. A reader here sees that as an empty frame of one byte.

## The specification

[`specs/Defs.antt`](specs/Defs.antt) defines the format over lists of
numbers. Contracts and lemmas are stated with these names.

| Name | Meaning |
| --- | --- |
| `stuff xs` | The escaped body of `xs`, without the END |
| `unstuff xs` | The body with each escape pair replaced by its byte |
| `has_end xs` | Whether `xs` holds an END byte |
| `NoEnd xs` | `has_end xs ≡ false` |
| `body xs` | The bytes of `xs` before its first END |
| `well_formed xs` | Every `ESC` in `xs` is followed by `ESC_END` or `ESC_ESC` |

`unstuff` is defined for every list. After an `ESC` it lets any other
byte through as it is, and it drops an `ESC` at the very end. The
functions below never return such a result: they report `BAD_ESCAPE`.

## The lemmas

[`lemmas/Framing.antt`](lemmas/Framing.antt) holds the proofs that
other crates may import, from `Rattle.stack_slip.specs.Lemmas.Framing`.
They are about the lists alone and hold for every list.

| Lemma | Statement |
| --- | --- |
| `unstuff-stuff` | `unstuff (stuff xs) ≡ xs` |
| `stuff-no_end` | `NoEnd (stuff xs)`: a boundary can't appear inside a body |
| `stuff-well_formed` | `well_formed (stuff xs) ≡ true` |
| `length-stuff-le`, `length-le-stuff` | `length xs ≤ length (stuff xs) ≤ 2 * length xs` |
| `length-unstuff-le` | `length (unstuff xs) ≤ length xs` |
| `body-no_end`, `length-body-le` | `NoEnd (body xs)`, and `body xs` is no longer than `xs` |
| `frame-splits` | With an END, `xs ≡ body xs ++ (192 ∷ drop (length (body xs) + 1) xs)` |
| `body-frame`, `has_end-frame` | `NoEnd b → body (b ++ (192 ∷ rest)) ≡ b`, and that list has an END |
| `body-stuffed` | `body (stuff xs ++ (192 ∷ rest)) ≡ stuff xs` |
| `no_end-at` | `NoEnd xs → get_elem? xs i ≢ Some 192` |

Together they give the round trip: what `encode` writes, `decode`
reads back as the same packet, whatever follows the frame. The tests'
[`round_trip`](tests/src/main.rt) proves that for the two functions.

## Encoding

```rust
use stack_slip::{encode, stuffed_len};

let packet = [0x01u8, 0xc0, 0xdb];
let (body, _) = stuffed_len(&packet);
let mut wire = [0xeeu8; 8];
let (written, ok) = encode(&packet, &mut wire);
```

`body` is 5. `written` is 6 and `wire` becomes
`01 db dc db dd c0 ee ee`.

| Function | Contract |
| --- | --- |
| `stuffed_len(input)` | Returns `(length (stuff input), true)`. The flag is always true, since a byte slice is shorter than half the address space. If it were false, the length would not fit a `usize`. |
| `encode(input, output)` | Succeeds exactly when `length (stuff input) < length output`. Then the count is `length (stuff input) + 1` and the output is `stuff input ++ (192 ∷ rest)`, where `rest` is the old output past the count. Otherwise it returns `(0, false)` and the output is unchanged. |

An output of `2 * input.len() + 1` bytes is always enough.

## Decoding

```rust
use stack_slip::{COMPLETE, decode, decoded_len};

let wire = [0x01u8, 0xdb, 0xdc, 0xdb, 0xdd, 0xc0, 0x41];
let (span, size, measured) = decoded_len(&wire);
let mut packet = [0x77u8; 4];
let (used, written, status) = decode(&wire, &mut packet);
```

Both calls report `COMPLETE` with 6 bytes consumed and 3 decoded.
`packet` becomes `01 c0 db 77`. The next frame starts at `wire[used..]`.

Both functions look only at the first frame: `body input`, the bytes
before the first END. They return (bytes consumed, decoded length or
bytes written, status).

| Status | When | Consumed | Length | Output of `decode` |
| --- | --- | --- | --- | --- |
| `COMPLETE` (0) | There is an END and the body is well formed (and fits the output) | `length (body input) + 1` | `length (unstuff (body input))` | `unstuff (body input)`, then the old output past it |
| `NEED_MORE` (1) | `NoEnd input` | 0 | 0 | Unchanged |
| `BAD_ESCAPE` (2) | There is an END and the body is not well formed | `length (body input) + 1` | 0 | Unchanged |
| `OUTPUT_SHORT` (3), `decode` only | The body is well formed and `length output < length (unstuff (body input))` | 0 | 0 | Unchanged |

Each row is an `ensures` clause that goes from the status to the facts.
The four conditions cover every input and exclude each other, so the
status is also determined by them. After `BAD_ESCAPE` the caller may
skip the consumed bytes and read the next frame. After `OUTPUT_SHORT`
`decoded_len` gives the size that is needed.

## What the contracts do not cover

- A broken pair in a body with no END yet is not reported early.
  The status is `NEED_MORE` until the END arrives, then `BAD_ESCAPE`.
- RFC 1055 lets a receiver pass a byte after a stray `ESC` through.
  These functions refuse the whole frame instead.
- There is no limit on the size of a frame, and no checksum. SLIP has
  neither. A lost END joins two packets, and nothing here detects it.
- `decode` reads the frame twice, once to measure and once to write.
  The contracts say nothing about time.
- Checking the tests binary proves its functions safe and `round_trip`
  correct, but does not run it. Running `//slip/tests:slip_vectors`
  checks the vectors. It exits with 0, or with the number of the first
  failing case.

## Tests

[`tests/reference.py`](tests/reference.py) is an independent model in
Python. It generates [`tests/src/cases.rt`](tests/src/cases.rt), checks
that the file is current, and compares two models of its own on every
short string of the special bytes. [`tests/wrong`](tests/wrong) is a
copy of `stuffed_len` that counts `ESC` as one byte. Its trial must
fail at the loop invariant, and [`tests/negative.sh`](tests/negative.sh)
checks that.
