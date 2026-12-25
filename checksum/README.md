# Checksums over byte slices

Use `//checksum:stack_checksum` in Core. The [library](src/lib.rt) needs no
other Core crate. It has three checksums: Adler-32, Fletcher-16 and the
Internet checksum of RFC 1071. Each one is proved equal to a definition
over the list of bytes, and each can take its data in pieces. Every
function runs in time linear in the slice, allocates nothing and cannot
panic.

Each checksum has the same four functions.

| Function | What it does |
| --- | --- |
| `NAME_start()` | The state before any byte |
| `NAME_update(state, bytes)` | The state after more bytes |
| `NAME_finish(state)` | The checksum that a state stands for |
| `NAME(bytes)` | The checksum of a whole slice |

A state is a small tuple that the caller keeps. No function fails, so
there is no flag to check.

## Adler-32

```rust
use stack_checksum::{adler32, adler32_finish, adler32_start, adler32_update};

let whole = adler32(b"Wikipedia");                      // 0x11e60398
let state = adler32_update(adler32_start(), b"Wiki");
let pieces = adler32_finish(adler32_update(state, b"pedia"));
```

Both give `0x11e60398`. The state is `(a, b)` as `(u32, u32)`, and it
starts at `(1, 0)`.

The definition, in [specs/Defs.antt](specs/Defs.antt): `a` is one plus the
sum of the bytes, and `b` is the sum of the values that `a` takes after
each byte, both modulo 65521. The checksum is `b * 65536 + a`. The
definition adds everything first and reduces once. The code reduces after
every byte, so its additions stay far below `u32::MAX`, and the proof
shows that the two agree.

## Fletcher-16

```rust
use stack_checksum::{fletcher16, fletcher16_finish, fletcher16_start, fletcher16_update};

let whole = fletcher16(b"abcde");                       // 0xc8f0
let state = fletcher16_update(fletcher16_start(), b"ab");
let pieces = fletcher16_finish(fletcher16_update(state, b"cde"));
```

The state is `(c0, c1)` as `(u16, u16)`, and it starts at `(0, 0)`. `c0`
is the sum of the bytes and `c1` is the sum of the values that `c0`
takes, both modulo 255. The checksum is `c1 * 256 + c0`. This is the
plain Fletcher-16. It does not compute the two check bytes that some
protocols append to make the total come to zero.

## The Internet checksum

```rust
use stack_checksum::{inet_checksum, inet_finish, inet_start, inet_update};

let packet = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
let whole = inet_checksum(&packet);                     // 0x220d
let state = inet_update(inet_start(), &packet[..3]);
let pieces = inet_finish(inet_update(state, &packet[3..]));
```

The state is `(sum, high)` as `(u32, bool)`, and it starts at
`(0, true)`. `sum` is the one's-complement sum so far, at most 65535.
`high` says whether the next byte is the high byte of a word, so a piece
may have an odd length, as the first one does here.

The definition: read the bytes as big-endian 16-bit words, with a zero
after a last byte that has no partner. Add the words as plain numbers.
Fold the total `n` to `n - (n - 1) / 65535 * 65535`, which is 0 for 0 and
otherwise `(n - 1) % 65535 + 1`. That is the value that adding with
end-around carry reaches. The checksum is 65535 minus the folded sum.

`inet_checksum` returns the number, not two bytes. To send it, write the
high byte first.

## What the contracts promise

| Function | Contract |
| --- | --- |
| `adler32(bytes)` | `result ≡ specs.adler32 bytes` |
| `adler32_start()` | `result ≡ specs.adler_state []` |
| `adler32_update(state, bytes)` | `result ≡ specs.adler_update state bytes`. Both parts are below 65521. If `state` is the state of `before`, the result is the state of `before ++ bytes`. |
| `adler32_finish(state)` | `result ≡ state.1 % 65521 * 65536 + state.0 % 65521`. If `state` is the state of `bytes`, the result is `specs.adler32 bytes`. |
| `fletcher16*` | The same four, with `specs.fletcher16`, `specs.fletcher_state`, `specs.fletcher_update`, 255 and 256 |
| `inet_checksum(bytes)` | `result ≡ specs.inet_checksum bytes` |
| `inet_start()` | `result ≡ specs.inet_state []` |
| `inet_update(state, bytes)` | `result ≡ specs.inet_update state bytes`. The sum is at most 65535. If `state` is the state of `before`, the result is the state of `before ++ bytes`. |
| `inet_finish(state)` | `result ≡ 65535 - specs.ones_fold state.0`. If `state` is the state of `bytes`, the result is `specs.inet_checksum bytes`. |

No function has a `requires`. An update accepts any state, also one that
was never reduced, and reduces it on the way in.

Other crates may import these lemmas from [lemmas/](lemmas).

| Lemma | Says |
| --- | --- |
| `adler_update-append`, `fletcher_update-append`, `inet_update-append` | The splitting law: updating with `xs ++ ys` is updating with `xs` and then with `ys`, from any state |
| `adler_update-state`, `fletcher_update-state`, `inet_update-state` | Updating the state of `before` gives the state of `before ++ bytes` |
| `two_sums-append`, `running-append`, `sum-append` | The same for any modulus, and for the plain sums |
| `word_sum-words` | The byte-at-a-time sum that the loop follows is the sum of the big-endian words |
| `ones_fold-pos`, `ones_fold-small`, `ones_fold-carry`, `ones_fold-absorb` | The fold is the remainder with 65535 in place of 0, keeps 16-bit numbers, and is what end-around carry computes |
| `inet_checksum-verifies` | A message of even length followed by its own checksum, high byte first, has checksum 0 |

## What they do not promise

- Nothing here says how good a checksum is. No theorem bounds which
  errors go undetected, and none of these is a defence against changes
  made on purpose.
- The definitions are this library's reading of RFC 1950 and RFC 1071.
  The proofs tie the code to the definitions.
  [tests/reference.py](tests/reference.py) compares the definitions with
  zlib and with the loops that the RFCs give, on a few hundred inputs.
  That comparison is a test, not a proof.
- `inet_checksum-verifies` covers a checksum appended to a message of even
  length. It does not cover a checksum field in the middle of a header,
  which a caller handles by summing the header with that field as zero.
- A state says nothing of how many bytes it has seen. The caller keeps
  the pieces in order.
- The contracts say nothing of speed. The loops reduce after every byte,
  which is simple to bound and slower than reducing once per block.

## Tests

[tests/src/main.rt](tests/src/main.rt) runs each checksum whole and in two
pieces against known values, and returns the number of the first case
that fails. Its three `*_in_two` functions also carry a contract, proved
from the update contracts alone: two pieces give the checksum of the
whole slice. [tests/wrong](tests/wrong) is a copy of `adler32_update`
with modulus 65536 for `a`. Its trial must fail at the loop's step, and
[tests/negative.sh](tests/negative.sh) checks that.
