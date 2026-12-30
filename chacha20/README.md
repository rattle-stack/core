# stack_chacha20

The ChaCha20 stream cipher of RFC 8439: a 256-bit key, a 96-bit nonce and a 32-bit block counter.
Each public function is proved equal to a definition written from sections 2.1 to 2.4 of the RFC.
Nothing allocates and nothing can panic.

**Read this before use.**

- **Never use a nonce twice with the same key.** Two messages sent with the same key, nonce and
  counter give away the xor of the two messages. No function here can detect it.
- **This is encryption without authentication.** Whoever can change the ciphertext can flip any
  chosen bit of the message, and the reader is not told. It needs a MAC beside it, such as
  Poly1305 in the RFC's AEAD, checked before the message is used. This library has none.
- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.

## Functions

```rattle
use stack_chacha20::{block, quarter_round, xor_stream};

let (a, b, c, d) = quarter_round(0x11111111, 0x01020304, 0x9b8d6f43, 0x01234567);
// a is 0xea2a92f4, as in RFC 8439 section 2.1.1

let pad = block(&key, 1, &nonce);                  // 64 bytes of keystream
let sent = xor_stream(&key, 1, &nonce, &mut data); // encrypts data in place
let back = xor_stream(&key, 1, &nonce, &mut data); // the same call decrypts it
```

| Function | Contract |
|---|---|
| `quarter_round(a, b, c, d: u32) -> (u32, u32, u32, u32)` | `result ≡ specs.quarter a b c d` |
| `block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64]` | `result ≡ specs.block key.now counter nonce.now` |
| `xor_stream(key, counter, nonce, data: &mut [u8]) -> bool` | see below |

`xor_stream` has five clauses:

| Clause | Statement |
|---|---|
| `accepts` | if `data` has at most `64 * (2^32 - counter)` bytes, the result is true |
| `valid` | if the result is true, `data` has at most that many bytes |
| `value` | if the result is true, `data.new ≡ specs.chacha20 key.now counter nonce.now data.old` |
| `size` | the length of `data` never changes |
| `kept` | if the result is false, `data` is unchanged |

### The length limit

The counter has 32 bits, so one key and nonce give at most 2^32 blocks, which is 256 GiB from
counter 0. `xor_stream` checks the length first and returns false if a block number would pass
2^32 - 1. The counter never wraps. A message that ends exactly with block 2^32 - 1 is accepted.

## The definition

`specs/Defs.antt` follows the RFC's sections:

- `rotl n k`: rotate a 32-bit word left. `quarter a b c d`: the quarter round (2.1).
- `quarter_at s x y z w`: QUARTERROUND(x, y, z, w) on a state of sixteen words (2.2).
- `column_round`, `diagonal_round`, `double_round`, `rounds n`: the rounds (2.3). `rounds 10` is the
  RFC's twenty rounds.
- `word`, `initial`, `add_words`, `serialise`: read the first state, add two states, write bytes (2.3).
- `block key counter nonce`: the 64 keystream bytes of one block (2.3).
- `keystream key counter nonce i`: byte number `i`, which is byte `i % 64` of block `counter + i / 64`.
- `chacha20 key counter nonce bytes`: each byte xored with the keystream byte at its position (2.4).

The definitions take lists of any length and any natural number. They mean the RFC's functions
only for a 32-byte key, a 12-byte nonce and block numbers below 2^32. The types and the checks of
the Rattle functions guarantee that. `store` and `xor_first` describe the loops of the code and are
not part of the standard.

## Lemmas

Other crates may import these from `Rattle.stack_chacha20.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Stream.chacha20-twice` | `chacha20 k c n (chacha20 k c n bytes) ≡ bytes`, so the same call decrypts |
| `Stream.chacha20-length` | the result is as long as the input |
| `Stream.chacha20-append` | if `length xs ≡ 64 * m`, then `chacha20 k c n (xs ++ ys) ≡ chacha20 k c n xs ++ chacha20 k (c + m) n ys` |
| `Stream.block-length` | a block has 64 bytes |
| `Stream.xor_from-twice`, `xor_from-append`, `xor_from-shift` | the same facts for any stream |
| `Vectors.quarter-rfc` | section 2.1.1 |
| `Vectors.quarter_at-rfc` | section 2.2.1 |
| `Vectors.block-rfc` | section 2.3.2, all 64 bytes |
| `Vectors.chacha20-rfc` | section 2.4.2, all 114 bytes |

The `Vectors` lemmas are proved by computation: the checker runs the definitions on the RFC's
input. `Loops` and `Words` hold steps of the proofs.

## What the contracts do not say

- Nothing about secrecy. No statement here says that the keystream is hard to predict.
- Nothing about timing. The code has no branch, index, shift amount or division that depends on
  key, keystream or data bytes: only the length and the position decide what runs. That is how the
  source is written. It is not proved.
  A [timing test](https://github.com/rattle-stack/core/tree/main/timing) runs the
  compiled code with six secrets and compares every step.
- Copies of the key and keystream stay on the stack after a call. Nothing erases them.
- Nothing about speed. The code handles one byte at a time.
- The older ChaCha20 with a 64-bit nonce and a 64-bit counter is not here, and neither is XChaCha20.

## Tests

`python3 -B chacha20/tests/reference.py` needs no compiler. It holds an independent model that works
on rows of a matrix, and checks it against twelve RFC 8439 vectors: sections 2.1.1, 2.2.1, 2.3.2 and
2.4.2, all five of appendix A.1 and all three of A.2. It then checks that `tests/src/cases.rt` is
current. `--emit` prints that file.

`tests/` builds `chacha20_vectors`, which returns 0 or the number of the first failing case. It has
those twelve vectors and 18 more cases from the model: lengths around the edge of a block, and
counters at the end of their range, accepted and refused. Three functions in `tests/src/main.rt`
have contracts of their own, proved from the lemmas: the quarter round of section 2.1.1,
encrypting and then decrypting, and encrypting a message in two pieces.

`tests/wrong/` is a negative control. It decrypts from the next counter instead of the one used to
encrypt, and its trial must fail at the `same` clause. `tests/negative.sh` checks that.
