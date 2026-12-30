# stack_poly1305

The Poly1305 authenticator of RFC 8439 section 2.5: a 16-byte tag from a 32-byte one-time key and a
message. Each public function is proved equal to a definition written from that section, for every
key and every message. Nothing allocates and nothing can panic.

**Read this before use.**

- **Use a key for one message only.** The key is a pair (r, s). The tag is a polynomial in r, whose
  coefficients are the message's blocks, plus s. Two tags under one key let anyone subtract them: s
  cancels, and what is left is an equation for r with few solutions. Whoever knows r and s can forge
  a tag for any message. No function here can detect a second use.
- **This is why the RFC's AEAD derives a fresh key each time.** It runs ChaCha20 on the long-term
  key, the message's nonce and block counter 0, and takes the first 32 bytes as the Poly1305 key
  (section 2.6). A new nonce gives a new one-time key, so a nonce must not repeat either.
- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.
- **Compare tags in constant time.** Do not use `==` on a tag that you received. This library only
  computes tags.

## Functions

```rattle
use stack_poly1305::{poly1305, Poly1305};

let tag = poly1305(&one_time_key, message);

// The same for a message in pieces, here what the AEAD of section 2.8 authenticates.
let mut state = Poly1305::new(&one_time_key);
state.absorb_padded(associated_data);   // the piece, then zeros up to a multiple of 16
state.absorb_padded(ciphertext);
state.absorb(&lengths);                 // two 64-bit lengths, 16 bytes
let tag = state.finish();
```

| Function | Contract |
|---|---|
| `poly1305(key: &[u8; 32], message: &[u8]) -> [u8; 16]` | `result ≡ specs.poly1305 key.now message.now` |
| `Poly1305::new(key: &[u8; 32]) -> Poly1305` | `result ≡ specs.after key.now []` |
| `absorb(&mut self, data: &[u8])` | see below |
| `absorb_padded(&mut self, data: &[u8])` | the same, with `specs.pad16 data.now` in place of `data.now` |
| `finish(self) -> [u8; 16]` | `value`: the tag of the state. `complete`: if `self ≡ specs.after key msg`, then `result ≡ specs.poly1305 key msg` |

Contracts see a `Poly1305` as a `specs.State`: the clamped r, the accumulator below 2^130 - 5, and
s. `specs.after key msg` is the state once the message so far is `msg`. `absorb` has two clauses:

| Clause | Statement |
|---|---|
| `state` | the new state is the old one with the RFC's loop run over `data`, whatever the old state was |
| `extends` | if `self.old ≡ specs.after key before` and the length of `before` is a multiple of 16, then `self.new ≡ specs.after key (before ++ data.now)` |

### Pieces must be whole blocks

There is no buffer between calls. Every piece but the last must have a multiple of 16 bytes. If a
shorter piece is followed by another, the result is not the tag of the joined message, and
`extends` promises nothing about it. `absorb_padded` always ends on a whole block.

There is no limit on the message's length other than what a slice can hold.

## The definition

`specs/Defs.antt` follows the RFC's pseudocode:

- `number` and `bytes 16` are `le_bytes_to_num` and `num_to_16_le_bytes`. `modulus` is 2^130 - 5.
- `clamp`, `r_part`, `s_part`: the two halves of the key.
- `block_value block`: the block's number with a 1 byte after its last byte.
- `absorb r a msg`: the loop, `a = (a + n) * r % P` for each of the ceil(length / 16) blocks.
- `poly1305 key msg`: the loop from 0, plus s, modulo 2^128, as 16 bytes.
- `State`, `after`, `tag` and `pad16` serve the incremental form. `limbs` and `IsReduced` describe
  how the code holds the accumulator. They are not in the RFC's pseudocode.

The definitions take lists of any length. They mean the RFC's function for a 32-byte key and a list
of bytes, which the types of the Rattle functions guarantee.

## Lemmas

Other crates may import these from `Rattle.stack_poly1305.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `Blocks.absorb-append` | if `length xs` is a multiple of 16, `absorb r a (xs ++ ys) ≡ absorb r (absorb r a xs) ys` |
| `Blocks.after-append` | the same for states |
| `Blocks.tag-after` | `tag (after key msg) ≡ poly1305 key msg` |
| `Blocks.length-pad16` | `length (pad16 xs) % 16 ≡ 0` |
| `Blocks.whole-append` | joining two lists of whole blocks gives whole blocks |
| `Blocks.pad16-whole` | `pad16` changes nothing if the length is a multiple of 16 |
| `Vectors.r_part-rfc`, `absorb-rfc`, `poly1305-rfc` | section 2.5.2: the clamped r, the last accumulator and the tag |
| `Vectors.poly1305-a3-4` to `poly1305-a3-11` | vectors 4 to 11 of section A.3, which include the values around 2^130 - 5 |

The `Vectors` lemmas are proved by computation: the checker runs the definitions on the RFC's
input. `Arithmetic` and `Buffers` hold steps of the proofs. `padded_pieces` in `tests/src/main.rt`
shows how a caller uses the `extends` clauses. No lemma uses that 2^130 - 5 is prime.

## How the code computes

The accumulator is three 64-bit limbs of 44, 44 and 42 bits, multiplied into 128-bit products. The
last reduction has no branch. It computes one bit, `over`, which says whether the accumulator is
at least 2^130 - 5, and adds `5 * over`. The 2^130 that must then go is dropped by keeping 128 bits.

## What the contracts do not say

- Nothing about security. No statement here says that a tag is hard to forge.
- Nothing about timing. No branch, index, shift amount or division depends on key, accumulator or
  message bytes: only lengths decide what runs. That is how the source is written. It is not proved.
  A [timing test](https://github.com/rattle-stack/core/tree/main/timing) runs the
  compiled code with six secrets and compares every step.
- Copies of the key and accumulator stay on the stack after a call. Nothing erases them.
- Nothing about speed.

## Tests

`python3 -B poly1305/tests/reference.py` needs no compiler. It holds an independent model that
evaluates the polynomial with big integers, and checks it against thirteen RFC 8439 vectors: section
2.5.2, all eleven of section A.3, and the tag of the AEAD example in section 2.8.2. It then checks
that `tests/src/cases.rt` is current. `--emit` prints that file.

`tests/` builds `poly1305_vectors`, which returns 0 or the number of the first failing case. It has
those thirteen vectors and 33 more cases from the model: lengths at the edge of a block, keys and
messages of all ones, accumulators from 2^130 - 6 to 2^130 + 1, and padded pieces. Two functions in
`tests/src/main.rt` have contracts of their own, proved from the lemmas: the tag of section 2.5.2,
and the tag of two padded pieces and a block of lengths.

`tests/wrong/` is a negative control. It forgets to pad the first piece, and its trial must fail at
the `joined` clause. `tests/negative.sh` checks that.
