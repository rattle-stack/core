# stack_aead

AEAD_CHACHA20_POLY1305 of RFC 8439 section 2.8: encryption with a 16-byte tag that covers the
ciphertext and some associated data, which is sent in the clear. Both functions are proved equal to
definitions written from the RFC. Nothing allocates and nothing can panic.

**Read this before use.**

- **Never use a nonce twice with the same key.** ChaCha20 would give both messages the same
  keystream, so the xor of the two ciphertexts is the xor of the two messages. Poly1305 would use
  the same one-time key for both, and two tags under one such key let an attacker solve for part of
  it and forge tags. No function here can detect a repeated nonce. A counter that is stored before
  each message is sent is the usual choice.
- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.
- **Check the flag that `seal` returns.** If it is false, `data` still holds the plaintext.

## Functions

```rattle
use stack_aead::{open, seal};

// Sender: encrypts data in place.
let (tag, sealed) = seal(&key, &nonce, header, &mut data);

// Receiver: checks the tag, then decrypts data in place.
if open(&key, &nonce, header, &mut data, &tag) {
    // data is the message.
} else {
    // data is still the ciphertext that arrived.
}
```

The key is a `[u8; 32]` and the nonce a `[u8; 12]`.

`seal(key, nonce, aad, data: &mut [u8]) -> ([u8; 16], bool)`

| Clause | Statement |
|---|---|
| `accepts`, `valid` | the flag is true exactly when `data` has at most 274,877,906,880 bytes |
| `value` | if it is true, `data.new ≡ specs.encrypt key nonce data.old` |
| `tag` | if it is true, the tag is `specs.tag key nonce aad` of that ciphertext |
| `size` | the length of `data` never changes |
| `kept`, `blank` | if it is false, `data` is unchanged and the 16 returned bytes are zeros |

`open(key, nonce, aad, data: &mut [u8], tag: &[u8; 16]) -> bool`

| Clause | Statement |
|---|---|
| `accepts` | if the length is allowed and `tag` is `specs.tag key nonce aad data.old`, the result is true |
| `allowed`, `authentic` | if the result is true, both of those hold |
| `value` | if the result is true, `data.new ≡ specs.decrypt key nonce data.old` |
| `size` | the length of `data` never changes |
| `kept` | if the result is false, `data` is unchanged |

So `open` never leaves plaintext behind for a message that it refuses.

### Length limits

A message has at most 64 * (2^32 - 1) bytes, the RFC's limit. ChaCha20 has 2^32 blocks for one key
and nonce, and block 0 makes the one-time key. Longer data is refused. Associated data may have any
length that a slice can hold, which is below the RFC's limit of 2^64 - 1 bytes.

## The definition

`specs/Defs.antt` follows the RFC and uses the definitions of [`chacha20`](../chacha20/README.md)
and [`poly1305`](../poly1305/README.md):

- `one_time_key key nonce`: the first 32 bytes of the block with counter 0 (section 2.6).
- `mac_data aad sent`: `pad16 aad ++ pad16 sent ++ le64 (length aad) ++ le64 (length sent)`.
- `encrypt` and `decrypt`: ChaCha20 from counter 1.
- `tag key nonce aad sent`: Poly1305 of `mac_data` under the one-time key.
- `seal key nonce aad text`: the ciphertext and its tag.
- `Opens key nonce aad sent mac text`: the receiver accepts `sent` with the tag `mac`, and reads
  `text`.

The definitions take lists of any length. They mean the RFC's functions for a 32-byte key, a 12-byte
nonce and lists of bytes, which the types of the Rattle functions guarantee.

## Lemmas

Other crates may import these from `Rattle.stack_aead.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `RoundTrip.open-seal` | if `text` has an allowed length, what `seal` makes of it opens to `text` |
| `RoundTrip.opens-one` | a ciphertext with its tag opens to one message only |
| `RoundTrip.decrypt-encrypt`, `encrypt-length` | decryption undoes encryption, and the length stays |
| `Vectors.one_time_key-rfc`, `seal-rfc` | section 2.8.2: the one-time key, all 114 bytes of ciphertext and the tag |
| `Vectors.open-a5` | section A.5: the receiver accepts it and reads the RFC's 265 bytes |

The `Vectors` lemmas are proved by computation: the checker runs the definitions on the RFC's
input. `Lengths` holds a step of the proofs.

## What the contracts do not say

- Nothing about security. No statement here says that a tag is hard to forge or that a ciphertext
  hides its message. `open` accepts a message exactly when its tag is the right one. That nobody
  without the key can find that tag is an assumption about ChaCha20 and Poly1305.
- Nothing about timing. No branch, index, shift amount or division depends on key, message,
  keystream or computed tag bytes: only lengths and the final answer of the tag comparison decide
  what runs. That is how the source is written. It is not proved.
  A [timing test](https://github.com/rattle-stack/core/tree/main/timing) runs the
  compiled code with six secrets and compares every step.
- Nothing about replays. The same sealed message opens as often as it arrives.
- Copies of the key, the one-time key and the expected tag stay on the stack after a call. Nothing
  erases them.
- A tag must have all 16 bytes. Shortened tags are not supported.

## Tests

`python3 -B aead/tests/reference.py` needs no compiler. It holds an independent model that joins the
authenticated bytes in memory and evaluates Poly1305 with big integers. It checks the model against
six one-time keys (sections 2.6.2, 2.8.2, A.4 and A.5) and the two AEAD vectors of RFC 8439
(sections 2.8.2 and A.5). It then checks that `tests/src/cases.rt` is current. `--emit` prints that
file.

`tests/` builds `aead_vectors`, which returns 0 or the number of the first failing case. It has the
two AEAD vectors, 13 more messages with lengths around the edges of a block, and 20 forgeries that
must be refused with the ciphertext untouched: an altered tag, ciphertext, associated data, key or
nonce, a shortened ciphertext, and a zero byte moved out of the padding. Two functions in
`tests/src/main.rt` have contracts of their own: sealing and then opening gives every message back,
and the tag of section 2.8.2. The refusal of data above the length limit is proved but not run,
since it would take 256 GiB.

`tests/wrong/` is a negative control. It decrypts before it compares the tags, so a refused message
leaves its plaintext in `data`. Its trial must fail at the `kept` clause, and nowhere else.
`tests/negative.sh` checks that.
