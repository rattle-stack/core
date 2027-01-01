# stack_aesgcm

AES-256-GCM and AES-128-GCM: encryption with a 16-byte tag that covers the ciphertext and some additional data, which
is sent in the clear. AES is that of FIPS 197, and GCM that of NIST SP 800-38D. Each function is proved equal to
definitions written from the two standards, for every input. Nothing allocates and nothing can panic.

**Read this before use.**

- **Use [`stack_aead`](../aead/README.md) if you can choose.** This library is for a format or a partner that asks for
  AES-GCM. It computes AES without tables and without the processor's AES instructions, so it is much slower than AES
  with those instructions. ChaCha20-Poly1305 in `stack_aead` is made for plain code like this.
- **Never use a nonce twice with the same key.** The xor of the two ciphertexts is then the xor of the two messages, and
  an attacker can compute the key of GHASH from the two tags and forge others. No function here can detect it. A
  counter that is stored before each message is sent is the usual choice. With random nonces, SP 800-38D allows at
  most 2^32 messages for one key.
- **The proofs cover the output, not timing or other side channels.** The library is not audited.
  Do not protect real secrets with it.
- **Check the flag that `seal_256` and `seal_128` return.** If it is false, `data` still holds the plaintext.

## Functions

```rattle
use stack_aesgcm::{open_256, seal_256};

// Sender: encrypts data in place.
let (tag, sealed) = seal_256(&key, &nonce, header, &mut data);

// Receiver: checks the tag, then decrypts data in place.
if open_256(&key, &nonce, header, &mut data, &tag) {
    // data is the message.
} else {
    // data is still the ciphertext that arrived.
}
```

The key is a `[u8; 32]`, or a `[u8; 16]` for `seal_128` and `open_128`. The nonce is a `[u8; 12]`. In the contracts
`CIPH` is `specs.AES-256 key` or `specs.AES-128 key`.

`seal_256(key, nonce, aad, data: &mut [u8]) -> ([u8; 16], bool)`, and `seal_128`

| Clause | Statement |
|---|---|
| `accepts`, `valid` | the flag is true exactly when `specs.Allowed aad data` holds: both lengths are within the limits below |
| `value` | if it is true, `data.new ≡ specs.encrypt CIPH nonce data.old` |
| `tag` | if it is true, the tag is `specs.tag CIPH nonce aad` of that ciphertext |
| `size` | the length of `data` never changes |
| `kept`, `blank` | if it is false, `data` is unchanged and the 16 returned bytes are zeros |

`open_256(key, nonce, aad, data: &mut [u8], tag: &[u8; 16]) -> bool`, and `open_128`

| Clause | Statement |
|---|---|
| `accepts` | if the lengths are allowed and `tag` is `specs.tag CIPH nonce aad data.old`, the result is true |
| `allowed`, `authentic` | if the result is true, both of those hold |
| `value` | if the result is true, `data.new ≡ specs.decrypt CIPH nonce data.old` |
| `size` | the length of `data` never changes |
| `kept` | if the result is false, `data` is unchanged |

`encrypt_block_256(key, block: &[u8; 16]) -> [u8; 16]`, and `encrypt_block_128`, are the bare cipher on one block:
`result ≡ specs.AES-256 key block`. They are there to check AES against FIPS 197. Do not encrypt messages with them.

### Limits

These are the limits of SP 800-38D, section 5.2.1.1. Longer input is refused.

- A message has at most 2^39 - 256 bits, which is 68,719,476,704 bytes.
- Additional data has at most 2^64 - 1 bits. In whole bytes that is 2^61 - 1.

The nonce has 12 bytes and the tag 16. The standard also has other nonces, shorter tags and keys of 24 bytes. They are
not here.

## How it computes

- **The S-box is computed, not looked up.** Each byte is raised to the power 254 in GF(2^8), which is its inverse, and
  then goes through the affine map. A multiplication is eight steps with masks, on 16 bytes at once.
- **GHASH multiplies in GF(2^128) bit by bit**, always 128 steps with masks.
- No branch, index, shift amount or division depends on key, message, keystream or computed tag bytes. Only lengths,
  positions and the final answer of the tag comparison decide what runs. That is how the source is written, and it is not
  proved. The [timing test](../timing/README.md) runs the compiled code with six secrets, and it caught each of five
  versions that we made leak, one of them with a table for the S-box.
- The tag is computed from the ciphertext and compared as a whole by [`stack_tagcmp`](../tagcmp/README.md). Decryption
  starts after that.

## The definition

[`specs/Defs.antt`](specs/Defs.antt) has the names of the standards and the number of each section. From FIPS 197:
`Sbox`, `SubBytes`, `ShiftRows`, `MixColumns`, `KeyExpansion`, `Cipher`, `AES-128` and `AES-256`. From SP 800-38D: `inc32`,
`product`, `GHASH`, `GCTR`, `tag`, `encrypt` and `decrypt`. `GCM-AE` is the sender, and `Opens CIPH IV C A T P` says that
the receiver accepts the ciphertext `C` with the tag `T` and reads `P`.

The definitions take lists of any length. They mean the functions of the standards for lists of bytes with the right
lengths, which the types of the Rattle functions guarantee. Arithmetic in GF(2^8) is that of
[`stack_shamir`](../shamir/README.md).

## Lemmas

Other crates may import these from `Rattle.stack_aesgcm.specs.Lemmas`.

| Lemma | Statement |
|---|---|
| `RoundTrip.open-seal` | if the lengths are allowed, what `GCM-AE` makes of a message opens to that message |
| `RoundTrip.opens-one` | a ciphertext with its tag opens to one message only |
| `RoundTrip.decrypt-encrypt`, `encrypt-length` | decryption undoes encryption, and the length stays |
| `Vectors.AES-128-appendix-b`, `AES-128-c1`, `AES-256-c3` | the examples of FIPS 197 |
| `Vectors.GCM-case-4`, `GCM-case-16` | two test cases of McGrew and Viega: 60 bytes of ciphertext and the tag, for each key size |

The `RoundTrip` lemmas hold for any function in the place of AES. The `Vectors` lemmas are proved by computation: the
checker runs the definitions on the published input. The other files of `lemmas/` hold steps of the proofs.

## What the contracts do not say

- Nothing about security. That nobody without the key can find a right tag, or read a message, is an assumption about
  AES and GCM.
- Nothing about other keys. In GCM a sender can make one ciphertext and tag that open under two different keys.
- Nothing about replays. The same sealed message opens as often as it arrives.
- Copies of the key, the key schedule and the expected tag stay on the stack after a call. Nothing erases them.

## Tests

`python3 -B aesgcm/tests/reference.py` needs no compiler. It holds a separate model that works in another way: it looks
for the inverses of the S-box, and it multiplies whole polynomials for GHASH. It checks the model against all the
published vectors below and checks that `tests/src/cases.rt` is current. `--emit` prints that file.

`tests/` builds `aesgcm_vectors`, which returns 0 or the number of the first failing case. It has

- three examples of FIPS 197 for the block cipher,
- test cases 1 to 4 and 13 to 16 of McGrew and Viega,
- the 133 tests of Wycheproof for these key, nonce and tag lengths: 79 valid ones, and 54 that must be refused,
- 10 messages with lengths around the edge of a block, and 20 forgeries that must be refused with the ciphertext
  untouched.

[VECTORS.txt](tests/VECTORS.txt) says where the vectors are from. Four functions in `tests/src/main.rt` have contracts of
their own: sealing and then opening gives every message back, and the published tags of test cases 4 and 16. The
refusal of input above the limits is proved but not run, since it would take 64 GiB.

`tests/wrong/` is a negative control. It decrypts before it compares the tags, so a refused message leaves its plaintext
in `data`. Its trial must fail at the `kept` clause, and nowhere else. `tests/negative.sh` checks that.
