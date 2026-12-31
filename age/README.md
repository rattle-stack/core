# stack_age

Reads files that [age](https://age-encryption.org) encrypts to an X25519 recipient. It reads an
`AGE-SECRET-KEY-1...` identity, opens a file's header to its file key, and decrypts the payload one chunk
at a time. The definitions in [`specs`](specs) are written from [the format's specification](https://c2sp.org/age).
Nothing allocates and nothing can panic. The parts come from [`stack_x25519`](../x25519),
[`stack_hkdf`](../hkdf), [`stack_hmac`](../hmac), [`stack_aead`](../aead) and [`stack_base64`](../base64).

**Read this before use.**

- **This is not a whole decryptor.** [`age_decrypt`](https://github.com/rattle-stack/core/tree/main/examples/age) is one, built on this library. The caller reads the nonce, cuts the payload into chunks, numbers
  them and decides which is the last one. [What the caller has to do](#what-the-caller-has-to-do) has the rules.
- **No theorem here is about security.** Nothing proves that the encryption is hard to break. That is an
  assumption about X25519, HKDF, HMAC and ChaCha20-Poly1305.
- **A right answer does not say who made the file.** Anyone with your public recipient can encrypt to it.
- **The contracts of the two parsers go one way.** `Some` comes only with what the specification
  describes. That every right identity and header is accepted is tested and not proved.
- **The proofs do not cover timing.** The identity and the file key are secret. The [timing test](../timing/)
  runs `unwrap`, `header_passes`, `payload_key` and `open_chunk` with six secrets and compares every step.
  It leaves out `parse_identity`, whose steps do depend on the identity's text.
- **The library is not audited.**

## Use

```rattle
use stack_age::{open_chunk, open_header, parse_identity, payload_key};

let Some(secret) = parse_identity(identity_text) else { return false; };  // AGE-SECRET-KEY-1...
let Some(header) = open_header(&secret, file) else { return false; };
// `nonce` is the 16 bytes at header.size, and the first chunk comes after them.
let key = payload_key(&header.key, &nonce);
if !open_chunk(&key, 0, is_last, chunk, &tag) { return false; }           // decrypts in place
```

| Function | Contract |
|---|---|
| `parse_identity(text: &[u8]) -> Option<[u8; 32]>` | `Some(secret)` only if `specs.IsIdentity text secret` |
| `open_header(secret, file: &[u8]) -> Option<Header>` | `Some(header)` only if the first `header.size` bytes of the file are a header that opens to `header.key`: `specs.IsHeader` |
| `payload_key(file_key, nonce: &[u8; 16]) -> [u8; 32]` | The result is `specs.payload_key` |
| `open_chunk(key, count: u64, last: bool, data: &mut [u8], tag: &[u8; 16]) -> bool` | True only if `specs.ChunkOpens` holds for this chunk at this place. After false, `data` is as it was |
| `unwrap(secret, share, sent, tag) -> Unwrapped` | `Key(key)` only if `specs.Unwraps`. `Other` only if that holds for no key. `Zero` only if the shared secret is zero |
| `header_passes(file_key, header, mac) -> bool` | True exactly if `mac` is `specs.header_mac` |
| `decode32(text: &[u8]) -> Option<[u8; 32]>` | `Some(value)` only if the text is the unpadded Base64 of `value` |
| `nonce(count, last) -> [u8; 12]` | The result is `specs.nonce` |

None of them has a `requires`. `specs.IsHeader` says that the text is the version line, stanzas, `---`, a
space, the MAC and a newline, that one of the stanzas is an X25519 stanza that gives this file key to
this identity, and that the MAC is right for everything up to and including the `---`.

## What the caller has to do

1. Refuse a file with fewer than 16 bytes after its header.
2. Cut the rest into chunks of 65,536 bytes and a tag of 16 bytes. The last one may be shorter.
3. Count the chunks from 0, and pass `last` only for the last one. Refuse the file if anything follows it.
4. Refuse an empty last chunk, unless it is the only one.
5. If a chunk is refused, or the file ends without a last chunk, the file is damaged or cut short. Tell
   whoever got the earlier chunks.

## What is refused

| Input | Decision |
|---|---|
| An identity with a newline or a space, of mixed case, or with a bit set after the 256 of the secret | Refused |
| An armored file (`-----BEGIN AGE ENCRYPTED FILE-----`) | Refused. Decode it first |
| A stanza of an unknown type | Skipped, if it is well formed |
| An `X25519` stanza with other than one argument of 43 characters and a body of 43 | The file is refused |
| Any `scrypt` stanza | The file is refused. The specification allows one only alone |
| Base64 with `=`, or with an unused bit set | The file is refused |
| Stanzas after the one that gave the file key | They have to be well formed. An X25519 stanza among them is not opened |

A draft of this library, never released, accepted a stanza whose Base64 kept its `=`. **Its proof was complete, and
its definition allowed the same thing.** A file of the test suite below showed it. That bug is now the
negative control.

## Check the examples

From the Core root, run `python3 -B age/tests/reference.py`. It needs no Rattle compiler. It checks a
Python model against the 47 files of [C2SP/CCTV](https://github.com/C2SP/CCTV/tree/main/age) in
[`tests/vectors`](tests/vectors), and that the [generated cases](tests/src/cases.rt) are up to date. Those
are the files of that suite with one X25519 identity, no armor and no compression. The Rattle test opens
their headers. Only the model decrypts all of their payloads.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //age/tests:age_vectors
bash age/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. The
negative control keeps the bug above. The prover has to refuse it, at the clause `plain` and nowhere else.
