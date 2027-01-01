# stack_minisig

Checks the signature files that [minisign](https://jedisct1.github.io/minisign/) makes for downloads.
It reads a public key and a `.minisig` file, and decides whether the signature is right for a file,
given the file's BLAKE2b-512 hash. Each public function is proved against a
[definition](specs/Defs.antt) written from the format's page, for every input. Nothing allocates and
nothing can panic. Ed25519 comes from [`stack_ed25519`](../ed25519) and Base64 from
[`stack_base64`](../base64). The program [minisign_verify](../examples/minisign) uses this library.

It also signs, with a secret key that has no password or with one that
[a password protects](#keys-with-a-password). The program for that is [minisign_sign](../examples/minisign_sign).

**Read this before use.**

- **No theorem here is about security.** Nothing proves that Ed25519 signatures are hard to forge or
  that two files with the same BLAKE2b hash are hard to find. Both are assumptions.
- **Nothing proves that the Ed25519 formulas are the group law of the curve.** The contracts say that
  the code computes the RFC's procedure.
- **Nothing shows whose key it is.** Get the public key from a place you trust, and not from beside
  the download.
- **The proofs do not cover timing.** What checks a signature handles nothing secret, and its time depends
  on all of it. The signer hands the seed to Base64 and Ed25519, and the [timing test](../timing/) runs both
  of those on six secrets. It does not run the signer itself, because that checks its own signature in a time
  that depends on the signature. A signature is public.
- **Nothing erases the secret key, the password or scrypt's memory.** They stay in memory until something else
  overwrites them.
- **scrypt reads memory at places that depend on the password,** by design. Someone who can watch the memory
  accesses of your machine can learn about the password. See [`stack_scrypt`](../scrypt/README.md).
- **The library is not audited.**

## Use

```rattle
use stack_blake2b::blake2b512;
use stack_minisig::{parse_key, parse_signature, verified_comment};

let Some(key) = parse_key(key_text) else { return false; };                   // RWQf6LRCGA9i...
let Some(signature) = parse_signature(signature_text) else { return false; }; // the .minisig file
match verified_comment(&key, &signature, &blake2b512(file)) {
    Some(comment) => { /* the file and this trusted comment are right */ }
    None => { /* do not use the file */ }
}
```

For a large file, hash it in pieces with `Blake2b` from [`stack_blake2b`](../blake2b).

| Function | Contract |
|---|---|
| `parse_key(text: &[u8]) -> Option<Key>` | `Some(key)` only if `specs.IsKey text key`. `None` only if that holds for no key |
| `parse_signature(text: &[u8]) -> Option<Signature<'_>>` | `Some(signature)` only if `specs.IsSignature text signature`. `None` only if that holds for no signature |
| `verify_hashed(key, signature, digest: &[u8; 64]) -> bool` | True exactly if `specs.Verified key signature digest` |
| `verified_comment(key, signature, digest) -> Option<&[u8]>` | `Some` exactly if `specs.Verified key signature digest`, and then it is the trusted comment |

| `parse_secret_key(text: &[u8]) -> Option<SecretKey>` | `Some(key)` only if `specs.IsSecretKey text key`. `None` only if that holds for no key |
| `unlock_secret_key(text, password, most: u64, memory: &mut [u32]) -> Unlocked` | `Opened(key)` exactly if `specs.IsProtectedKey password text it key` for some `it` with a cost up to `most`, and `memory` is large enough. Each other answer has a clause too, [below](#keys-with-a-password) |
| `public_of(key: &SecretKey) -> Key` | The public key that belongs to it |
| `sign_hashed(key, digest, comment, out: &mut [u8; 8454]) -> Option<usize>` | `Some(size)` only if the first `size` bytes of `out` are a text with `specs.Signs key digest comment text`. `None` only if that holds for no text, and then `out` is unchanged |

None of them has a `requires`. `specs.Verified` has five parts:

1. The key id in the signature file is the key's.
2. The algorithm is `ED`: the signature is made for the BLAKE2b-512 hash of the file.
3. The public key has no [small order](../ed25519/README.md#what-verify-accepts). With such a key anyone can sign.
4. The signature is right for the digest.
5. The global signature is right for the signature followed by the trusted comment.

The caller computes the digest, so no contract here says that it is the hash of your file. The program
`minisign_verify` proves that step too.

The fields of `Signature` are private, so other crates get the trusted comment only from
`verified_comment`. The untrusted comment is dropped, since anyone can change it.

## Signing

`specs.Signs` says three things of the text. It is exactly the file that the format gives for this key, hash
and comment. It is a well-formed signature file. And `specs.Verified` holds for it and the public key of
`key`, so `verify_hashed` accepts it.

The third would follow from the mathematics of the curve, which is not proved here. Instead `sign_hashed` runs
`verify_hashed` on its own signature, and returns `None` if that fails. So the contract needs no assumption,
and a fault in the computer while it signs does not get out as a wrong signature. Checking costs a second
pass over the curve.

The first line is always `untrusted comment: signature from minisign secret key`, and the algorithm is always
`ED`. With those, minisign writes the same bytes.

| Secret key file | Decision |
|---|---|
| Made by `minisign -G -W`, without a password | Read |
| With a password | Refused by `parse_secret_key`, and read by `unlock_secret_key` |
| Minisign's newer type `SL` (SLH-DSA) | Refused |
| A public key in it that does not belong to the seed | Refused. Signing with such a file can give the secret away in other programs |
| The checksum at its end | Not looked at. Minisign does not look at it either if there is no password |
| The first line | Any text |

## Keys with a password

`minisign -G` protects its secret key with a password unless you give it `-W`. `unlock_secret_key` opens such a
file. The [definition](specs/Protected.antt) has three parts: the format of the file, the cost that it asks for,
and the checksum that has to be right after decryption.

```rattle
use stack_minisig::{Unlocked, unlock_secret_key};

const MOST: u64 = 1048576;                                          // the cost that minisign gives its keys
match unlock_secret_key(text, password, MOST, &mut []) {            // no memory yet, so this does no work
    Unlocked::NoRoom(words) => { /* get `words` words of 32 bits, and call it again with them */ }
    Unlocked::NotProtected => { /* parse_secret_key reads it */ }
    _ => { /* too expensive or damaged */ }
}
```

**A usual key needs about 1 GiB of memory,** 268435968 words. The caller owns that memory. The
library allocates nothing.

| Answer | What the contract says |
|---|---|
| `Opened(key)` | The password opens the file to this key, the cost is within `most` and the memory was enough. If all three hold, the answer is always this one |
| `NotProtected` | It is a key file without a password |
| `Damaged` | It is not a key file of either type |
| `TooExpensive(cost)` | It is a protected key file, and it asks for this cost, which is above `most` |
| `NoRoom(words)` | The cost is within `most`, but scrypt needs this many words for it, and `memory` is shorter |
| `WrongPassword` | The checksum is wrong after decryption. Nobody can tell a wrong password from a file damaged in its salt, its limits or its encrypted part |
| `OtherPublicKey` | The password is right, but the public key in the file does not belong to the seed |

**The cost is checked first.** The file holds two limits, opslimit and memlimit, and libsodium makes scrypt's N, r
and p from them. N is a power of two, and r is always 8. The cost here is N * p. A file can ask for any cost, so
the function compares it with `most` before scrypt starts. The contracts cover the answer but not that order,
since a contract does not speak of time. You can see it in [the code](src/protected.rt): `scrypt` is called after
both refusals.

| Detail | Decision |
|---|---|
| The KDF id is neither `Sc` nor two zeros | `Damaged` |
| memlimit below 1024 | `Damaged`. The minisign program refuses it too |
| Any other opslimit and memlimit, also odd ones | Accepted, with the N and p that libsodium computes. libsodium itself refuses an N of 2^32 or more, which is 4 TiB |
| The checksum | Compared without a branch on its bytes |
| An empty password | Allowed. `minisign -G` allows it too |
| The password's newline | The caller has to drop it. Every byte of `password` counts |

## What is accepted

The format's page leaves some things open. This library decides them as follows.

| Input | Decision |
|---|---|
| The public key | Its 56 characters of Base64 alone. The two lines of a `.pub` file, a space or a newline are refused |
| Newline after the fourth line | One or none |
| Anything after that, also an empty line | Refused |
| CRLF line endings | Refused. A CR in the untrusted comment alone is part of that comment |
| Base64 without padding, or with an unused bit set | Refused. Each value has one text |
| The prefixes `untrusted comment: ` and `trusted comment: ` | Required, with the space |
| Control characters in the trusted comment (below 32, or 127) | Refused, except the tab. A terminal would obey some of them |
| Bytes from 128 up in the trusted comment | Allowed. It is not checked that they are UTF-8 |
| A trusted comment longer than 8192 bytes | Refused |
| A legacy signature, `Ed`, made for the file and not for its hash | `parse_signature` reads it, and it never verifies |
| Any other algorithm, such as minisign's `SL` (SLH-DSA) | Refused by `parse_signature` and by `parse_key` |

The minisign program is more lenient in places: it takes a CR at the end of a line and ignores text after
the fourth line. It is stricter in one: it refuses a trusted comment that is not UTF-8.

**Odd keys and signatures.** The Ed25519 check uses the RFC's equation with the factor 8. For what an honest
signer makes, that changes nothing. The minisign program checks with libsodium's `crypto_sign_verify_detached`.
For the public key, both refuse the same ones when they check a signature: a point of small order, bytes that are
no point, and a y-coordinate of 2^255 - 19 or more. `parse_key` takes them, as the program does when it reads a key.
Two differences stay, and nobody meets them with an honest signer:

- libsodium also refuses a signature whose R has small order. This library does not.
- libsodium's releases up to 1.0.22 use the equation without the factor 8. If a point of small order is a part of the
  public key or of R, they can refuse what this library accepts.

The [Ed25519 library](../ed25519/README.md) has the details.

## For a proof that uses this library

`Rattle.stack_minisig.specs.Lemmas.Fields` has `key_unique` and `signature_unique`: one text stands for one
key or one signature at most. `Lemmas.Lines` has `lines_same`, the same for the four lines.
`Lemmas.Examples` shows that `IsKey` and `IsSignature` hold for two real pairs of key and signature file.
The checker computes them.

`Lemmas.Unlocking` has `locked_unique`, `holds_unique` and `not_both`: one text is one protected key file at most,
one decrypted text holds one key at most, and no text is a key file of both types. `Lemmas.Costs` has the cost of 15 pairs of limits, among them the usual ones.
The checker computes those too, and they come from the model in Python.

## Check the examples

From the Core root, run `python3 -B minisig/tests/reference.py`. It needs no Rattle compiler. It checks the
[generated cases](tests/src/cases.rt), `lemmas/Examples.antt` and `lemmas/Costs.antt` against a model that uses
Python's `base64` and `hashlib`, its scrypt too, and the Ed25519 model of [`ed25519/tests`](../ed25519/tests/reference.py). The inputs are:

- The [public key of the Zig project](https://ziglang.org/download/) and the signature file of its
  `zig-0.17.1.tar.xz`. The model checks the signature of the trusted comment. The tarball is not in this
  repository, so the signature of the file itself is not tested here. Core's checks download it and
  [test that too](../examples/minisign/tests/check.py).
- Two signature files for the file `test`, one hashed and one legacy, from the tests of Frank Denis's
  [rust-minisign-verify](https://github.com/jedisct1/rust-minisign-verify).
- A secret key with a password, and its public key, from the tests of
  [aead/minisign](https://github.com/aead/minisign). [VECTORS.txt](tests/VECTORS.txt) has the source and the
  licence. It has the usual cost, so the script takes 1 GiB for a few seconds to open it. The compiled test does
  not open it, and uses it only for refusals.
- The eight public keys of small order, each with a file that RFC 8032 alone would accept.
- Files signed with two test keys. Their seeds are in `reference.py`, so never use them for anything else.
- Keys with a password that our own model makes, at small costs. They are not published vectors.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //minisig/tests:minisig_vectors
bash minisig/tests/negative.sh
```

The consumer covers the signer too: its output has to be the file that the model makes. It returns zero if every
case passes, and otherwise the number of the first that fails.

There are two negative controls, and the prover has to refuse each at one clause and nowhere else. One is a
verifier that never looks at the signature of the trusted comment, refused at the clause `comment`. The other
checks a decrypted key without its checksum, refused at `checksum_right`.
