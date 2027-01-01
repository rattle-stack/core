# HMAC-SHA-512 and HMAC-SHA-384

`//hmac512:stack_hmac512` computes and checks the message authentication
codes of RFC 2104 and FIPS 198-1 with SHA-512 and with SHA-384. The
[library](src/lib.rt) uses [`sha512`](../sha512/README.md), which has
both hash functions, and [`tagcmp`](../tagcmp/README.md). It allocates no
storage. For SHA-256 use [`hmac`](../hmac/README.md).

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. Keys, states and buffers are not erased after use.

By construction, no branch, index or shift amount in the source depends
on the bytes of the key, the message or the tag. They depend on lengths
and counters only. `verify_sha512` and `verify_sha384` read every byte of
a tag of the right length before they answer. No contract states this. A
[timing test](https://github.com/rattle-stack/core/tree/main/timing) runs
the compiled code with six secrets and compares every step.

## One message

```rust
use stack_hmac512::{hmac_sha384, hmac_sha512};

let long = hmac_sha512(b"Jefe", b"what do ya want for nothing?");
// 164b7a7bfcf819e2 e395fbe73b56e0a3 87bd64222e831fd6 10270cd7ea250554
// 9758bf75c05a994a 6d034f65f8f0e6fd caeab1a34d4a6b4b 636e070a38bce737

let short = hmac_sha384(b"Jefe", b"what do ya want for nothing?");
// af45d2e376484031 617f78d2b58a6b1b 9c7ef464f5a01b47
// e42ec3736322445e 8e2240ca5e69e2c7 8b3239ecfab21649
```

The second tag is not the start of the first. SHA-384 begins from other
words than SHA-512.

## Check a tag

```rust
use stack_hmac512::verify_sha384;

if verify_sha384(key, message, received) {
    // `received` is the whole HMAC-SHA-384 tag of `message` under `key`.
}
```

The tag must have all 64 or 48 bytes. A shortened tag is refused, also
where a protocol uses one: IPsec sends half of it (RFC 4868).

## A message in pieces

```rust
use stack_hmac512::HmacSha512;

let mut mac = HmacSha512::new(key);
mac.update(header);
mac.update(body);
let tag = mac.finish();
```

`HmacSha384` has the same three methods. Pieces may have any length,
including zero. The tag is the same however the message is cut, so
`header` and `body` above are not kept apart: the tag of `ab` and `c` is
the tag of `a` and `bc`. Both types are `Copy`. A state made once from a
key can be copied for each message. To check a tag at the end, compare
with `stack_tagcmp::equal` and not with `==`, which may stop early.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the two
standards. It states HMAC once, for a hash function with blocks of 128
bytes, and then puts SHA-512 and SHA-384 in. In the table,
`specs.hmac_sha512` is from that file. The functions for SHA-384 have the
same contracts with `specs.hmac_sha384`, `specs.Represents384` and 48
bytes.

| Function | Contract |
| --- | --- |
| `hmac_sha512(key, message)` | The result is `specs.hmac_sha512 key message` |
| `verify_sha512(key, message, tag)` | The result is `true` exactly when `tag` is `specs.hmac_sha512 key message`. It is `false` for every tag that does not have 64 bytes |
| `HmacSha512::new(key)` | The state represents `key` and the empty message |
| `mac.update(bytes)` | If the state represented `key` and `seen`, it now represents `key` and `seen ++ bytes` |
| `mac.finish()` | If the state represents `key` and `seen`, and `seen` has fewer than 2^125 - 128 bytes, the result is `specs.hmac_sha512 key seen` |

All ten functions end and never panic, for every input. None has a
`requires`.

The limit in `finish` is the hash function's. SHA-512 and SHA-384 are
defined for fewer than 2^125 bytes, and the key block takes 128 of them.
One slice never gets near it, so the functions that take a whole message
have no condition. Past the limit `finish` still returns an array of the
right size, and no contract says which.

`specs.Represents mac key seen` is defined in [Stream](specs/Stream.antt).
`seen` is a list in the proof only. The program never stores it.

The contracts say that the output is the standard's function. They say
nothing about how hard it is to forge a tag. That is an assumption about
HMAC and the hash function.

## The key

A key may have any length, also zero. The library does not refuse a weak
one. RFC 2104 section 3 strongly discourages keys shorter than the tag,
and some protocols forbid them: for HS512 and HS384, RFC 7518 section 3.2
says that the key must have at least 64 or 48 bytes. The caller has to
check that.

HMAC itself maps some different keys to the same tags. A key of fewer
than 128 bytes and the same key with a zero byte after it agree. So do a
key of more than 128 bytes and its hash. Use keys of one fixed length.

## For a proof that uses this library

Import the definitions with
`from Rattle.stack_hmac512.specs.Defs use hmac_sha384, hmac_sha512`.
`sha512_of_two` in the [tests](tests/src/main.rt) and its
[answer](tests/proofs/Lib.antt) show how to follow the streaming
contracts through two calls of `update`.

`Rattle.stack_hmac512.specs.Lemmas.Keys` has these lemmas, for every key
and message:

- `length-hmac_sha512` and `length-hmac_sha384`: a tag has 64 or 48 bytes.
- `all_bytes-hmac_sha512` and `all_bytes-hmac_sha384`: each of them is
  below 256.
- `length-block_key-sha512` and `length-block_key-sha384`: the key block
  has 128 bytes.

`Lemmas.Vectors` has test cases 2 and 6 of RFC 4231 for both hash
functions. The checker computes them from the definitions. Case 6 has a
key longer than a block.

## Check the examples

From the Core root, run `python3 -B hmac512/tests/reference.py`. It
checks the [generated cases](tests/src/cases.rt), all seven cases of RFC
4231, and 2,610 pairs of key and message lengths against Python's `hmac`
and against a second model written from RFC 2104. The RFC publishes only
16 bytes for case 5, so that case is checked as a prefix. This step needs
no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //hmac512/tests:hmac512_vectors
bash hmac512/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. It also checks that tags with a changed bit,
shortened tags, longer tags and the empty tag are refused. The negative
control is a copy of `verify_sha384` that takes the first 48 bytes of
HMAC-SHA-512 for the tag. The prover has to refuse it.
