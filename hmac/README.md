# HMAC-SHA-256

`//hmac:stack_hmac` computes and checks the message authentication code
of RFC 2104 and FIPS 198-1 with SHA-256. The [library](src/lib.rt) uses
[`sha256`](../sha256/README.md) and [`tagcmp`](../tagcmp) and allocates
no storage.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. Keys, states and buffers are not erased after use.

By construction, no branch, index or shift amount in the source depends
on the bytes of the key, the message or the tag. They depend on lengths
and counters only. `verify` reads every byte of a 32-byte tag before it
answers. No contract states this. A
[timing test](https://github.com/rattle-stack/core/tree/main/timing) runs
the compiled code with six secrets and compares every step.

## One message

```rust
use stack_hmac::hmac_sha256;

let tag = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
// 5bdcc146 bf60754e 6a042426 089575c7 5a003f08 9d273983 9dec58b9 64ec3843
```

## Check a tag

```rust
use stack_hmac::verify;

if verify(key, message, received) {
    // `received` is the whole tag of `message` under `key`.
}
```

The tag must have all 32 bytes. A shortened tag is refused, also where a
protocol allows one.

## A message in pieces

```rust
use stack_hmac::Hmac;

let mut mac = Hmac::new(key);
mac.update(header);
mac.update(body);
let tag = mac.finish();
```

Pieces may have any length, including zero. The tag is the same however
the message is cut, so `header` and `body` above are not kept apart: the
tag of `ab` and `c` is the tag of `a` and `bc`. `Hmac` is `Copy`. A state
made once from a key can be copied for each message.

## What the contracts promise

The [definition](specs/Defs.antt) is written to be read next to the two
standards. In the table, `specs.hmac` is from that file.

| Function | Contract |
| --- | --- |
| `hmac_sha256(key, message)` | The result is `specs.hmac key message` |
| `verify(key, message, tag)` | The result is `true` exactly when `tag` is `specs.hmac key message`. It is `false` for every tag that does not have 32 bytes |
| `Hmac::new(key)` | The state represents `key` and the empty message |
| `mac.update(bytes)` | If the state represented `key` and `seen`, it now represents `key` and `seen ++ bytes` |
| `mac.finish()` | If the state represents `key` and `seen`, the result is `specs.hmac key seen` |

These hold for a key of fewer than 2^61 bytes and a message of fewer
than 2^61 - 64 bytes. The limits come from SHA-256, whose input is the
message after one block of 64 bytes. All five functions end and never
panic, for every input. Past a limit no contract says what the result is.

`specs.Represents mac key seen` is defined in [Stream](specs/Stream.antt).
`seen` is a list in the proof only. The program never stores it.

The contracts say that the output is the standard's function. They say
nothing about how hard it is to forge a tag. That is an assumption about
HMAC and SHA-256.

HMAC itself maps some different keys to the same tags. A key of fewer
than 64 bytes and the same key with a zero byte after it agree. So do a
key of more than 64 bytes and its SHA-256 hash. Use keys of one fixed
length, 32 bytes or more.

## For a proof that uses this library

Import the definition with `from Rattle.stack_hmac.specs.Defs use hmac`.
`hmac_of_two` in the [tests](tests/src/main.rt) and its
[answer](tests/proofs/Lib.antt) show how to follow the streaming
contracts through two calls of `update`.

`Rattle.stack_hmac.specs.Lemmas.Keys` has these lemmas, for every key and
message:

- `length-hmac`: a tag has 32 bytes.
- `all_bytes-hmac`: each of them is below 256.
- `length-block_key`: the key block has 64 bytes.

`Lemmas.Vectors` has test cases 2 and 6 of RFC 4231. The checker computes
them from the definition. Case 6 has a key longer than a block.

## Check the examples

From the Core root, run `python3 -B hmac/tests/reference.py`. It checks
the [generated cases](tests/src/cases.rt), all seven cases of RFC 4231,
and 1,128 pairs of key and message lengths against Python's `hmac` and
against a second model written from RFC 2104. The RFC publishes only 16
bytes for case 5, so that case is checked as a prefix. This step needs no
Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //hmac/tests:hmac_vectors
bash hmac/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. It also checks that a tag with a changed bit, a
shortened tag and an empty tag are refused. The negative control is a
copy of `verify` that compares only as many bytes as the tag has, so it
accepts the empty tag. The prover has to refuse it.
