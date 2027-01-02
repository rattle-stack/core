# We attacked our own contracts

Every library here is proved: the build checks that the code does what its contract says. That leaves a
question no build answers. Does the contract say enough? If it does not, a wrong program can carry a
valid proof.

So we wrote wrong programs on purpose, 171 of them, and gave each one the real contract of the function
that it breaks. The prover refused 158 and accepted 13.

There is also a [second round](round-2.md) on the newer libraries, a [third](round-3.md) on
libraries that were not released yet, a [fourth](round-4.md) on HTTP signatures, a
[fifth](round-5.md) on signed COSE messages and body digests, a [sixth](round-6.md) on the check for bots,
a [seventh](round-7.md) on the signer for P-256,
an [eighth](round-8.md) on Web Push, a [ninth](round-9.md) on key agreement with P-256,
a [tenth](round-10.md) on HPKE with P-256 and the ES256 signers, an [eleventh](round-11.md) on CBOR Web Tokens,
a [twelfth](round-12.md) on making those tokens and on passkeys with self attestation,
a [thirteenth](round-13.md) on IP addresses, a [fourteenth](round-14.md) on web addresses,
a [fifteenth](round-15.md) on the checks of a login server, a [sixteenth](round-16.md) on the gate for a local server,
a [seventeenth](round-17.md) on the way to an authorization server, and an [eighteenth](round-18.md) on DPoP proofs.

None of the 13 is a bug in the released code. Three showed a contract that said too little and four a
limit that did not need to exist. Those seven are fixed. The other six change something that a contract
about results cannot see.

## What got through

**Swapped constants (3, fixed).** `read_frame` promises a status between 0 and 5, and callers compare it
with public constants such as `NEED_MORE`. The contract gave the numbers. Nothing said which constant has
which number. With `NEED_MORE` and `TRUNCATED` swapped in the constants alone, every proof still passed.
A caller would then wait forever on a stream that was cut off. `slip` had the same gap in its status and
byte constants, and `calendar` in its published limits. Each now has a clause called `codes`.

**Very long inputs (4, fixed).** SHA-256 is defined for messages of fewer than 2^61 bytes, so the
contracts of `sha256`, `hmac` and `hkdf` promised nothing past that. A `verify` that accepts every
32-byte tag under a key of 2^61 bytes therefore passed. No computer holds such a key. The condition was
not needed either: the code and the definition agree there too, once the length is taken modulo 2^64.
The contracts now hold for every input.

**What a contract about results cannot see (6, open).**

- `tagcmp::equal` may stop at the first difference. The result is the same and the time is not. We test
  timing [separately](../../timing), and a test is not a proof.
- `aead::open` may decrypt, put the ciphertext back, and only then check the tag. The buffer is right
  when the call returns.
- `hex::decode` may write a byte and put it back before it fails.
- `math`, `linear` and `matrix` may return a NaN with other payload bits.

Some comments claimed more than this. They said that "no decrypted byte is ever written" or that a failed
call "writes nothing". The code does behave that way, but no contract states it, so we changed the words.

## Try it on your own library

1. Read only the contract, the definitions that it uses and the documentation. Leave the code aside, or it
   will talk you into the contract.
2. For each promise, think of a program that breaks it. Good places to look are `None` and `false`, empty
   input, bytes past the end of what was written, the numbers behind public constants, and every premise
   in front of an arrow.
3. Put the wrong body under the same contract and run the prover. The easiest wrong body calls the real
   function and then spoils its result.
4. If it passes, add a clause. Then check that the wrong body is refused and the real one still passes.

## Limits of this

- A refusal does not show that a contract is complete. It shows that one wrong program does not fit.
- In 29 of the 158 refusals the prover gave values that break the contract. In the other 129 it left a
  goal open, and we did not work out a failing input for each.
- 136 of the 180 public functions had at least one attack. For the others we only read the contract.
- These were incremental checks. The fixed libraries go through the full build like everything else.
- We attacked our own work, before `minisig` was added. No independent review.

The idea is not ours. [omnet-systems](https://github.com/anthropics/rattle/issues/1695) found 22 gaps in
their own library this way and wrote down how.

## The record

- [Every attack](attacks.txt), with the clause that refused it. `ACCEPTED` marks the 13.
- [The wrong programs](wrong_bodies.txt).

Found a wrong program that one of our contracts accepts?
[Open an issue](https://github.com/rattle-stack/core/issues/new) and we will fix the contract and credit you.
