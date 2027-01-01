# We attacked the P-256 key agreement

`p256dh` computes a shared secret from your secret and the other side's public key, and `p256ct` has the multiplication that it uses. We
attacked both before the release, with 63 wrong programs and definitions. The prover refused 50 and accepted 13. We found no wrong
result, no bad key that is taken, and no leak in the two libraries. We found wrong sentences in our READMEs, and holes in our timing test.

## What we had written wrong

- **Two lemmas without their conditions.** The README of `p256ct` said that [j]([k]P) is [k]([j]P). That holds for points of the curve, and the
  lemma says so. For the pair (0, p), which is no such point, it is false. The README names the conditions now.
- **"Modulo any m".** Two functions need an odd m. Their contracts say so, and the README did not.
- **"`None` does not say which of these it was."** The value does not, but the time does: a secret out of range comes back first, and a bad key second.
- **"All such attacks need many runs."** Some attacks that measure power need only one.

The README also says now how to derive a key, that one secret should have one use, and that your own public key comes back as a valid
one if somebody sends it to you.

## What got through

- **A wrong definition with code that agrees (4, fixed).** The point at infinity gives 32 zero bytes in place of an error, 65 bytes with any first
  byte are a key, and a point is written with y first or has bytes although it is at infinity. New lemmas refuse all four.
- **Things that a contract about results cannot see (9).** Work that is done twice, and eight programs that show something about the secret in their
  running time.

## The holes in our timing test

Our [timing test](../../timing/) ran the program with six secrets and one public key. That is not enough. The attack added seven new leaks, and the
test missed five of them. Some show only with a public key that is chosen for the secret, so that a zero comes up in the middle of the
multiplication. An attacker can send such a key.

The test now uses three keys, a second secret, and secrets that the library refuses. It catches six of the seven. It cannot see a shift by a number of bits that
comes from the secret. Our other tools do not see that either, so only reading the source finds it.

The library itself took the same steps with 65 keys that were made for one secret each.

## Other programs

We wrote a second model and compared it and OpenSSL 3.0.13 with the library on 5,000 random and 387 difficult cases, and on 533 keys that are not valid. There was no
difference.

## Limits of this

These were incremental checks, and the programs for the running time were built without their proofs. The libraries go through the full build like
everything else. We did not test power use, radiation or other processors. That the curve has no other points than the multiples of G is known, but not
proved here. We attacked our own work. No independent review.

## The files

[round_9_attacks.txt](round_9_attacks.txt) has every attack with its result, and
[round_9_wrong_bodies.txt](round_9_wrong_bodies.txt) has the wrong programs.
