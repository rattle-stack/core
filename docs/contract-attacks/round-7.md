# We attacked the P-256 signer

`p256sign` makes signatures with a secret key, and a mistake in such code can hand the key to anyone who sees a signature. We attacked it
before it was in a release, with 31 wrong programs and 14 places where we changed the definition and the code together. The
prover refused 38 of the 45 and accepted 7. We also looked for the secret in the running time of the compiled program. We found
no leak in the library. We did find two ways to lose a key that our README did not warn about.

## Two ways to lose the key that no proof shows

**One secret for two curves.** RFC 6979 makes the nonce from the secret and the message alone. If someone uses the same 32 bytes on P-256 and
on secp256k1, and signs one message with both, the two signatures give the secret. We tried it with 50 secrets and got all 50. The
README now says to use a secret for one thing only.

**One wrong bit.** If a device signs the same message twice, and a fault changes one bit of r the second time, the two signatures give the
secret. We got 50 of 50 again. If the program checks each signature with `verify` before it sends it, none of the 50 gets out. The
README now shows this check.

## What got through

**A wrong definition with code that agrees (5, fixed).** Two or nine candidates for the nonce in place of eight, no signature for the empty message
or for the digest 0, and no public key for the secret 2. These five passed after we repaired the proofs of some lemmas, and no public
statement had to change for that. The new lemmas in [`Every`](../../p256sign/lemmas/Every.antt) hold for every secret, message and digest, and not only for
single points. They refuse all five.

**Things that a contract about results cannot see (2).** Work that is done twice, and a branch on a bit of the secret that does the work
twice. The second one is a real leak. Only a test of the running time can find it.

## The secret in the running time

- We ran the compiled signer with 34 secrets that we chose to be difficult, such as 1, n - 1, and numbers with long runs of zeros. All runs took
  the same steps with the same addresses.
- We marked the secret as unknown in Valgrind's memory checker, which then reports each branch that depends on it. It reported only the
  three that the README names, and no address.
- We built ten new leaks. The six secrets of our [timing test](../../timing/) miss five of them. The harder secrets catch four of
  those. The fifth gives a multiplication smaller numbers for some secrets, and none of our tools sees that. On most processors it takes no longer.
- The timing program for this library now also uses a second key that keeps the highest bit, because a check of the range that stops early was hidden
  without it.
- The timing test could pass by mistake if a compiler stored a piece of the secret in the other byte order. It refuses such a program now.

## A second model

We wrote a second model from the standards and compared it on 5,000 random and 330 difficult cases, and did the same with the deterministic
signatures of Go 1.27.4. There was no difference. OpenSSL 3.0.13 accepted all 10,588 signatures.

## Limits of this

These were incremental checks, and the programs for the running time were built without their proofs. The library goes through the full build
like everything else. After the attack, its arithmetic moved into [`p256ct`](../../p256ct/) without a change, so that key agreement can use it too. No
known input gives r = 0 or s = 0, or needs a third candidate, so no test reaches these cases. Caches, speculation and power use were not tested. We attacked our
own work. No independent review.

## The files

[round_7_attacks.txt](round_7_attacks.txt) has every attack with its result, and
[round_7_wrong_bodies.txt](round_7_wrong_bodies.txt) has the wrong programs.
