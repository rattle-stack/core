# We attacked HPKE with P-256 and the ES256 signers

`hpkep256` encrypts to a P-256 key, and `jws` and `cose` can now sign with ES256. We attacked all three before the release, with 102 wrong
programs and definitions. The prover refused 85 and accepted 17. No wrong program got past a contract, and we found no wrong result and no leak in the
libraries. We found one false sentence, things that no lemma said, and a weak timing test.

## What we had written wrong

- **"With AES-128-GCM others can then make messages too."** This was our warning about using the random bytes of a message twice. It is true of
  ChaCha20Poly1305 as well. From two such messages and one known text, without any secret, we made 200 messages with texts of our choice, and the library opened
  all 200. Somebody who read our warning could have taken ChaCha20Poly1305 for the safe choice. Both READMEs for HPKE have the right warning now.
- **"Two messages of one context have different nonces."** The lemma was about two numbers. Nothing said that the number changes after a message.
- **What a user has to know.** The README of `hpkep256` now says that a stolen key opens old messages, that a lost message ends a context, that the length of a
  text is visible, that answers need a key and a nonce of their own, and that a weak PSK can be guessed.

## What got through

- **A wrong definition with code that agrees (11, fixed).** The worst one never counts, so that every message of a context has the same key and nonce.
  Every proof passed, and only the RFC's test messages stood against it. Two more count wrongly or lose the exporter secret. One ignores all but the first
  4096 bytes of a long `info` or PSK. Seven give a wrong reason for a refusal. New lemmas refuse all eleven. `hpke`, the older library for X25519, had
  the same gap for counting and for long inputs, and has the lemmas now.
- **The same answer in another way (6).** Work that is done twice, a byte that is changed and put back, and a different reason that is also true.

## The holes in our timing test

We planted 11 leaks in `hpkep256` and in what it uses. All of them give right answers. Our [timing test](../../timing/) missed 8, because no message ever opened in it, no
context had a second message, and every secret key was odd and had its highest bit cleared. The new one catches all 11.

`sign_es256` of `jws` and of `cose` had no timing test. They have [one](../../timing/es256sign/) now, and it catches a leak that we planted in each.

The libraries themselves took the same steps for 60 secrets on each side, 30 secret PSKs and texts, and 30 public keys that were made for one secret each.

## Other programs

We wrote a second model from the RFC and compared it with the library on 1,981 difficult and 20,000 random calls. OpenSSL 4.1.1 and the library read each other's
messages in 1,500 sessions. For the signers, we compared 5,000 calls with a model, and OpenSSL accepted all 1,463 signatures. There was no difference.

## Limits of this

These were incremental checks, and the programs for the running time were built without their proofs. The libraries go through the full build like
everything else. We did not test power use, radiation or other processors. We attacked our own work. No independent review.

## The files

[round_10_attacks.txt](round_10_attacks.txt) has every attack with its result, and
[round_10_wrong_bodies.txt](round_10_wrong_bodies.txt) has the wrong programs.
