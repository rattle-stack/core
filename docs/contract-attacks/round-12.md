# We attacked passkeys with self attestation, and the makers of CBOR Web Tokens

`attest` checks the registration of a passkey that signs for itself, and `cwt` can now make tokens. We attacked both before the release, with 161 wrong
programs and definitions. The prover refused 142 and accepted 19. No wrong program that matters got past a contract. The worst that we found was advice in a
README, and a key that the library should not have accepted.

## What we had written wrong

- **"Ask `stack_enroll` first, and this library if the format is another one."** Self attestation shows that the sender has the private key. But the sender
  chooses the format, and no signature covers it. We took the key and the id of another user, without the private key. `attest` refused them, and `enroll`
  accepted the same data with the format `none`. So a server that takes both has only what `none` gives. The README says that now.
- **"After `Ok` the sender has shown that it can sign with the private key."** This was false for Ed25519 keys of small order. Nobody needs a private key for
  those. We registered one, and then 200 of 200 logins passed `passkey` with one signature that everybody can write down. `attest` now refuses such keys with a
  reason of its own. `enroll` and `passkey`, which are older, still accept them, as the standard does. Their READMEs had said only that this harms the account. They
  now say that anyone can log in to it, and how to refuse the key.
  Since version 0.25.0 `enroll` refuses these keys itself.
- **What a user has to know.** Anyone can sign for the credential id of another user with a key of their own, so an id that is known already has to be refused
  here too. Making a token leaves copies of the secret in memory. RFC 9864 has deprecated the two algorithm numbers that the new tokens have.

## What got through

- **A wrong definition with code that agrees (15, fixed).** Nine are about new tokens. In one, `nbf` and `iat` change places. The example in the RFC has the same date for
  both, so our test of it could not see that. In others, a date loses its upper half, a token that should have expired never does, or a byte of a secret stays in
  a buffer. Six are about the reasons that `attest` gives for a refusal. New lemmas refuse all fifteen.
- **The same answer in another way (4).** All four are harmless.

## The holes in our timing test

We planted 12 leaks in copies of the signers, and our [timing test](../../timing/cwtsign/) missed 8. It had one set of claims, and two bits of the secret were the same in
every run. It makes two tokens now, with other claims and other fixed bits, and catches 6 of the 8. It still misses a jump that only a rare value of the secret takes, and it does not
run `sign_ed25519`, whose check of its own signature takes other steps for another public key. The library takes the same steps for all six secrets.

## Other programs

We compared `attest` with a model of our own on 16,167 calls and the signers on 7,224. There was no difference. OpenSSL 3.0.13 accepted all 400 tokens that we gave it, and `attest`
accepted all 24 signatures that OpenSSL made.

## Limits of this

These were incremental checks. The libraries go through the full build like everything else. We had no real browser or authenticator. We attacked our own work. No
independent review.

## The files

[round_12_attacks.txt](round_12_attacks.txt) has every attack with its result, and the leaks.
[round_12_wrong_bodies.txt](round_12_wrong_bodies.txt) has the wrong programs.
