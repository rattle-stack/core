# We attacked the signed messages and the body digests

`cose` checks signed messages (COSE_Sign1), `digest` checks whether a body fits its `Content-Digest`, and an example joins
`digest` with `httpsig`. We attacked all three before they were in a release, with 110 wrong programs and 29 places where
we changed the definition and the code together. The prover refused 108 of the 139 and accepted 31. We found no way to
pass a forged message or a wrong body.

## What got through

**A wrong definition with code that agrees (19, fixed).** For example `crit` with 65 labels where 64 is the limit, a payload
from the caller that replaces the one in the message, or a field name with a `+`. The proof only says that the code does
what the definition says, so it passed. Now the lemmas in [`cose`](../../cose/lemmas/Borders.antt) and
[`digest`](../../digest/lemmas/Borders.antt) state these points, and each of the 19 is refused. They are single points, and no
proof that the definitions have no other mistake.

**A contract that said too little (2, fixed).** In the [example](../../examples/signed_request/), `admits` lets a request in only
if its signature and its body are right. Its contract promised that the signature covers `content-digest`, and nothing about
the path or the age. So a version that takes a signature for any path passed, and so did one where no signature is ever
too old. The real function checked both. Now the contract says so.

**No harm (10).** Another true reason for a refusal (2), and work that is done twice, for nothing or in another order (6). Two are
about the seed when signing: its first byte stands in the output buffer for a moment, or the time depends on one bit of
it. The output is the same, and our contracts say nothing about time.

## What we found by reading as an attacker

**The bytes of a COSE message do not identify it.** Anyone can add something to the unprotected header, and the message is
still right. The README said this only for ES256. It now says it for both, and says what to remember against a message
that is sent twice.

**One key for two purposes breaks it.** If a key also signs bytes that a stranger chooses, the stranger can choose the text that a
message needs. No check of the message can see that. The README now warns about it.

**More than one key can fit an ES256 message.** Anyone can compute a second public key for it. That matters if people can
register keys with you. The README says what to do.

**A piece of a body could get lost.** `Checker` takes a body in pieces, and it could be copied without a word. A function that took it by
value fed a copy, and `finish` then said that the body was right without that piece. Every contract held. Now it
cannot be copied that way, and the compiler refuses such a program.

**A digest does not say what the bytes mean.** With another `Content-Type` the body is still right, and a program may read it in
another way. The example now wants a signature that covers `content-type` too.

**A sentence was wrong.** We wrote that nobody without the key can make the example hash a long body. Someone who has copied
a signed request can, until it is too old. The README now says so.

## Second models

We wrote a second model of each library from the RFCs, and compared it on 120,000 cases for `cose` and 60,000 for `digest`. None was
accepted only by the library. `cose` is stricter than the RFC in three ways, and its README lists them: it reads only
deterministic CBOR, takes at most 64 labels in `crit`, and refuses keys of small order.

## Limits of this

These were incremental checks. The fixed libraries go through the full build like everything else. We attacked our own work.
No independent review.

## The files

[round_5_attacks.txt](round_5_attacks.txt) has every attack with its result, and
[round_5_wrong_bodies.txt](round_5_wrong_bodies.txt) has the wrong programs.
