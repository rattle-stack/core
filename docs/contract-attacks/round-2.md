# We attacked our own contracts again

The [first round](README.md) came before `webhook`, `paseto`, `enroll`, `passkey` and `jwt`, and before `minisig` could
open keys with a password. This round covers those six. We wrote 50 wrong programs and gave each one the real contract.
The prover refused 36 and accepted 14.

None of the 14 is a bug in the released code. Thirteen showed a contract that said too little, and those are fixed in
0.18.0. We also compared our definitions with the standards. A proof cannot help there, and that is where
[the more serious findings](#what-a-standard-refuses-and-we-accepted) were.

## What got through

**Secrets left in a buffer (3, fixed).** `paseto` joins and decodes in a buffer that the caller lends it, `work`. The
README said that nothing secret stays there. The contracts did not. So a `sign_public` that leaves a byte of the secret
seed in `work` passed, and so did a `decrypt_local` and an `encrypt_local` that leave a byte of the message. The contracts
now say what `work` holds. Writing that down also showed that the README was wrong in one case: after `sign_public`
the implicit assertion is still there, which can be secret. The README now says so.

**An answer for something that is no token (4, fixed).**

- `paseto::read_footer` could answer "no footer" for a text that is no token, or for a footer that does not fit in the
  buffer. The code did the first for one kind of text, a token that ends in a dot. It does not any more.
- `paseto::public_message_len` could give any number for a length that no token has. The code did that for texts of
  4n + 1 characters, which no encoder writes. It now returns `None`.
- `jwt::verify_hs256` could answer that the buffer is too short for an empty token. A caller that grows its buffer and
  tries again would never stop.

**A wrong reason (1, fixed).** `enroll::verify` could say that an attestation object names another format when it ends
before the name. The code said it too, for a name in a form that is not canonical.

**Bytes after the result (1, fixed).** `jwt::key_id` could change the buffer after the key id.

**Public constants (4, fixed).** No contract gave the value of `webhook::TOLERANCE` or of three limits. With a tolerance of
95 years every proof still passed. We had found the same gap in other libraries in the first round, and then
made it again. After this round we looked at every library and found nine more
constants, in `jws`, `json`, `minisig`, `sshsig` and a new library. They have a value in a contract now, and
[`ci/test_constants.py`](../../ci/test_constants.py) refuses a public constant without one.

**What a contract about results cannot see (1, open).** `minisig::unlock_secret_key` may start the expensive work before it
compares the cost with the limit. The README says so.

## What a standard refuses and we accepted

1. **A public key that fits every message (`paseto`, `minisig`), fixed.** Eight public keys of Ed25519 have "small order".
   Anyone can write a signature for them that RFC 8032 accepts, and RFC 8032 does not refuse such keys. PASETO's standard
   names libsodium's check and the minisign program uses it, and libsodium does refuse them. Ours did not. It matters only if
   someone can choose a key that you then trust. `minisig` had this from its first release and `paseto` in 0.17.0. Both
   now refuse such keys, and `ed25519` has a function `has_small_order` for other callers.
2. **A token that says it holds another token (`jwt`), fixed.** With `"cty":"JWT"` in its header, the payload is a token that
   has to be checked too. We do not do that, so we now refuse it. Only a holder of the key could make one.
3. **A `kid` that is no string (`jwt`), fixed.** RFC 7515 says that it must be one.
4. **A very short credential id (`enroll`), now in the README.** WebAuthn says that authenticators make ids of at least 16
   bytes, but no step for the server checks that. We accept shorter ones.
5. **JSON keys that repeat (`paseto`), now in the README.** PASETO's standard puts that check on the library. Ours never reads
   the message, so it is left to the caller.
6. **Small things, all in the READMEs:** `jwt` accepts a private claim that occurs twice, `passkey` and `enroll` do not read the data
   of extensions, and Stripe's own Python library refuses two odd inputs that `webhook` accepts.

We found no difference for GitHub's signatures, for the symmetric scheme of Standard Webhooks, or for the rule by
which libsodium turns limits into scrypt's parameters, which we compared on 200,000 pairs.

## What we take from it

The proofs did their work: no wrong program gave a wrong answer to "is this right?" and passed. What slipped through
was everything around that answer. And the finding that mattered most was in no contract at all. The code did exactly what
the RFC says, and the RFC was not the whole story. Compare your definition with what the programs that people
use really refuse, and not only with the standard.

## Limits of this

- A refusal does not show that a contract is complete.
- For each of the 36 refusals we worked out by hand an input that breaks the clause. We did not run those inputs.
- For some functions we only read the contract: most of the length functions of `paseto`, the functions that make keys,
  `Policy::new` and `Algorithms::all`.
- After the fix we gave the wrong programs the new contracts. All but the open one were refused, and the real code passes.
- We attacked our own work. No independent review.

## The record

- [Every attack](round_2_attacks.txt), with the clause that refused it and the input that breaks it. `ACCEPTED` marks the 14.
- [The wrong programs](round_2_wrong_bodies.txt). Seven more attacks were copies of a library with a few lines changed.
