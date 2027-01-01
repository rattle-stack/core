# One-time login codes

`//otp:stack_otp` computes and checks the codes that authenticator apps
show: HOTP (RFC 4226), which counts, and TOTP (RFC 6238), which goes by
the clock. The [library](src/lib.rt) uses [`hmac`](../hmac/README.md)
and the definitions of [`sha256`](../sha256/README.md), and allocates no
storage.

**What the proofs do not cover.** They cover the output, not timing or
other side channels. This library is not audited. Do not protect real
secrets with it. Keys, states and buffers are not erased after use.

**SHA-1 is broken** for signatures and file hashes: different files with
the same SHA-1 digest are known. It is here only because nearly all
authenticator apps use it inside HMAC. RFC 4226 gives the reason that
this is still allowed in appendix B.2 and B.3: the attacks find
collisions, and an attacker who does not know the key cannot use those
against HMAC, so the best attack on HOTP remains to guess the code. Use
[`sha256`](../sha256/README.md) for anything else.

## Before you use codes for a login

- **Limit the attempts.** A code of six digits is one of a million, and
  with a window of one step three of them are right at any time. Nothing
  here counts attempts. RFC 4226 section 7.3 says that the server has to,
  across all login sessions of an account.
- **Make secrets at random.** RFC 4226 section 4 asks for at least 16
  bytes and recommends 20. This library takes a key of any length and
  cannot tell a random key from a guessable one.
- **Store the counter** that a check returns before you let the user in,
  in one step that two logins at the same time cannot both pass.
- Apps exchange secrets as Base32 text. This library takes the bytes, and
  [`base32`](../base32/) reads them from the text.

## Make a code

```rust
use stack_otp::{Hash, totp, write_code};

// The key and the time are those of RFC 6238, appendix B.
if let Some(code) = totp(Hash::Sha1, b"12345678901234567890", 1111111109, 30, 8) {
    let mut text = [0u8; 8];
    write_code(code, &mut text);
    // text is b"07081804".
}
```

The time is in seconds since 1970. Most services use `Hash::Sha1`, a step
of 30 seconds and six digits. `hotp` takes the counter in place of the
time. Both return `None` if the number of digits is not 6, 7 or 8, and
`totp` also if the step is zero.

`Hash::Sha256` selects HMAC-SHA-256. SHA-512, which RFC 6238 also allows,
is not supported.

## Check a code

```rust
use stack_otp::{Hash, read_code, verify_totp};

match read_code(typed, 6) {
    Some(code) => match verify_totp(Hash::Sha1, key, code, now, 30, 6, 1, last_used) {
        Some(counter) => {
            // Accepted. Store `counter`, and pass Some(counter) as `last_used` the next time.
        }
        None => { /* Refused. Count the attempt. */ }
    },
    None => { /* Not six digits. */ }
}
```

The window of 1 accepts the code of the present step, of the one before
and of the one after. RFC 6238 section 5.2 recommends no more than one
step for the delay. If several counters in the window have the same code,
the newest is returned. That matters: with an older one the same code
would pass again.

`verify_step` is the same check for a caller that has divided the time by
the step already. `verify_hotp(hash, key, code, next, digits, ahead)`
checks a counted code at `next` and at most `ahead` counters after it, for
a user who has skipped some. The next `next` is the returned counter plus
one. The very last counter, 2^64 - 1, has none after it.

## What the contracts promise

The definitions are written to be read next to the standards, with their
section numbers: [SHA-1](specs/Sha1.antt), [HMAC](specs/Hmac.antt),
[the codes](specs/Codes.antt), [the windows](specs/Verify.antt) and
[the text](specs/Text.antt).

| Function | Contract |
| --- | --- |
| `hotp(hash, key, counter, digits)` | The result is `Some` of `specs.hotp`, and `None` exactly for a number of digits that is not allowed |
| `totp(hash, key, unix_time, step, digits)` | The result is that of `hotp` at `unix_time / step`, rounded down, and `None` also for a step of zero |
| `verify_totp(hash, key, code, unix_time, step, digits, window, last_used)` | The result is `Some n` exactly when n is the newest counter that is at most `window` steps from the present one, above `last_used`, below 2^64, and has this code. It is `None` exactly when there is no such counter |
| `verify_step(hash, key, code, now, digits, window, last_used)` | The same around the step `now` |
| `verify_hotp(hash, key, code, next, digits, ahead)` | The same for the counters from `next` to `next + ahead` |
| `write_code(code, out)` | `out` holds the last `out.len()` decimal digits of the code, with zeros in front |
| `read_code(text, digits)` | The result is `Some n` exactly when `text` is n written with `digits` digits, and `None` for every other text |
| `sha1(message)`, `hmac_sha1(key, message)` | The result is `specs.sha1 message`, `specs.hmac_sha1 key message` |

These hold for every input, also at time zero and at the largest time.
All functions end and never panic. The standard defines SHA-1 for fewer
than 2^61 bytes. From there on the definition takes the length modulo
2^64 bits.

The contracts say which codes are accepted. They say nothing about how
hard a code is to guess. They also do not say that the digits of an
accepted code never pass again: a later counter can have the same code by
chance, about once in a million for six digits.

## Timing

No contract states what follows. It is how the code is written. A test,
[`timing/otp`](../timing/otp/), runs the compiled code with six keys and
compares the steps. It leaves out `totp` and `verify_totp`, for the
division below.

- No branch, index or shift amount depends on the key, the tag or the
  code that the key gives. The one exception is the answer of a check: a
  last branch tells whether there was a match. In `read_code` a last
  branch tells whether the typed text was a code.
- RFC 4226 takes four bytes from a secret place in the tag. The code reads
  all sixteen places and keeps one by a mask.
- The remainder by a power of ten is a product, a shift and a subtraction.
  The proof shows that it is the exact remainder.
- A check computes the code of every counter in the window, also after a
  match, and keeps the newest match by a mask.
- `totp` and `verify_totp` divide the time by the step once, with the
  processor's division. That can't be avoided, and both numbers are
  public. `hotp`, `verify_step` and `verify_hotp` never divide by a
  number that is not a constant power of two.
- The number of counters in a check depends on the time, the window and
  `last_used`. All of these are taken to be public, and so are the length
  of the key, the number of digits and the length of a typed text.

## For a proof that uses this library

- `Rattle.stack_otp.specs.Lemmas.Verify` has `no-replay`: if a check
  returned n and n is stored, the same check finds nothing. `hotp-lt` says
  that a code is below 10^digits, and `newest-one` that there is only one
  newest match.
- `Lemmas.Text` has `decimal-one`: two codes with the same text are the
  same number. `length-decimal` and `decimal-digit` say that the text has
  the right length and only digits.
- `Lemmas.Blocks` has the lengths of a digest and a tag, and that their
  elements are bytes.
- `Lemmas.Vectors` has the SHA-1 digest of `abc`, count 0 of RFC 4226 and
  two rows of RFC 6238. The checker computes them from the definitions.

The [tests](tests/src/main.rt) show three uses with proofs for every key:
a fresh code is accepted, an accepted code is refused the second time, and
`read_code` gives back what `write_code` wrote.

## Check the examples

From the Core root, run `python3 -B otp/tests/reference.py`. It checks the
[generated cases](tests/src/cases.rt) against Python's `hashlib` and
`hmac` and a second model of SHA-1, HMAC and the search. It also checks
the published values: RFC 3174 section 7.3, all ten counts of RFC 4226
appendix D, and the SHA-1 and SHA-256 rows of RFC 6238 appendix B. The
text of that appendix names a secret of 20 bytes for every hash. Its
verified erratum 2866 corrects this: the SHA-256 rows use 32 bytes. This
step needs no Rattle compiler.

On a [Linux proof host](../README.md#build-and-check), run the actual
consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //otp/tests:otp_vectors
bash otp/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number
of the first that fails. The negative control is a copy of the function
that finds the counters to try. It starts at the last used counter and not
after it, so a code would pass twice. The prover has to refuse it.
