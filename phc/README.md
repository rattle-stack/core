# stack_phc

Makes and checks the string that a login server stores for a password:

```text
$argon2id$v=19$m=65536,t=3,p=4$SALT$TAG
```

The [Argon2 reference program](https://github.com/P-H-C/phc-winner-argon2), libsodium and many other password
libraries write this form. It is defined in [PHC Strings](https://c2sp.org/phc-strings). Each public function is proved
against a [definition](specs/Defs.antt), for every input. Nothing allocates and nothing can panic. The tag comes
from [`stack_argon2`](../argon2/README.md), and [`stack_tagcmp`](../tagcmp/README.md) compares it.

**Read this before use.**

- **The library is not audited. Do not protect real passwords with it.**
- **The proofs cover the output, not timing or other side channels.** No branch, index or shift amount in this
  crate's source depends on a password or on a tag that was just computed, apart from the final answer whether the
  whole tag was equal. No theorem says so.
- **Argon2id reads memory at places that depend on the password, by design.** Somebody who can watch the cache of
  the same machine may learn something about it. See the README of [`stack_argon2`](../argon2/README.md).
- **Choose the settings deliberately.** They decide how hard guessing is, and no contract here says anything about
  that. Section 4 of [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106#section-4) recommends 2 GiB with 1 pass and
  4 lanes (`m=2097152,t=1,p=4`), or 64 MiB with 3 passes and 4 lanes (`m=65536,t=3,p=4`) if there is less memory.
  Nothing here refuses settings that are too cheap.
- **The salt is your job.** It has to be 16 new random bytes for every string. This crate has no randomness.
- **The working memory and the stack hold secrets afterwards.** Nothing is erased. Wipe the memory.

## Use

```rattle
use stack_argon2::memory_words;
use stack_phc::{hash, needs_rehash, verify, Settings, Verdict};

let settings = Settings { memory_kib: 65536, passes: 3, lanes: 4 };
// memory has memory_words(65536, 4) words of 64 bits, which are 64 MiB.

// A new password. 113 bytes are enough for every string that `hash` writes.
let mut out = [0u8; 113];
let Some(size) = hash(password, &salt, settings, &mut memory, &mut out) else { return false; };
// Store out[..size].

// A login. The limits are the most that you are ready to pay for one.
match verify(password, stored, limits, &mut memory) {
    Verdict::Right => true,
    Verdict::Wrong => false,      // another password
    Verdict::NotAHash => false,   // the text is no such string
    Verdict::OverLimit => false,  // it asks for more than the limits, or the memory is too short
}

// After `Right`: was the string made with older settings? Then call `hash` again and store the new one.
let renew = needs_rehash(stored, settings);
```

Only `Right` lets somebody in. The [negative control](tests/wrong/src/lib.rt) is a login that refuses `Wrong` and
nothing else, and the prover rejects it.

The limits are checked before any Argon2 work, since a string may come from elsewhere. `NotAHash` and `OverLimit`
therefore come back much faster than the other two. So does a login for a name that does not exist, if your
program does not call `verify` then. To hide which names exist, check the password against some fixed string.

| Function | Contract |
|---|---|
| `hash(password, salt, settings, memory, out) -> Option<usize>` | On `Some size`, `out` starts with `specs.hash_string` of the settings, the salt and the RFC's tag of 32 bytes. `verify` accepts that string for the same password wherever it is within the limits |
| | `None` only if the settings are not allowed, `memory` is too short, the password has 2^32 bytes or more, or `out` has fewer than 113 bytes |
| `verify(password, text, limits, memory) -> Verdict` | `Right` exactly if `specs.Verifies` holds: the text is a string within the limits, and its tag is the RFC's tag of the password with the salt, settings and tag length of the text |
| | `Wrong`: a string within the limits with another tag. `OverLimit`: a string that is not within the limits. `NotAHash`: no string |
| `needs_rehash(text, settings) -> bool` | `false` exactly if the text is a string with these settings, a salt of 16 bytes and a tag of 32 |
| `read_hash(text) -> Option<Parts>` | `Some` with the settings, salt and tag of the text. `None` exactly if the text is no string |
| `write_hash(settings, salt, tag, out) -> Option<usize>` | The string for a salt and a tag from elsewhere. `None` only if a number or a length is not allowed, or `out` is too short |

None of them has a `requires`. On `None`, `out` is unchanged, and bytes of `out` after the result never change. The
contracts do not say what `memory` holds afterwards.

"Within the limits" is `specs.Affordable`. No number in the string is above the one in `limits`, `memory` has the
128 words for each KiB that Argon2 uses, and the password has fewer than 2^32 bytes.

## Which strings are accepted

The definition is one line, `specs.hash_string`, and a text is a string only if it is equal to that line for some
content. So each content has one string, and each string has one content (`hash-unique`).

| Part | Accepted | The reference program |
|---|---|---|
| Function | `argon2id` | Also `argon2i` and `argon2d` |
| Version | `v=19`, always written | Also `v=16`, and no version, which means 16 |
| Parameters | `m`, `t` and `p` in this order | The same |
| `keyid`, `data` | Refused | Refused too |
| `m`, `t` | At most 2^32 - 1, `t` at least 1, `m` at least 8 for each lane | The same with 64-bit pointers |
| `p` | 1 to 255, as in PHC Strings | Up to 2^24 - 1 |
| Salt | 8 to 48 bytes, as in PHC Strings | 8 bytes or more |
| Tag | 12 to 64 bytes, as in PHC Strings | 4 bytes or more |

Numbers are plain decimal. A zero in front, a sign or a space is refused, and so is a number that is right only
after it overflows. Salt and tag are Base64 with the standard alphabet and without `=`. An unused bit that is set is
refused, and so is anything after the tag, such as a newline. Cut the newline off if you read the string from a
file.

Strings that were made with a secret key (a "pepper") have the same form as others. `verify` computes the tag
without one, so it answers `Wrong` for them.

`read_hash` finds the five fields, writes the string that belongs to them, and compares it with the text. That is
why nothing unusual gets through, and it keeps the proof short.

## For a proof that uses this library

Import the definitions with `from Rattle.stack_phc.specs.Defs use hash_string`.

- `remembers` in the [tests](tests/src/main.rt) states and proves the round trip for every password, salt and
  setting: after `hash`, `verify` answers `Right`.
- `Lemmas.Strings`: `hash-unique`, the lengths of strings (`length-good`, `length-usual`), and that no two answers
  are right for one text (`over-not_right`, `wrong-not_right`, `over-not_wrong`).
- `Lemmas.Decimals`: `decimal-iff` shows that the two descriptions of a decimal number in PHC Strings agree.
- `Lemmas.RoundTrip`: `decode-encode`, `encode-decode` and `valid-iff` for Base64 without padding.
- `Lemmas.Examples`: three strings that the checker computes from the definitions. For one with the smallest cost it
  also computes the tag.

## Check the examples

From the Core root, run `python3 -B phc/tests/reference.py`. It needs no Rattle compiler. It checks the
[generated cases](tests/src/cases.rt) and `lemmas/Examples.antt` against a model with Python's `re` and `base64` and
the Argon2 model of [`argon2/tests`](../argon2/tests/reference.py).

The cases have all eight Argon2id strings of the reference program's `src/test.c` (commit
`f57e61e19229e23c4445b85494dbf7c07de721cb`, CC0 1.0 or Apache 2.0). Two of them use 256 KiB, and their tags are
computed. The others use 64 MiB or more: they are read, written again and found over the limit, and their tags are
not computed. The rest are the example of PHC Strings, and strings with other lengths, versions, orders, numbers and
characters.

On a [Linux proof host](../README.md#build-and-check), run the actual consumer and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //phc/tests:phc_vectors
bash phc/tests/negative.sh
```

The consumer returns zero if every case passes, and otherwise the number of the first that fails. It puts a little
over 800 KiB on the stack.
