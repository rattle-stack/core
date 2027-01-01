# stack_agepass

Reads and writes the headers of [age](https://age-encryption.org) files that are protected with a passphrase:
the scrypt recipient stanza of [the format's specification](https://c2sp.org/age). The result is the file key.
[`stack_age`](../age) decrypts and encrypts the payload with it. The definitions are in [`specs/Defs.antt`](specs/Defs.antt), each
next to the lines of the specification that it states. Nothing allocates and nothing can panic.

**Read this before use.**

- **scrypt is not constant time, by design.** The places of memory that it reads depend on the passphrase.
  Someone who can watch the memory accesses of your machine can learn about the passphrase. See [`stack_scrypt`](../scrypt).
- **The passphrase has to be strong.** That is the caller's job. Anyone who has the file can try passphrases
  on their own machines, and a large work factor only makes each try cost more.
- **The library makes no random bytes.** `write_header` needs a fresh random file key and a fresh random salt
  for every file.
- **`memory` holds secrets afterwards.** scrypt leaves values there that come from the passphrase. Nothing
  erases them, nor the copies of keys on the stack.
- **The file picks the work factor.** `max_log_n` is your limit to the time that a stranger's file can cost.
- **No theorem here is about security.** The proofs say that the output is what the format defines. They
  do not say that it is hard to break, and they do not cover timing.
- **The library is not audited.** Do not protect real secrets with it.

## Use

```rattle
use stack_agepass::{Opened, memory_words, open_header, write_header};

// memory_words(18) is Some(67109376), which is 256 MiB. Each step up doubles the time and the memory.
let size = write_header(passphrase, &file_key, &salt, 18, memory, out);
if size == 0 { return false; }                      // nothing was written

match open_header(passphrase, 20, memory, file) {
    Opened::Key(header) => { /* header.key, and the payload starts at header.size */ }
    Opened::NotPassphrase => { /* not a header for a passphrase, or a malformed one */ }
    Opened::TooCostly(log_n) => { /* the header asks for 2^log_n: over the limit, or too little memory */ }
    Opened::Refused => { /* a wrong passphrase, or a damaged header */ }
}
```

After that, `stack_age::payload_key`, `open_chunk` and `seal_chunk` do the payload, by
[the rules there](../age#what-the-caller-has-to-do).

| Function | Contract |
|---|---|
| `open_header(passphrase, max_log_n: u32, memory: &mut [u32], file: &[u8]) -> Opened` | `Key(header)` exactly if the file starts with a header that the passphrase opens (`specs.IsHeader`), with a work factor within `max_log_n` and the memory. Then `header.key` is its file key and `header.size` its size. The other answers are below |
| `write_header(passphrase, file_key: &[u8; 16], salt: &[u8; 16], log_n: u32, memory: &mut [u32], out: &mut [u8]) -> usize` | Writes `specs.header` at the start of `out` and returns its size, 149 or 150. The rest of `out` is as it was. 0 exactly if `log_n` is 0, or `memory` or `out` is too small, and then all of `out` is as it was |
| `memory_words(log_n: u32) -> Option<usize>` | `Some` has 256 * (2^log_n + 2), the words of 32 bits that scrypt needs. `None` only if `log_n` is 0 or the number does not fit a `usize` |

None of them has a `requires`.

| `open_header` returns | What is proved |
|---|---|
| `NotPassphrase` | No start of the file has the shape of such a header (`specs.Shape`) |
| `TooCostly(log_n)` | The file starts with a well-formed header. Its work factor is above `max_log_n`, or `memory` is too small for it. `log_n` is what it asks for, with 1000 for every number from 1000 on |
| `Refused` | No start of the file is a header that this passphrase opens, to any file key |

## What one writes, the other opens

The clause `opens` of `write_header` says that what it writes is a header that the same passphrase opens to
the same file key, by the definition that `open_header` is proved against. The clause `complete` of
`open_header` says that it opens every such header, whatever bytes follow. Nothing is assumed about scrypt
but that it is a function. `comes_back` in [the test](tests/src/main.rt) writes a header and opens it again, and
has a proof, from these two contracts, that it returns true for every input. The lemma behind it is
`header-opens` in [`lemmas/Sealed.antt`](lemmas/Sealed.antt).

## What is refused

| Input | Decision |
|---|---|
| Any second stanza, before or after this one | `NotPassphrase`. The specification allows an scrypt stanza only alone |
| A salt that is not 16 bytes, a body or a MAC that is not 32 | `NotPassphrase` |
| Base64 with `=`, or with an unused bit set | `NotPassphrase` |
| A work factor of 0, with a leading zero or a sign, or with anything but digits | `NotPassphrase` |
| A missing or an extra argument, a line end of two bytes | `NotPassphrase` |
| An armored file (`-----BEGIN AGE ENCRYPTED FILE-----`) | `NotPassphrase`. Decode it first |

The passphrase is a list of bytes here. The library does not look at its encoding.

## Check the examples

From the Core root, run `python3 -B agepass/tests/reference.py`. It needs no Rattle compiler. It checks a Python
model, whose scrypt is the one in Python's `hashlib`, against the 25 files of
[C2SP/CCTV](https://github.com/C2SP/CCTV/tree/main/age/testdata) whose names start with `scrypt`, and that the
[generated cases](tests/src/cases.rt) are up to date. The files are in [`tests/vectors`](tests/vectors). One of them, `scrypt`, is a whole
file that opens: the model decrypts its payload too, and writes the same header again. Five more
are well formed, with a wrong passphrase, tag or work factor, or a work factor that is too large. The 19
others are malformed, or not of this type. The Rattle test opens the headers of all 25. It also writes five
headers with log N from 1 to 10, and compares them with the model's.

[`lemmas/Vectors.antt`](lemmas/Vectors.antt) checks the definitions themselves on the file `scrypt`: its shape, its file key and
its MAC. The step from the passphrase to the wrap key takes too long there. The test computes it.

On a [Linux proof host](../README.md#build-and-check), run the test and its negative control.

```sh
bazel --ignore_all_rc_files run --override_module="rattle=$RATTLE_HOME/rattle" //agepass/tests:agepass_vectors
bash agepass/tests/negative.sh
```

The test returns zero if every case passes, and otherwise the number of the first that fails, or 101 or 102
for the two checks before them. It puts about 1 MiB on the stack. The negative control accepts a work factor with
a leading zero. The prover has to refuse it, at the clause `first` and nowhere else.
